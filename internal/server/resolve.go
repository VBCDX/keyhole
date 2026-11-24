package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/VBCDX/keyhole/internal/assertion"
	"github.com/VBCDX/keyhole/internal/seal"
	"github.com/VBCDX/keyhole/internal/store"
)

// Resolver serves vbcdx-control's forwards of a sidecar's resolve.
// It is its own handler, served only on the forward
// listener (mTLS, vbcdx:control's certificate required), never on the web
// listener: a value is reachable only through the tunnel, and only sealed.
type Resolver struct {
	Store *store.Store
	// Stores has the store types values come from, the Local store among
	// them; resolve knows none of them in particular.
	Stores   *store.StoreTypes
	Verifier *assertion.Verifier
	Log      *slog.Logger
	Now      func() time.Time
}

// AssertionHeader is the header vbcdx-control's edge attaches.
const AssertionHeader = "Vbcdx-Assertion"

type resolveRequest struct {
	Tool   string `json:"tool"`
	Slot   string `json:"slot"`
	EphPub string `json:"eph_pub"`
}

type resolveReply struct {
	Sealed seal.Sealed `json:"sealed"`
	// JTI is the assertion's jti, which the seal's AAD binds. vbcdx-control
	// mints it per forward and doesn't return it to the sidecar, so the
	// reply carries it; it isn't secret.
	JTI  string    `json:"jti"`
	TTL  int       `json:"ttl"`
	Tool replyTool `json:"tool"`
}

// replyTool is what the sidecar needs to make the call from the agent's
// host: where, which calls are allowed, and where the value goes. It
// comes from the tool version the grant uses. No secret is in it.
type replyTool struct {
	Version   int           `json:"version"`
	BaseURL   string        `json:"base_url"`
	Actions   []replyAction `json:"actions"`
	Slot      replySlot     `json:"slot"`
	TimeoutMs int           `json:"timeout_ms"`
	// The private addresses the sidecar may let this tool reach;
	// [] when none.
	PrivateAllow []string `json:"private_allow"`
}

type replyAction struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type replySlot struct {
	Location string `json:"location"`
	Field    string `json:"field"`
	Scheme   string `json:"scheme"`
}

// Handler routes POST /orgs/{orgID}/resolve, the tail vbcdx-control
// forwards as /control/v1/keyhole/orgs/{orgID}/resolve, scoping the org
// before it sends.
func (rv *Resolver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /orgs/{orgID}/resolve", rv.resolve)
	mux.HandleFunc("POST /orgs/{orgID}/granted-tools", rv.grantedTools)
	return mux
}

// verify checks a request's Vbcdx-Assertion. A request without a valid one
// is refused 401 with no audit row: the caller isn't known yet. route names
// the route in the log.
func (rv *Resolver) verify(w http.ResponseWriter, r *http.Request, now time.Time, route string) (assertion.Claims, bool) {
	jws := r.Header.Get(AssertionHeader)
	if jws == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "a Vbcdx-Assertion is required")
		return assertion.Claims{}, false
	}
	claims, err := rv.Verifier.Verify(r.Context(), jws, now.Unix())
	if err != nil {
		rv.Log.Warn(route+": assertion refused", "reason", err.Error())
		writeError(w, http.StatusUnauthorized, "unauthorized", "the assertion was refused")
		return assertion.Claims{}, false
	}
	return claims, true
}

// scoped is the refusal (status and audit result) for a verified caller
// that isn't through a sidecar or isn't in the path's org (rule 3: every
// request comes through a sidecar, in the org vbcdx-control scoped and
// asserted). ok when neither.
func scoped(claims assertion.Claims, org string) (status int, result string, ok bool) {
	switch {
	case claims.Sidecar == "":
		return http.StatusForbidden, "refused: no sidecar", false
	case claims.Org == nil || claims.Org.ID != org:
		return http.StatusForbidden, "refused: org not asserted", false
	}
	return 0, "", true
}

// agentNotActive is the audit result for an agent Keyhole doesn't hold as
// live in the org.
const agentNotActive = "refused: agent not active"

// live checks the caller against Keyhole's own records, whatever the
// control plane asserted: an agent needs its agents row in org, not
// retired (a missing row counts as retired), and no Keyhole profile in any
// status but active (store.AgentActive). A user passes; its grants still
// come from its memberships. Any other kind is refused. It runs after scoped, so it only ever looks
// in the org the assertion names.
func (rv *Resolver) live(ctx context.Context, claims assertion.Claims, org string) (bool, error) {
	switch claims.Kind {
	case "user":
		return true, nil
	case "agent":
		return rv.Store.AgentActive(ctx, org, claims.Sub)
	}
	// The verifier admits only those two; any other kind is not live, so
	// this stays fail-closed if that ever changes.
	return false, nil
}

func (rv *Resolver) resolve(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := rv.Now()
	org := r.PathValue("orgID")
	claims, ok := rv.verify(w, r, now, "resolve")
	if !ok {
		return
	}
	var req resolveRequest
	if err := readJSON(w, r, &req); err != nil || req.Tool == "" || req.Slot == "" || req.EphPub == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "the body must be {tool, slot, eph_pub}")
		return
	}
	a := store.ResolveAudit{OrgID: org, ActorKind: claims.Kind, ActorID: claims.Sub, SidecarID: claims.Sidecar,
		ToolID: req.Tool, Slot: req.Slot, RequestID: claims.JTI}
	refuse := func(status int, code, result string) {
		a.Result = result
		rv.audit(ctx, a, now)
		writeError(w, status, code, "the value can't be resolved")
	}
	if status, result, ok := scoped(claims, org); !ok {
		refuse(status, "forbidden", result)
		return
	}
	switch live, err := rv.live(ctx, claims, org); {
	case err != nil:
		rv.Log.Error("resolve: agent lookup", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the value can't be resolved")
		return
	case !live:
		refuse(http.StatusForbidden, "forbidden", agentNotActive)
		return
	}
	slot, err := rv.Store.ResolveSlot(ctx, org, claims.Kind, claims.Sub, req.Tool, req.Slot)
	switch {
	case errors.Is(err, store.ErrNotFound):
		refuse(http.StatusNotFound, "not_found", "refused: no grant")
		return
	case errors.Is(err, store.ErrAmbiguous):
		refuse(http.StatusConflict, "conflict", "refused: grants name different keys")
		return
	case err != nil:
		rv.Log.Error("resolve: grant lookup", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the value can't be resolved")
		return
	}
	a.WorkspaceID = slot.WorkspaceID
	tool, ok := toolReply(slot, req.Slot)
	if !ok {
		refuse(http.StatusNotFound, "not_found", "refused: slot not in the tool version")
		return
	}
	value, _, err := rv.Stores.Value(ctx, slot.Provider, org, slot.KeyID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		refuse(http.StatusNotFound, "not_found", "refused: no value")
		return
	case errors.Is(err, store.ErrNoStoreType):
		// Fail closed: the same reply as no value, the reason in the audit.
		// It comes after ErrNotFound, so an error that wraps both is audited
		// as no value; the reply is the same either way.
		refuse(http.StatusNotFound, "not_found", "refused: no store type")
		return
	case err != nil:
		// A wrong KEK or a damaged envelope: never more than that in the log.
		rv.Log.Error("resolve: the value doesn't open", "key", slot.KeyID)
		writeError(w, http.StatusInternalServerError, "internal", "the value can't be resolved")
		return
	}
	// v2: the AAD binds the exact definition this reply carries, so a
	// sidecar that is handed another destination can't open the value.
	sealed, err := seal.To(req.EphPub, seal.AAD(claims.JTI, req.Tool, req.Slot, tool.sealDef()), value)
	clear(value)
	if err != nil {
		refuse(http.StatusBadRequest, "bad_request", "refused: bad eph_pub")
		return
	}
	// The release and its record are one unit: the "resolved" row is
	// written (and committed: one statement) before the reply, and with no
	// row nothing is released.
	a.OK, a.Result = true, "resolved"
	if err := rv.Store.AuditResolve(ctx, a, now); err != nil {
		sealed = seal.Sealed{} // the plaintext is already cleared; drop the ciphertext too
		rv.Log.Error("resolve: the audit row failed; nothing released", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the value can't be resolved")
		return
	}
	writeJSON(w, http.StatusOK, resolveReply{Sealed: sealed, JTI: claims.JTI, TTL: slot.TTL, Tool: tool})
}

// sealDef is the definition as the seal binds it: the same fields, in the
// same order, as the reply's JSON.
func (t replyTool) sealDef() seal.ToolDef {
	d := seal.ToolDef{Version: t.Version, BaseURL: t.BaseURL, TimeoutMs: t.TimeoutMs,
		SlotLocation: t.Slot.Location, SlotField: t.Slot.Field, SlotScheme: t.Slot.Scheme,
		PrivateAllow: t.PrivateAllow}
	for _, a := range t.Actions {
		d.Actions = append(d.Actions, seal.Action{Method: a.Method, Path: a.Path})
	}
	return d
}

// toolReply is the granted tool version's definition for the reply, with
// the slot the request named; false if that version has no such slot.
func toolReply(r store.ResolvedSlot, slotName string) (replyTool, bool) {
	t := replyTool{Version: r.ToolVersion, BaseURL: r.Tool.BaseURL, TimeoutMs: r.Tool.TimeoutMs, Actions: []replyAction{}, PrivateAllow: []string{}}
	t.PrivateAllow = append(t.PrivateAllow, r.Tool.PrivateAllow...)
	for _, a := range r.Tool.Actions {
		t.Actions = append(t.Actions, replyAction{Method: a.Method, Path: a.Path})
	}
	for _, sl := range r.Tool.Slots {
		if sl.Name == slotName {
			t.Slot = replySlot{Location: sl.Location, Field: sl.Field, Scheme: sl.Scheme}
			return t, true
		}
	}
	return replyTool{}, false
}

// audit writes a refusal's audit row. A refusal releases nothing, so one
// whose row can't be written is still refused, and the failure logged.
func (rv *Resolver) audit(ctx context.Context, a store.ResolveAudit, now time.Time) {
	if err := rv.Store.AuditResolve(ctx, a, now); err != nil {
		rv.Log.Error("resolve: audit row", "err", err)
	}
}

// StoreReplay is the durable assertion Replay: each accepted jti is a row
// in st (one insert-or-refuse statement), so a restart, a failover or a
// second instance on the same store still refuses a replay.
func StoreReplay(st *store.Store) assertion.Replay { return storeReplay{st} }

type storeReplay struct{ st *store.Store }

func (r storeReplay) Remember(ctx context.Context, jti string, until, _ int64) error {
	err := r.st.RememberAssertionJTI(ctx, jti, time.Unix(until, 0))
	if errors.Is(err, store.ErrReplayedAssertion) {
		return assertion.ErrReplayed
	}
	return err
}

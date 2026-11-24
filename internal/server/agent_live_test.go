package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/VBCDX/keyhole/internal/assertion"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// An agent is served only while Keyhole holds it live in the asserted
// org: its agents row there, with no retired_at. Whatever the control
// plane asserts, a retired agent, an agent with no row and an agent whose
// row is another org's, and an agent whose Keyhole profile is revoked or
// suspended, are refused by resolve and by the granted-tools
// list, audited, with nothing released. A user is not affected, even
// beside a retired agent of the same id.
func TestAgentMustBeLiveInKeyhole(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		_, pub := ephKey(t)
		body := map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub}
		agent := func(sub string) func(map[string]any) {
			return func(p map[string]any) { p["kind"], p["sub"] = "agent", sub }
		}
		const agentRow = `INSERT INTO agents (id, org_id, label, label_lower, created_at, created_by_kind, created_by_id, updated_at, retired_at)
			VALUES ('usr_t1', 'org_team', 'same id', 'same id', 0, 'system', 't', 0, 1)`
		const ghost = `INSERT INTO workspace_memberships (id, org_id, workspace_id, member_kind, member_id, role, added_at, added_by_kind, added_by_id, updated_at, rev)
			VALUES ('wm_ghost', 'org_team', 'ws_team', 'agent', 'ag_ghost', 'member', 1, 'system', 't', 1, 0)`
		for name, c := range map[string]struct {
			prep func(r *resolveRig)
			as   func(map[string]any)
			sub  string // the audited actor
			live bool
		}{
			"a live agent": {as: agent("ag_team_790"), sub: "ag_team_790", live: true},
			"a retired agent": {prep: func(r *resolveRig) {
				mustExec(t, r, `UPDATE agents SET retired_at = 1 WHERE id = 'ag_team_790'`)
			}, as: agent("ag_team_790"), sub: "ag_team_790"},
			// A membership with no agents row: main resolved it.
			"an agent with no row": {prep: func(r *resolveRig) { mustExec(t, r, ghost) }, as: agent("ag_ghost"), sub: "ag_ghost"},
			// The row is another org's: only the asserted org's row counts.
			"another org's agent row": {prep: func(r *resolveRig) {
				copyRow(t, r.raw, b.Name, "orgs", "id = 'org_team'", map[string]any{"id": "org_other"})
				mustExec(t, r, `UPDATE agents SET org_id = 'org_other' WHERE id = 'ag_team_790'`)
			}, as: agent("ag_team_790"), sub: "ag_team_790"},
			"a user beside a retired agent of its id": {prep: func(r *resolveRig) { mustExec(t, r, agentRow) }, sub: "usr_t1", live: true},
			// Keyhole's profile of the agent: only active (or none) is live.
			"an active profile":   {prep: func(r *resolveRig) { mustExec(t, r, profile("active")) }, as: agent("ag_team_790"), sub: "ag_team_790", live: true},
			"a revoked profile":   {prep: func(r *resolveRig) { mustExec(t, r, profile("revoked")) }, as: agent("ag_team_790"), sub: "ag_team_790"},
			"a suspended profile": {prep: func(r *resolveRig) { mustExec(t, r, profile("suspended")) }, as: agent("ag_team_790"), sub: "ag_team_790"},
		} {
			t.Run(name, func(t *testing.T) {
				r := newResolveRig(t, b.Name)
				if c.prep != nil {
					c.prep(r)
				}
				w := r.post("/orgs/org_team/resolve", r.assertion(c.as), body)
				g := r.granted(r.assertion(c.as))
				if c.live {
					if w.Code != http.StatusOK {
						t.Fatalf("resolve = %d %s", w.Code, w.Body)
					}
					if got := decodeGranted(t, g).Tools; len(got) != 1 || got[0].GrantID != "gr_team_litellm" {
						t.Fatalf("granted tools = %+v", got)
					}
					return
				}
				if w.Code != http.StatusForbidden || g.Code != http.StatusForbidden {
					t.Fatalf("resolve = %d %s, granted tools = %d %s", w.Code, w.Body, g.Code, g.Body)
				}
				onlyError(t, name+" resolve", w.Body.String(), "the value can't be resolved")
				onlyError(t, name+" granted tools", g.Body.String(), "the granted tools can't be listed")
				if a := r.audit(); !strings.Contains(a, "blocked|blocked|"+c.sub+"|") || !strings.Contains(a, "|refused: agent not active|") {
					t.Fatalf("resolve audit = %q", a)
				}
				if a := r.grantedAudit(t); a != "blocked|"+c.sub+"|granted tools|refused: agent not active\n" {
					t.Fatalf("granted tools audit = %q", a)
				}
				if strings.Contains(w.Body.String()+g.Body.String()+r.logs.String(), "CANARY") {
					t.Fatal("the value leaked")
				}
			})
		}
	})
}

// A failed agent lookup answers 500 on both routes, logged, with nothing
// released and nothing audited as done.
func TestAgentLookupFailsClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		_, pub := ephKey(t)
		as := func(p map[string]any) { p["kind"], p["sub"] = "agent", "ag_team_790" }
		without(t, r.raw, "agents", func() {
			for _, c := range []struct{ path, log, msg string }{
				{"/orgs/org_team/resolve", "resolve: agent lookup", "the value can't be resolved"},
				{"/orgs/org_team/granted-tools", "granted tools: agent lookup", "the granted tools can't be listed"},
			} {
				before := r.logs.Len()
				w := r.post(c.path, r.assertion(as), map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub})
				if w.Code != http.StatusInternalServerError || !strings.Contains(r.logs.String()[before:], c.log) {
					t.Errorf("%s: %d %s, log %q", c.path, w.Code, w.Body, r.logs.String()[before:])
				}
				onlyError(t, c.path, w.Body.String(), c.msg)
			}
		})
		if a := r.audit() + r.grantedAudit(t); a != "" {
			t.Fatalf("a failed lookup was audited: %q", a)
		}
	})
}

// The agent check runs after the scope check: a retired agent with no
// sidecar, or asserting another org, is refused for that and audited as
// such on both routes, so the agent lookup never runs in an org the
// assertion doesn't name.
func TestAgentCheckComesAfterTheScope(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		_, pub := ephKey(t)
		body := map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub}
		for name, c := range map[string]struct {
			edit   func(map[string]any)
			result string
		}{
			"no sidecar":   {func(p map[string]any) { p["kind"], p["sub"] = "agent", "ag_team_790"; delete(p, "sidecar") }, "refused: no sidecar"},
			"no org claim": {func(p map[string]any) { p["kind"], p["sub"] = "agent", "ag_team_790"; delete(p, "org") }, "refused: org not asserted"},
		} {
			t.Run(name, func(t *testing.T) {
				r := newResolveRig(t, b.Name)
				mustExec(t, r, `UPDATE agents SET retired_at = 1 WHERE id = 'ag_team_790'`)
				w := r.post("/orgs/org_team/resolve", r.assertion(c.edit), body)
				g := r.granted(r.assertion(c.edit))
				if w.Code != http.StatusForbidden || g.Code != http.StatusForbidden {
					t.Fatalf("resolve = %d, granted tools = %d", w.Code, g.Code)
				}
				if a := r.audit(); !strings.Contains(a, "|"+c.result+"|") || strings.Contains(a, agentNotActive) {
					t.Fatalf("resolve audit = %q, want %q", a, c.result)
				}
				if a := r.grantedAudit(t); a != "blocked|ag_team_790|granted tools|"+c.result+"\n" {
					t.Fatalf("granted tools audit = %q, want %q", a, c.result)
				}
			})
		}
	})
}

// A kind other than user or agent never reaches a grant: the verifier
// refuses the assertion (401, no audit row, on both routes), and live
// itself refuses any other kind, so it stays fail-closed on its own.
func TestOnlyUsersAndAgentsAreServed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		_, pub := ephKey(t)
		for _, kind := range []string{"system", "sidecar", "User"} {
			as := func(p map[string]any) { p["kind"] = kind }
			w := r.post("/orgs/org_team/resolve", r.assertion(as), map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub})
			g := r.granted(r.assertion(as))
			if w.Code != http.StatusUnauthorized || g.Code != http.StatusUnauthorized {
				t.Fatalf("kind %q: resolve = %d, granted tools = %d", kind, w.Code, g.Code)
			}
		}
		if a := r.audit() + r.grantedAudit(t); a != "" {
			t.Fatalf("an unknown kind was audited: %q", a)
		}
		ctx := context.Background()
		for kind, want := range map[string]bool{"user": true, "agent": true, "system": false, "": false} {
			if got, err := r.rv.live(ctx, assertion.Claims{Kind: kind, Sub: "ag_team_790"}, "org_team"); err != nil || got != want {
				t.Errorf("live(%q) = %v, %v; want %v", kind, got, err, want)
			}
		}
	})
}

// profile is a Keyhole profile for the fixture's agent, in status.
func profile(status string) string {
	return `INSERT INTO agent_profiles (agent_id, org_id, status, token_alg, token_hash, token_prefix, token_last4, token_issued_at, created_at, updated_at)
		VALUES ('ag_team_790', 'org_team', '` + status + `', 'sha256', 'h', 'kh_live_', 'abcd', 0, 0, 0)`
}

func mustExec(t *testing.T, r *resolveRig, q string) {
	t.Helper()
	if _, err := r.raw.Exec(q); err != nil {
		t.Fatal(err)
	}
}

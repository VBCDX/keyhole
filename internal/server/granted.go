package server

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/VBCDX/keyhole/internal/store"
)

// The caps on a granted tool's display text, in characters. The text is
// untrusted: it isn't covered by the seal (a call resolves again and the
// sidecar checks the sealed definition), so it can mislead a model but
// not change where a call goes or what it may do.
const (
	maxToolName         = 64
	maxToolDescription  = 512
	maxInputDescription = 256
)

type grantedToolsReply struct {
	JTI   string        `json:"jti"`
	Tools []grantedTool `json:"tools"`
}

type grantedTool struct {
	GrantID      string          `json:"grant_id"`
	WorkspaceID  string          `json:"workspace_id"`
	ToolID       string          `json:"tool_id"`
	Version      int             `json:"version"`
	InternalName string          `json:"internal_name"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Slots        []string        `json:"slots"`
	Actions      []grantedAction `json:"actions"`
}

type grantedAction struct {
	ID      string         `json:"id"`
	Method  string         `json:"method"`
	Path    string         `json:"path"`
	Summary string         `json:"summary"`
	Inputs  []grantedInput `json:"inputs"`
}

type grantedInput struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	In          string `json:"in"`                    // path, query or body
	InInferred  bool   `json:"in_inferred,omitempty"` // a version stored before `in`: EffectiveIn's guess
	Description string `json:"description"`
}

// grantedTools lists the tools the asserted caller is granted, for the
// sidecar to offer as one MCP tool per (tool, action). It checks the
// caller as resolve does, lists only the caller's own enabled grants, and
// never returns a key, store, address or value. Its audit row is written
// before the reply; with no row, nothing is listed.
func (rv *Resolver) grantedTools(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := rv.Now()
	org := r.PathValue("orgID")
	claims, ok := rv.verify(w, r, now, "granted tools")
	if !ok {
		return
	}
	a := store.ResolveAudit{OrgID: org, ActorKind: claims.Kind, ActorID: claims.Sub, SidecarID: claims.Sidecar,
		RequestID: claims.JTI, Object: "granted tools"}
	if status, result, ok := scoped(claims, org); !ok {
		a.Result = result
		rv.audit(ctx, a, now)
		writeError(w, status, "forbidden", "the granted tools can't be listed")
		return
	}
	switch live, err := rv.live(ctx, claims, org); {
	case err != nil:
		rv.Log.Error("granted tools: agent lookup", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the granted tools can't be listed")
		return
	case !live:
		a.Result = agentNotActive
		rv.audit(ctx, a, now)
		writeError(w, http.StatusForbidden, "forbidden", "the granted tools can't be listed")
		return
	}
	grants, err := rv.Store.ListGrantedTools(ctx, org, claims.Kind, claims.Sub)
	if err != nil {
		rv.Log.Error("granted tools: grant lookup", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the granted tools can't be listed")
		return
	}
	a.OK, a.Result = true, "granted tools listed"
	if err := rv.Store.AuditResolve(ctx, a, now); err != nil {
		rv.Log.Error("granted tools: the audit row failed; nothing listed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "the granted tools can't be listed")
		return
	}
	out := grantedToolsReply{JTI: claims.JTI, Tools: make([]grantedTool, 0, len(grants))}
	for _, g := range grants {
		out.Tools = append(out.Tools, grantedReply(g))
	}
	writeJSON(w, http.StatusOK, out)
}

// grantedReply shapes one grant for the reply: identifiers as stored, the
// display text capped and cleaned, and of each slot only its name.
func grantedReply(g store.GrantedTool) grantedTool {
	t := grantedTool{
		GrantID: g.GrantID, WorkspaceID: g.WorkspaceID, ToolID: g.ToolID, Version: g.Version,
		InternalName: g.Tool.InternalName,
		Name:         displayText(g.Tool.DisplayName, maxToolName),
		Description:  displayText(g.Tool.Description, maxToolDescription),
		Slots:        []string{},
		Actions:      []grantedAction{},
	}
	for _, s := range g.Tool.Slots {
		t.Slots = append(t.Slots, s.Name)
	}
	for _, a := range g.Tool.Actions {
		ga := grantedAction{ID: a.ID, Method: a.Method, Path: a.Path,
			Summary: displayText(a.Summary, maxToolDescription), Inputs: []grantedInput{}}
		for _, in := range a.Inputs {
			where, inferred := store.EffectiveIn(a, in)
			ga.Inputs = append(ga.Inputs, grantedInput{ID: in.ID, Name: displayText(in.Name, maxToolName), Type: in.Type,
				Required: in.Required, In: where, InInferred: inferred, Description: displayText(in.Description, maxInputDescription)})
		}
		t.Actions = append(t.Actions, ga)
	}
	return t
}

// displayText is s with control (Cc) and format (Cf) characters removed,
// a line break of any kind (\n, \r, \v, \f, U+0085, U+2028, U+2029) or
// a tab turned into a space, and U+FFFD dropped (so invalid UTF-8 goes,
// and so does a literal U+FFFD), then cut to max characters.
func displayText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			break
		}
		switch {
		case r == utf8.RuneError:
			continue
		case r == '\n' || r == '\t' || r == '\r' || r == '\v' || r == '\f' || r == '\u0085' || r == '\u2028' || r == '\u2029':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

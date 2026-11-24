package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

func (r *resolveRig) granted(jws string) *httptest.ResponseRecorder {
	return r.post("/orgs/org_team/granted-tools", jws, map[string]any{})
}

func decodeGranted(t *testing.T, w *httptest.ResponseRecorder) grantedToolsReply {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("granted tools = %d %s", w.Code, w.Body)
	}
	var rep grantedToolsReply
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func (r *resolveRig) grantedAudit(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	rows, err := r.raw.Query(`SELECT type, actor_id, object, result FROM audit_events WHERE object = 'granted tools' ORDER BY at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c, d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		out.WriteString(a + "|" + b + "|" + c + "|" + d + "\n")
	}
	return out.String()
}

// The caller sees their own enabled grants, as the sidecar needs them to
// offer tools: the tool, its version, its actions and the slot names, and
// nothing that reaches a key or a value. The call is audited.
func TestGrantedToolsListsTheCallersGrants(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		w := r.granted(r.assertion(nil))
		rep := decodeGranted(t, w)
		if len(rep.Tools) != 1 {
			t.Fatalf("tools = %+v", rep.Tools)
		}
		g := rep.Tools[0]
		if g.GrantID != "gr_team_litellm" || g.WorkspaceID != "ws_team" || g.ToolID != "t_litellm" || g.Version != 1 ||
			len(g.Slots) != 1 || g.Slots[0] != "litellm_key" || len(g.Actions) == 0 || g.InternalName == "" {
			t.Fatalf("tool = %+v", g)
		}
		if rep.JTI == "" {
			t.Fatal("no jti in the reply")
		}
		for _, leak := range []string{"k_litellm_test", "st_team_local", resolveCanary, "localValueId"} {
			if strings.Contains(w.Body.String(), leak) {
				t.Fatalf("the reply holds %q: %s", leak, w.Body)
			}
		}
		if a := r.grantedAudit(t); a != "access|usr_t1|granted tools|granted tools listed\n" {
			t.Fatalf("audit = %q", a)
		}
	})
}

// Only grants the caller can use are listed: not another caller's, not a
// disabled grant, a deleted tool or a deleted workspace; a pinned grant
// shows its pinned version.
func TestGrantedToolsListsOnlyUsableGrants(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		count := func(edit func(map[string]any)) int {
			t.Helper()
			return len(decodeGranted(t, r.granted(r.assertion(edit))).Tools)
		}
		if n := count(func(p map[string]any) { p["sub"] = "usr_nobody" }); n != 0 {
			t.Fatalf("a non-member sees %d tools", n)
		}
		if body := r.granted(r.assertion(func(p map[string]any) { p["sub"] = "usr_nobody" })).Body.String(); !strings.Contains(body, `"tools":[]`) {
			t.Fatalf("an empty list isn't []: %s", body)
		}
		// A new published version; the grant follows it, unless pinned.
		if _, err := r.st.SetToolPrivateAllow(context.Background(), "org_team", "t_litellm", []string{"192.168.10.90"}, "t", time.Now()); err != nil {
			t.Fatal(err)
		}
		if v := decodeGranted(t, r.granted(r.assertion(nil))).Tools[0].Version; v != 2 {
			t.Fatalf("an unpinned grant shows version %d", v)
		}
		exec := func(q string) {
			t.Helper()
			if _, err := r.raw.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		exec(`UPDATE grants SET pinned_version = 1 WHERE id = 'gr_team_litellm'`)
		if v := decodeGranted(t, r.granted(r.assertion(nil))).Tools[0].Version; v != 1 {
			t.Fatalf("a grant pinned to 1 shows version %d", v)
		}
		for _, c := range []struct{ name, set, unset string }{
			{"a disabled grant", `UPDATE grants SET enabled = FALSE`, `UPDATE grants SET enabled = TRUE`},
			{"a deleted tool", `UPDATE tools SET deleted_at = 1`, `UPDATE tools SET deleted_at = NULL`},
			{"a deleted workspace", `UPDATE workspaces SET status = 'deleted'`, `UPDATE workspaces SET status = 'active'`},
		} {
			exec(c.set)
			if n := count(nil); n != 0 {
				t.Errorf("%s is listed (%d tools)", c.name, n)
			}
			exec(c.unset)
			if n := count(nil); n != 1 {
				t.Fatalf("after %s is undone: %d tools", c.name, n)
			}
		}
	})
}

// A caller without a valid assertion is refused with no audit row; one not
// through a sidecar or not in the path's org is refused and audited. A
// failed lookup, or an audit row that can't be written, lists nothing.
func TestGrantedToolsRefusals(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		if w := r.granted(""); w.Code != http.StatusUnauthorized {
			t.Fatalf("no assertion = %d", w.Code)
		}
		if w := r.granted("not.a.jws"); w.Code != http.StatusUnauthorized {
			t.Fatalf("a bad assertion = %d", w.Code)
		}
		if a := r.grantedAudit(t); a != "" {
			t.Fatalf("an unknown caller was audited: %q", a)
		}
		for name, edit := range map[string]func(map[string]any){
			"no sidecar":    func(p map[string]any) { delete(p, "sidecar") },
			"another org":   func(p map[string]any) { p["org"] = map[string]any{"id": "org_other", "role": "member"} },
			"no org at all": func(p map[string]any) { delete(p, "org") },
		} {
			w := r.granted(r.assertion(edit))
			if w.Code != http.StatusForbidden {
				t.Errorf("%s = %d %s", name, w.Code, w.Body)
			}
			onlyError(t, name, w.Body.String(), "the granted tools can't be listed")
		}
		if a := r.grantedAudit(t); strings.Count(a, "blocked|usr_t1|granted tools|refused: ") != 3 {
			t.Fatalf("the refusals' audit = %q", a)
		}
		check := func(name, log string) {
			t.Helper()
			before := r.logs.Len()
			w := r.granted(r.assertion(nil))
			if w.Code != http.StatusInternalServerError || !strings.Contains(r.logs.String()[before:], log) {
				t.Errorf("%s: %d %s, log %q", name, w.Code, w.Body, r.logs.String()[before:])
			}
			onlyError(t, name, w.Body.String(), "the granted tools can't be listed")
		}
		without(t, r.raw, "grants", func() { check("no grants table", "granted tools: grant lookup") })
		refuse(t, r.raw, b, "audit_events", "INSERT", func() { check("no audit writes", "the audit row failed; nothing listed") })
		if a := r.grantedAudit(t); strings.Contains(a, "granted tools listed") {
			t.Fatalf("a listing was audited as done after the failures: %q", a)
		}
	})
}

// Display text is cleaned and capped; identifiers pass as they are.
func TestGrantedReplyCleansDisplayText(t *testing.T) {
	long := strings.Repeat("é", 600)
	g := grantedReply(store.GrantedTool{GrantID: "gr", WorkspaceID: "ws", ToolID: "t", Version: 3, Tool: store.ToolSnapshot{
		InternalName: "chat", DisplayName: "Chat\x00 tool\u202e" + long, Description: "line one\nline two\u2028three\x1b[31m" + long,
		Slots: []store.KeySlot{{ID: "s1", Name: "api_key", Field: "Authorization"}},
		Actions: []store.ToolAction{{ID: "a1", Method: "POST", Path: "/v1/chat", Summary: "Send\ta message",
			Inputs: []store.ToolInput{{ID: "i1", Name: "prompt", Type: "string", Required: true, In: store.InBody, Description: long}}}},
	}})
	for name, c := range map[string]struct {
		got   string
		max   int
		start string
	}{
		"name":              {g.Name, maxToolName, "Chat tool"},
		"description":       {g.Description, maxToolDescription, "line one line two three[31m"},
		"summary":           {g.Actions[0].Summary, maxToolDescription, "Send a message"},
		"input description": {g.Actions[0].Inputs[0].Description, maxInputDescription, "ééé"},
	} {
		if n := len([]rune(c.got)); n > c.max || !strings.HasPrefix(c.got, c.start) {
			t.Errorf("%s = %q (%d characters, cap %d)", name, c.got, n, c.max)
		}
		for _, r := range c.got {
			if r < 0x20 || r == 0x7f || r == '\u202e' || r == '\u2028' || r == '\u2029' {
				t.Errorf("%s keeps the control character %U", name, r)
			}
		}
	}
	if g.InternalName != "chat" || g.Slots[0] != "api_key" || g.Version != 3 || g.Actions[0].Inputs[0].Required != true {
		t.Fatalf("reply = %+v", g)
	}
	if got := displayText("ok\xffok", 10); got != "okok" {
		t.Fatalf("invalid UTF-8 kept: %q", got)
	}
	if got := len([]rune(displayText(long, 5))); got != 5 {
		t.Fatalf("the cap gave %d characters", got)
	}
}

// copyRow inserts a copy of the row of table that where selects, with the
// given columns replaced, as raw SQL on both backends. Tests use it to make
// rows the store's API won't (another org's workspace under this org's
// grant), to show each org guard holds on its own.
func copyRow(t *testing.T, db *sql.DB, backend, table, where string, set map[string]any) {
	t.Helper()
	rows, err := db.Query("SELECT * FROM " + table + " WHERE " + where)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		t.Fatalf("no %s row where %s", table, where)
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	marks := make([]string, len(cols))
	for i, c := range cols {
		if v, ok := set[c]; ok {
			vals[i] = v
		}
		if b, ok := vals[i].([]byte); ok {
			vals[i] = string(b) // a JSON column: sent as text on both backends
		}
		marks[i] = "?"
		if backend == "postgres" {
			marks[i] = "$" + strconv.Itoa(i+1)
		}
	}
	if _, err := db.Exec("INSERT INTO "+table+" ("+strings.Join(cols, ", ")+") VALUES ("+strings.Join(marks, ", ")+")", vals...); err != nil {
		t.Fatalf("copy %s: %v", table, err)
	}
}

// The listing stays inside the caller's own memberships and org: a member
// of another workspace sees only that workspace's grants, the other kind
// with the same id sees nothing, a deleted org or a draft tool lists
// nothing, and a row that crosses orgs (a workspace, tool or version of
// another org under this org's grant) is never listed. Each row fails when
// its guard is taken out of the query.
func TestGrantedToolsStaysInTheCallersWorkspaceAndOrg(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		ctx := context.Background()
		now := time.Now()
		list := func(edit func(map[string]any)) []grantedTool {
			t.Helper()
			return decodeGranted(t, r.granted(r.assertion(edit))).Tools
		}
		as := func(kind, sub string) func(map[string]any) {
			return func(p map[string]any) { p["kind"], p["sub"] = kind, sub }
		}
		exec := func(q string) {
			t.Helper()
			if _, err := r.raw.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		// A second workspace, with usr_t2 its only member.
		if err := r.st.CreateWorkspace(ctx, "org_team", "ws_two", "Two", "t", now); err != nil {
			t.Fatal(err)
		}
		if _, err := r.st.AddWorkspaceMember(ctx, "org_team", "ws_two", "user", "usr_t2", "t", now); err != nil {
			t.Fatal(err)
		}
		if got := list(as("user", "usr_t2")); len(got) != 0 {
			t.Fatalf("a member of another workspace sees %+v (the membership join must match the grant's workspace)", got)
		}
		if err := r.st.CreateGrant(ctx, "org_team", "ws_two", "t_litellm", "gr_two", map[string]string{"litellm_key": "k_litellm_test"}, "t", now); err != nil {
			t.Fatal(err)
		}
		if _, err := r.st.SetGrantEnabled(ctx, "org_team", "gr_two", true, "t", now); err != nil {
			t.Fatal(err)
		}
		if got := list(as("user", "usr_t2")); len(got) != 1 || got[0].GrantID != "gr_two" || got[0].WorkspaceID != "ws_two" {
			t.Fatalf("usr_t2 sees %+v, want exactly gr_two in ws_two", got)
		}
		// A tool granted to the caller in two workspaces is listed once per
		// grant, ordered by tool, then workspace.
		if _, err := r.st.AddWorkspaceMember(ctx, "org_team", "ws_team", "user", "usr_t2", "t", now); err != nil {
			t.Fatal(err)
		}
		if got := list(as("user", "usr_t2")); len(got) != 2 || got[0].GrantID != "gr_team_litellm" || got[1].GrantID != "gr_two" {
			t.Fatalf("a tool granted twice: %+v, want gr_team_litellm then gr_two", got)
		}
		if _, err := r.st.RemoveWorkspaceMember(ctx, "org_team", "ws_team", "user", "usr_t2", "t", now); err != nil {
			t.Fatal(err)
		}
		// A live agent with a user's id passes the agent check; the
		// membership join's kind still keeps the user's grant from it.
		exec(`INSERT INTO agents (id, org_id, label, label_lower, created_at, created_by_kind, created_by_id, updated_at)
			VALUES ('usr_t1', 'org_team', 'same id', 'same id', 0, 'system', 't', 0)`)
		if got := list(as("agent", "usr_t1")); len(got) != 0 {
			t.Fatalf("an agent with a user's id sees %+v", got)
		}
		for _, c := range []struct{ name, set, unset string }{
			{"a deleted org", `UPDATE orgs SET status = 'deleted' WHERE id = 'org_team'`, `UPDATE orgs SET status = 'active' WHERE id = 'org_team'`},
			{"a draft tool", `UPDATE tools SET status = 'draft' WHERE id = 't_litellm'`, `UPDATE tools SET status = 'published' WHERE id = 't_litellm'`},
		} {
			exec(c.set)
			if got := list(nil); len(got) != 0 {
				t.Errorf("%s lists %+v", c.name, got)
			}
			exec(c.unset)
		}
		if got := list(nil); len(got) != 1 {
			t.Fatalf("usr_t1 sees %+v after the rows are undone", got)
		}

		// Rows that cross orgs, each excluded by one guard only.
		if err := r.st.CreateOrg(ctx, "org_other", "Other", "t", now); err != nil {
			t.Fatal(err)
		}
		if err := r.st.CreateWorkspace(ctx, "org_other", "ws_other", "Other", "t", now); err != nil {
			t.Fatal(err)
		}
		// Another org's workspace under an org_team grant and membership:
		// only w.org_id = g.org_id excludes it.
		copyRow(t, r.raw, b.Name, "workspace_memberships", "id = 'wm_usr_t1'", map[string]any{"id": "wm_cross", "workspace_id": "ws_other"})
		copyRow(t, r.raw, b.Name, "grants", "id = 'gr_team_litellm'", map[string]any{"id": "gr_cross_ws", "workspace_id": "ws_other"})
		// Another org's tool whose version row says org_team: only
		// t.org_id = g.org_id excludes it.
		copyRow(t, r.raw, b.Name, "tools", "id = 't_litellm'", map[string]any{"id": "t_cross", "org_id": "org_other"})
		copyRow(t, r.raw, b.Name, "tool_versions", "tool_id = 't_litellm' AND version = 1", map[string]any{"id": "t_cross@1", "tool_id": "t_cross"})
		copyRow(t, r.raw, b.Name, "grants", "id = 'gr_team_litellm'", map[string]any{"id": "gr_cross_tool", "tool_id": "t_cross"})
		// A membership in org_team's workspace recorded under another org:
		// only m.org_id = g.org_id excludes it.
		copyRow(t, r.raw, b.Name, "workspace_memberships", "id = 'wm_usr_t1'", map[string]any{"id": "wm_cross_org", "org_id": "org_other", "member_id": "usr_t3"})
		if got := list(as("user", "usr_t3")); len(got) != 0 {
			t.Fatalf("a membership recorded under another org lists %+v", got)
		}
		// A fully consistent grant in org_other (its own workspace,
		// membership, tool and version, the caller a member there): only
		// g.org_id = <the asserted org> keeps it out of org_team's listing.
		copyRow(t, r.raw, b.Name, "tools", "id = 't_litellm'", map[string]any{"id": "t_other", "org_id": "org_other"})
		copyRow(t, r.raw, b.Name, "tool_versions", "tool_id = 't_litellm' AND version = 1", map[string]any{"id": "t_other@1", "tool_id": "t_other", "org_id": "org_other"})
		copyRow(t, r.raw, b.Name, "workspace_memberships", "id = 'wm_usr_t1'", map[string]any{"id": "wm_other", "org_id": "org_other", "workspace_id": "ws_other"})
		copyRow(t, r.raw, b.Name, "grants", "id = 'gr_team_litellm'", map[string]any{"id": "gr_other", "org_id": "org_other", "workspace_id": "ws_other", "tool_id": "t_other"})
		if got := list(nil); len(got) != 1 || got[0].GrantID != "gr_team_litellm" {
			t.Fatalf("usr_t1 sees %+v, want only gr_team_litellm", got)
		}
		// A version row of another org, pinned by an org_team grant: only
		// tv.org_id = g.org_id excludes it.
		copyRow(t, r.raw, b.Name, "tool_versions", "tool_id = 't_litellm' AND version = 1", map[string]any{"id": "t_litellm@9", "org_id": "org_other", "version": 9})
		exec(`UPDATE grants SET pinned_version = 9 WHERE id = 'gr_two'`)
		if got := list(as("user", "usr_t2")); len(got) != 0 {
			t.Fatalf("a pin to another org's version lists %+v", got)
		}
	})
}

// The reply says where each input goes: as stated in a new version, and
// inferred (and marked) for a version stored before inputs had a place.
func TestGrantedToolsSayWhereInputsGo(t *testing.T) {
	g := grantedReply(store.GrantedTool{Tool: store.ToolSnapshot{Actions: []store.ToolAction{
		{ID: "a_get", Method: "GET", Path: "/v1/charges/{id}", Inputs: []store.ToolInput{
			{ID: "i_id", Name: "id", Type: "string", In: store.InPath},
			{ID: "i_limit", Name: "limit", Type: "integer"},
		}},
	}}})
	ins := g.Actions[0].Inputs
	if ins[0].In != "path" || ins[0].InInferred || ins[1].In != "query" || !ins[1].InInferred {
		t.Fatalf("inputs = %+v", ins)
	}
	// As JSON: in always, in_inferred only when true.
	b, err := json.Marshal(ins)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); !strings.Contains(got, `"id":"i_id","name":"id","type":"string","required":false,"in":"path","description"`) ||
		!strings.Contains(got, `"in":"query","in_inferred":true`) || strings.Count(got, "in_inferred") != 1 {
		t.Fatalf("the inputs as JSON: %s", got)
	}
}

// Every kind of line break, and a tab, becomes a space; it isn't dropped.
func TestDisplayTextTurnsBreaksIntoSpaces(t *testing.T) {
	for _, r := range []string{"\n", "\r", "\t", "\v", "\f", "\u0085", "\u2028", "\u2029"} {
		if got := displayText("a"+r+"b", 10); got != "a b" {
			t.Errorf("%q: %q, want %q", r, got, "a b")
		}
	}
}

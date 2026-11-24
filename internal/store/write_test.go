package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

func chatSnapshot() store.ToolSnapshot {
	return store.ToolSnapshot{
		InternalName: "chat", DisplayName: "Chat", BaseURL: "https://chat.example.invalid",
		Actions:   []store.ToolAction{{ID: "a_chat", Method: "POST", Path: "/v1/chat/completions"}},
		Slots:     []store.KeySlot{{ID: "s_api", Name: "api_key", Location: "header", Field: "Authorization", Scheme: "Bearer"}},
		PerMinute: 30, TimeoutMs: 60000,
	}
}

// writeRig is an organization with a workspace, a Local key and a
// published tool, all made through the write functions.
func writeRig(t *testing.T, b storetest.Backend) (*store.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t, b)
	now := time.Now()
	for _, err := range []error{
		st.CreateOrg(ctx, "org_w", "W", "t", now),
		st.CreateWorkspace(ctx, "org_w", "ws_w", "W agents", "t", now),
		st.CreateLocalKey(ctx, "org_w", "k_w", "w key", "", "t", now),
		st.CreateTool(ctx, "org_w", "t_chat", chatSnapshot(), "t", now),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return st, ctx
}

func count(t *testing.T, st *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := store.DBOf(st).QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCreateOrgWorkspaceAndKey(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		now := time.Now()
		if err := st.CreateOrg(ctx, "org_w", "W", "t", now); err != nil {
			t.Fatal(err)
		}
		for name, err := range map[string]error{
			"a used org id":         st.CreateOrg(ctx, "org_w", "W", "t", now),
			"a used workspace id":   errors.Join(st.CreateWorkspace(ctx, "org_w", "ws_w", "W", "t", now), st.CreateWorkspace(ctx, "org_w", "ws_w", "W", "t", now)),
			"a used key id":         errors.Join(st.CreateLocalKey(ctx, "org_w", "k_a", "a", "", "t", now), st.CreateLocalKey(ctx, "org_w", "k_a", "b", "", "t", now)),
			"a used key name":       st.CreateLocalKey(ctx, "org_w", "k_b", "a", "", "t", now),
			"a workspace, no org":   st.CreateWorkspace(ctx, "org_nope", "ws_x", "X", "t", now),
			"a key, no org":         st.CreateLocalKey(ctx, "org_nope", "k_x", "x", "", "t", now),
			"a bad org id":          st.CreateOrg(ctx, "acme", "A", "t", now),
			"an org without a name": st.CreateOrg(ctx, "org_x", " ", "t", now),
			"a bad workspace id":    st.CreateWorkspace(ctx, "org_w", "workspace", "W", "t", now),
			"a bad workspace name":  st.CreateWorkspace(ctx, "org_w", "ws_y", "a\x00b", "t", now),
			"a bad key id":          st.CreateLocalKey(ctx, "org_w", "key", "k", "", "t", now),
			"a bad key name":        st.CreateLocalKey(ctx, "org_w", "k_y", "", "", "t", now),
			"bad key notes":         st.CreateLocalKey(ctx, "org_w", "k_z", "z", "a\x00b", "t", now),
		} {
			want := store.ErrExists
			switch {
			case strings.Contains(name, "no org"):
				want = store.ErrNotFound
			case strings.HasPrefix(name, "a bad") || strings.Contains(name, "without") || strings.HasPrefix(name, "bad"):
				want = store.ErrBadID
			}
			if !errors.Is(err, want) {
				t.Errorf("%s: %v (want %v)", name, err, want)
			}
		}
		// One Local store for the org, made by the first key; a second key
		// reuses it.
		if err := st.CreateLocalKey(ctx, "org_w", "k_c", "c", "notes\nmore", "t", now); err != nil {
			t.Fatal(err)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM stores WHERE org_id = 'org_w' AND provider = 'local'`); n != 1 {
			t.Fatalf("%d Local stores", n)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM keys WHERE org_id = 'org_w' AND status = 'active'`); n != 2 {
			t.Fatalf("%d keys", n)
		}
		// Each create is audited: the org, the workspace, the store and two keys.
		if n := count(t, st, `SELECT COUNT(*) FROM audit_events WHERE org_id = 'org_w' AND type = 'admin'`); n != 5 {
			t.Fatalf("%d admin audit rows", n)
		}
		// A deleted org takes no new rows.
		if _, err := store.DBOf(st).Exec(`UPDATE orgs SET status = 'deleted' WHERE id = 'org_w'`); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateWorkspace(ctx, "org_w", "ws_z", "Z", "t", now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a deleted org: %v", err)
		}
	})
}

func TestCreateAndPublishTool(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		tool, err := st.GetTool(ctx, "org_w", "t_chat")
		if err != nil || tool.Status != "published" || tool.PublishedVersion == nil || *tool.PublishedVersion != 1 || tool.Draft.BaseURL != "https://chat.example.invalid" {
			t.Fatalf("%+v, %v", tool, err)
		}
		bad := chatSnapshot()
		bad.BaseURL = "http://chat.example.invalid"
		withAllow := chatSnapshot()
		withAllow.PrivateAllow = []string{"10.0.0.0/8"}
		for name, c := range map[string]struct {
			err  error
			want error
		}{
			"a used id":            {st.CreateTool(ctx, "org_w", "t_chat", chatSnapshot(), "t", now), store.ErrExists},
			"a bad id":             {st.CreateTool(ctx, "org_w", "chat", chatSnapshot(), "t", now), store.ErrBadTool},
			"a bad definition":     {st.CreateTool(ctx, "org_w", "t_bad", bad, "t", now), store.ErrBadTool},
			"privateAllow, create": {st.CreateTool(ctx, "org_w", "t_allow", withAllow, "t", now), store.ErrPrivateAllowInSpec},
			"no org":               {st.CreateTool(ctx, "org_nope", "t_x", chatSnapshot(), "t", now), store.ErrNotFound},
		} {
			if !errors.Is(c.err, c.want) {
				t.Errorf("%s: %v (want %v)", name, c.err, c.want)
			}
		}
		// The same definition publishes nothing.
		res, err := st.PublishTool(ctx, "org_w", "t_chat", chatSnapshot(), false, "t", now)
		if err != nil || res.Changed || res.Version != 1 {
			t.Fatalf("the same definition: %+v, %v", res, err)
		}
		// A private-allow list set on its own is kept by a publish on the
		// same host (another base path).
		if _, err := st.SetToolPrivateAllow(ctx, "org_w", "t_chat", []string{"10.0.0.0/8"}, "t", now); err != nil {
			t.Fatal(err)
		}
		next := chatSnapshot()
		next.BaseURL = "https://CHAT.example.invalid/v2"
		res, err = st.PublishTool(ctx, "org_w", "t_chat", next, false, "t", now)
		if err != nil || !res.Changed || res.Version != 3 || res.HostChanged || res.Following != 0 {
			t.Fatalf("a same-host change: %+v, %v", res, err)
		}
		versions, err := st.ListToolVersions(ctx, "org_w", "t_chat")
		if err != nil || len(versions) != 3 || versions[0].Snapshot.BaseURL != "https://CHAT.example.invalid/v2" ||
			strings.Join(versions[0].Snapshot.PrivateAllow, ",") != "10.0.0.0/8" {
			t.Fatalf("versions: %+v, %v", versions, err)
		}
		// Each version's changes read back, whichever shape wrote them: a
		// list (create, publish) or SetToolPrivateAllow's object.
		if got := [][]string{versions[2].Changes, versions[1].Changes, versions[0].Changes}; strings.Join(got[0], ",") != "created" ||
			strings.Join(got[1], ",") != "privateAllow changed" || strings.Join(got[2], ",") != "published" {
			t.Fatalf("changes: %q", got)
		}
		// A version with no changes recorded (NULL) lists, with none.
		if _, err := store.DBOf(st).Exec(`UPDATE tool_versions SET changes = NULL WHERE id = 't_chat@1'`); err != nil {
			t.Fatal(err)
		}
		if vs, err := st.ListToolVersions(ctx, "org_w", "t_chat"); err != nil || len(vs) != 3 || vs[2].Changes != nil {
			t.Fatalf("NULL changes: %+v, %v", vs, err)
		}
		if tool, _ := st.GetTool(ctx, "org_w", "t_chat"); tool.Draft.BaseURL != "https://CHAT.example.invalid/v2" || *tool.PublishedVersion != 3 {
			t.Fatalf("the tool row: %+v", tool)
		}
		for name, c := range map[string]struct {
			err  error
			want error
		}{
			"privateAllow, publish": {func() error { _, e := st.PublishTool(ctx, "org_w", "t_chat", withAllow, false, "t", now); return e }(), store.ErrPrivateAllowInSpec},
			"a bad definition":      {func() error { _, e := st.PublishTool(ctx, "org_w", "t_chat", bad, false, "t", now); return e }(), store.ErrBadTool},
			"an unknown tool":       {func() error { _, e := st.PublishTool(ctx, "org_w", "t_nope", next, false, "t", now); return e }(), store.ErrNotFound},
			"another org's tool":    {func() error { _, e := st.PublishTool(ctx, "org_x", "t_chat", next, false, "t", now); return e }(), store.ErrNotFound},
		} {
			if !errors.Is(c.err, c.want) {
				t.Errorf("%s: %v (want %v)", name, c.err, c.want)
			}
		}
		// A disabled grant doesn't follow; once enabled it does, and a publish
		// that sends it to another host needs moveGrants.
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", now); err != nil {
			t.Fatal(err)
		}
		other := chatSnapshot()
		// Only the disabled grant exists: a new host isn't refused, and
		// nothing follows.
		other.BaseURL = "https://chat2.example.invalid"
		if res, err := st.PublishTool(ctx, "org_w", "t_chat", other, false, "t", now); err != nil || res.Version != 4 || !res.HostChanged || res.Following != 0 {
			t.Fatalf("a host change with only a disabled grant: %+v, %v", res, err)
		}
		other.BaseURL = "https://chat3.example.invalid"
		if _, err := st.SetGrantEnabled(ctx, "org_w", "gr_w", true, "t", now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.PublishTool(ctx, "org_w", "t_chat", other, false, "t", now); !errors.Is(err, store.ErrMovesGrants) || !strings.Contains(err.Error(), "1 enabled grant(s)") {
			t.Fatalf("a host change with an enabled grant: %v", err)
		}
		if tool, _ := st.GetTool(ctx, "org_w", "t_chat"); *tool.PublishedVersion != 4 {
			t.Fatalf("the refused publish moved the tool to %d", *tool.PublishedVersion)
		}
		res, err = st.PublishTool(ctx, "org_w", "t_chat", other, true, "t", now)
		if err != nil || !res.Changed || res.Version != 5 || !res.HostChanged || res.Following != 1 {
			t.Fatalf("a confirmed host change: %+v, %v", res, err)
		}
		// Another port is another destination: refused the same way.
		port := other
		port.BaseURL = "https://chat3.example.invalid:8443"
		if _, err := st.PublishTool(ctx, "org_w", "t_chat", port, false, "t", now); !errors.Is(err, store.ErrMovesGrants) {
			t.Fatalf("a port change with an enabled grant: %v", err)
		}
		// On another host the private-address list is dropped, not carried.
		if vs, _ := st.ListToolVersions(ctx, "org_w", "t_chat"); len(vs[0].Snapshot.PrivateAllow) != 0 {
			t.Fatalf("privateAllow carried to a new host: %v", vs[0].Snapshot.PrivateAllow)
		}
		// A grant pinned to an older version doesn't follow (no refusal) and
		// is counted.
		if _, err := store.DBOf(st).Exec(`UPDATE grants SET pinned_version = 1 WHERE id = 'gr_w'`); err != nil {
			t.Fatal(err)
		}
		other.BaseURL = "https://chat4.example.invalid"
		if res, err := st.PublishTool(ctx, "org_w", "t_chat", other, false, "t", now); err != nil || res.Pinned != 1 || res.Following != 0 || res.Version != 6 {
			t.Fatalf("pinned: %+v, %v", res, err)
		}
		// create + private-allow + 4 publishes = 6 tool audit rows; the host
		// change's row says so.
		if n := count(t, st, `SELECT COUNT(*) FROM audit_events WHERE org_id = 'org_w' AND subject_kind = 'tool'`); n != 6 {
			t.Fatalf("%d tool audit rows", n)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM audit_events WHERE subject_id = 't_chat' AND object LIKE '%1 enabled grant(s) follow; new host, privateAllow dropped'`); n != 1 {
			t.Fatalf("%d audit rows for the host change", n)
		}
	})
}

func TestCreateGrant(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		if err := st.CreateOrg(ctx, "org_x", "X", "t", now); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateLocalKey(ctx, "org_x", "k_x", "x key", "", "t", now); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateWorkspace(ctx, "org_x", "ws_x", "X", "t", now); err != nil {
			t.Fatal(err)
		}
		slots := map[string]string{"api_key": "k_w"}
		for name, c := range map[string]struct {
			err  error
			want error
			msg  string
		}{
			"a bad grant id":        {st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "grant", slots, "t", now), store.ErrBadTool, "a grant id"},
			"no slot":               {st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_a", nil, "t", now), store.ErrBadTool, "at least one slot"},
			"no org":                {st.CreateGrant(ctx, "org_nope", "ws_w", "t_chat", "gr_a", slots, "t", now), store.ErrNotFound, "organization"},
			"another org's ws":      {st.CreateGrant(ctx, "org_w", "ws_x", "t_chat", "gr_a", slots, "t", now), store.ErrNotFound, "workspace ws_x"},
			"an unknown tool":       {st.CreateGrant(ctx, "org_w", "ws_w", "t_nope", "gr_a", slots, "t", now), store.ErrNotFound, "tool t_nope"},
			"a slot the tool lacks": {st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_a", map[string]string{"other": "k_w"}, "t", now), store.ErrNotFound, "no slot other"},
			"another org's key":     {st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_a", map[string]string{"api_key": "k_x"}, "t", now), store.ErrNotFound, "key k_x"},
			"an unknown key":        {st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_a", map[string]string{"api_key": "k_nope"}, "t", now), store.ErrNotFound, "key k_nope"},
		} {
			if !errors.Is(c.err, c.want) || !strings.Contains(c.err.Error(), c.msg) {
				t.Errorf("%s: %v (want %v, %q)", name, c.err, c.want, c.msg)
			}
		}
		if n := count(t, st, `SELECT COUNT(*) FROM grants`); n != 0 {
			t.Fatalf("a refused grant left %d rows", n)
		}
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", slots, "t", now); err != nil {
			t.Fatal(err)
		}
		// Disabled, with its slot, the tool and key available to the workspace.
		gs, err := st.ListGrants(ctx, "org_w", "ws_w")
		if err != nil || len(gs) != 1 || gs[0].Enabled || gs[0].PerMinute != 30 || gs[0].SlotMap["api_key"] == nil || *gs[0].SlotMap["api_key"] != "k_w" {
			t.Fatalf("%+v, %v", gs, err)
		}
		if count(t, st, `SELECT COUNT(*) FROM workspace_available_tools WHERE workspace_id = 'ws_w' AND tool_id = 't_chat'`) != 1 ||
			count(t, st, `SELECT COUNT(*) FROM workspace_available_keys WHERE workspace_id = 'ws_w' AND key_id = 'k_w'`) != 1 {
			t.Fatal("the tool or key isn't available to the workspace")
		}
		// A used grant id, in the same org but another workspace (so the
		// tool+workspace rule can't be what refuses it): ErrExists naming it.
		if err := st.CreateWorkspace(ctx, "org_w", "ws_u", "U", "t", now); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateGrant(ctx, "org_w", "ws_u", "t_chat", "gr_w", slots, "t", now); !errors.Is(err, store.ErrExists) || !strings.Contains(err.Error(), "grant gr_w,") {
			t.Fatalf("a used grant id: %v", err)
		}
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_other", slots, "t", now); !errors.Is(err, store.ErrExists) {
			t.Fatalf("a second grant of the tool to the workspace: %v", err)
		}
		// A key that isn't active any more can't fill a slot.
		if err := st.CreateWorkspace(ctx, "org_w", "ws_v", "V", "t", now); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DBOf(st).Exec(`UPDATE keys SET status = 'source_removed' WHERE id = 'k_w'`); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateGrant(ctx, "org_w", "ws_v", "t_chat", "gr_v", slots, "t", now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("an inactive key: %v", err)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM audit_events WHERE subject_kind = 'grant' AND subject_id = 'gr_w' AND result = 'grant created (disabled)'`); n != 1 {
			t.Fatalf("%d grant audit rows", n)
		}
	})
}

// The same bad definition is refused the same way by `keyhole load` and by
// CreateTool: one validator behind both.
func TestLoadAndCreateRefuseTheSameDefinition(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		bad := chatSnapshot()
		bad.Slots[0].Field = "Cookie"
		createErr := st.CreateTool(ctx, "org_w", "t_bad", bad, "t", time.Now())
		_, loadErr := st.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{{Table: "tool_versions", Rows: []map[string]any{{
			"id": "t_chat@9", "org_id": "org_w", "tool_id": "t_chat", "version": 9, "snapshot": bad,
			"published_at": "@now", "published_by_kind": "system", "published_by_id": "t",
		}}}}}, time.Now())
		if !errors.Is(createErr, store.ErrBadTool) || !errors.Is(loadErr, store.ErrBadTool) ||
			!strings.HasSuffix(loadErr.Error(), createErr.Error()) {
			t.Fatalf("create: %v\nload:   %v", createErr, loadErr)
		}
		// load also refuses a field the definition doesn't have.
		_, err := st.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{{Table: "tool_versions", Rows: []map[string]any{{
			"id": "t_chat@8", "org_id": "org_w", "tool_id": "t_chat", "version": 8,
			"snapshot":     map[string]any{"internalName": "chat", "baseUrl": "https://x.invalid", "secretHint": "x"},
			"published_at": "@now", "published_by_kind": "system", "published_by_id": "t",
		}}}}}, time.Now())
		if !errors.Is(err, store.ErrBadTool) || !strings.Contains(err.Error(), "secretHint") {
			t.Fatalf("an unknown field: %v", err)
		}
		// Each other way a snapshot doesn't decode is named, never quoted.
		const canary = "CANARY-snap-77"
		for _, c := range []struct {
			snap any
			want string
		}{
			{map[string]any{"timeoutMs": canary}, "field timeoutMs has the wrong type"},
			{`{"x` + canary, "not valid JSON"},
			{"", "not valid JSON"},
			{`{"privateAllow": "` + canary + `"}`, "field privateAllow has the wrong type"},
		} {
			snap, want := c.snap, c.want
			_, err := st.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{{Table: "tool_versions", Rows: []map[string]any{{
				"id": "t_chat@7", "org_id": "org_w", "tool_id": "t_chat", "version": 7, "snapshot": snap,
				"published_at": "@now", "published_by_kind": "system", "published_by_id": "t",
			}}}}}, time.Now())
			if !errors.Is(err, store.ErrBadTool) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), canary) {
				t.Errorf("snapshot %v: %v (want %q, no canary)", snap, err, want)
			}
		}
	})
}

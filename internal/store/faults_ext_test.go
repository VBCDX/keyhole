package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// The fault driver fails exactly the statement it is told to, records it,
// and passes everything else through; a failed commit leaves nothing
// committed, and a failed rollback is reported.
func TestFaultDriver(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		f := &store.Faults{Match: "INSERT INTO orgs", Nth: 2}
		fs, err := store.OpenWithFaults(ctx, b.URL, f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { fs.Close() })
		now := time.Now()
		if err := fs.CreateOrg(ctx, "org_one", "One", "t", now); err != nil {
			t.Fatalf("the 1st matching statement passes: %v", err)
		}
		if err := fs.CreateOrg(ctx, "org_two", "Two", "t", now); !errors.Is(err, store.ErrInjected) {
			t.Fatalf("the 2nd fails: %v", err)
		}
		if err := fs.CreateOrg(ctx, "org_three", "Three", "t", now); err != nil {
			t.Fatalf("the 3rd passes again: %v", err)
		}
		if len(f.Hit) != 1 || !strings.Contains(f.Hit[0], "INSERT INTO orgs") {
			t.Fatalf("hit %q", f.Hit)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM orgs WHERE id IN ('org_one', 'org_two', 'org_three')`); n != 2 {
			t.Fatalf("%d orgs", n)
		}
		// A failed commit: the error, and nothing written.
		cf := &store.Faults{Commit: true}
		cs, err := store.OpenWithFaults(ctx, b.URL, cf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		if err := cs.CreateOrg(ctx, "org_four", "Four", "t", now); !errors.Is(err, store.ErrInjected) || len(cf.Hit) != 1 || cf.Hit[0] != "COMMIT" {
			t.Fatalf("a failed commit: %v, hit %q", err, cf.Hit)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM orgs WHERE id = 'org_four'`); n != 0 {
			t.Fatal("a failed commit left the row")
		}
	})
}

// failClosed asserts that a write that failed at the named statement left
// the database as it was: the given counts are unchanged.
func failClosed(t *testing.T, st *store.Store, err error, f *store.Faults, counts map[string]int) {
	t.Helper()
	// Not fatal: the state is checked even when the error is wrong, so a
	// write that went on past its failure shows as a half-written change.
	if !errors.Is(err, store.ErrInjected) {
		t.Errorf("err %v, want the injected failure", err)
	}
	if len(f.Hit) != 1 || (f.Match != "" && !strings.Contains(f.Hit[0], f.Match)) {
		t.Errorf("the failure hit %q, want one statement containing %q", f.Hit, f.Match)
	}
	for q, want := range counts {
		if n := count(t, st, q); n != want {
			t.Errorf("%s = %d after the failure, want %d (a half-written change)", q, n, want)
		}
	}
}

// CreateGrant fails closed at every statement of its transaction and at
// the commit: no grant, slot, availability or audit row is left.
func TestCreateGrantFailsClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		state := map[string]int{
			`SELECT COUNT(*) FROM grants`:                                    0,
			`SELECT COUNT(*) FROM grant_slots`:                               0,
			`SELECT COUNT(*) FROM workspace_availability`:                    0,
			`SELECT COUNT(*) FROM workspace_available_tools`:                 0,
			`SELECT COUNT(*) FROM workspace_available_keys`:                  0,
			`SELECT COUNT(*) FROM audit_events WHERE subject_kind = 'grant'`: 0,
		}
		for _, f := range []*store.Faults{
			{Match: "SELECT audit_retention_days FROM orgs", Nth: 1},
			{Match: "FROM workspaces WHERE", Nth: 1},
			{Match: "SELECT tv.snapshot, t.draft_per_minute", Nth: 1},
			{Match: "FROM keys WHERE", Nth: 1},
			{Match: "FROM grants WHERE id", Nth: 1},
			{Match: "INSERT INTO workspace_availability", Nth: 1},
			{Match: "INSERT INTO workspace_available_tools", Nth: 1},
			{Match: "INSERT INTO grants", Nth: 1},
			{Match: "INSERT INTO workspace_available_keys", Nth: 1},
			{Match: "INSERT INTO grant_slots", Nth: 1},
			{Match: "INSERT INTO audit_events", Nth: 1},
			{Commit: true},
		} {
			name := f.Match
			if f.Commit {
				name = "COMMIT"
			}
			t.Run(name, func(t *testing.T) {
				fs, err := store.OpenWithFaults(ctx, b.URL, f)
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				err = fs.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", time.Now())
				failClosed(t, st, err, f, state)
			})
		}
	})
}

// A rollback that fails too doesn't hide why the write failed: the error is
// still the statement's, and nothing is left.
func TestARollbackFailureDoesNotMaskTheFirst(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		f := &store.Faults{Match: "INSERT INTO grant_slots", Nth: 1, Rollback: true}
		fs, err := store.OpenWithFaults(ctx, b.URL, f)
		if err != nil {
			t.Fatal(err)
		}
		defer fs.Close()
		err = fs.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", time.Now())
		if !errors.Is(err, store.ErrInjected) || errors.Is(err, store.ErrInjectedRollback) {
			t.Fatalf("err %v: want the statement's failure, not the rollback's", err)
		}
		if len(f.Hit) != 2 || f.Hit[1] != "ROLLBACK" {
			t.Fatalf("hit %q: want the statement, then the rollback", f.Hit)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM grants`); n != 0 {
			t.Fatal("a grant was left")
		}
	})
}

// failTable runs write once per fault, each on a fresh fault-injecting
// handle, and asserts every one fails closed against state.
func failTable(t *testing.T, b storetest.Backend, st *store.Store, faults []*store.Faults, state map[string]int, write func(fs *store.Store) error) {
	t.Helper()
	for _, f := range faults {
		name := f.Match
		if f.Commit {
			name = "COMMIT"
		}
		t.Run(name, func(t *testing.T) {
			fs, err := store.OpenWithFaults(context.Background(), b.URL, f)
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			failClosed(t, st, write(fs), f, state)
		})
	}
}

func each(matches ...string) []*store.Faults {
	var out []*store.Faults
	for _, m := range matches {
		out = append(out, &store.Faults{Match: m, Nth: 1})
	}
	return append(out, &store.Faults{Commit: true})
}

func TestCreateOrgWorkspaceAndKeyFailClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		t.Run("org", func(t *testing.T) {
			failTable(t, b, st, each("SELECT COUNT(*) FROM orgs", "INSERT INTO orgs", "INSERT INTO audit_events"),
				map[string]int{`SELECT COUNT(*) FROM orgs WHERE id = 'org_n'`: 0, `SELECT COUNT(*) FROM audit_events WHERE org_id = 'org_n'`: 0},
				func(fs *store.Store) error { return fs.CreateOrg(ctx, "org_n", "N", "t", now) })
		})
		t.Run("workspace", func(t *testing.T) {
			failTable(t, b, st, each("SELECT audit_retention_days FROM orgs", "FROM workspaces WHERE id", "INSERT INTO workspaces", "INSERT INTO audit_events"),
				map[string]int{`SELECT COUNT(*) FROM workspaces WHERE id = 'ws_n'`: 0, `SELECT COUNT(*) FROM audit_events WHERE subject_id = 'ws_n'`: 0},
				func(fs *store.Store) error { return fs.CreateWorkspace(ctx, "org_w", "ws_n", "N", "t", now) })
		})
		// A key in an org with no Local store yet: the store is made too.
		if err := st.CreateOrg(ctx, "org_k", "K", "t", now); err != nil {
			t.Fatal(err)
		}
		t.Run("key", func(t *testing.T) {
			faults := each("SELECT audit_retention_days FROM orgs", "FROM keys WHERE id", "SELECT id FROM stores", "INSERT INTO stores",
				"INSERT INTO audit_events", "FROM keys WHERE org_id", "INSERT INTO keys")
			faults = append(faults, &store.Faults{Match: "INSERT INTO audit_events", Nth: 2})
			failTable(t, b, st, faults, map[string]int{
				`SELECT COUNT(*) FROM stores WHERE org_id = 'org_k'`:                                 0,
				`SELECT COUNT(*) FROM keys WHERE org_id = 'org_k'`:                                   0,
				`SELECT COUNT(*) FROM audit_events WHERE org_id = 'org_k' AND subject_kind <> 'org'`: 0,
			}, func(fs *store.Store) error { return fs.CreateLocalKey(ctx, "org_k", "k_n", "n", "", "t", now) })
		})
	})
}

func TestCreateAndPublishToolFailClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		t.Run("create", func(t *testing.T) {
			failTable(t, b, st, each("SELECT audit_retention_days FROM orgs", "FROM tools WHERE id", "INSERT INTO tools", "INSERT INTO tool_versions", "INSERT INTO audit_events"),
				map[string]int{
					`SELECT COUNT(*) FROM tools WHERE id = 't_new'`:                0,
					`SELECT COUNT(*) FROM tool_versions WHERE tool_id = 't_new'`:   0,
					`SELECT COUNT(*) FROM audit_events WHERE subject_id = 't_new'`: 0,
				}, func(fs *store.Store) error { return fs.CreateTool(ctx, "org_w", "t_new", chatSnapshot(), "t", now) })
		})
		next := chatSnapshot()
		next.BaseURL = "https://chat.example.invalid/v2" // the same host: no grant question
		state := map[string]int{
			`SELECT COUNT(*) FROM tool_versions WHERE tool_id = 't_chat'`:   1,
			`SELECT published_version FROM tools WHERE id = 't_chat'`:       1,
			`SELECT COUNT(*) FROM audit_events WHERE subject_id = 't_chat'`: 1,
		}
		publish := func(fs *store.Store) error {
			_, err := fs.PublishTool(ctx, "org_w", "t_chat", next, false, "t", now)
			return err
		}
		t.Run("publish", func(t *testing.T) {
			failTable(t, b, st, each("SELECT audit_retention_days FROM orgs", "SELECT t.published_version, tv.snapshot", "pinned_version IS NOT NULL",
				"pinned_version IS NULL AND enabled", "COALESCE(MAX(version)", "INSERT INTO tool_versions", "UPDATE tools SET", "INSERT INTO audit_events"), state, publish)
		})
		// A publish that lost a race (the guarded UPDATE moved no row) or
		// whose row count can't be read writes nothing either.
		t.Run("a lost race", func(t *testing.T) {
			f := &store.Faults{Match: "UPDATE tools SET", Nth: 1, ZeroRows: true}
			fs, err := store.OpenWithFaults(ctx, b.URL, f)
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			if err := publish(fs); err == nil || !strings.Contains(err.Error(), "changed while publishing") {
				t.Fatalf("err %v", err)
			}
			for q, want := range state {
				if n := count(t, st, q); n != want {
					t.Errorf("%s = %d, want %d", q, n, want)
				}
			}
		})
		t.Run("rows affected fails", func(t *testing.T) {
			f := &store.Faults{Match: "UPDATE tools SET", Nth: 1, RowsAffectedErr: true}
			fs, err := store.OpenWithFaults(ctx, b.URL, f)
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			failClosed(t, st, publish(fs), f, state)
		})
		// A stored version that doesn't decode is refused by publish and by
		// a grant, not trusted.
		if _, err := store.DBOf(st).Exec(`UPDATE tool_versions SET snapshot = '[1]' WHERE tool_id = 't_chat'`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.PublishTool(ctx, "org_w", "t_chat", next, false, "t", now); err == nil || !strings.Contains(err.Error(), "snapshot") {
			t.Fatalf("publish over a corrupt version: %v", err)
		}
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", now); err == nil || !strings.Contains(err.Error(), "snapshot") {
			t.Fatalf("a grant of a corrupt version: %v", err)
		}
	})
}

// baseline reads each count query now, as the state a failed write must
// leave unchanged.
func baseline(t *testing.T, st *store.Store, queries ...string) map[string]int {
	t.Helper()
	m := map[string]int{}
	for _, q := range queries {
		m[q] = count(t, st, q)
	}
	return m
}

func withRows(matches []*store.Faults, extra ...*store.Faults) []*store.Faults {
	return append(matches, extra...)
}

func TestPutLocalValueFailsClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		kek := testKEK(t)
		now := time.Now()
		if _, err := st.PutLocalValue(ctx, kek, "org_w", "k_w", []byte("v1"), "t", now); err != nil {
			t.Fatal(err)
		}
		state := baseline(t, st,
			`SELECT COUNT(*) FROM local_key_values WHERE key_id = 'k_w'`,
			`SELECT COUNT(*) FROM local_key_values WHERE key_id = 'k_w' AND superseded_at IS NULL`,
			`SELECT rev FROM keys WHERE id = 'k_w'`,
			`SELECT COUNT(*) FROM audit_events WHERE subject_id = 'k_w'`)
		put := func(fs *store.Store) error {
			_, err := fs.PutLocalValue(ctx, kek, "org_w", "k_w", []byte("v2"), "t", now)
			return err
		}
		failTable(t, b, st, withRows(each("FROM keys k JOIN orgs", "SELECT MAX(version) FROM local_key_values", "UPDATE local_key_values SET superseded_at",
			"INSERT INTO local_key_values", "UPDATE keys SET address", "INSERT INTO audit_events"),
			&store.Faults{Match: "INSERT INTO local_key_values", Nth: 1, RowsAffectedErr: true}), state, put)
		// A value the envelope refuses (empty) writes nothing either.
		if _, err := st.PutLocalValue(ctx, kek, "org_w", "k_w", nil, "t", now); err == nil || !strings.Contains(err.Error(), "a value must be") {
			t.Fatalf("an empty value: %v", err)
		}
		for q, want := range state {
			if n := count(t, st, q); n != want {
				t.Errorf("after an empty value, %s = %d, want %d", q, n, want)
			}
		}
		// The current value reads back; a stored envelope that doesn't
		// decode is ErrOpen, and a failed read is the read's error.
		if v, n, err := st.LocalValue(ctx, kek, "org_w", "k_w"); err != nil || string(v) != "v1" || n != 1 {
			t.Fatalf("LocalValue = %q %d %v", v, n, err)
		}
		f := &store.Faults{Match: "SELECT v.envelope", Nth: 1}
		fs, err := store.OpenWithFaults(ctx, b.URL, f)
		if err != nil {
			t.Fatal(err)
		}
		defer fs.Close()
		if _, _, err := fs.LocalValue(ctx, kek, "org_w", "k_w"); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
			t.Fatalf("a failed read: %v, hit %q", err, f.Hit)
		}
		if _, err := store.DBOf(st).Exec(`UPDATE local_key_values SET envelope = '[1]' WHERE key_id = 'k_w'`); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.LocalValue(ctx, kek, "org_w", "k_w"); !errors.Is(err, envelope.ErrOpen) {
			t.Fatalf("a corrupt envelope: %v", err)
		}
	})
}

func TestMemberChangeAndGrantToggleFailClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		t.Run("member", func(t *testing.T) {
			state := baseline(t, st,
				`SELECT COUNT(*) FROM workspace_memberships WHERE member_id = 'agent_f'`,
				`SELECT COUNT(*) FROM audit_events WHERE subject_id = 'agent_f'`)
			failTable(t, b, st, withRows(each("FROM workspaces w JOIN orgs", "INSERT INTO workspace_memberships", "INSERT INTO audit_events"),
				&store.Faults{Match: "INSERT INTO workspace_memberships", Nth: 1, RowsAffectedErr: true}), state,
				func(fs *store.Store) error {
					_, err := fs.AddWorkspaceMember(ctx, "org_w", "ws_w", "agent", "agent_f", "t", now)
					return err
				})
		})
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", now); err != nil {
			t.Fatal(err)
		}
		t.Run("grant toggle", func(t *testing.T) {
			state := baseline(t, st,
				`SELECT COUNT(*) FROM grants WHERE id = 'gr_w' AND enabled = TRUE`,
				`SELECT rev FROM grants WHERE id = 'gr_w'`,
				`SELECT COUNT(*) FROM audit_events WHERE subject_id = 'gr_w'`)
			failTable(t, b, st, withRows(each("FROM grants g JOIN orgs", "UPDATE grants SET enabled", "INSERT INTO audit_events"),
				&store.Faults{Match: "UPDATE grants SET enabled", Nth: 1, RowsAffectedErr: true}), state,
				func(fs *store.Store) error {
					_, err := fs.SetGrantEnabled(ctx, "org_w", "gr_w", true, "t", now) // a new grant starts disabled
					return err
				})
		})
		t.Run("key usage", func(t *testing.T) {
			if n, err := st.KeyUsageCounts(ctx, "org_w"); err != nil || n["k_w"] != 1 {
				t.Fatalf("KeyUsageCounts = %v %v", n, err)
			}
			for _, m := range []string{"SELECT key_id FROM grant_slots", "SELECT slot_map FROM cabinet_tools"} {
				f := &store.Faults{Match: m, Nth: 1}
				fs, err := store.OpenWithFaults(ctx, b.URL, f)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fs.KeyUsageCounts(ctx, "org_w"); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
					t.Errorf("%s: %v, hit %q", m, err, f.Hit)
				}
				fs.Close()
			}
		})
	})
}

// ResolveSlot passes on a failed query, an unreadable row and a row that
// doesn't decode; it never resolves past them.
func TestResolveSlotFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		if err := st.CreateGrant(ctx, "org_w", "ws_w", "t_chat", "gr_w", map[string]string{"api_key": "k_w"}, "t", now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddWorkspaceMember(ctx, "org_w", "ws_w", "agent", "agent_r", "t", now); err != nil {
			t.Fatal(err)
		}
		// An agent resolves only with its agents row (liveAgent).
		if _, err := store.DBOf(st).Exec(`INSERT INTO agents (id, org_id, label, label_lower, created_at, created_by_kind, created_by_id, updated_at)
			VALUES ('agent_r', 'org_w', 'r', 'r', 0, 'system', 't', 0)`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.SetGrantEnabled(ctx, "org_w", "gr_w", true, "t", now); err != nil {
			t.Fatal(err)
		}
		resolve := func(s *store.Store) error {
			_, err := s.ResolveSlot(ctx, "org_w", "agent", "agent_r", "t_chat", "api_key")
			return err
		}
		if err := resolve(st); err != nil {
			t.Fatalf("the resolve the failures are measured against: %v", err)
		}
		for _, f := range []*store.Faults{
			{Match: "JOIN grant_slots gs", Nth: 1},
			{Match: "JOIN grant_slots gs", Nth: 1, RowsErr: true},
		} {
			fs, err := store.OpenWithFaults(ctx, b.URL, f)
			if err != nil {
				t.Fatal(err)
			}
			if err := resolve(fs); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Errorf("rows error %v: %v, hit %q", f.RowsErr, err, f.Hit)
			}
			fs.Close()
		}
		if _, err := store.DBOf(st).Exec(`UPDATE tool_versions SET snapshot = '[1]' WHERE tool_id = 't_chat'`); err != nil {
			t.Fatal(err)
		}
		if err := resolve(st); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a corrupt snapshot resolved or read as not found: %v", err)
		}
	})
}

// A resolve audited for a caller that is neither a user nor an agent is
// recorded as the system, never as the kind it claimed.
func TestAuditResolveUnknownKindIsSystem(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		if err := st.AuditResolve(ctx, store.ResolveAudit{OrgID: "org_w", ActorKind: "sidecar", ActorID: "sc_1", ToolID: "t_chat", Slot: "api_key", OK: true, Result: "resolved"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM audit_events WHERE actor_id = 'sc_1' AND actor_kind = 'system'`); n != 1 {
			t.Fatalf("%d system rows for the sidecar-kind caller", n)
		}
	})
}

// SetToolPrivateAllow fails closed at every statement: no new version, the
// published version unmoved, no audit row. A lost race or a stored version
// that doesn't decode changes nothing either.
func TestSetToolPrivateAllowFailsClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		now := time.Now()
		state := baseline(t, st,
			`SELECT COUNT(*) FROM tool_versions WHERE tool_id = 't_chat'`,
			`SELECT published_version FROM tools WHERE id = 't_chat'`,
			`SELECT COUNT(*) FROM audit_events WHERE subject_id = 't_chat'`)
		set := func(fs *store.Store) error {
			_, err := fs.SetToolPrivateAllow(ctx, "org_w", "t_chat", []string{"192.168.10.90"}, "t", now)
			return err
		}
		failTable(t, b, st, withRows(each("SELECT t.published_version, tv.snapshot, o.audit_retention_days", "pinned_version IS NOT NULL",
			"COALESCE(MAX(version), 0) + 1", "INSERT INTO tool_versions", "UPDATE tools SET published_version", "INSERT INTO audit_events"),
			&store.Faults{Match: "UPDATE tools SET published_version", Nth: 1, RowsAffectedErr: true}), state, set)
		t.Run("a lost race", func(t *testing.T) {
			f := &store.Faults{Match: "UPDATE tools SET published_version", Nth: 1, ZeroRows: true}
			if err := set(openFaults(t, b, f)); err == nil || !strings.Contains(err.Error(), "changed while publishing") {
				t.Fatalf("err %v", err)
			}
			for q, want := range state {
				if n := count(t, st, q); n != want {
					t.Errorf("%s = %d, want %d", q, n, want)
				}
			}
		})
		if _, err := store.DBOf(st).Exec(`UPDATE tool_versions SET snapshot = '[1]' WHERE tool_id = 't_chat'`); err != nil {
			t.Fatal(err)
		}
		if err := set(st); err == nil || !strings.Contains(err.Error(), "snapshot") {
			t.Fatalf("a corrupt published version: %v", err)
		}
	})
}

// A successful resolve's audit row must be written: in an org that's gone
// (no row) it is ErrNoAuditRow, and a row count that can't be read is the
// error. A refusal there has nowhere to go and is no error.
func TestAuditResolveFailsClosedOnSuccess(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		st, ctx := writeRig(t, b)
		ok := store.ResolveAudit{OrgID: "org_gone", ActorKind: "user", ActorID: "u1", ToolID: "t_chat", Slot: "api_key", OK: true, Result: "resolved"}
		if err := st.AuditResolve(ctx, ok, time.Now()); !errors.Is(err, store.ErrNoAuditRow) {
			t.Fatalf("a success in a gone org: %v", err)
		}
		refused := ok
		refused.OK, refused.Result = false, "refused: no grant"
		if err := st.AuditResolve(ctx, refused, time.Now()); err != nil {
			t.Fatalf("a refusal in a gone org: %v", err)
		}
		ok.OrgID = "org_w"
		f := &store.Faults{Match: "INSERT INTO audit_events", Nth: 1, RowsAffectedErr: true}
		if err := openFaults(t, b, f).AuditResolve(ctx, ok, time.Now()); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
			t.Fatalf("an unreadable row count: %v, hit %q", err, f.Hit)
		}
		if err := st.AuditResolve(ctx, ok, time.Now()); err != nil {
			t.Fatalf("a success in a live org: %v", err)
		}
	})
}

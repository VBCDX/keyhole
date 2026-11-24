package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A fixture that can't load loads nothing: every refusal rolls the whole
// load back, so the org row before it is gone too.
func TestLoadFixtureRefusesAndLoadsNothing(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		now := time.Now()
		org := map[string]any{"id": "org_f", "name": "F", "status": "active", "audit_retention_days": json.Number("30"),
			"created_at": "@now", "created_by_kind": "system", "created_by_id": "t", "updated_at": "@now", "rev": json.Number("0")}
		load := func(s *store.Store, row map[string]any) error {
			_, err := s.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{
				{Table: "orgs", Rows: []map[string]any{org}},
				{Table: "workspaces", Rows: []map[string]any{row}},
			}}, now)
			return err
		}
		for name, c := range map[string]struct {
			row  map[string]any
			want string
		}{
			"an empty row":                {map[string]any{}, "empty row"},
			"a bad relative time":         {map[string]any{"created_at": "@nowx"}, `bad relative time "@nowx"`},
			"a nested bad time":           {map[string]any{"settings": map[string]any{"a": []any{"@now+1q"}}}, `bad relative time "@now+1q"`},
			"an offset out of range":      {map[string]any{"created_at": "@now+99999999999999999999d"}, "value out of range"},
			"a Go value JSON can't hold":  {map[string]any{"settings": map[string]any{"f": func() {}}}, "unsupported type"},
			"a Go value JSON never makes": {map[string]any{"id": 5}, "unsupported value int"},
		} {
			if err := load(st, c.row); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
		f := &store.Faults{Match: "INSERT INTO orgs", Nth: 1, RowsAffectedErr: true}
		if err := load(openFaults(t, b, f), map[string]any{}); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
			t.Errorf("a failed row count: %v, hit %q", err, f.Hit)
		}
		if n := count(t, st, `SELECT COUNT(*) FROM orgs WHERE id = 'org_f'`); n != 0 {
			t.Fatalf("%d org rows after the refused loads", n)
		}
		// The same org row loads once the bad row is gone.
		if n, err := st.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{{Table: "orgs", Rows: []map[string]any{org}}}}, now); err != nil || n != 1 {
			t.Fatalf("the good row alone: %d, %v", n, err)
		}
		if _, err := store.ParseFixture(strings.NewReader(`{"tables": [], "extra": 1}`)); err == nil {
			t.Fatal("ParseFixture accepted an unknown field")
		}
	})
}

// Joining the demo org fails closed: no membership is left.
func TestJoinDemoOrgFailsClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		if _, err := st.SeedDemo(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		u, err := st.CreateLocalUser(ctx, "j@example.invalid", "J", "hash")
		if err != nil {
			t.Fatal(err)
		}
		state := map[string]int{`SELECT COUNT(*) FROM org_memberships WHERE user_id = '` + u.ID + `'`: 0}
		failTable(t, b, st, withRows(each("SELECT COUNT(*) FROM orgs WHERE id", "SELECT COUNT(*) FROM org_memberships", "INSERT INTO org_memberships"),
			&store.Faults{Match: "INSERT INTO org_memberships", Nth: 1, RowsAffectedErr: true}), state,
			func(fs *store.Store) error { _, err := fs.JoinDemoOrg(ctx, u.ID); return err })
	})
}

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// Every screen read passes on a failure of any of its queries, never a
// partial answer.
func TestReadsPassOnFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		if _, err := st.SeedDemo(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		const org = store.DemoOrgID
		reads := map[string]func(*store.Store) error{
			"agents": func(s *store.Store) error { _, err := s.ListAgents(ctx, org); return err },
			"availability": func(s *store.Store) error {
				_, err := s.GetWorkspaceAvailability(ctx, org, "ws_prod")
				return err
			},
			"grants":     func(s *store.Store) error { _, err := s.ListOrgGrants(ctx, org); return err },
			"cabinets":   func(s *store.Store) error { _, err := s.ListCabinets(ctx, org, "ws_prod"); return err },
			"connectors": func(s *store.Store) error { _, err := s.ListConnectors(ctx, org); return err },
			"notifications": func(s *store.Store) error {
				_, _, err := s.GetNotificationPreferences(ctx, org, "u_nobody")
				return err
			},
		}
		for _, c := range []struct{ read, match string }{
			{"agents", "FROM agents a"},
			{"agents", "SELECT member_id, workspace_id FROM workspace_memberships"},
			{"availability", "FROM workspace_available_keys"},
			{"grants", "FROM grants g WHERE"},
			{"grants", "FROM grant_slots gs JOIN grants g"},
			{"cabinets", "FROM cabinets"},
			{"cabinets", "FROM cabinet_keys"},
			{"cabinets", "FROM cabinet_access"},
			{"cabinets", "SELECT cabinet_id, tool_id, slot_map FROM cabinet_tools"},
			{"connectors", "FROM connectors c"},
			{"connectors", "SELECT route_connector_id, id FROM stores"},
			{"notifications", "FROM notification_preferences"},
		} {
			// The read works on the real handle, so the failure is the plan's.
			if err := reads[c.read](st); err != nil {
				t.Fatalf("%s: %v", c.read, err)
			}
			f := &store.Faults{Match: c.match, Nth: 1}
			if err := reads[c.read](openFaults(t, b, f)); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Errorf("%s at %q: %v, hit %q", c.read, c.match, err, f.Hit)
			}
		}
		// A workspace with no cabinets lists none (and asks for nothing
		// more); a row that doesn't decode fails the list.
		if cabs, err := st.ListCabinets(ctx, org, "ws_staging"); err != nil || len(cabs) != 0 {
			t.Fatalf("ListCabinets(no cabinets) = %v, %v", cabs, err)
		}
		if _, err := store.DBOf(st).Exec(`UPDATE tool_versions SET snapshot = '[1]' WHERE tool_id = 't_stripe'`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ListToolVersions(ctx, org, "t_stripe"); err == nil {
			t.Fatal("a version whose snapshot doesn't decode was listed")
		}
	})
}

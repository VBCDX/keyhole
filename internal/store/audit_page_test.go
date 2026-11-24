package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// auditIDLen is "ev_", 19 ordered digits and 12 random base62 characters:
// the shape the order below depends on.
const auditIDLen = 3 + 19 + 12

// auditIDOrderedLen is the fixed width of the digits that order audit rows.
const auditIDOrderedLen = 19

// auditPage returns a store whose only audit rows in "org_page" are n rows
// written in one millisecond, named "row 0" … "row n-1" in the order they are
// written. The org row is loaded rather than created: CreateOrg audits the
// creation itself, and these pages are only the rows below.
func auditPage(t *testing.T, b storetest.Backend, n int) (*store.Store, string, time.Time) {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t, b)
	at := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	org := map[string]any{"id": "org_page", "name": "Paging", "status": "active", "audit_retention_days": json.Number("30"),
		"created_at": "@now", "created_by_kind": "system", "created_by_id": "t", "updated_at": "@now", "rev": json.Number("0")}
	if _, err := st.LoadFixture(ctx, store.Fixture{Tables: []store.FixtureTable{{Table: "orgs", Rows: []map[string]any{org}}}}, at); err != nil {
		t.Fatalf("load org: %v", err)
	}
	for i := 0; i < n; i++ {
		row := store.ResolveAudit{
			OrgID: "org_page", ActorKind: "agent", ActorID: "ag_1", SidecarID: "sc_1",
			ToolID: "t_chat", Slot: "api_key", OK: true, Result: "resolved", Object: fmt.Sprintf("row %d", i),
		}
		if err := st.AuditResolve(ctx, row, at); err != nil {
			t.Fatalf("audit row %d: %v", i, err)
		}
	}
	return st, "org_page", at
}

// A page carries the last row's time and its ID: with only the time, every
// row after the first page's edge that shares that millisecond is skipped,
// and the caller sees a short list while the rows sit in the table.
func TestListAuditEventsPagesPastASharedMillisecond(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st, org, _ := auditPage(t, b, 5)

		var seen []string
		f := store.AuditFilter{Limit: 2}
		for page := 0; ; page++ {
			if page > 5 {
				t.Fatalf("paging never ended; saw %v", seen)
			}
			events, err := st.ListAuditEvents(ctx, org, f)
			if err != nil {
				t.Fatal(err)
			}
			if len(events) == 0 {
				break
			}
			for _, e := range events {
				seen = append(seen, e.Object)
			}
			last := events[len(events)-1]
			f.Before, f.BeforeID = last.At, last.ID
		}
		sort.Strings(seen)
		eq(t, "rows across the pages", seen, []string{"row 0", "row 1", "row 2", "row 3", "row 4"})
	})
}

// Rows written in one millisecond come back in the order they were written,
// newest first, so a page's ID cursor can page through all of them.
func TestListAuditEventsOrdersOneMillisecondByInsertion(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st, org, _ := auditPage(t, b, 9)

		events, err := st.ListAuditEvents(ctx, org, store.AuditFilter{Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 9 {
			t.Fatalf("got %d rows, want 9", len(events))
		}
		eq(t, "row order", ids(events, func(e store.AuditEvent) string { return e.Object }),
			[]string{"row 8", "row 7", "row 6", "row 5", "row 4", "row 3", "row 2", "row 1", "row 0"})

		// What orders them: a fixed-width id that starts with the millisecond
		// and the row's counter in decimal, so descending ids descend in
		// insertion order under any collation.
		for i, e := range events {
			if len(e.ID) != auditIDLen || !strings.HasPrefix(e.ID, "ev_") {
				t.Fatalf("row %d id %q: want ev_ and %d characters", i, e.ID, auditIDLen)
			}
			if strings.Trim(e.ID[len("ev_"):len("ev_")+auditIDOrderedLen], "0123456789") != "" {
				t.Fatalf("row %d id %q: the ordered part must be digits only", i, e.ID)
			}
			if i > 0 && events[i-1].ID <= e.ID {
				t.Fatalf("rows %d and %d: ids %q then %q are not descending", i-1, i, events[i-1].ID, e.ID)
			}
		}
	})
}

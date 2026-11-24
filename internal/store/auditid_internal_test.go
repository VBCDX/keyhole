package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// resetAuditClock leaves the id clock as the tests found it: it is process
// state, so a test that moves it must put it back.
func resetAuditClock(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		auditClock.mu.Lock()
		auditClock.ms, auditClock.seq = 0, 0
		auditClock.mu.Unlock()
	})
}

// The audit page pages by (at, id), so ids minted in one millisecond have to
// sort in the order they were minted, whatever the clock does next.
func TestNewAuditIDOrdersInOneMillisecond(t *testing.T) {
	resetAuditClock(t)
	at := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	var got []string
	for i := 0; i < 3; i++ {
		got = append(got, newAuditID(at))
	}
	// A later millisecond, then a now that steps back to the first: the ids
	// minted afterwards still sort after the ones before them.
	got = append(got, newAuditID(at.Add(time.Millisecond)), newAuditID(at), newAuditID(at))

	const want = 3 + 19 + 12 // "ev_", millisecond and counter digits, random
	for i, id := range got {
		if len(id) != want || !strings.HasPrefix(id, "ev_") {
			t.Fatalf("id %d = %q, want ev_ and %d characters", i, id, want)
		}
		if strings.Trim(id[len("ev_"):len("ev_")+19], "0123456789") != "" {
			t.Fatalf("id %d = %q: the ordered part must be digits only", i, id)
		}
		if i > 0 && got[i-1] >= id {
			t.Fatalf("id %d = %q does not sort after %q", i, id, got[i-1])
		}
	}
	// The first id carries its own millisecond and counter 0: a later now
	// moves the clock to it rather than counting on from wherever it was.
	if ordered, want := got[0][len("ev_"):len("ev_")+19], fmt.Sprintf("%013d%06d", at.UnixMilli(), 0); ordered != want {
		t.Fatalf("first id %q: ordered part %q, want %q", got[0], ordered, want)
	}
}

// A counter that fills its six digits carries into the millisecond field, so
// no two ids share an ordered prefix however many rows one millisecond writes.
func TestNewAuditIDCarriesAFullCounter(t *testing.T) {
	resetAuditClock(t)
	at := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	auditClock.mu.Lock()
	auditClock.ms, auditClock.seq = at.UnixMilli(), auditIDSeqMax
	auditClock.mu.Unlock()

	id := newAuditID(at)
	got, want := id[len("ev_"):len("ev_")+19], fmt.Sprintf("%013d%06d", at.UnixMilli()+1, 0)
	if got != want {
		t.Fatalf("id after a full counter = %q: ordered part %q, want %q", id, got, want)
	}
}

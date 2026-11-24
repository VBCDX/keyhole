package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A jti is remembered once: the same jti again is refused, through this
// handle or another one on the same store (a restart, a second instance),
// until the sweep forgets it after it expires.
func TestAssertionJTIsAreRememberedOnce(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		now := time.Unix(1_800_000_000, 0)
		if err := st.RememberAssertionJTI(ctx, "req_a", now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := st.RememberAssertionJTI(ctx, "req_a", now.Add(time.Minute)); !errors.Is(err, store.ErrReplayedAssertion) {
			t.Fatalf("the same jti again: %v", err)
		}
		// Another handle on the same store sees it.
		other, err := store.Open(ctx, b.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if err := other.RememberAssertionJTI(ctx, "req_a", now.Add(time.Minute)); !errors.Is(err, store.ErrReplayedAssertion) {
			t.Fatalf("the same jti through another handle: %v", err)
		}
		if err := st.RememberAssertionJTI(ctx, "req_b", now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		// The sweep forgets only what has expired.
		if n, err := st.DeleteExpiredAssertionJTIs(ctx, now.Add(time.Minute)); err != nil || n != 1 {
			t.Fatalf("the sweep at req_a's expiry = %d, %v; want 1", n, err)
		}
		if err := st.RememberAssertionJTI(ctx, "req_b", now.Add(2*time.Minute)); !errors.Is(err, store.ErrReplayedAssertion) {
			t.Fatalf("an unexpired jti was swept: %v", err)
		}
		if err := st.RememberAssertionJTI(ctx, "req_a", now.Add(3*time.Minute)); err != nil {
			t.Fatalf("a swept jti can't be remembered again: %v", err)
		}
	})
}

// Two callers racing the same jti on one store: exactly one is accepted.
func TestAssertionJTIRaceAcceptsExactlyOne(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		other, err := store.Open(ctx, b.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		until := time.Unix(1_800_000_060, 0)
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			s := st
			if i%2 == 1 {
				s = other
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start // the racers are released together
				errs[i] = s.RememberAssertionJTI(ctx, "req_race", until)
			}()
		}
		close(start)
		wg.Wait()
		accepted := 0
		for _, err := range errs {
			switch {
			case err == nil:
				accepted++
			case !errors.Is(err, store.ErrReplayedAssertion):
				t.Errorf("a racer got %v", err)
			}
		}
		if accepted != 1 {
			t.Fatalf("%d of %d racers accepted the same jti, want exactly 1", accepted, n)
		}
	})
}

// A failed insert, a failed row count and a failed sweep pass the error
// on; none reads as a replay or as accepted.
func TestAssertionJTIStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		storetest.Open(t, b)
		until := time.Unix(1_800_000_060, 0)
		for name, f := range map[string]*store.Faults{
			"the insert":    {Match: "INSERT INTO assertion_jtis", Nth: 1},
			"the row count": {Match: "INSERT INTO assertion_jtis", Nth: 1, RowsAffectedErr: true},
		} {
			err := openFaults(t, b, f).RememberAssertionJTI(ctx, "req_"+name, until)
			if !errors.Is(err, store.ErrInjected) || errors.Is(err, store.ErrReplayedAssertion) || len(f.Hit) != 1 {
				t.Errorf("%s: %v, hit %q", name, err, f.Hit)
			}
		}
		f := &store.Faults{Match: "DELETE FROM assertion_jtis", Nth: 1}
		if _, err := openFaults(t, b, f).DeleteExpiredAssertionJTIs(ctx, until); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
			t.Errorf("the sweep: %v, hit %q", err, f.Hit)
		}
	})
}

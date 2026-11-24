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

const window = 15 * time.Minute

func failures(t *testing.T, st *store.Store, email string, now time.Time) int {
	t.Helper()
	n, err := st.SignInFailures(context.Background(), email, now)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// An existing account's failed sign-ins are counted in the store, read by
// email through any handle on it, forgotten a window after the last one
// and cleared by a successful sign-in. An unknown email reads 0.
func TestSignInFailuresAreCountedPerAccount(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		u, err := st.CreateLocalUser(ctx, "f@example.invalid", "F", "hash")
		if err != nil {
			t.Fatal(err)
		}
		other, err := st.CreateLocalUser(ctx, "g@example.invalid", "G", "hash")
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Unix(1_800_000_000, 0)
		if n := failures(t, st, "f@example.invalid", t0); n != 0 {
			t.Fatalf("a new account has %d failures", n)
		}
		for i := 1; i <= 3; i++ {
			if err := st.RecordSignInFailure(ctx, u.ID, t0, window); err != nil {
				t.Fatal(err)
			}
			if n := failures(t, st, "f@example.invalid", t0); n != i {
				t.Fatalf("after %d failures the count is %d", i, n)
			}
		}
		// Another handle on the same store (a restart, a second instance).
		h2, err := store.Open(ctx, b.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		if n := failures(t, h2, "f@example.invalid", t0); n != 3 {
			t.Fatalf("another handle reads %d, want 3", n)
		}
		if n := failures(t, st, "g@example.invalid", t0); n != 0 {
			t.Fatalf("another account reads %d; counts are per account", n)
		}
		if n := failures(t, st, "nobody@example.invalid", t0); n != 0 {
			t.Fatalf("an unknown email reads %d", n)
		}

		// A failure pushes the window: one half a window later keeps the
		// count past the first failure's window.
		half := t0.Add(window / 2)
		if err := st.RecordSignInFailure(ctx, u.ID, half, window); err != nil {
			t.Fatal(err)
		}
		if n := failures(t, st, "f@example.invalid", t0.Add(window+time.Second)); n != 4 {
			t.Fatalf("the count past the first window is %d, want 4: a failure must push the window", n)
		}
		// A window after the last failure, the count is forgotten.
		if n := failures(t, st, "f@example.invalid", half.Add(window)); n != 0 {
			t.Fatalf("the count a window after the last failure is %d, want 0", n)
		}
		// A failure after the window starts again at 1.
		late := half.Add(window)
		if err := st.RecordSignInFailure(ctx, u.ID, late, window); err != nil {
			t.Fatal(err)
		}
		if n := failures(t, st, "f@example.invalid", late); n != 1 {
			t.Fatalf("a failure after the window counts %d, want a fresh 1", n)
		}

		// A successful sign-in clears it; clearing an account with none is fine.
		if err := st.ClearSignInFailures(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if n := failures(t, st, "f@example.invalid", late); n != 0 {
			t.Fatalf("the count after a clear is %d", n)
		}
		if err := st.ClearSignInFailures(ctx, other.ID); err != nil {
			t.Fatal(err)
		}

		// The sweep removes only counts whose window has ended.
		if err := st.RecordSignInFailure(ctx, u.ID, t0, window); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordSignInFailure(ctx, other.ID, late, window); err != nil {
			t.Fatal(err)
		}
		if n, err := st.DeleteExpiredSignInFailures(ctx, t0.Add(window)); err != nil || n != 1 {
			t.Fatalf("the sweep at the first count's end removed %d (%v), want 1", n, err)
		}
		if n := failures(t, st, "g@example.invalid", late); n != 1 {
			t.Fatalf("the sweep removed a live count: %d", n)
		}
	})
}

// Failures recorded at once through two handles are all counted: the
// count is one statement, not a read then a write.
func TestSignInFailuresCountConcurrentWrites(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		u, err := st.CreateLocalUser(ctx, "c@example.invalid", "C", "hash")
		if err != nil {
			t.Fatal(err)
		}
		h2, err := store.Open(ctx, b.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer h2.Close()
		now := time.Unix(1_800_000_000, 0)
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			s := st
			if i%2 == 1 {
				s = h2
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = s.RecordSignInFailure(ctx, u.ID, now, window)
			}()
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		}
		if got := failures(t, st, "c@example.invalid", now); got != n {
			t.Fatalf("%d concurrent failures counted %d", n, got)
		}
	})
}

// Each statement's failure is passed on, never read as a count of 0.
func TestSignInFailureStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		u, err := st.CreateLocalUser(ctx, "e@example.invalid", "E", "hash")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1_800_000_000, 0)
		if err := st.RecordSignInFailure(ctx, u.ID, now, window); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]struct {
			match string
			call  func(*store.Store) error
		}{
			"the read": {"FROM signin_backoff b JOIN", func(fs *store.Store) error {
				n, err := fs.SignInFailures(ctx, "e@example.invalid", now)
				if n != 0 {
					t.Errorf("the failed read counted %d", n)
				}
				return err
			}},
			"the count": {"INSERT INTO signin_backoff", func(fs *store.Store) error { return fs.RecordSignInFailure(ctx, u.ID, now, window) }},
			"the clear": {"DELETE FROM signin_backoff WHERE user_id", func(fs *store.Store) error { return fs.ClearSignInFailures(ctx, u.ID) }},
			"the sweep": {"DELETE FROM signin_backoff WHERE forget_at", func(fs *store.Store) error {
				_, err := fs.DeleteExpiredSignInFailures(ctx, now)
				return err
			}},
		} {
			f := &store.Faults{Match: c.match, Nth: 1}
			if err := c.call(openFaults(t, b, f)); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Errorf("%s: %v, hit %q", name, err, f.Hit)
			}
		}
		if n := failures(t, st, "e@example.invalid", now); n != 1 {
			t.Fatalf("the failed statements changed the count to %d", n)
		}
	})
}

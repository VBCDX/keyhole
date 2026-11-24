package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// lockedBuffer is a log sink the maintenance goroutine and the test can
// share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// runMaintenanceUntil runs RunMaintenance on a 1 ms tick until the log has
// every one of want, then stops it and waits for it to return.
func runMaintenanceUntil(t *testing.T, srv *Server, logs *lockedBuffer, want ...string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.RunMaintenance(ctx, time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := logs.String()
		missing := ""
		for _, w := range want {
			if !strings.Contains(got, w) {
				missing = w
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("no %q in the maintenance log: %s", missing, got)
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunMaintenance did not stop when its context ended")
	}
}

// Maintenance removes expired sessions, logout token ids, assertion ids and
// counts of failed sign-ins, says how many sessions, assertion ids and
// counts went, and logs (never stops on) a failed sweep.
func TestRunMaintenance(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		ctx := context.Background()
		u, err := h.st.CreateLocalUser(ctx, "m@example.invalid", "M", "hash")
		if err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-2 * time.Hour)
		if err := h.st.CreateSession(ctx, store.Session{IDHash: "old", UserID: u.ID, Method: "local", CSRFToken: "c", CreatedAt: past, ExpiresAt: past.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := h.st.RememberAssertionJTI(ctx, "req_old", past.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := h.st.RecordSignInFailure(ctx, u.ID, past, failWindow); err != nil {
			t.Fatal(err)
		}
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		runMaintenanceUntil(t, h.srv, logs, "expired sessions removed", "expired assertion ids removed", "expired sign-in failures removed")
		if n, err := h.st.DeleteExpiredAssertionJTIs(ctx, time.Now()); err != nil || n != 0 {
			t.Fatalf("%d expired assertion ids left after maintenance (%v)", n, err)
		}
		if n, err := h.st.DeleteExpiredSignInFailures(ctx, time.Now()); err != nil || n != 0 {
			t.Fatalf("%d expired sign-in failure counts left after maintenance (%v)", n, err)
		}
		// Nothing expired is left for a second sweep to find.
		if n, err := h.st.DeleteExpiredSessions(ctx, time.Now()); err != nil || n != 0 {
			t.Fatalf("%d expired sessions left after maintenance (%v)", n, err)
		}
		if !strings.Contains(logs.String(), "count=1") {
			t.Fatalf("the removal count isn't logged: %s", logs.String())
		}
		// A store that can't be reached: both sweeps warn, and the loop
		// goes on until its context ends.
		h.st.Close()
		runMaintenanceUntil(t, h.srv, logs, "expired session cleanup failed", "expired logout token cleanup failed", "expired assertion id cleanup failed", "expired sign-in failure cleanup failed")
	})
}

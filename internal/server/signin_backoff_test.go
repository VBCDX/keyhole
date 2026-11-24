package server

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/auth"
	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// restart replaces the server with a new one on a new handle to the same
// database, as a restart, a failover or a second instance would see it:
// every in-memory count starts again.
func (h *harness) restart(b storetest.Backend) {
	h.t.Helper()
	st, err := store.Open(context.Background(), b.URL)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { st.Close() })
	h.st = st
	h.srv = New(h.cfg, st, nil, nil, h.srv.log)
	h.fastBackoff()
	h.ts.Config.Handler = h.srv.Handler()
}

// storedFailures is the store's count of email's failed sign-ins now.
func (h *harness) storedFailures(email string) int {
	h.t.Helper()
	n, err := h.st.SignInFailures(context.Background(), email, time.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

func backoffRows(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM signin_backoff`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An account's slow-down survives a restart: after failures on one
// server, a new server on the same database delays the next sign-in by the
// stored count, though its own memory is empty. The delay is seen without
// a clock: with no room in the waiting gate, a delayed attempt is refused
// at once and an undelayed one isn't. The successful sign-in then clears
// the stored count.
func TestTheSlowDownSurvivesARestart(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		h.fastBackoff()
		h.createUser("r@example.invalid", testPassword)
		const failed = accountFreeFailures + 3
		for i := 0; i < failed; i++ {
			if res := h.login(h.client(), "r@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("failure %d = %d, want 401", i+1, res.StatusCode)
			}
		}
		h.restart(b)
		if d := h.srv.accountBackoff.Delay("acct:r@example.invalid"); d != 0 {
			t.Fatalf("the new server's own count delays %v; the test needs it empty", d)
		}
		h.srv.waiting = auth.NewWaiting(0, 0)
		res := h.login(h.client(), "r@example.invalid", testPassword)
		if body := readAll(t, res); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "too many sign-ins waiting") {
			t.Fatalf("after a restart, %d stored failures with no room to wait = %d %s; want the gate's 429: the attempt must be delayed", failed, res.StatusCode, body)
		}
		h.srv.waiting = auth.NewWaiting(waitPerAddress, waitTotal)
		if res := h.login(h.client(), "r@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("the correct password after the restart = %d, want 200", res.StatusCode)
		}
		if n := h.storedFailures("r@example.invalid"); n != 0 {
			t.Fatalf("a successful sign-in left a stored count of %d", n)
		}
	})
}

// However many failures are stored, the durable slow-down only delays: a
// wrong password is 401, never 429, and the correct one gets in.
func TestTheStoredSlowDownNeverRefuses(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		h.fastBackoff()
		h.createUser("n@example.invalid", testPassword)
		if res := h.login(h.client(), "n@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the first failure = %d", res.StatusCode)
		}
		if _, err := rawDB(t, b).Exec(`UPDATE signin_backoff SET failures = 1000000`); err != nil {
			t.Fatal(err)
		}
		h.restart(b)
		if res := h.login(h.client(), "n@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized || res.Header.Get("Retry-After") != "" {
			t.Fatalf("a wrong password with a million stored failures = %d (Retry-After %q); want 401", res.StatusCode, res.Header.Get("Retry-After"))
		}
		if res := h.login(h.client(), "n@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("the correct password with a million stored failures = %d; the slow-down must never refuse", res.StatusCode)
		}
	})
}

// Only a wrong password on an existing account writes. An unknown email,
// an attempt a limiter refuses and one the waiting gate refuses write
// nothing; the stored delay waits through the same gate as the in-memory
// one.
func TestOnlyAFailedPasswordOnAnAccountIsStored(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		db := rawDB(t, b)
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		h.fastBackoff()
		h.createUser("s@example.invalid", testPassword)
		if res := h.login(h.client(), "nobody@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("an unknown email = %d, want 401", res.StatusCode)
		}
		// No row, and no write tried: a tried write would fail on the
		// missing user and log an ERROR.
		if n := backoffRows(t, db); n != 0 || strings.Contains(logs.String(), "level=ERROR") {
			t.Fatalf("an unknown email left %d rows, log %q; want none and no write tried", n, logs.String())
		}

		h.srv.accountLimiter = auth.NewLimiter(1, failWindow)
		c := h.client()
		if res := h.login(c, "s@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the failure = %d, want 401", res.StatusCode)
		}
		if res := h.login(c, "s@example.invalid", "not the password"); res.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("the attempt past the limiter = %d, want 429", res.StatusCode)
		}
		if n := h.storedFailures("s@example.invalid"); n != 1 {
			t.Fatalf("the stored count after one failure and one refusal is %d, want 1", n)
		}

		// A new server whose only delay is the stored one, with no room to
		// wait: the attempt is refused at once and writes nothing.
		if _, err := db.Exec(`UPDATE signin_backoff SET failures = 50`); err != nil {
			t.Fatal(err)
		}
		h.restart(b)
		h.srv.waiting = auth.NewWaiting(0, 0)
		res := h.login(h.client(), "s@example.invalid", "not the password")
		if body := readAll(t, res); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "too many sign-ins waiting") {
			t.Fatalf("a stored delay with the waiting gate full = %d %s; want 429 from the gate", res.StatusCode, body)
		}
		if n := h.storedFailures("s@example.invalid"); n != 50 {
			t.Fatalf("the refused attempt changed the stored count to %d", n)
		}
	})
}

// A guesser who hangs up once the password has been checked is still
// counted: the write doesn't end with the request.
func TestAHangUpAfterTheCheckIsStillCounted(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), config.AuthLocal, nil)
	h.createUser("h@example.invalid", testPassword)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	was := afterPasswordCheck
	afterPasswordCheck = func(*http.Request) { cancel() }
	t.Cleanup(func() { afterPasswordCheck = was })
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader([]byte(`{"email":"h@example.invalid","password":"not the password"}`))).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.srv.handleLocalLogin(rec, req)
	if rec.Code != http.StatusUnauthorized || ctx.Err() == nil {
		t.Fatalf("a wrong password whose request ended after the check = %d %s (request ended: %v)", rec.Code, rec.Body.String(), ctx.Err())
	}
	if n := h.storedFailures("h@example.invalid"); n != 1 {
		t.Fatalf("the hang-up was counted %d times, want 1", n)
	}
}

// A store that can't record the failure answers the same 401 as any wrong
// password (a different answer would tell a guesser the account exists),
// logs it, and this process still counts it. One that can't clear the
// count after a correct password lets the owner in and logs it.
func TestStoredCountWriteFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		db := rawDB(t, b)
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		h.srv.accountBackoff = auth.NewBackoff(0, 20*time.Millisecond, 20*time.Millisecond, failWindow)
		h.createUser("w@example.invalid", testPassword)
		refuse(t, db, b, "signin_backoff", "INSERT", func() {
			res := h.login(h.client(), "w@example.invalid", "not the password")
			body := readAll(t, res)
			if res.StatusCode != http.StatusUnauthorized || !strings.Contains(logs.String(), `level=ERROR msg="recording a failed sign-in failed"`) {
				t.Errorf("a failure the store can't record = %d %s, log %q; want 401 and the ERROR line", res.StatusCode, body, logs.String())
			}
			onlyError(t, "an unrecorded failure", body, "wrong email or password")
		})
		if d := h.srv.accountBackoff.Delay("acct:w@example.invalid"); d == 0 {
			t.Fatal("this process didn't count the failure the store couldn't record")
		}
		if n := backoffRows(t, db); n != 0 {
			t.Fatalf("the refused write left %d rows", n)
		}

		if res := h.login(h.client(), "w@example.invalid", "not the password"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("a recorded failure = %d", res.StatusCode)
		}
		refuse(t, db, b, "signin_backoff", "DELETE", func() {
			if res := h.login(h.client(), "w@example.invalid", testPassword); res.StatusCode != http.StatusOK {
				t.Errorf("the correct password when the count can't be cleared = %d, want 200", res.StatusCode)
			}
		})
		if !strings.Contains(logs.String(), "clearing failed sign-ins failed") {
			t.Fatalf("the failed clear isn't logged: %s", logs.String())
		}
		if n := h.storedFailures("w@example.invalid"); n != 1 {
			t.Fatalf("the stored count after the failed clear is %d, want 1", n)
		}
	})
}

// The stored count is read at the server's time (its clock seam), not the
// host's: a count that has ended by the server's clock doesn't delay, and
// one that hasn't, does. Seen through a full waiting gate, so no clock is
// measured.
func TestTheStoredCountIsReadAtTheServersTime(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		h.fastBackoff()
		h.srv.waiting = auth.NewWaiting(0, 0)
		ctx := context.Background()
		ended := h.createUser("ended@example.invalid", testPassword)
		live := h.createUser("live@example.invalid", testPassword)
		now := time.Now()
		for i := 0; i < accountFreeFailures+3; i++ {
			if err := h.st.RecordSignInFailure(ctx, ended.ID, now.Add(-time.Hour), failWindow); err != nil {
				t.Fatal(err)
			}
			if err := h.st.RecordSignInFailure(ctx, live.ID, now, failWindow); err != nil {
				t.Fatal(err)
			}
		}
		if res := h.login(h.client(), "ended@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("a count that ended an hour ago = %d; want 200 (no delay)", res.StatusCode)
		}
		if res := h.login(h.client(), "live@example.invalid", testPassword); res.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("a live count = %d; want the gate's 429 (delayed)", res.StatusCode)
		}
		// By the server's clock, past the live count's window: it no longer
		// delays, though the host's clock says it is still live.
		h.srv.now = func() time.Time { return now.Add(failWindow + time.Minute) }
		if res := h.login(h.client(), "live@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("a count that ended by the server's clock = %d; want 200: the read must use the server's time", res.StatusCode)
		}
	})
}

// The wait is the larger of the two counts' delays, never their sum: the
// store's count already includes this process's failures.
func TestSignInDelayIsTheLargerCount(t *testing.T) {
	s := New(&config.Config{}, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.accountBackoff = auth.NewBackoff(1, time.Second, time.Hour, failWindow)
	s.accountBackoff.Fail("acct:a")
	s.accountBackoff.Fail("acct:a") // this process: 2 failures, 2 s
	for _, c := range []struct {
		key    string
		stored int
		want   time.Duration
	}{
		{"acct:a", 0, 2 * time.Second},  // only this process's
		{"acct:a", 1, 2 * time.Second},  // this process's is larger
		{"acct:a", 2, 2 * time.Second},  // equal: not added
		{"acct:a", 5, 16 * time.Second}, // the store's is larger
		{"acct:b", 3, 4 * time.Second},  // only the store's
		{"acct:b", 0, 0},
	} {
		if got := s.signInDelay(c.key, c.stored); got != c.want {
			t.Errorf("signInDelay(%s, %d) = %v, want %v", c.key, c.stored, got, c.want)
		}
	}
}

package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A local sign-in that can't read the account, start the session or load
// the user answers 500 and logs which; one that can't read the account's
// failed sign-ins answers 503 (neither a pass nor a lockout); an
// unreadable stored hash is a failed sign-in, logged.
func TestLocalLoginStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		db := rawDB(t, b)
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		h.createUser("l@example.invalid", testPassword)
		// check signs in on its own client and returns it, so the caller can
		// check the client once the database is whole again.
		check := func(name string, wantStatus int, wantLog, wantMsg string) *http.Client {
			t.Helper()
			c := h.client()
			before := len(logs.String())
			res := h.login(c, "l@example.invalid", testPassword)
			body := readAll(t, res)
			logged := logs.String()[before:]
			if res.StatusCode != wantStatus || !strings.Contains(logged, wantLog) || strings.Contains(logged, `msg="local sign-in"`) || strings.Count(logged, "level=ERROR") != 1 {
				t.Errorf("%s: %d %s, log %q; want %d, %q, one ERROR line and no sign-in", name, res.StatusCode, body, logged, wantStatus, wantLog)
			}
			onlyError(t, name, body, wantMsg)
			return c
		}
		// signedOut: the failed sign-in left no session cookie and no session.
		u, _ := url.Parse(h.ts.URL)
		signedOut := func(name string, c *http.Client) {
			t.Helper()
			for _, ck := range c.Jar.Cookies(u) {
				if ck.Name == h.srv.cookieName() {
					t.Errorf("%s: the client holds a session cookie after the failure", name)
				}
			}
			if _, status := h.me(c); status != http.StatusUnauthorized {
				t.Errorf("%s: /api/me = %d after the failure, want 401", name, status)
			}
		}
		var c *http.Client
		// The credential lookup reads password_hash; the failed-sign-in count
		// reads identities without it.
		without(t, db, "identities.password_hash", func() {
			c = check("no password hashes", http.StatusInternalServerError, "credential lookup failed", "sign-in failed")
		})
		signedOut("no password hashes", c)
		without(t, db, "signin_backoff", func() {
			c = check("no failed sign-in counts", http.StatusServiceUnavailable, "reading failed sign-ins failed", "sign-in is unavailable; try again")
		})
		signedOut("no failed sign-in counts", c)
		refuse(t, db, b, "sessions", "INSERT", func() {
			c = check("no new sessions", http.StatusInternalServerError, "create session failed", "sign-in failed")
		})
		signedOut("no new sessions", c)
		without(t, db, "users", func() {
			c = check("no users", http.StatusInternalServerError, "load user failed", "sign-in failed")
		})
		signedOut("no users", c)
		// A failed sign-in stamps nothing: last_used_at is set only once a
		// session has started.
		var stamped int
		if err := db.QueryRow(`SELECT COUNT(*) FROM identities WHERE last_used_at IS NOT NULL`).Scan(&stamped); err != nil || stamped != 0 {
			t.Errorf("%d identities stamped by the failed sign-ins (%v)", stamped, err)
		}
		if res := h.login(h.client(), "l@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("the sign-in once the database is whole = %d", res.StatusCode)
		}
		if _, err := db.Exec(`UPDATE identities SET password_hash = 'not a hash' WHERE subject = 'l@example.invalid'`); err != nil {
			t.Fatal(err)
		}
		c = check("an unreadable hash", http.StatusUnauthorized, "stored password hash is unreadable", "wrong email or password")
		signedOut("an unreadable hash", c)
	})
}

// A sign-in that must wait out the account's backoff, and whose request
// ends while it waits, answers 503 without checking the password.
func TestLocalLoginGivesUpWhenTheRequestEnds(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), config.AuthLocal, nil)
	h.createUser("w@example.invalid", testPassword)
	for i := 0; i < accountFreeFailures; i++ { // the free failures; the next attempt waits
		if res := h.login(h.client(), "w@example.invalid", "wrong"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failed sign-in %d = %d", i+1, res.StatusCode)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader([]byte(`{"email":"w@example.invalid","password":"`+testPassword+`"}`))).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.srv.handleLocalLogin(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "sign-in is busy") {
		t.Fatalf("a sign-in whose request ended = %d %s", rec.Code, rec.Body.String())
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == h.srv.cookieName() {
			t.Fatal("a sign-in whose request ended set a session cookie")
		}
	}
}

// Sign-out answers 500 when the session can't be read or deleted, and the
// session then still works.
func TestLogoutStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		db := rawDB(t, b)
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		h.createUser("o@example.invalid", testPassword)
		c := h.client()
		if res := h.login(c, "o@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("login = %d", res.StatusCode)
		}
		me, _ := h.me(c)
		for _, row := range []struct {
			name, log string
			breakIt   func(fn func())
		}{
			{"no sessions table", "session lookup failed", func(fn func()) { without(t, db, "sessions", fn) }},
			{"no deletes", "delete session failed", func(fn func()) { refuse(t, db, b, "sessions", "DELETE", fn) }},
		} {
			before := len(logs.String())
			row.breakIt(func() {
				res := h.do(c, http.MethodPost, "/api/auth/logout", nil, http.Header{csrfHeader: {me.CSRFToken}})
				if res.StatusCode != http.StatusInternalServerError || !strings.Contains(logs.String()[before:], row.log) {
					t.Errorf("%s: logout = %d, log %q", row.name, res.StatusCode, logs.String()[before:])
				}
				onlyError(t, row.name, readAll(t, res), "sign-out failed")
			})
			if _, status := h.me(c); status != http.StatusOK {
				t.Fatalf("%s: the session after a failed sign-out = %d", row.name, status)
			}
		}
	})
}

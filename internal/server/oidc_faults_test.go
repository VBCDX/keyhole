package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

func logTo(h *harness) *lockedBuffer {
	logs := &lockedBuffer{}
	h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	return logs
}

// A Zitadel callback that can't link the user or start the session sends
// the browser to the sign-in page with an error, and logs which.
func TestOIDCCallbackStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthZitadel, nil)
		db := rawDB(t, b)
		logs := logTo(h)
		for _, row := range []struct {
			name, log string
			breakIt   func(fn func())
		}{
			{"no identities", "link Zitadel user failed", func(fn func()) { without(t, db, "identities", fn) }},
			{"no new sessions", "create session failed", func(fn func()) { refuse(t, db, b, "sessions", "INSERT", fn) }},
		} {
			c := h.client()
			callback := h.oidcFlow(c)
			before := len(logs.String())
			row.breakIt(func() {
				res := h.do(c, http.MethodGet, callback, nil, nil)
				logged := logs.String()[before:]
				if loc := res.Header.Get("Location"); res.StatusCode != http.StatusFound || loc != "/?error=signin_failed" || !strings.Contains(logged, row.log) || strings.Contains(logged, `msg="Zitadel sign-in"`) || strings.Count(logged, "level=ERROR") != 1 {
					t.Errorf("%s: %d to %q, log %q", row.name, res.StatusCode, loc, logs.String()[before:])
				}
			})
			if _, status := h.me(c); status != http.StatusUnauthorized {
				t.Errorf("%s: signed in after a failed callback (%d)", row.name, status)
			}
		}
	})
}

// With Zitadel off, the callback says so; with the provider down, a silent
// sign-in falls back to the page quietly and back-channel logout answers
// 503; a body that isn't a form is a 400; sessions that can't be ended are
// a 500 and the token is not used up.
func TestOIDCEdges(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		local := newHarness(t, b, config.AuthLocal, nil)
		if res := local.do(local.client(), http.MethodGet, "/auth/oidc/callback?code=c&state=s", nil, nil); res.Header.Get("Location") != "/?error=zitadel_not_enabled" {
			t.Errorf("a callback with Zitadel off went to %q", res.Header.Get("Location"))
		}

		h := newHarness(t, b, config.AuthZitadel, nil)
		logs := logTo(h)
		bad, err := http.Post(h.ts.URL+"/auth/oidc/backchannel-logout", "application/x-www-form-urlencoded", strings.NewReader("logout_token=%zz"))
		if err != nil {
			t.Fatal(err)
		}
		bad.Body.Close()
		if bad.StatusCode != http.StatusBadRequest {
			t.Errorf("a body that isn't a form = %d", bad.StatusCode)
		}
		db := rawDB(t, b)
		signedIn := h.client()
		h.signIn(signedIn)
		token := h.idp.LogoutToken(t, h.idp.SID(), "", nil)
		before := len(logs.String())
		refuse(t, db, b, "oidc_logout_jtis", "INSERT", func() {
			res := h.backchannel(token, nil)
			if res.StatusCode != http.StatusInternalServerError || !strings.Contains(logs.String()[before:], "delete sessions failed") || strings.Contains(logs.String()[before:], "sessions_ended") {
				t.Errorf("logout with no jti writes = %d, log %q", res.StatusCode, logs.String()[before:])
			}
		})
		// The failed logout ended nothing and didn't use the token up: the
		// session still works, and the same token then ends it.
		if _, status := h.me(signedIn); status != http.StatusOK {
			t.Errorf("the session after a failed back-channel logout = %d", status)
		}
		if res := h.backchannel(token, nil); res.StatusCode != http.StatusOK {
			t.Errorf("the same token after the failure = %d, want 200 (not a replay)", res.StatusCode)
		}
		if _, status := h.me(signedIn); status != http.StatusUnauthorized {
			t.Errorf("the session after the retried logout = %d", status)
		}

		down := newHarness(t, b, config.AuthZitadel, nil)
		downLogs := logTo(down)
		downToken := down.idp.LogoutToken(t, "sid-x", "", nil)
		down.idp.Close()
		if res := down.backchannel(downToken, nil); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(downLogs.String(), "provider unavailable") || strings.Contains(downLogs.String(), "sessions_ended") || strings.Count(downLogs.String(), "level=ERROR") != 1 {
			t.Errorf("logout with the provider down = %d, log %q", res.StatusCode, downLogs.String())
		}
		res := down.do(down.client(), http.MethodGet, "/auth/oidc/login?prompt=none", nil, nil)
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/" || !strings.Contains(downLogs.String(), "start silent Zitadel sign-in failed") {
			t.Errorf("a silent sign-in with the provider down = %d to %q, log %q", res.StatusCode, res.Header.Get("Location"), downLogs.String())
		}
	})
}

// A session that can't be looked up is a 500 on every protected route; a
// write through requireSession needs the session's CSRF token; a demo
// org that can't be joined doesn't block the sign-in.
func TestSessionMiddlewareFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h := newHarness(t, b, config.AuthLocal, nil)
		db := rawDB(t, b)
		logs := logTo(h)
		h.createUser("s@example.invalid", testPassword)
		c := h.client()
		if res := h.login(c, "s@example.invalid", testPassword); res.StatusCode != http.StatusOK {
			t.Fatalf("login = %d", res.StatusCode)
		}
		me, _ := h.me(c)
		without(t, db, "sessions", func() {
			res := h.do(c, http.MethodGet, "/api/me", nil, nil)
			if res.StatusCode != http.StatusInternalServerError || !strings.Contains(logs.String(), "session lookup failed") {
				t.Errorf("me without sessions = %d, log %q", res.StatusCode, logs.String())
			}
			onlyError(t, "me without sessions", readAll(t, res), "session lookup failed")
		})
		u, _ := url.Parse(h.ts.URL)
		reached := false
		next := h.srv.requireSession(func(http.ResponseWriter, *http.Request) { reached = true })
		for _, csrf := range []string{"", "wrong", me.CSRFToken} {
			reached = false
			req := httptest.NewRequest(http.MethodPost, "/x", nil)
			for _, ck := range c.Jar.Cookies(u) {
				req.AddCookie(ck)
			}
			if csrf != "" {
				req.Header.Set(csrfHeader, csrf)
			}
			rec := httptest.NewRecorder()
			next(rec, req)
			if want := csrf == me.CSRFToken; reached != want || (!want && rec.Code != http.StatusForbidden) {
				t.Errorf("a POST with CSRF %q: reached %v, %d", csrf, reached, rec.Code)
			}
		}

		h.cfg.SeedDemoData = true
		if _, err := h.st.SeedDemo(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		h.createUser("d@example.invalid", testPassword)
		refuse(t, db, b, "org_memberships", "INSERT", func() {
			if res := h.login(h.client(), "d@example.invalid", testPassword); res.StatusCode != http.StatusOK || !strings.Contains(logs.String(), "join demo organization failed") {
				t.Errorf("a sign-in whose demo join failed = %d, log %q", res.StatusCode, logs.String())
			}
		})
	})
}

// Over HTTPS the session cookie and the markers take the __Host- prefix.
func TestSecureCookieNames(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), config.AuthLocal, nil)
	h.cfg.PublicURL = &url.URL{Scheme: "https", Host: "keyhole.example.invalid"}
	if got := h.srv.cookieName(); got != "__Host-keyhole_session" {
		t.Errorf("cookieName over HTTPS = %q", got)
	}
	if got := h.srv.markerName("m"); got != "__Host-m" {
		t.Errorf("markerName over HTTPS = %q", got)
	}
}

package server

import (
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A resolve that can't look its grant up, open the value or write its
// audit row answers 500 and releases nothing (no audit row, no value), and
// logs only that, never the value. A refusal whose audit row can't be
// written is still refused.
func TestResolveStoreFailures(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		r := newResolveRig(t, b.Name)
		_, pub := ephKey(t)
		resolve := func() *httptest.ResponseRecorder {
			return r.post("/orgs/org_team/resolve", r.assertion(nil), map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub})
		}
		check := func(name string, want int, log string) {
			t.Helper()
			before := r.logs.Len()
			w := resolve()
			got := r.logs.String()[before:]
			if w.Code != want || !strings.Contains(got, log) || strings.Contains(got, resolveCanary) {
				t.Errorf("%s: %d %s, log %q", name, w.Code, w.Body, got)
			}
			if want == http.StatusInternalServerError {
				onlyError(t, name, w.Body.String(), "the value can't be resolved")
			}
		}
		without(t, r.raw, "grant_slots", func() { check("no grant slots", http.StatusInternalServerError, "resolve: grant lookup") })
		refuse(t, r.raw, b, "audit_events", "INSERT", func() {
			check("no audit writes", http.StatusInternalServerError, "resolve: the audit row failed; nothing released")
			before := r.logs.Len()
			w := r.post("/orgs/org_team/resolve", r.assertion(func(p map[string]any) { delete(p, "sidecar") }), map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": pub})
			if w.Code != http.StatusForbidden || !strings.Contains(r.logs.String()[before:], "resolve: audit row") {
				t.Errorf("a refusal whose audit failed: %d %s, log %q", w.Code, w.Body, r.logs.String()[before:])
			}
		})
		if a := r.audit(); strings.Contains(a, "|resolved|") {
			t.Errorf("a resolved row exists after the audit failures: %q", a)
		}
		if _, err := r.raw.Exec(`UPDATE local_key_values SET envelope = '[1]'`); err != nil {
			t.Fatal(err)
		}
		check("a damaged envelope", http.StatusInternalServerError, "resolve: the value doesn't open")
	})
}

// errFS fails every Stat of "broken" with an error that isn't "not found".
type errFS struct{ fstest.MapFS }

func (e errFS) Open(name string) (fs.File, error) {
	if name == "broken" {
		return nil, errors.New("injected read failure")
	}
	return e.MapFS.Open(name)
}

// Stat shadows MapFS's own, which fs.Stat would otherwise call.
func (e errFS) Stat(name string) (fs.FileInfo, error) {
	if name == "broken" {
		return nil, errors.New("injected read failure")
	}
	return e.MapFS.Stat(name)
}

func TestStaticHandlerEdges(t *testing.T) {
	b := storetest.SQLite(t)
	get := func(h *harness, method, path string) *http.Response {
		return h.do(h.client(), method, path, nil, nil)
	}
	// A web FS with no index.html is "not built".
	h := newHarness(t, b, config.AuthLocal, fstest.MapFS{"other.txt": {Data: []byte("x")}})
	if res := get(h, http.MethodGet, "/"); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(readAll(t, res), "not built into this binary") {
		t.Errorf("no index.html = %d", res.StatusCode)
	}
	web := errFS{fstest.MapFS{"index.html": {Data: []byte("<!doctype html>app")}}}
	h = newHarness(t, b, config.AuthLocal, web)
	if res := get(h, http.MethodPost, "/anything"); res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" || readAll(t, res) != "method not allowed\n" {
		t.Errorf("a POST to the app = %d, Allow %q", res.StatusCode, res.Header.Get("Allow"))
	}
	if res := get(h, http.MethodGet, "/broken"); res.StatusCode != http.StatusInternalServerError || readAll(t, res) != "internal error\n" {
		t.Errorf("a file that can't be read = %d", res.StatusCode)
	}
}

// A peer address with no port is read as it is; one that isn't an address
// at all is returned as it is, never trusted as a proxy.
func TestClientIPOfAnOddPeer(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), config.AuthLocal, nil)
	for addr, want := range map[string]string{"192.0.2.7": "192.0.2.7", "not-an-address": "not-an-address"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = addr
		r.Header.Set("X-Forwarded-For", "203.0.113.9") // never read: the peer is no trusted proxy
		if got := h.srv.clientIP(r); got != want {
			t.Errorf("clientIP(%q) = %q, want %q", addr, got, want)
		}
	}
}

// A PUBLIC_URL whose origin Go won't trust is logged, and the handler is
// still built.
func TestHandlerWarnsOnAnUntrustableOrigin(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), config.AuthLocal, nil)
	logs := logTo(h)
	h.cfg.PublicURL = &url.URL{Scheme: "https"}
	handler := h.srv.Handler()
	if !strings.Contains(logs.String(), "could not trust PUBLIC_URL origin") {
		t.Fatalf("log %q", logs.String())
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("the handler built over an untrusted origin answers %d", rec.Code)
	}
}

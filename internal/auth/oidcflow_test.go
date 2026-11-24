package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/auth/oidctest"
	"github.com/VBCDX/keyhole/internal/config"
)

// newTestOIDC is an OIDC client against a fresh fake provider.
func newTestOIDC(t *testing.T) (*OIDC, *oidctest.Provider) {
	t.Helper()
	p := oidctest.New(t)
	o := NewOIDC(config.OIDC{
		Issuer: p.Issuer(), ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		RedirectURL: "https://keyhole.example.invalid/auth/oidc/callback", PostLogoutRedirectURL: "https://keyhole.example.invalid/",
		Scopes: []string{"openid"},
	}, false, NewSealer(""))
	return o, p
}

// A failed discovery isn't retried within 2 seconds: the next call fails at
// once with "failed recently", without asking the provider again.
func TestDiscoveryRetryIsThrottled(t *testing.T) {
	o, p := newTestOIDC(t)
	p.Close()
	ctx := context.Background()
	if err := o.ensure(ctx); err == nil || !strings.Contains(err.Error(), "OpenID discovery for") {
		t.Fatalf("the first discovery: %v", err)
	}
	if err := o.ensure(ctx); err == nil || !strings.Contains(err.Error(), "failed recently") {
		t.Fatalf("the immediate retry: %v", err)
	}
	// Every caller fails the same way while the provider is down.
	if _, err := o.Callback(ctx, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/cb", nil)); err == nil {
		t.Fatal("a callback with no provider succeeded")
	}
	if u := o.EndSessionURL(ctx, "hint"); u != "" {
		t.Fatalf("an end-session URL with no provider: %q", u)
	}
	if _, err := o.VerifyLogoutToken(ctx, "x"); err == nil || errors.Is(err, ErrLogoutToken) {
		t.Fatalf("a logout token with no provider: %v (must not be ErrLogoutToken, so the caller answers 503)", err)
	}
}

// A discovery document whose end_session_endpoint isn't a string is
// refused; one that is a string but not a URL gives no end-session URL.
func TestDiscoveryEndSession(t *testing.T) {
	o, p := newTestOIDC(t)
	p.Discovery = func(doc map[string]any) { doc["end_session_endpoint"] = 5 }
	if err := o.ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "read discovery document") {
		t.Fatalf("a numeric end_session_endpoint: %v", err)
	}
	o, p = newTestOIDC(t)
	p.Discovery = func(doc map[string]any) { doc["end_session_endpoint"] = "http://[::1" }
	if u := o.EndSessionURL(context.Background(), "hint"); u != "" {
		t.Fatalf("an unparseable end_session_endpoint gave %q", u)
	}
}

// A flow cookie that doesn't open, holds no flow, or holds an expired one
// is no flow at all.
func TestCallbackRefusesABadFlowCookie(t *testing.T) {
	o, _ := newTestOIDC(t)
	seal := func(v any) string {
		b, _ := json.Marshal(v)
		return o.sealer.Seal(sealPurpose, b)
	}
	for name, value := range map[string]string{
		"not sealed":      "garbage",
		"another purpose": o.sealer.Seal("other", []byte(`{"s":"x","e":9999999999}`)),
		"not a flow":      o.sealer.Seal(sealPurpose, []byte(`[1]`)),
		"an expired flow": seal(flow{State: "s", Nonce: "n", Verifier: "v", Expires: time.Now().Add(-time.Second).Unix()}),
	} {
		r := httptest.NewRequest(http.MethodGet, "/cb?state=s&code=c", nil)
		r.AddCookie(&http.Cookie{Name: oidcCookie, Value: value})
		if _, err := o.Callback(context.Background(), httptest.NewRecorder(), r); !errors.Is(err, ErrOIDCNoFlow) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A logout token whose claims don't decode, or whose iat isn't a usable
// number, is refused as a bad logout token.
func TestVerifyLogoutTokenRefusesBadClaims(t *testing.T) {
	o, p := newTestOIDC(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"events not an object": {func(m map[string]any) { m["events"] = "logout" }, "claims:"},
		"iat out of range":     {func(m map[string]any) { m["iat"] = json.Number("1e400") }, "value out of range"},
	} {
		_, err := o.VerifyLogoutToken(ctx, p.LogoutToken(t, "sid-1", "sub-1", c.mutate))
		if !errors.Is(err, ErrLogoutToken) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
}

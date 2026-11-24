package assertion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	Now              int64           `json:"now"`
	JWKS             json.RawMessage `json:"jwks"`
	Keyhole          string          `json:"keyhole"`
	Dispatch         string          `json:"dispatch"`
	KeyholeNoSidecar string          `json:"keyhole_no_sidecar"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vbcdx-control-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

var noRefresh Refresh

// TestVerifiesAssertionsIssuedByVbcdxControl checks the Go port against
// assertions the Rust KeySet signed.
func TestVerifiesAssertionsIssuedByVbcdxControl(t *testing.T) {
	vec := loadVectors(t)
	ctx := context.Background()
	v := New("keyhole", vec.JWKS, noRefresh, NewMemoryReplay())
	c, err := v.Verify(ctx, vec.Keyhole, vec.Now+1)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sub != "usr_herd790" || c.Kind != "user" || c.Sidecar != "sc_790" || c.Session != "h_790" ||
		c.Org == nil || c.Org.ID != "org_herd" || c.Org.Role == nil || *c.Org.Role != "Owner" ||
		c.LocalPeer == nil || *c.LocalPeer != 1000 || c.JTI != "req_k1" || c.Exp != vec.Now+TTL || c.WS != nil {
		t.Fatalf("claims = %+v", c)
	}
	if _, err := v.Verify(ctx, vec.Keyhole, vec.Now+2); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := v.Verify(ctx, vec.Dispatch, vec.Now+1); !errors.Is(err, ErrAudience) {
		t.Fatalf("dispatch's assertion: %v", err)
	}
	c, err = v.Verify(ctx, vec.KeyholeNoSidecar, vec.Now+1)
	if err != nil || c.Sidecar != "" {
		t.Fatalf("no-sidecar assertion = %+v, %v (the verifier passes it; resolve refuses it)", c, err)
	}
	if _, err := New("keyhole", vec.JWKS, noRefresh, NewMemoryReplay()).Verify(ctx, vec.Keyhole, vec.Now+TTL+Skew); !errors.Is(err, ErrLifetime) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := New("keyhole", vec.JWKS, noRefresh, NewMemoryReplay()).Verify(ctx, vec.Keyhole, vec.Now+TTL+Skew-1); err != nil {
		t.Fatalf("inside the skew: %v", err)
	}
}

// signer issues assertions the way vbcdx-control does, for refusal cases.
type signer struct {
	kid string
	sk  ed25519.PrivateKey
}

func newSigner(t *testing.T, kid string) signer {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{kid, sk}
}

func (s signer) jwks() []byte {
	b, _ := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": s.kid, "x": b64.EncodeToString(s.sk.Public().(ed25519.PublicKey))},
	}})
	return b
}

func (s signer) sign(header, payload map[string]any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return in + "." + b64.EncodeToString(ed25519.Sign(s.sk, []byte(in)))
}

const T = 1_800_000_000

func (s signer) header() map[string]any {
	return map[string]any{"alg": "EdDSA", "typ": Typ, "kid": s.kid}
}

func payload(jti string) map[string]any {
	return map[string]any{"iss": Issuer, "aud": "keyhole", "iat": T, "exp": T + TTL, "jti": jti,
		"sub": "usr_1", "kind": "user", "sidecar": "sc_1"}
}

func TestRefusals(t *testing.T) {
	s := newSigner(t, "k1")
	other := newSigner(t, "k1") // same kid, other key
	ctx := context.Background()
	with := func(f func(h, p map[string]any)) string {
		h, p := s.header(), payload("j")
		f(h, p)
		return s.sign(h, p)
	}
	good := s.sign(s.header(), payload("j"))
	parts := strings.Split(good, ".")
	cases := map[string]struct {
		jws  string
		want error
	}{
		"two parts":          {parts[0] + "." + parts[1], ErrMalformed},
		"four parts":         {good + ".x", ErrMalformed},
		"bad base64 header":  {"!." + parts[1] + "." + parts[2], ErrMalformed},
		"bad base64 sig":     {parts[0] + "." + parts[1] + ".!", ErrMalformed},
		"bad base64 payload": {parts[0] + ".!." + parts[2], ErrMalformed},
		"payload an array":   {parts[0] + "." + b64.EncodeToString([]byte(`[1]`)) + "." + parts[2], ErrMalformed},
		"payload null":       {parts[0] + "." + b64.EncodeToString([]byte(`null`)) + "." + parts[2], ErrMalformed},
		"org a string":       {with(func(h, p map[string]any) { p["org"] = "org_1" }), ErrMalformed},
		"org role a number":  {with(func(h, p map[string]any) { p["org"] = map[string]any{"id": "org_1", "role": 5} }), ErrMalformed},
		"alg none":           {with(func(h, p map[string]any) { h["alg"] = "none" }), ErrAlgorithm},
		"alg case":           {with(func(h, p map[string]any) { delete(h, "alg"); h["ALG"] = "EdDSA" }), ErrAlgorithm},
		"typ":                {with(func(h, p map[string]any) { h["typ"] = "JWT" }), ErrAlgorithm},
		"no kid":             {with(func(h, p map[string]any) { delete(h, "kid") }), ErrMalformed},
		"iss":                {with(func(h, p map[string]any) { p["iss"] = "someone-else" }), ErrMalformed},
		"iss case":           {with(func(h, p map[string]any) { delete(p, "iss"); p["ISS"] = Issuer }), ErrMalformed},
		"aud":                {with(func(h, p map[string]any) { p["aud"] = "dispatch" }), ErrAudience},
		"no aud":             {with(func(h, p map[string]any) { delete(p, "aud") }), ErrAudience},
		"no iat":             {with(func(h, p map[string]any) { delete(p, "iat") }), ErrMalformed},
		"float exp":          {with(func(h, p map[string]any) { p["exp"] = 1.8e9 + 60.5 }), ErrMalformed},
		"too long-lived":     {with(func(h, p map[string]any) { p["exp"] = T + TTL + 1 }), ErrLifetime},
		"from the future":    {with(func(h, p map[string]any) { p["iat"] = T + Skew + 2; p["exp"] = T + Skew + 3 }), ErrLifetime},
		"expired":            {with(func(h, p map[string]any) { p["iat"] = T - 100; p["exp"] = T - Skew }), ErrLifetime},
		"no jti":             {with(func(h, p map[string]any) { delete(p, "jti") }), ErrMalformed},
		"other key":          {other.sign(s.header(), payload("j")), ErrSignature},
		"payload swapped":    {parts[0] + "." + strings.Split(with(func(h, p map[string]any) { p["sub"] = "usr_2" }), ".")[1] + "." + parts[2], ErrSignature},
		"no sub":             {with(func(h, p map[string]any) { delete(p, "sub") }), ErrMalformed},
		"empty kind":         {with(func(h, p map[string]any) { p["kind"] = "" }), ErrMalformed},
		"kind system":        {with(func(h, p map[string]any) { p["kind"] = "system" }), ErrMalformed},
		"kind sidecar":       {with(func(h, p map[string]any) { p["kind"] = "sidecar" }), ErrMalformed},
		"kind upper case":    {with(func(h, p map[string]any) { p["kind"] = "User" }), ErrMalformed},
		"kind not string":    {with(func(h, p map[string]any) { p["kind"] = 1 }), ErrMalformed},
		"empty jti":          {with(func(h, p map[string]any) { p["jti"] = "" }), ErrMalformed},
		"jti too long":       {with(func(h, p map[string]any) { p["jti"] = strings.Repeat("j", MaxJTI+1) }), ErrMalformed},
		"sidecar not string": {with(func(h, p map[string]any) { p["sidecar"] = 7 }), ErrMalformed},
		"org without id":     {with(func(h, p map[string]any) { p["org"] = map[string]any{"role": "Owner"} }), ErrMalformed},
		"negative peer":      {with(func(h, p map[string]any) { p["local_peer"] = -1 }), ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			v := New("keyhole", s.jwks(), noRefresh, NewMemoryReplay())
			if _, err := v.Verify(ctx, c.jws, T+1); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	if _, err := New("keyhole", s.jwks(), noRefresh, NewMemoryReplay()).Verify(ctx, good, T+1); err != nil {
		t.Fatalf("the unmodified assertion: %v", err)
	}
	// A jti of exactly MaxJTI characters verifies.
	if _, err := New("keyhole", s.jwks(), noRefresh, NewMemoryReplay()).Verify(ctx, with(func(h, p map[string]any) { p["jti"] = strings.Repeat("j", MaxJTI) }), T+1); err != nil {
		t.Fatalf("a %d-character jti: %v", MaxJTI, err)
	}
	// Both kinds the control plane asserts verify.
	if c, err := New("keyhole", s.jwks(), noRefresh, NewMemoryReplay()).Verify(ctx, with(func(h, p map[string]any) { p["kind"] = "agent" }), T+1); err != nil || c.Kind != "agent" {
		t.Fatalf("an agent assertion: %+v, %v", c, err)
	}
}

func TestUnknownKidRefreshesOnceThenRefuses(t *testing.T) {
	old, rotated := newSigner(t, "old"), newSigner(t, "new")
	ctx := context.Background()
	calls := 0
	serve := old.jwks()
	v := New("keyhole", old.jwks(), func(context.Context) ([]byte, error) { calls++; return serve, nil }, NewMemoryReplay())

	// A kid the refreshed set doesn't have: one refresh, then refused.
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload("a")), T); !errors.Is(err, ErrUnknownKey) || calls != 1 {
		t.Fatalf("unknown kid: %v after %d refreshes", err, calls)
	}
	// Within MinRefresh another unknown kid doesn't refresh again.
	serve = rotated.jwks()
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload("b")), T+MinRefresh-1); !errors.Is(err, ErrUnknownKey) || calls != 1 {
		t.Fatalf("second unknown kid: %v after %d refreshes", err, calls)
	}
	// After it, the rotated key is fetched and verifies.
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload2("c", T+MinRefresh)), T+MinRefresh); err != nil || calls != 2 {
		t.Fatalf("after the window: %v after %d refreshes", err, calls)
	}
	// The dropped key still verifies until TTL + 2*Skew after the refresh.
	at := int64(T + MinRefresh)
	if _, err := v.Verify(ctx, old.sign(old.header(), payload2("d", at)), at+1); err != nil {
		t.Fatalf("a just-rotated key: %v", err)
	}
	if _, err := v.Verify(ctx, old.sign(old.header(), payload2("e", at+TTL+2*Skew)), at+TTL+2*Skew+1); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("a long-retired key: %v", err)
	}
}

func payload2(jti string, iat int64) map[string]any {
	p := payload(jti)
	p["iat"], p["exp"] = iat, iat+TTL
	return p
}

func TestRefreshFailuresKeepTheOldKeys(t *testing.T) {
	s, stranger := newSigner(t, "s"), newSigner(t, "x")
	ctx := context.Background()
	for name, r := range map[string]Refresh{
		"nil":   nil,
		"error": func(context.Context) ([]byte, error) { return nil, errors.New("down") },
		"empty": func(context.Context) ([]byte, error) { return []byte(`{"keys":[]}`), nil },
		"rsa":   func(context.Context) ([]byte, error) { return []byte(`{"keys":[{"kty":"RSA","kid":"x"}]}`), nil },
		"junk":  func(context.Context) ([]byte, error) { return []byte(`not json`), nil },
	} {
		t.Run(name, func(t *testing.T) {
			v := New("keyhole", s.jwks(), r, NewMemoryReplay())
			if _, err := v.Verify(ctx, stranger.sign(stranger.header(), payload("a")), T); !errors.Is(err, ErrKeysUnavailable) {
				t.Fatalf("err = %v, want ErrKeysUnavailable", err)
			}
			if _, err := v.Verify(ctx, s.sign(s.header(), payload("b")), T); err != nil {
				t.Fatalf("the old key stopped verifying: %v", err)
			}
		})
	}
}

func TestSeenJTIsArePruned(t *testing.T) {
	s := newSigner(t, "s")
	ctx := context.Background()
	r := NewMemoryReplay()
	v := New("keyhole", s.jwks(), noRefresh, r)
	if _, err := v.Verify(ctx, s.sign(s.header(), payload("a")), T); err != nil {
		t.Fatal(err)
	}
	if r.Remembered() != 1 {
		t.Fatalf("remembered = %d", r.Remembered())
	}
	if _, err := v.Verify(ctx, s.sign(s.header(), payload2("b", T+TTL+Skew)), T+TTL+Skew); err != nil {
		t.Fatal(err)
	}
	if r.Remembered() != 1 {
		t.Fatalf("an expired jti wasn't pruned: %d remembered", r.Remembered())
	}
}

// A clock that moves back doesn't reopen the refresh window: an unknown kid
// verified at an earlier time than the last refresh, within MinRefresh of
// it either way, doesn't refresh again.
func TestRefreshWindowHoldsWhenTheClockGoesBack(t *testing.T) {
	old, rotated := newSigner(t, "old"), newSigner(t, "new")
	ctx := context.Background()
	calls := 0
	v := New("keyhole", old.jwks(), func(context.Context) ([]byte, error) { calls++; return old.jwks(), nil }, NewMemoryReplay())
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload2("a", T+100)), T+100); !errors.Is(err, ErrUnknownKey) || calls != 1 {
		t.Fatalf("first: %v after %d refreshes", err, calls)
	}
	back := int64(T + 100 - (MinRefresh - 1))
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload2("b", back)), back); !errors.Is(err, ErrUnknownKey) || calls != 1 {
		t.Fatalf("back in time: %v after %d refreshes", err, calls)
	}
	// Further back than MinRefresh, the window is over: it refreshes.
	far := int64(T + 100 - MinRefresh)
	if _, err := v.Verify(ctx, rotated.sign(rotated.header(), payload2("c", far)), far); !errors.Is(err, ErrUnknownKey) || calls != 2 {
		t.Fatalf("far back: %v after %d refreshes", err, calls)
	}
}

// spyReplay records what the verifier asks it, and answers err.
type spyReplay struct {
	calls      int
	jti        string
	until, now int64
	err        error
}

func (s *spyReplay) Remember(_ context.Context, jti string, until, now int64) error {
	s.calls++
	s.jti, s.until, s.now = jti, until, now
	return s.err
}

// Only a signed, well-formed assertion inside the floor claims its jti,
// and it is held until it could no longer verify (exp plus the skew), so
// junk can't fill the store, a refused assertion can't burn a jti, and a
// replay can't slip through the skew.
func TestOnlyAValidAssertionClaimsItsJTI(t *testing.T) {
	s, stranger := newSigner(t, "s"), newSigner(t, "x")
	ctx := context.Background()
	const start = T + 30
	for name, c := range map[string]struct {
		jws  string
		want error
	}{
		"signed by a stranger (an unknown kid)": {stranger.sign(stranger.header(), payload("junk")), ErrKeysUnavailable},
		"signed, a bad claim":                   {s.sign(s.header(), func() map[string]any { p := payload2("bad", start); p["kind"] = "system"; return p }()), ErrMalformed},
		"signed, issued before the start":       {s.sign(s.header(), payload2("early", start-Skew-1)), ErrIssuedBeforeStart},
	} {
		r := &spyReplay{}
		v := New("keyhole", s.jwks(), noRefresh, r, IssuedNotBefore(start))
		if _, err := v.Verify(ctx, c.jws, start+1); !errors.Is(err, c.want) || r.calls != 0 {
			t.Errorf("%s: %v (want %v), %d replay calls (want 0)", name, err, c.want, r.calls)
		}
	}
	r := &spyReplay{}
	v := New("keyhole", s.jwks(), noRefresh, r)
	c, err := v.Verify(ctx, s.sign(s.header(), payload("good")), T+1)
	if err != nil || r.calls != 1 || r.jti != "good" || r.until != c.Exp+Skew || r.now != T+1 {
		t.Fatalf("a good assertion: %v; replay got %q until %d now %d (exp %d)", err, r.jti, r.until, r.now, c.Exp)
	}
}

// The replay store's answer decides: a replay is ErrReplayed; a store that
// fails refuses the assertion with ErrReplayStore, never as a replay and
// never as accepted.
func TestTheReplayStoreDecides(t *testing.T) {
	s := newSigner(t, "s")
	ctx := context.Background()
	down := errors.New("the store is down")
	for name, c := range map[string]struct {
		err     error
		want    error
		notWant error
	}{
		"a replay":       {err: ErrReplayed, want: ErrReplayed, notWant: ErrReplayStore},
		"a failed store": {err: down, want: ErrReplayStore, notWant: ErrReplayed},
	} {
		v := New("keyhole", s.jwks(), noRefresh, &spyReplay{err: c.err})
		_, err := v.Verify(ctx, s.sign(s.header(), payload("j-"+name)), T+1)
		if !errors.Is(err, c.want) || errors.Is(err, c.notWant) {
			t.Errorf("%s: %v, want %v and not %v", name, err, c.want, c.notWant)
		}
	}
	v := New("keyhole", s.jwks(), noRefresh, &spyReplay{err: down})
	if _, err := v.Verify(ctx, s.sign(s.header(), payload("j-down")), T+1); !errors.Is(err, down) {
		t.Fatalf("the store's own error is lost: %v", err)
	}
}

// With IssuedNotBefore, an assertion issued more than the skew before the
// start is refused; one at the boundary or later is accepted; without it
// nothing is refused for its age alone.
func TestIssuedNotBeforeRefusesOlderAssertions(t *testing.T) {
	s := newSigner(t, "s")
	ctx := context.Background()
	const start = T + 30
	for name, c := range map[string]struct {
		iat  int64
		opts []Option
		want error
	}{
		"before the start, past the skew": {iat: start - Skew - 1, opts: []Option{IssuedNotBefore(start)}, want: ErrIssuedBeforeStart},
		"at the start minus the skew":     {iat: start - Skew, opts: []Option{IssuedNotBefore(start)}},
		"after the start":                 {iat: start + 1, opts: []Option{IssuedNotBefore(start)}},
		"no floor set":                    {iat: start - Skew - 1},
	} {
		v := New("keyhole", s.jwks(), noRefresh, NewMemoryReplay(), c.opts...)
		_, err := v.Verify(ctx, s.sign(s.header(), payload2("j-"+name, c.iat)), c.iat+1)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// A Verifier without a Replay can't be built: there is no default to fall
// back to.
func TestNewNeedsAReplay(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("New accepted a nil Replay")
		}
	}()
	New("keyhole", nil, noRefresh, nil)
}

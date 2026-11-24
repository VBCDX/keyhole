package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/assertion"
	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/service/servicetest"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A control-plane assertion accepted once is refused after a restart: the
// forward server is built again on the same store (a restart, a failover or
// a second instance), and the same assertion replayed to it is a 401. The
// replay check lives in the store, not in the process. An assertion minted
// before the server started is refused as well.
func TestAReplayIsRefusedAfterARestart(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		dir := t.TempDir()
		ca := servicetest.NewCA(t)
		certFile, keyFile := servicetest.Enrolled(t, ca)
		caFile := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(caFile, ca.PEM, 0o644); err != nil {
			t.Fatal(err)
		}
		kekFile := filepath.Join(dir, "kek")
		if err := envelope.GenerateKEK(kekFile); err != nil {
			t.Fatal(err)
		}
		kek, _ := envelope.LoadKEK(kekFile)
		st := storetest.Open(t, b)
		f, _ := os.Open(litellmFixture)
		fx, err := store.ParseFixture(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		fx.Tables = append(fx.Tables, store.FixtureTable{Table: "workspace_memberships", Rows: []map[string]any{{
			"id": "wm_usr_rr", "org_id": "org_team", "workspace_id": "ws_team", "member_kind": "user", "member_id": "usr_rr",
			"role": "member", "added_at": "@now", "added_by_kind": "system", "added_by_id": "t", "updated_at": "@now", "rev": json.Number("0"),
		}}})
		if _, err := st.LoadFixture(ctx, fx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.PutLocalValue(ctx, kek, "org_team", "k_litellm_test", []byte("replay-test-value"), "t", time.Now()); err != nil {
			t.Fatal(err)
		}

		// The control plane: its signing keys, served over mTLS.
		pub, sk, _ := ed25519.GenerateKey(rand.Reader)
		b64 := base64.RawURLEncoding
		jwks, _ := json.Marshal(map[string]any{"data": map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64.EncodeToString(pub)}}}})
		ctlCert, _ := ca.Issue(t, servicetest.Leaf{IPs: servicetest.Loopback, EKU: servicetest.ServerAuth})
		cln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctl := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/control/v1/keys" {
				_, _ = w.Write(jwks)
				return
			}
			http.NotFound(w, r)
		}), TLSConfig: &tls.Config{Certificates: []tls.Certificate{ctlCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
		go ctl.ServeTLS(cln, "", "")
		t.Cleanup(func() { ctl.Close() })

		cfg := config.Service{ListenAddr: "127.0.0.1:0", CertFile: certFile, KeyFile: keyFile, ControlCAFile: caFile,
			ControlURL: "https://" + cln.Addr().String(), KEKFile: kekFile}
		control, _ := ca.Issue(t, servicetest.Leaf{URIs: []string{"vbcdx:control"}, EKU: servicetest.ClientAuth})
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{RootCAs: ca.Pool, ServerName: "127.0.0.1", Certificates: []tls.Certificate{control}, NextProtos: []string{"h2"}}}}

		now := time.Now().Unix()
		h, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": assertion.Typ, "kid": "k1"})
		p, _ := json.Marshal(map[string]any{"iss": assertion.Issuer, "aud": "keyhole", "iat": now, "exp": now + 60, "jti": "req_replay",
			"sub": "usr_rr", "kind": "user", "sidecar": "sc_rr", "org": map[string]any{"id": "org_team", "role": "member"}})
		in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
		jws := in + "." + b64.EncodeToString(ed25519.Sign(sk, []byte(in)))
		eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
		body, _ := json.Marshal(map[string]string{"tool": "t_litellm", "slot": "litellm_key", "eph_pub": b64.EncodeToString(eph.PublicKey().Bytes())})

		// resolve starts a forward server on st whose start time is started
		// (the IssuedNotBefore floor), sends the assertion, stops the server,
		// and returns the status and what the server logged. Setting the
		// start time keeps the replay check apart from the floor however
		// slow the runner is.
		realStart := serviceStart
		t.Cleanup(func() { serviceStart = realStart })
		resolve := func(started int64) (int, string) {
			t.Helper()
			serviceStart = func() int64 { return started }
			var logs bytes.Buffer
			fs, fln, err := forwardServer(ctx, cfg, st, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			go fs.Serve(fln)
			defer fs.Close()
			req, _ := http.NewRequest(http.MethodPost, "https://"+fln.Addr().String()+"/orgs/org_team/resolve", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Vbcdx-Assertion", jws)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			return res.StatusCode, logs.String()
		}
		// Both servers count their start as the assertion's own iat, so the
		// floor never refuses it: only the replay check can.
		if got, _ := resolve(now); got != http.StatusOK {
			t.Fatalf("the first resolve = %d, want 200", got)
		}
		got, logs := resolve(now)
		if got != http.StatusUnauthorized || !strings.Contains(logs, assertion.ErrReplayed.Error()) || strings.Contains(logs, assertion.ErrIssuedBeforeStart.Error()) {
			t.Fatalf("the same assertion after a restart = %d, logged %q; want 401 for the replay", got, logs)
		}
		// An assertion minted before the server started (30 s, past the
		// skew, still inside its lifetime) is refused too: the start-time
		// floor, wired by forwardServer, closes the window even for a jti the
		// store never saw.
		old := now - 30
		p, _ = json.Marshal(map[string]any{"iss": assertion.Issuer, "aud": "keyhole", "iat": old, "exp": old + 60, "jti": "req_before_start",
			"sub": "usr_rr", "kind": "user", "sidecar": "sc_rr", "org": map[string]any{"id": "org_team", "role": "member"}})
		in = b64.EncodeToString(h) + "." + b64.EncodeToString(p)
		jws = in + "." + b64.EncodeToString(ed25519.Sign(sk, []byte(in)))
		got, logs = resolve(now)
		if got != http.StatusUnauthorized || !strings.Contains(logs, assertion.ErrIssuedBeforeStart.Error()) {
			t.Fatalf("an assertion issued 30 s before the start = %d, logged %q; want 401 for the floor", got, logs)
		}
	})
}

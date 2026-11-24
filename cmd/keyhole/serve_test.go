package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/service/servicetest"
	"github.com/VBCDX/keyhole/internal/store"
)

// freeAddr is a loopback address with a port nothing listens on now.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// serveEnv is the smallest environment serve starts from: local accounts,
// a fresh SQLite store, a free loopback port.
func serveEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	addr := freeAddr(t)
	for k, v := range map[string]string{
		"DATA_DIR": dir, "DATABASE_URL": "sqlite://" + filepath.Join(dir, "keyhole.db"),
		"LISTEN_ADDR": addr, "PUBLIC_URL": "http://" + addr, "AUTH_MODE": "local", "LOG_LEVEL": "nonsense",
	} {
		t.Setenv(k, v)
	}
	return addr
}

// serve answers on its address until its context ends, then shuts down
// cleanly. An unknown LOG_LEVEL falls back to info rather than refusing.
func TestServeStartsAndStops(t *testing.T) {
	addr := serveEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("serve never answered /healthz: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after its context ended: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop")
	}
}

// serve refuses to start on a config it can't use, a store it can't open
// or an address it can't bind, and says which.
func TestServeRefusesToStart(t *testing.T) {
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"a bad config":          {map[string]string{"AUTH_MODE": "neither"}, "AUTH_MODE"},
		"a store it can't open": {map[string]string{"DATABASE_URL": "mysql://h/k"}, "must start with"},
	} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
	t.Run("an address in use", func(t *testing.T) {
		serveEnv(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		t.Setenv("LISTEN_ADDR", ln.Addr().String())
		t.Setenv("PUBLIC_URL", "http://"+ln.Addr().String())
		var opErr *net.OpError
		if err := serve(context.Background()); !errors.As(err, &opErr) {
			t.Fatalf("a bound address: %v", err)
		}
	})
}

// serve refuses to start when the bootstrap account, the demo seed or the
// forward listener fails, and closes what it started.
func TestServeRefusesAFailedStartStep(t *testing.T) {
	t.Run("a bootstrap password too short", func(t *testing.T) {
		serveEnv(t)
		t.Setenv("BOOTSTRAP_ADMIN_EMAIL", "admin@example.invalid")
		t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", "short")
		if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "bootstrap account") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a demo seed that fails", func(t *testing.T) {
		serveEnv(t)
		t.Setenv("SEED_DEMO_DATA", "true")
		// The schema exists, but the database refuses every new org.
		st, err := store.Open(context.Background(), os.Getenv("DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		db, err := sql.Open("sqlite", "file:"+strings.TrimPrefix(os.Getenv("DATABASE_URL"), "sqlite://"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TRIGGER refuse_orgs BEFORE INSERT ON orgs BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "seed demo data") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a forward listener that can't start", func(t *testing.T) {
		addr := serveEnv(t)
		t.Setenv("SERVICE_LISTEN_ADDR", freeAddr(t))
		t.Setenv("KEK_FILE", filepath.Join(t.TempDir(), "missing"))
		if err := serve(context.Background()); err == nil {
			t.Fatal("serve started without its forward listener")
		}
		// The main listener it had opened is closed again.
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			t.Fatalf("%s still answers after the refusal", addr)
		}
	})
}

// With Zitadel sign-in and no SESSION_SECRET, serve warns and still
// starts; with SERVICE_LISTEN_ADDR it starts the forward listener too,
// even before the control plane is up.
func TestServeZitadelAndTheForwardListener(t *testing.T) {
	addr := serveEnv(t)
	t.Setenv("AUTH_MODE", "zitadel")
	t.Setenv("OIDC_ISSUER", "https://idp.example.invalid")
	t.Setenv("OIDC_CLIENT_ID", "client")
	t.Setenv("OIDC_CLIENT_SECRET", "secret")
	t.Setenv("SESSION_SECRET", "")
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
	fwd := freeAddr(t)
	for k, v := range map[string]string{"SERVICE_LISTEN_ADDR": fwd, "SERVICE_CERT_FILE": certFile, "SERVICE_KEY_FILE": keyFile,
		"CONTROL_CA_FILE": caFile, "CONTROL_URL": "https://" + freeAddr(t), "KEK_FILE": kekFile} {
		t.Setenv(k, v)
	}
	// serve logs to stderr: read it through a pipe.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	realStderr := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = realStderr }()
	logs := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); logs <- string(b) }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c1, err1 := net.Dial("tcp", addr)
		c2, err2 := net.Dial("tcp", fwd)
		if err1 == nil && err2 == nil {
			c1.Close()
			c2.Close()
			break
		}
		if err1 == nil {
			c1.Close()
		}
		if err2 == nil {
			c2.Close()
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("serve never listened on both: %v / %v", err1, err2)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve after its context ended: %v", err)
	}
	w.Close()
	got := <-logs
	for _, want := range []string{"SESSION_SECRET is not set", "forward listener for vbcdx-control", "signing keys aren't available yet"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in serve's log", want)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/service/servicetest"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// forwardServer refuses to start on any file or setting it can't use, and
// starts (with a warning) when the control plane isn't up yet.
func TestForwardServerRefusals(t *testing.T) {
	b := storetest.SQLite(t)
	st := storetest.Open(t, b)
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
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	// No control plane on this port: the keys can't be fetched at start.
	down := "https://" + freeAddr(t)
	valid := func() config.Service {
		return config.Service{ListenAddr: "127.0.0.1:0", CertFile: certFile, KeyFile: keyFile, ControlCAFile: caFile,
			ControlURL: down, KEKFile: kekFile}
	}
	missing := filepath.Join(dir, "missing")
	for name, c := range map[string]struct {
		edit func(*config.Service)
		want string
	}{
		"no certificate":    {func(c *config.Service) { c.CertFile = missing }, "identity"},
		"no control CA":     {func(c *config.Service) { c.ControlCAFile = missing }, "missing"},
		"no KEK":            {func(c *config.Service) { c.KEKFile = missing }, "missing"},
		"a bad control URL": {func(c *config.Service) { c.ControlURL = "http://control" }, "CONTROL_URL"},
		"an address in use": {func(c *config.Service) { c.ListenAddr = busy.Addr().String() }, "address already in use"},
	} {
		cfg := valid()
		c.edit(&cfg)
		if _, _, err := forwardServer(context.Background(), cfg, st, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	logs := &bytes.Buffer{}
	hs, ln, err := forwardServer(context.Background(), valid(), st, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatalf("with the control plane down: %v", err)
	}
	ln.Close()
	hs.Close()
	if !strings.Contains(logs.String(), "signing keys aren't available yet") {
		t.Fatalf("no warning that the keys weren't fetched: %s", logs.String())
	}
}

// Invalid built-in store types stop keyhole at start, saying why.
func TestMustStoreTypesStopsOnAnInvalidSet(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil || !strings.Contains(fmt.Sprint(r), "built-in store types") {
			t.Fatalf("recovered %v", r)
		}
	}()
	mustStoreTypes(nil, errors.New("two store types serve \"local\""))
}

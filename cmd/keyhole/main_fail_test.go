package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/VBCDX/keyhole/internal/store"
)

// seed and user create pass on a config they can't use, a store they can't
// open and a step that fails.
func TestSeedAndUserCreatePassFailuresOn(t *testing.T) {
	ctx := context.Background()
	failure := errors.New("injected read failure")
	userArgs := []string{"user", "create", "--email", "u@example.invalid", "--password-stdin"}
	for name, c := range map[string]struct {
		env  map[string]string
		args []string
		want string
	}{
		"seed, a bad config":        {map[string]string{"AUTH_MODE": "neither"}, []string{"seed"}, "AUTH_MODE"},
		"seed, no store":            {map[string]string{"DATABASE_URL": "mysql://h/k"}, []string{"seed"}, "must start with"},
		"user create, a bad config": {map[string]string{"AUTH_MODE": "neither"}, userArgs, "AUTH_MODE"},
		"user create, no store":     {map[string]string{"DATABASE_URL": "mysql://h/k"}, userArgs, "must start with"},
	} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			stdin := bytes.NewReader([]byte("long-enough-password\n"))
			if err := run(ctx, c.args, stdin, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
	t.Run("user create, a stdin that fails", func(t *testing.T) {
		serveEnv(t)
		if err := run(ctx, userArgs, iotest.ErrReader(failure), &bytes.Buffer{}, nil); !errors.Is(err, failure) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("seed, a seed the database refuses", func(t *testing.T) {
		serveEnv(t)
		st, err := store.Open(ctx, os.Getenv("DATABASE_URL"))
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
		if err := run(ctx, []string{"seed"}, nil, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "refused by the test") {
			t.Fatalf("%v", err)
		}
	})
}

// healthcheck fails on a server that isn't healthy and on a URL it can't
// build; the probe client refuses an address it can't split or resolve.
func TestHealthcheckFailures(t *testing.T) {
	sick := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer sick.Close()
	t.Setenv("LISTEN_ADDR", strings.TrimPrefix(sick.URL, "http://"))
	if err := healthcheck(context.Background()); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("an unhealthy server: %v", err)
	}
	t.Setenv("LISTEN_ADDR", "bad host:1")
	if err := healthcheck(context.Background()); err == nil {
		t.Fatal("a probe URL that doesn't parse was probed")
	}
	failure := errors.New("injected lookup failure")
	dial := probeClient(func(context.Context, string, string) ([]netip.Addr, error) { return nil, failure }).Transport.(*http.Transport).DialContext
	if _, err := dial(context.Background(), "tcp", "no-port"); err == nil {
		t.Fatal("an address with no port was dialled")
	}
	if _, err := dial(context.Background(), "tcp", "localhost:1"); !errors.Is(err, failure) {
		t.Fatalf("a lookup that fails: %v", err)
	}
}

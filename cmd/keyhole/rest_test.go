package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/service/servicetest"
	"github.com/VBCDX/keyhole/internal/store"
)

// main exits with run's code and says why on stderr; it sets the umask.
func TestMainExits(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	var got []int
	defer func(e func(int)) { exit = e }(exit)
	exit = func(code int) { got = append(got, code) }
	defer func(a []string) { os.Args = a }(os.Args)
	os.Args = []string{"keyhole", "not-a-command"}
	main()
	if len(got) != 1 || got[0] != 2 {
		t.Fatalf("exit codes %v, want [2]", got)
	}
	if now := syscall.Umask(0o022); now != 0o077 {
		t.Fatalf("main left the umask at %04o, want 0077", now)
	}
}

// failingListener accepts nothing: its Accept fails at once.
type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("injected accept failure") }

// A listener that fails while serving ends serve with its error.
func TestServeEndsWhenItsListenerFails(t *testing.T) {
	serveEnv(t)
	defer func(l func(string, string) (net.Listener, error)) { listen = l }(listen)
	listen = func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		return failingListener{ln}, err
	}
	if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "injected accept failure") {
		t.Fatalf("%v", err)
	}
}

// A forward listener whose KEK can't be read stops serve before it serves.
// No clock decides it: serve's context has no deadline (it opens and
// migrates the store under it, which a loaded runner can make slow), and a
// serve that wrongly starts is caught when its forward listener answers.
// The forward listener is bound only after the KEK loads, so a correct
// serve never answers there. A true hang is go test's own -timeout.
func TestServeRefusesAForwardListenerWithNoKEK(t *testing.T) {
	addr := serveEnv(t)
	dir := t.TempDir()
	kekFile := filepath.Join(dir, "missing")
	fwd := freeAddr(t)
	ca := servicetest.NewCA(t)
	certFile, keyFile := servicetest.Enrolled(t, ca)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"SERVICE_LISTEN_ADDR": fwd, "SERVICE_CERT_FILE": certFile, "SERVICE_KEY_FILE": keyFile,
		"CONTROL_CA_FILE": caFile, "CONTROL_URL": "https://" + freeAddr(t), "KEK_FILE": kekFile} {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	var err error
	for refused := false; !refused; {
		select {
		case err = <-done:
			refused = true
		default:
			if c, derr := net.Dial("tcp", fwd); derr == nil {
				c.Close()
				cancel()
				<-done
				t.Fatalf("serve started without its KEK: its forward listener answers on %s", fwd)
			}
			time.Sleep(10 * time.Millisecond) // a poll interval, not a deadline
		}
	}
	// The KEK's own refusal, for exactly its path: any other error (a
	// migration that failed, say) is not this refusal.
	var pe *fs.PathError
	if !errors.As(err, &pe) || pe.Path != kekFile || !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "envelope: KEK file") {
		t.Fatalf("serve = %v; want the missing KEK %s refused", err, kekFile)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatalf("%s still answers after the refusal", addr)
	}
}

// The start steps pass a store error on.
func TestStartStepsPassStoreErrorsOn(t *testing.T) {
	serveEnv(t)
	st, err := store.Open(context.Background(), os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := bootstrapAdmin(context.Background(), st, config.Bootstrap{Email: "a@example.invalid"}, log); err == nil {
		t.Fatal("bootstrapAdmin on a closed store")
	}
	if err := seedDemoAtStart(context.Background(), st, true, log); err == nil {
		t.Fatal("seedDemoAtStart on a closed store")
	}
}

// More admin refusals through run: a value stdin that fails, a fixture
// that is missing or isn't one, a KEK that won't load, and a member list
// whose names can't be read.
func TestMoreAdminRefusals(t *testing.T) {
	saved := networkUp
	networkUp = func() ([]string, error) { return nil, nil }
	defer func() { networkUp = saved }()
	ctx := context.Background()
	failure := errors.New("injected read failure")
	r := newAdminRig(t)
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args  []string
		stdin io.Reader
		want  string
	}{
		"keys put, a stdin that fails": {[]string{"keys", "put", "--org", "org_acme", "--key", "k_stripe", "--kek-file", r.kek}, iotest.ErrReader(failure), "injected read failure"},
		"load, no such file":           {[]string{"load", "--file", filepath.Join(t.TempDir(), "none.json")}, nil, "no such file"},
		"load, not a fixture":          {[]string{"load", "--file", bad}, nil, "bad.json"},
		"keys verify, a bad KEK":       {[]string{"keys", "verify", "--org", "org_acme", "--kek-file", bad}, nil, "kek"},
	} {
		if err := run(ctx, c.args, c.stdin, &bytes.Buffer{}, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	execDB(t, "ALTER TABLE agents RENAME TO agents_gone")
	if err := run(ctx, []string{"members", "list", "--org", "org_acme", "--ws", "ws_prod"}, nil, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "agents") {
		t.Fatalf("members list, no agents: %v", err)
	}
}

// The helpers' refusals: an interface listing that fails, an env file whose
// stat or read fails, an error that isn't a path error, a URL that won't
// parse, and flag messages Go doesn't word as expected.
func TestHelperRefusals(t *testing.T) {
	failure := errors.New("injected failure")
	defer func(i func() ([]net.Interface, error)) { interfaces = i }(interfaces)
	interfaces = func() ([]net.Interface, error) { return nil, failure }
	if _, err := networkUp(); !errors.Is(err, failure) {
		t.Fatalf("networkUp: %v", err)
	}
	p := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(p, []byte("LOG_LEVEL=info\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	realStat, realRead := statEnvFile, readAllEnv
	defer func() { statEnvFile, readAllEnv = realStat, realRead }()
	statEnvFile = func(*os.File) (os.FileInfo, error) { return nil, failure }
	if _, err := readEnvFile(p); !errors.Is(err, failure) {
		t.Fatalf("an env file whose stat fails: %v", err)
	}
	statEnvFile = realStat
	readAllEnv = func(io.Reader) ([]byte, error) { return nil, failure }
	if _, err := readEnvFile(p); !errors.Is(err, failure) {
		t.Fatalf("an env file whose read fails: %v", err)
	}
	if got := osCause(failure); got != failure {
		t.Fatalf("osCause of a plain error = %v", got)
	}
	if got := origin("http://h/%zz"); got != "(unparsable)" {
		t.Fatalf("origin of a bad URL = %q", got)
	}
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	if got := flagProblem(errors.New("flag needs an argument: -\x01"), fs); got != "a flag needs a value" {
		t.Fatalf("flagProblem = %q", got)
	}
	if got := nameAfterQuoted(`"v" somewhere else`); got != "" {
		t.Fatalf("nameAfterQuoted = %q", got)
	}
}

// check warns about a database file others can read.
func TestCheckWarnsAboutALooseDatabase(t *testing.T) {
	serveEnv(t)
	st, err := store.Open(context.Background(), os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	path := strings.TrimPrefix(os.Getenv("DATABASE_URL"), "sqlite://")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_ = run(context.Background(), []string{"check"}, nil, &out, nil)
	if !strings.Contains(out.String(), "warn: ") {
		t.Fatalf("check output %q", out.String())
	}
}

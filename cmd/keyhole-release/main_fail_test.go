package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/VBCDX/keyhole/internal/release"
)

// Each command passes its failure on: a key file, stdin or a release that
// can't be read, and a sign the release refuses.
func TestCommandsPassFailuresOn(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	for name, c := range map[string]struct {
		args  []string
		stdin *bytes.Reader
	}{
		"sign, no public key file":    {[]string{"sign", "--public-key", missing, "x.json"}, nil},
		"verify, no public key file":  {[]string{"verify", dir, missing, "1.0.0"}, nil},
		"contract-sign, no checksums": {[]string{"contract-sign", "--public-key-out", filepath.Join(dir, "pub"), missing}, nil},
		"sign, a key release refuses": {[]string{"sign", "--public-key", writeTemp(t, "not a key"), "x.json"}, bytes.NewReader([]byte("\nx"))},
	} {
		stdin := c.stdin
		if stdin == nil {
			stdin = bytes.NewReader(nil)
		}
		if err := run(c.args, stdin, &bytes.Buffer{}); err == nil || errors.Is(err, release.ErrUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	failure := errors.New("injected read failure")
	if err := run([]string{"sign", "--public-key", writeTemp(t, "k"), "x.json"}, iotest.ErrReader(failure), &bytes.Buffer{}); !errors.Is(err, failure) || !strings.Contains(err.Error(), "stdin") {
		t.Fatalf("a stdin that fails: %v", err)
	}
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// contract-sign signs a packed release with a throwaway key and writes its
// public key line, which then verifies the release.
func TestContractSign(t *testing.T) {
	dir := t.TempDir()
	dist := filepath.Join(dir, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := []byte("binary")
	if err := os.WriteFile(filepath.Join(dist, release.Binary), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(bin)
	sum := hex.EncodeToString(h[:])
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(sum+"  ./keyhole\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	npm := filepath.Join(dir, "npm")
	if err := run([]string{"pack", "1.0.0", dist, npm}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "pub")
	copies := []string{filepath.Join(npm, "checksums.json"), filepath.Join(npm, release.Package, "checksums.json")}
	if err := run(append([]string{"contract-sign", "--public-key-out", pub}, copies...), nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", npm, pub, "1.0.0"}, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("the contract key doesn't verify its own release: %v", err)
	}
}

// keygen never leaves a half-written secret key behind.
func TestKeygenRemovesAHalfWrittenKey(t *testing.T) {
	failure := errors.New("injected write failure")
	defer func(w func(*os.File, []byte) error) { writeKey = w }(writeKey)
	writeKey = func(*os.File, []byte) error { return failure }
	dir := t.TempDir()
	sk := filepath.Join(dir, "sk")
	if err := run([]string{"keygen", "--secret-out", sk, "--public-out", filepath.Join(dir, "pub")}, nil, &bytes.Buffer{}); !errors.Is(err, failure) {
		t.Fatalf("a failed write: %v", err)
	}
	if _, err := os.Lstat(sk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the half-written key was left: %v", err)
	}
}

// main exits 0, 2 for a usage error and 1 for any other, and says why on
// stderr.
func TestMainExitCodes(t *testing.T) {
	var got []int
	defer func(e func(int)) { exit = e }(exit)
	exit = func(code int) { got = append(got, code) }
	defer func(a []string) { os.Args = a }(os.Args)
	for _, args := range [][]string{{"help"}, {}, {"verify", "a", "b", "c"}} {
		os.Args = append([]string{"keyhole-release"}, args...)
		main()
	}
	if len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("exit codes %v, want [2 1] (help exits 0: no call)", got)
	}
	var stderr bytes.Buffer
	if code := exitCode(errors.New("boom"), &stderr); code != 1 || stderr.String() != "keyhole-release: boom\n" {
		t.Fatalf("exitCode = %d, %q", code, stderr.String())
	}
}

// keygen leaves a --secret-out that already exists exactly as it was, and
// a close that fails counts as a failed write: the half-written key goes.
func TestKeygenExistingFileAndFailedClose(t *testing.T) {
	dir := t.TempDir()
	sk := filepath.Join(dir, "sk")
	if err := os.WriteFile(sk, []byte("someone else's key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", "--secret-out", sk, "--public-out", filepath.Join(dir, "pub")}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("keygen wrote over an existing secret key")
	}
	if b, err := os.ReadFile(sk); err != nil || string(b) != "someone else's key" {
		t.Fatalf("the existing key after keygen: %q, %v", b, err)
	}

	failure := errors.New("injected close failure")
	defer func(c func(*os.File) error) { closeKey = c }(closeKey)
	closeKey = func(f *os.File) error { f.Close(); return failure }
	sk2 := filepath.Join(dir, "sk2")
	if err := run([]string{"keygen", "--secret-out", sk2, "--public-out", filepath.Join(dir, "pub2")}, nil, &bytes.Buffer{}); !errors.Is(err, failure) {
		t.Fatalf("a failed close: %v", err)
	}
	if _, err := os.Lstat(sk2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key whose close failed was left: %v", err)
	}
}

// A public key that can't be written leaves no secret key behind either.
func TestKeygenRemovesTheSecretWhenThePublicKeyFails(t *testing.T) {
	dir := t.TempDir()
	sk := filepath.Join(dir, "sk")
	pub := filepath.Join(dir, "missing-dir", "pub")
	if err := run([]string{"keygen", "--secret-out", sk, "--public-out", pub}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("keygen succeeded with a public key it couldn't write")
	}
	if _, err := os.Lstat(sk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the secret key was left without its public key: %v", err)
	}
}

// swapForFullDir replaces the file at path with a directory that isn't
// empty, so removing path fails (ENOTEMPTY, even as root).
func swapForFullDir(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A secret key that can't be removed is reported together with the
// failure that made keygen remove it, at both places it removes one. The
// removal fails for real: the key file is swapped for a non-empty
// directory just before keygen removes it.
func TestKeygenReportsASecretItCantRemove(t *testing.T) {
	realWrite, realClose := writeKey, closeKey
	defer func() { writeKey, closeKey = realWrite, realClose }()
	for name, c := range map[string]struct {
		arrange func(t *testing.T, sk string) (want error)
		pub     func(dir string) string
	}{
		"the write fails": {
			arrange: func(t *testing.T, sk string) error {
				failure := errors.New("injected write failure")
				writeKey = func(*os.File, []byte) error { swapForFullDir(t, sk); return failure }
				closeKey = realClose
				return failure
			},
			pub: func(dir string) string { return filepath.Join(dir, "pub") },
		},
		"the public key fails": {
			arrange: func(t *testing.T, sk string) error {
				writeKey = realWrite
				closeKey = func(f *os.File) error {
					err := f.Close()
					swapForFullDir(t, sk)
					return err
				}
				return os.ErrNotExist // the public key's directory is missing
			},
			pub: func(dir string) string { return filepath.Join(dir, "missing-dir", "pub") },
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			sk := filepath.Join(dir, "sk")
			want := c.arrange(t, sk)
			err := run([]string{"keygen", "--secret-out", sk, "--public-out", c.pub(dir)}, nil, &bytes.Buffer{})
			if !errors.Is(err, want) {
				t.Fatalf("%v, want the original failure %v in it", err, want)
			}
			if !errors.Is(err, syscall.ENOTEMPTY) {
				t.Fatalf("%v, want the removal failure in it too", err)
			}
		})
	}
}

// The public key file gets the same care as the secret: an existing one
// is refused and left exactly as it was, and a public write or close that
// fails removes the public file it made. Each failure also removes the
// new secret key, so no half pair is left.
func TestKeygenPublicKeyFailures(t *testing.T) {
	realWrite, realClose := writeKey, closeKey
	defer func() { writeKey, closeKey = realWrite, realClose }()
	failure := errors.New("injected public key failure")
	for name, c := range map[string]struct {
		arrange func(pub string)
		want    error
		kept    bool // the public file is the existing one, kept as it was
	}{
		"an existing public file": {
			arrange: func(pub string) {
				writeKey, closeKey = realWrite, realClose
				if err := os.WriteFile(pub, []byte("someone else's public key"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			want: os.ErrExist, kept: true,
		},
		"the public write fails": {
			arrange: func(pub string) {
				closeKey = realClose
				writeKey = func(f *os.File, b []byte) error {
					if f.Name() == pub {
						return failure
					}
					return realWrite(f, b)
				}
			},
			want: failure,
		},
		"the public close fails": {
			arrange: func(pub string) {
				writeKey = realWrite
				closeKey = func(f *os.File) error {
					err := f.Close()
					if f.Name() == pub {
						return failure
					}
					return err
				}
			},
			want: failure,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			sk, pub := filepath.Join(dir, "sk"), filepath.Join(dir, "pub")
			c.arrange(pub)
			if err := run([]string{"keygen", "--secret-out", sk, "--public-out", pub}, nil, &bytes.Buffer{}); !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if _, err := os.Lstat(sk); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the secret key was left without its public key: %v", err)
			}
			b, err := os.ReadFile(pub)
			switch {
			case c.kept && (err != nil || string(b) != "someone else's public key"):
				t.Fatalf("the existing public key after keygen: %q, %v", b, err)
			case !c.kept && !errors.Is(err, os.ErrNotExist):
				t.Fatalf("a half-written public key was left: %q, %v", b, err)
			}
		})
	}
}

// packed builds a packed release under dir and returns its npm dir and
// the two checksums files contract-sign signs.
func packed(t *testing.T, dir string) (string, []string) {
	t.Helper()
	dist := filepath.Join(dir, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := []byte("binary")
	if err := os.WriteFile(filepath.Join(dist, release.Binary), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(bin)
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(hex.EncodeToString(h[:])+"  ./keyhole\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	npm := filepath.Join(dir, "npm")
	if err := run([]string{"pack", "1.0.0", dist, npm}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	return npm, []string{filepath.Join(npm, "checksums.json"), filepath.Join(npm, release.Package, "checksums.json")}
}

// contract-sign makes its --public-key-out before it signs anything: a
// path that is taken (a file, a symlink, dangling or not, or a directory)
// is refused and left as it was, and nothing is signed, so no checksums
// end up signed by a key nobody kept. A public write or close that fails
// takes the signatures it would have verified with it, and a signing that
// fails leaves no public file.
func TestContractSignPublicKeyOut(t *testing.T) {
	realWrite, realClose := writeKey, closeKey
	defer func() { writeKey, closeKey = realWrite, realClose }()
	failure := errors.New("injected public key failure")
	for name, c := range map[string]struct {
		arrange func(t *testing.T, dir, pub string)
		want    error
		taken   bool // the path was taken before the run
	}{
		"an existing file": {arrange: func(t *testing.T, dir, pub string) {
			if err := os.WriteFile(pub, []byte("someone else's file"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, want: os.ErrExist, taken: true},
		"a symlink to a file": {arrange: func(t *testing.T, dir, pub string) {
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("the link's target"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, pub); err != nil {
				t.Fatal(err)
			}
		}, want: os.ErrExist, taken: true},
		"a dangling symlink": {arrange: func(t *testing.T, dir, pub string) {
			if err := os.Symlink(filepath.Join(dir, "nowhere"), pub); err != nil {
				t.Fatal(err)
			}
		}, want: os.ErrExist, taken: true},
		"a directory": {arrange: func(t *testing.T, dir, pub string) {
			if err := os.Mkdir(pub, 0o700); err != nil {
				t.Fatal(err)
			}
		}, want: os.ErrExist, taken: true},
		"the write fails": {arrange: func(t *testing.T, dir, pub string) {
			writeKey = func(f *os.File, b []byte) error {
				if f.Name() == pub {
					return failure
				}
				return realWrite(f, b)
			}
		}, want: failure},
		"the close fails": {arrange: func(t *testing.T, dir, pub string) {
			closeKey = func(f *os.File) error {
				err := f.Close()
				if f.Name() == pub {
					return failure
				}
				return err
			}
		}, want: failure},
	} {
		t.Run(name, func(t *testing.T) {
			writeKey, closeKey = realWrite, realClose
			dir := t.TempDir()
			_, copies := packed(t, dir)
			pub := filepath.Join(dir, "pub")
			c.arrange(t, dir, pub)
			var was string
			if c.taken {
				was = describe(t, pub)
			}
			err := run(append([]string{"contract-sign", "--public-key-out", pub}, copies...), nil, &bytes.Buffer{})
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if c.taken {
				if now := describe(t, pub); now != was {
					t.Fatalf("the taken path changed: %q, was %q", now, was)
				}
			} else if _, err := os.Lstat(pub); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a half-written public key was left: %v", err)
			}
			// No signature is left: none was made for a taken path, and a key
			// that failed takes its signatures with it.
			for _, p := range copies {
				if _, err := os.Lstat(p + ".minisig"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s.minisig was left: %v", p, err)
				}
			}
		})
	}
	// A signing that fails removes the public file it made first.
	dir := t.TempDir()
	pub := filepath.Join(dir, "pub")
	if err := run([]string{"contract-sign", "--public-key-out", pub, filepath.Join(dir, "missing")}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("contract-sign signed a missing checksums file")
	}
	if _, err := os.Lstat(pub); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed signing left its public file: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "missing") + ".minisig"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed signing left a signature: %v", err)
	}
}

// describe says what is at path, without following a symlink: its kind,
// a link's target, and a file's bytes.
func describe(t *testing.T, path string) string {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path) // "" for a dangling link
		return "link " + target + " " + string(b)
	case fi.IsDir():
		return "dir"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return "file " + string(b)
}

// A signature that can't be removed after the key failed is reported
// together with the key's failure. The removal fails for real: the
// .minisig is swapped for a non-empty directory just before.
func TestContractSignReportsASignatureItCantRemove(t *testing.T) {
	realWrite := writeKey
	defer func() { writeKey = realWrite }()
	dir := t.TempDir()
	_, copies := packed(t, dir)
	pub := filepath.Join(dir, "pub")
	failure := errors.New("injected public key failure")
	writeKey = func(f *os.File, b []byte) error {
		if f.Name() == pub {
			swapForFullDir(t, copies[0]+".minisig")
			return failure
		}
		return realWrite(f, b)
	}
	err := run(append([]string{"contract-sign", "--public-key-out", pub}, copies...), nil, &bytes.Buffer{})
	if !errors.Is(err, failure) || !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("%v, want the key failure and the removal failure", err)
	}
	if _, err := os.Lstat(copies[1] + ".minisig"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the other signature was left: %v", err)
	}
}

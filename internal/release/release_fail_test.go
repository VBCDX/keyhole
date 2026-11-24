package release

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// write refuses a path it can't make: a directory where a parent must go,
// or a directory where the file must go.
func TestWriteRefuses(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	writeFile(t, file, "x")
	if err := write(filepath.Join(file, "sub", "f"), []byte("x"), 0o644); err == nil {
		t.Fatal("a path under a regular file was written")
	}
	mkdir(t, filepath.Join(dir, "adir"))
	if err := write(filepath.Join(dir, "adir"), []byte("x"), 0o644); err == nil {
		t.Fatal("a directory was overwritten as a file")
	}
	// A symlink at the path is refused, dangling or not, and its target is
	// left alone.
	target := filepath.Join(dir, "target")
	writeFile(t, target, "the link's target")
	for name, to := range map[string]string{"link": target, "dangling": filepath.Join(dir, "nowhere")} {
		link := filepath.Join(dir, name)
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
		if err := write(link, []byte("x"), 0o644); err == nil {
			t.Fatalf("written through a %s symlink", name)
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "the link's target" {
		t.Fatalf("the link's target: %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "nowhere")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a dangling link's target was created: %v", err)
	}
}

// A write or chmod that fails after write opened (and truncated) the file
// removes that file, so no half-written release file or signature is left;
// a removal that fails is reported with the failure.
func TestWriteRemovesWhatItOpenedOnAFailure(t *testing.T) {
	realFill := fillFile
	defer func() { fillFile = realFill }()
	failure := errors.New("injected write failure")
	dir := t.TempDir()
	path := filepath.Join(dir, "f.minisig")
	writeFile(t, path, "an old signature")
	fillFile = func(f *os.File, b []byte, mode os.FileMode) error { return failure }
	if err := write(path, []byte("new"), 0o644); !errors.Is(err, failure) {
		t.Fatalf("write = %v, want the failure", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the truncated file was left: %v", err)
	}
	// The removal fails for real: the path is a non-empty directory by then.
	other := filepath.Join(dir, "g.minisig")
	fillFile = func(f *os.File, b []byte, mode os.FileMode) error {
		if err := os.Remove(other); err != nil {
			t.Fatal(err)
		}
		mkdir(t, other)
		writeFile(t, filepath.Join(other, "keep"), "x")
		return failure
	}
	if err := write(other, []byte("new"), 0o644); !errors.Is(err, failure) || !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("write = %v, want the failure and the removal failure", err)
	}
	// A close that fails counts as a failed write: the file goes too.
	fillFile = realFill
	realClose := closeFile
	defer func() { closeFile = realClose }()
	closeFile = func(f *os.File) error { f.Close(); return failure }
	third := filepath.Join(dir, "h.minisig")
	if err := write(third, []byte("new"), 0o644); !errors.Is(err, failure) {
		t.Fatalf("write with a failed close = %v, want the failure", err)
	}
	if _, err := os.Lstat(third); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file whose close failed was left: %v", err)
	}
}

// write replaces a regular file that is there, and the file ends with
// exactly the mode asked for, whatever its old mode or the umask.
func TestWriteReplacesAFileWithItsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	writeFile(t, path, "old contents, longer than the new")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := write(path, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if b, rerr := os.ReadFile(path); err != nil || rerr != nil || string(b) != "new" || fi.Mode().Perm() != 0o755 {
		t.Fatalf("%q, %v, %v, mode %v", b, err, rerr, fi.Mode().Perm())
	}
}

// A signature that can't be written takes the ones before it with it: a
// release is never left half signed, and the path that failed (here a
// symlink) is left alone.
func TestSignaturesAreAllOrNothing(t *testing.T) {
	copies, _, _ := packed(t)
	target := filepath.Join(t.TempDir(), "target")
	writeFile(t, target, "kept")
	if err := os.Symlink(target, copies[1]+".minisig"); err != nil {
		t.Fatal(err)
	}
	if _, err := ContractSign(copies); err == nil {
		t.Fatal("the second signature was written through a symlink")
	}
	if _, err := os.Lstat(copies[0] + ".minisig"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the first signature was left: %v", err)
	}
	if fi, err := os.Lstat(copies[1] + ".minisig"); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink that failed was touched: %v, %v", fi, err)
	}
}

// A signature that was written but can't be removed after a later one
// fails is reported with that failure. The removal fails for real: the
// first signature is a non-empty directory by then.
func TestSignaturesReportARemovalThatFails(t *testing.T) {
	copies, _, _ := packed(t)
	if err := os.Symlink(filepath.Join(t.TempDir(), "x"), copies[1]+".minisig"); err != nil {
		t.Fatal(err)
	}
	realWrite := writeMinisig
	defer func() { writeMinisig = realWrite }()
	writeMinisig = func(path string, b []byte, mode os.FileMode) error {
		err := realWrite(path, b, mode)
		if err == nil && path == copies[0]+".minisig" {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			mkdir(t, path)
			writeFile(t, filepath.Join(path, "keep"), "x")
		}
		return err
	}
	_, err := ContractSign(copies)
	if err == nil || !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("%v, want the write failure and the removal failure", err)
	}
}

// A symlink where a signature goes is refused: contract signing writes no
// signature through it.
func TestContractSignRefusesASymlinkedSignature(t *testing.T) {
	copies, _, _ := packed(t)
	target := filepath.Join(t.TempDir(), "target")
	writeFile(t, target, "kept")
	if err := os.Symlink(target, copies[0]+".minisig"); err != nil {
		t.Fatal(err)
	}
	if _, err := ContractSign(copies); err == nil {
		t.Fatal("a signature was written through a symlink")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "kept" {
		t.Fatalf("the link's target: %q, %v", b, err)
	}
}

// Pack refuses what it can't read or write, and writes nothing it then
// reports as packed.
func TestPackRefusesIOFailures(t *testing.T) {
	t.Run("out can't be checked", func(t *testing.T) {
		d := dist(t, "b")
		file := filepath.Join(t.TempDir(), "file")
		writeFile(t, file, "x")
		if _, err := Pack("1.2.3", d, filepath.Join(file, "npm")); err == nil || errors.Is(err, ErrUsage) {
			t.Fatalf("out under a regular file: %v", err)
		}
	})
	t.Run("no dist", func(t *testing.T) {
		if _, err := Pack("1.2.3", filepath.Join(t.TempDir(), "none"), filepath.Join(t.TempDir(), "npm")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a missing dist: %v", err)
		}
	})
	t.Run("SHA256SUMS is a directory", func(t *testing.T) {
		d := dist(t, "b")
		remove(t, filepath.Join(d, "SHA256SUMS"))
		mkdir(t, filepath.Join(d, "SHA256SUMS"))
		if _, err := Pack("1.2.3", d, filepath.Join(t.TempDir(), "npm")); err == nil || !strings.Contains(err.Error(), "pack:") {
			t.Fatalf("a directory for SHA256SUMS: %v", err)
		}
	})
	t.Run("the binary can't be read", func(t *testing.T) {
		failure := errors.New("injected read failure")
		defer func(r func(string) ([]byte, error)) { readBinary = r }(readBinary)
		readBinary = func(string) ([]byte, error) { return nil, failure }
		out := filepath.Join(t.TempDir(), "npm")
		if _, err := Pack("1.2.3", dist(t, "b"), out); !errors.Is(err, failure) {
			t.Fatalf("an unreadable binary: %v", err)
		}
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("out was made before the refusal: %v", err)
		}
	})
	t.Run("out can't be written", func(t *testing.T) {
		// A dangling symlink where out's parent goes: the "out exists"
		// check sees nothing there, and the first write fails.
		root := t.TempDir()
		if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if _, err := Pack("1.2.3", dist(t, "b"), filepath.Join(root, "link", "npm")); err == nil {
			t.Fatal("a pack under a dangling symlink succeeded")
		}
	})
}

// Every signature check refuses a release it can't read whole, and a
// signature that can't be written fails the sign.
func TestSigningRefusesIOFailures(t *testing.T) {
	if _, err := ContractSign(nil); err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("no checksums.json: %v", err)
	}
	for name, edit := range map[string]func(t *testing.T, copies []string){
		"the first copy is gone":  func(t *testing.T, c []string) { remove(t, c[0]) },
		"the second copy is gone": func(t *testing.T, c []string) { remove(t, c[1]) },
		"not JSON":                func(t *testing.T, c []string) { writeFile(t, c[0], "x"); writeFile(t, c[1], "x") },
		"a listed file is gone": func(t *testing.T, c []string) {
			remove(t, filepath.Join(filepath.Dir(c[0]), Package+"-"+Platforms[0].ID, "bin", Binary))
		},
	} {
		copies, _, _ := packed(t)
		edit(t, copies)
		if _, err := ContractSign(copies); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	for name, sign := range map[string]func(copies []string, sk *SecretKey, pub string) error{
		"contract": func(c []string, _ *SecretKey, _ string) error { _, err := ContractSign(c); return err },
		"release":  func(c []string, sk *SecretKey, pub string) error { _, err := Sign(c, keyInput(sk), pub); return err },
	} {
		copies, sk, pub := packed(t)
		mkdir(t, copies[0]+".minisig") // the signature's path is taken by a directory
		if err := sign(copies, sk, pub); err == nil {
			t.Errorf("%s sign: a signature that can't be written was reported written", name)
		}
	}
}

// Verify refuses a release whose files are missing, and a signed
// checksums.json that isn't JSON.
func TestVerifyRefusesIOFailures(t *testing.T) {
	copies, sk, pub := packed(t)
	if _, err := Sign(copies, keyInput(sk), pub); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(copies[0])
	platform := Platforms[0].ID
	bin := filepath.Join(root, Package+"-"+platform, "bin", Binary)
	if err := os.Rename(bin, bin+".away"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(root, pub, "0.1.0-dev.1", platform); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing binary: %v", err)
	}
	if err := os.Rename(bin+".away", bin); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(copies[0]+".minisig", copies[0]+".minisig.away"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(root, pub, "0.1.0-dev.1", platform); err == nil || !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("no signature: %v", err)
	}
	if err := Verify(t.TempDir(), pub, "0.1.0-dev.1", platform); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no checksums.json: %v", err)
	}
	// A correctly signed file that isn't JSON is still refused.
	other := t.TempDir()
	writeFile(t, filepath.Join(other, "checksums.json"), "not json")
	writeFile(t, filepath.Join(other, "checksums.json.minisig"), string(sk.Sign([]byte("not json"), TrustedComment("0.1.0-dev.1"), ReleaseUntrustedComment)))
	if err := Verify(other, pub, "0.1.0-dev.1", platform); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Fatalf("signed non-JSON: %v", err)
	}
}

// A signature file in any malformed shape is refused, each with its own
// reason, as the installer refuses it; so are a secret key with no key
// line and a public key that doesn't parse.
func TestMalformedSignaturesAndKeys(t *testing.T) {
	sk := GenerateKey()
	good := string(sk.Sign([]byte("data"), "c", "u"))
	lines := strings.Split(good, "\n")
	with := func(i int, v string) string {
		l := append([]string(nil), lines...)
		l[i] = v
		return strings.Join(l, "\n")
	}
	for name, c := range map[string]struct{ sig, want string }{
		"too few lines":           {strings.Join(lines[:2], "\n"), "signature file is malformed"},
		"no untrusted comment":    {with(0, "comment: x"), "signature file is malformed"},
		"a signature not base64":  {with(1, "!!!"), "the signature is malformed"},
		"a signature too short":   {with(1, "RUQ="), "the signature is malformed"},
		"no trusted comment line": {with(2, "comment: c"), "trusted comment line is missing"},
		"a global sig not base64": {with(3, "!!!"), "global signature is malformed"},
		"a global sig too short":  {with(3, "AAAA"), "global signature is malformed"},
	} {
		if _, err := sk.Public().Verify([]byte("data"), []byte(c.sig)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := sk.Public().Verify([]byte("data"), []byte(good)); err != nil {
		t.Fatalf("the unmangled signature: %v", err)
	}
	if _, err := ParseSecretKey([]byte("untrusted comment: only a comment")); err == nil || !strings.Contains(err.Error(), "not a minisign secret key file") {
		t.Fatalf("a key with no key line: %v", err)
	}
	if err := Verify(t.TempDir(), "not a key", "0.1.0", Platforms[0].ID); err == nil {
		t.Fatal("Verify took a public key that doesn't parse")
	}
}

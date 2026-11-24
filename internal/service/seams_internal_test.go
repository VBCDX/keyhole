package service

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A key or CSR that can't be written whole is removed, never left half
// written; a key file whose stat or read fails is refused.
func TestIdentityFileFailures(t *testing.T) {
	failure := errors.New("injected I/O failure")
	realWrite, realStat, realRead := writeTo, fstatKey, readKey
	defer func() { writeTo, fstatKey, readKey = realWrite, realStat, realRead }()

	dir := t.TempDir()
	key, csr := filepath.Join(dir, "k.pem"), filepath.Join(dir, "k.csr")
	writeTo = func(*os.File, []byte) error { return failure }
	if err := WriteCSR(key, csr); !errors.Is(err, failure) {
		t.Fatalf("a failed write: %v", err)
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the half-written key was left: %v", err)
	}
	writeTo = realWrite
	if err := WriteCSR(key, csr); err != nil {
		t.Fatal(err)
	}
	fstatKey = func(*os.File) (os.FileInfo, error) { return nil, failure }
	if _, err := LoadIdentity(filepath.Join(dir, "none.pem"), key); !errors.Is(err, failure) || !strings.Contains(err.Error(), "key file") {
		t.Fatalf("a failed stat: %v", err)
	}
	fstatKey = realStat
	readKey = func(io.Reader) ([]byte, error) { return nil, failure }
	if _, err := LoadIdentity(filepath.Join(dir, "none.pem"), key); !errors.Is(err, failure) || !strings.Contains(err.Error(), "key file") {
		t.Fatalf("a failed read: %v", err)
	}
}

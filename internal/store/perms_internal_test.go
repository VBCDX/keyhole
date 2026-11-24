package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestExposureNamesExecuteOnly(t *testing.T) {
	for m, want := range map[os.FileMode]string{0o601: "accessible to other users", 0o610: "accessible to its group"} {
		if got := exposure(m); got != want {
			t.Errorf("exposure(%o) = %q, want %q", m, got, want)
		}
	}
}

// Every way an open can fail gets its own refusal; a symlink is named as
// one even where Linux answers ENOTDIR.
func TestOpenRefusal(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	link := filepath.Join(dir, "l")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path    string
		err     error
		foreign bool
		want    string
	}{
		"a symlink":                  {file, syscall.ELOOP, true, "is a symlink"},
		"a directory symlink":        {link, syscall.ENOTDIR, true, "is a symlink"},
		"a file where a dir belongs": {file, syscall.ENOTDIR, true, "is not a directory"},
		"no permission":              {file, syscall.EACCES, true, "can't be opened by this user"},
		"a socket":                   {file, syscall.ENXIO, true, "a socket or device"},
		"anything else":              {file, syscall.EIO, false, "input/output error"},
	} {
		err := openRefusal(c.path, &os.PathError{Op: "open", Path: c.path, Err: c.err})
		if errors.Is(err, ErrForeignFile) != c.foreign || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q, foreign %v)", name, err, c.want, c.foreign)
		}
	}
	// tighten itself refuses a file where it expects a directory.
	if _, err := tighten(file, true, false); !errors.Is(err, ErrForeignFile) || !strings.Contains(err.Error(), "is not a directory") {
		t.Fatalf("tighten(a file as a dir): %v", err)
	}
}

// A stat or chmod that fails on the opened file refuses the open; nothing
// is reported as fixed.
func TestTightenPassesOnStatAndChmodFailures(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.db")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected")
	realStat, realChmod := fstat, fchmod
	defer func() { fstat, fchmod = realStat, realChmod }()
	fstat = func(*os.File) (os.FileInfo, error) { return nil, failure }
	if f, err := tighten(p, false, true); !errors.Is(err, failure) || f != nil {
		t.Fatalf("a failed stat: %v, %v", f, err)
	}
	fstat = realStat
	fchmod = func(*os.File, os.FileMode) error { return failure }
	if f, err := tighten(p, false, true); !errors.Is(err, failure) || f != nil || !strings.Contains(err.Error(), "tightening") {
		t.Fatalf("a failed chmod: %v, %v", f, err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the mode after a failed chmod: %v %v", fi, err)
	}
}

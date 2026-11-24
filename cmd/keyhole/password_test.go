package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
	"unsafe"
)

// ptyPair opens a pseudo-terminal: what is written to master is what a
// reader of slave (a terminal) sees. Linux only, with syscall alone.
func ptyPair(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here (%v): the coverage gate then reports the gap", err)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		m.Close()
		t.Fatal(e)
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		m.Close()
		t.Fatal(e)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

// drain reads what is waiting on f, without blocking.
func drain(t *testing.T, f *os.File) string {
	t.Helper()
	fd := int(f.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := syscall.Read(fd, buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err == syscall.EAGAIN || err == syscall.EIO || n == 0 {
			return string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// echoOn reports whether the terminal f echoes what is typed.
func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	var tio syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&tio))); e != 0 {
		t.Fatal(e)
	}
	return tio.Lflag&syscall.ECHO != 0
}

// waitEcho waits until f's echo is on (or off), or fails after 5 s: a
// prompt that never turns echo off fails here rather than hanging.
func waitEcho(t *testing.T, f *os.File, on bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for echoOn(t, f) != on {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal's echo never went %v", map[bool]string{true: "on", false: "off"}[on])
		}
		time.Sleep(time.Millisecond)
	}
}

// On a terminal the password is read twice with echo off and must match.
// It is typed only once the prompt has turned echo off, and what the
// terminal sent back to the typist (the pty master) is checked: the
// password is never in it.
func TestReadPasswordFromATerminal(t *testing.T) {
	for name, c := range map[string]struct {
		first, second string
		want, err     string
	}{
		"two that match":       {"s3cret-first", "s3cret-first", "s3cret-first", ""},
		"two that don't match": {"s3cret-first", "s3cret-other", "", "passwords do not match"},
	} {
		t.Run(name, func(t *testing.T) {
			m, s := ptyPair(t)
			type result struct {
				pw  string
				err error
			}
			done := make(chan result, 1)
			var out bytes.Buffer
			go func() { pw, err := readPassword(s, &out, false); done <- result{pw, err} }()
			// Both lines go in at once, while the prompt has echo off: the
			// terminal echoes (or not) as input arrives, and holds the
			// second line for the second read.
			waitEcho(t, s, false)
			if _, err := m.WriteString(c.first + "\n" + c.second + "\n"); err != nil {
				t.Fatal(err)
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("readPassword did not return")
			}
			if c.err != "" {
				if r.err == nil || !strings.Contains(r.err.Error(), c.err) {
					t.Fatalf("readPassword = %q, %v; want %q", r.pw, r.err, c.err)
				}
			} else if r.err != nil || r.pw != c.want {
				t.Fatalf("readPassword = %q, %v", r.pw, r.err)
			}
			if !strings.Contains(out.String(), "Repeat password: ") {
				t.Fatalf("the prompts: %q", out.String())
			}
			// Nor is the password ever written where the prompts go.
			for _, pw := range []string{c.first, c.second} {
				if strings.Contains(out.String(), pw) {
					t.Fatalf("the prompt output holds the password: %q", out.String())
				}
			}
			// Everything the terminal sent back to the typist, read without
			// blocking (m.Fd() made the file blocking, so no deadline works).
			echoed := drain(t, m)
			for _, pw := range []string{c.first, c.second} {
				if strings.Contains(echoed, pw) {
					t.Fatalf("the terminal echoed the password: %q", echoed)
				}
			}
		})
	}
	// A terminal whose other side has closed is no terminal any more: it
	// reads as an empty password, which the caller's length check
	// (auth.MinPasswordLen) then refuses.
	m, s := ptyPair(t)
	m.Close()
	if got, err := readPassword(s, &bytes.Buffer{}, false); err != nil || got != "" {
		t.Fatalf("a closed terminal: %q, %v", got, err)
	}
}

// Off a terminal one line is read; a reader that fails fails it.
func TestReadPasswordFromAFailingReader(t *testing.T) {
	failure := errors.New("injected read failure")
	if _, err := readPassword(iotest.ErrReader(failure), &bytes.Buffer{}, true); !errors.Is(err, failure) {
		t.Fatalf("a failing reader: %v", err)
	}
}

// A terminal read that fails, at either prompt, fails the prompt.
func TestReadPasswordWhenTheTerminalFails(t *testing.T) {
	failure := errors.New("injected terminal failure")
	defer func(r func(int) ([]byte, error)) { readTerminal = r }(readTerminal)
	for _, failAt := range []int{1, 2} {
		_, s := ptyPair(t)
		calls := 0
		readTerminal = func(int) ([]byte, error) {
			calls++
			if calls == failAt {
				return nil, failure
			}
			return []byte("s3cret"), nil
		}
		if _, err := readPassword(s, &bytes.Buffer{}, false); !errors.Is(err, failure) {
			t.Errorf("a failure at read %d: %v", failAt, err)
		}
	}
}

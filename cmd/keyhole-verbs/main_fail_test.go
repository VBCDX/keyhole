package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The help text and the recorded tree a green check agrees on. The tree offers
// an alternative (`grants disable|enable`) so the parser's expansion is on the
// path the gate takes.
const (
	goodHelp = `usage: keyhole [--env-file FILE] [command]

commands:
  check                                  check the settings
  grants disable|enable --org ORG        switch a grant off or on
                                         (a continuation line names no command)
  help, -h, --help                       print this message
`
	goodFixture = `{"source": "keyhole 0.4.0-rc.1", "commands": ["check", "grants disable", "grants enable", "help"]}`
)

// tree writes files under a new temp dir and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// standard is a repository whose pages, help and recorded tree agree.
func standard(t *testing.T) (root, help, fix string) {
	t.Helper()
	root = tree(t, map[string]string{
		"README.md":                    "# Keyhole\n\nRun `keyhole check` first.\n",
		"docs/local.md":                "Use `keyhole help` for the list.\n",
		"internal/npmreadme/README.md": "# Keyhole on npm\n\n```sh\nkeyhole grants enable --org ORG\n```\n",
		"help.txt":                     goodHelp,
		"fixture.json":                 goodFixture,
	})
	return root, filepath.Join(root, "help.txt"), filepath.Join(root, "fixture.json")
}

func TestCheckPasses(t *testing.T) {
	root, help, fix := standard(t)
	got, err := check(root, help, fix, "keyhole 0.4.0-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "check,grants disable,grants enable,help" {
		t.Fatalf("the recorded commands = %v", got)
	}
	// Without --source the version is not asserted, so the same tree passes.
	if _, err := check(root, help, fix, ""); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRefusals(t *testing.T) {
	t.Run("help file missing", func(t *testing.T) {
		root, help, fix := standard(t)
		if _, err := check(root, help+".gone", fix, ""); err == nil {
			t.Fatal("a missing help file passed")
		}
	})
	t.Run("help tree empty", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(help, []byte("usage: keyhole\n\nno commands here\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "lists no command") {
			t.Fatalf("an empty help tree: %v", err)
		}
	})
	t.Run("fixture missing", func(t *testing.T) {
		root, help, fix := standard(t)
		if _, err := check(root, help, fix+".gone", ""); err == nil {
			t.Fatal("a missing recorded tree passed")
		}
	})
	t.Run("fixture not JSON", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(fix, []byte("{"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil {
			t.Fatal("a broken recorded tree passed")
		}
	})
	t.Run("fixture empty", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(fix, []byte(`{"source":"keyhole 0.4.0-rc.1","commands":[]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "lists no command") {
			t.Fatalf("an empty recorded tree: %v", err)
		}
	})
	t.Run("source is another release", func(t *testing.T) {
		root, help, fix := standard(t)
		if _, err := check(root, help, fix, "keyhole 0.4.0-rc.2"); err == nil || !strings.Contains(err.Error(), "regenerate") {
			t.Fatalf("another release: %v", err)
		}
	})
	t.Run("build lists a command the fixture lacks", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(help, []byte(goodHelp+"  serve                                  run the server\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "differ") {
			t.Fatalf("a stale recorded tree: %v", err)
		}
	})
	t.Run("fixture lists a command the build lacks", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(fix, []byte(`{"source":"keyhole 0.4.0-rc.1","commands":["check","grants disable","grants enable","help","serve"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "differ") {
			t.Fatalf("a recorded tree ahead of the build: %v", err)
		}
	})
	t.Run("same length, one name differs", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(fix, []byte(`{"source":"keyhole 0.4.0-rc.1","commands":["check","grants disable","grants enable","hellp"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "differ") {
			t.Fatalf("a mistyped command: %v", err)
		}
	})
	t.Run("README missing", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.Remove(filepath.Join(root, "README.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil {
			t.Fatal("a tree with no README passed")
		}
	})
	t.Run("npm README missing", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.Remove(filepath.Join(root, "internal", "npmreadme", "README.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil {
			t.Fatal("a tree with no npm README passed")
		}
	})
	t.Run("docs missing", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.RemoveAll(filepath.Join(root, "docs")); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil {
			t.Fatal("a tree with no docs/ passed")
		}
	})
	t.Run("docs holds no page", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.Remove(filepath.Join(root, "docs", "local.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, help, fix, ""); err == nil || !strings.Contains(err.Error(), "empty doc set") {
			t.Fatalf("an empty docs/ dir: %v", err)
		}
	})
	t.Run("a page cannot be read", func(t *testing.T) {
		root := tree(t, map[string]string{
			"README.md":     "# Keyhole\n\nRun `keyhole check`.\n",
			"docs/local.md": "Use `keyhole help`.\n",
			"help.txt":      goodHelp,
			"fixture.json":  goodFixture,
		})
		// A directory where the npm README belongs passes the existence check
		// and fails the read, so the gate cannot read a page it was given.
		if err := os.MkdirAll(filepath.Join(root, "internal", "npmreadme", "README.md"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := check(root, filepath.Join(root, "help.txt"), filepath.Join(root, "fixture.json"), ""); err == nil {
			t.Fatal("an unreadable page passed")
		}
	})
	t.Run("docs name an unknown command", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := os.WriteFile(filepath.Join(root, "docs", "local.md"), []byte("Run `keyhole bootstrap`.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := check(root, help, fix, "")
		if err == nil || !strings.Contains(err.Error(), "docs/local.md:1: keyhole bootstrap") || !strings.Contains(err.Error(), "does not list") {
			t.Fatalf("an unknown command: %v", err)
		}
	})
	t.Run("no page names a command", func(t *testing.T) {
		root := tree(t, map[string]string{
			"README.md":                    "# Keyhole\n\nNothing to run.\n",
			"docs/local.md":                "Also nothing.\n",
			"internal/npmreadme/README.md": "# Keyhole on npm\n",
			"help.txt":                     goodHelp,
			"fixture.json":                 goodFixture,
		})
		if _, err := check(root, filepath.Join(root, "help.txt"), filepath.Join(root, "fixture.json"), ""); err == nil || !strings.Contains(err.Error(), "empty scan") {
			t.Fatalf("a scan that found nothing: %v", err)
		}
	})
}

func TestWriteFixture(t *testing.T) {
	t.Run("records the release", func(t *testing.T) {
		root, help, fix := standard(t)
		if err := writeFixture(help, fix, "keyhole 0.4.0-rc.1"); err != nil {
			t.Fatal(err)
		}
		var got fixture
		b, err := os.ReadFile(fix)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Source != "keyhole 0.4.0-rc.1" || strings.Join(got.Commands, ",") != "check,grants disable,grants enable,help" {
			t.Fatalf("wrote %+v", got)
		}
		if _, err := check(root, help, fix, "keyhole 0.4.0-rc.1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("needs a release", func(t *testing.T) {
		root, help, fix := standard(t)
		for _, source := range []string{"", "0.4.0", "keyhole 0.4.0 extra", "keyhole@0.4.0"} {
			if err := writeFixture(help, fix, source); !errors.Is(err, errUsage) {
				t.Fatalf("source %q: %v", source, err)
			}
		}
		_ = root
	})
	t.Run("refuses an empty tree", func(t *testing.T) {
		_, _, fix := standard(t)
		empty := filepath.Join(t.TempDir(), "help.txt")
		if err := os.WriteFile(empty, []byte("usage: keyhole\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeFixture(empty, fix, "keyhole 0.4.0-rc.1"); err == nil || !strings.Contains(err.Error(), "empty tree") {
			t.Fatalf("an empty capture: %v", err)
		}
	})
	t.Run("help file missing", func(t *testing.T) {
		_, help, fix := standard(t)
		if err := writeFixture(help+".gone", fix, "keyhole 0.4.0-rc.1"); err == nil {
			t.Fatal("a missing help file passed")
		}
	})
	t.Run("encode fails", func(t *testing.T) {
		_, help, fix := standard(t)
		failure := errors.New("injected encode failure")
		defer func(m func(any, string, string) ([]byte, error)) { marshalFixture = m }(marshalFixture)
		marshalFixture = func(any, string, string) ([]byte, error) { return nil, failure }
		if err := writeFixture(help, fix, "keyhole 0.4.0-rc.1"); !errors.Is(err, failure) {
			t.Fatalf("a failed encode: %v", err)
		}
	})
	t.Run("write fails", func(t *testing.T) {
		_, help, _ := standard(t)
		if err := writeFixture(help, filepath.Join(t.TempDir(), "no", "such", "dir", "f.json"), "keyhole 0.4.0-rc.1"); err == nil {
			t.Fatal("a fixture under a missing directory passed")
		}
	})
}

func TestRun(t *testing.T) {
	root, help, fix := standard(t)
	var out, errs bytes.Buffer
	args := []string{"--help-file", help, "--docs", root, "--fixture", fix}
	if err := run(args, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "4 commands") {
		t.Fatalf("stdout = %q", out.String())
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no flags", nil},
		{"help flag", []string{"-h"}},
		{"unknown flag", []string{"--nope"}},
		{"an argument", append(append([]string(nil), args...), "extra")},
		{"no source for a write", append(append([]string(nil), args...), "--write")},
		{"write and check", append(append([]string(nil), args...), "--write", "--check")},
		{"a check that fails", []string{"--help-file", help + ".gone", "--docs", root, "--fixture", fix}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := run(tc.args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
				t.Fatal("passed")
			}
		})
	}
	// --write then --check in one run, which is the pre-tag step.
	out.Reset()
	if err := run(append(append([]string(nil), args...), "--write", "--source", "keyhole 0.4.0-rc.1"), &out, &errs); err != nil {
		t.Fatal(err)
	}
}

// main exits 0, 2 for a usage error and 1 for any other, and says why on
// stderr.
func TestMainExitCodes(t *testing.T) {
	var got []int
	defer func(e func(int)) { exit = e }(exit)
	exit = func(code int) { got = append(got, code) }
	defer func(a []string) { os.Args = a }(os.Args)
	root, help, fix := standard(t)
	for _, args := range [][]string{
		{"--help-file", help, "--docs", root, "--fixture", fix},
		{},
		{"--help-file", help + ".gone", "--docs", root, "--fixture", fix},
	} {
		os.Args = append([]string{"keyhole-verbs"}, args...)
		main()
	}
	if len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("exit codes %v, want [2 1] (a green run exits 0: no call)", got)
	}
	var stderr bytes.Buffer
	if code := exitCode(errors.New("boom"), &stderr); code != 1 || stderr.String() != "keyhole-verbs: boom\n" {
		t.Fatalf("exitCode = %d, %q", code, stderr.String())
	}
}

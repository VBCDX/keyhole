package main

import (
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The gate measures every file in the module except the ones in
// ci/coverage/exclusions, and `covercheck testonly` holds only the entries
// whose reason starts with "test-only" to the rule that no non-test build
// imports them. An entry with any other reason is held by nothing but review:
// it could name a file a shipped command compiles, and that file would leave
// the measured population while every gate stayed green. This file closes
// that gap from the toolchain's own answer: no file any command under cmd/
// compiles may be excluded, whatever its reason.

// excludedInBuild returns, sorted, the exclusion entries that name a file in
// compiled (module-relative, slash-separated paths).
func excludedInBuild(compiled map[string]bool, excl map[string]string) []string {
	var hit []string
	for p := range excl {
		if compiled[p] {
			hit = append(hit, p)
		}
	}
	sort.Strings(hit)
	return hit
}

func TestExcludedInBuild(t *testing.T) {
	compiled := map[string]bool{
		"cmd/keyhole/main.go":       true,
		"internal/store/store.go":   true,
		"internal/service/serve.go": true,
	}
	for _, tc := range []struct {
		name string
		excl map[string]string
		want []string
	}{
		{"none", map[string]string{}, nil},
		{"helpers outside the build", map[string]string{
			"internal/store/storetest/storetest.go": "test-only helper",
		}, nil},
		// The case testonly cannot see: the reason is not "test-only".
		{"a compiled file under another reason", map[string]string{
			"internal/store/storetest/storetest.go": "test-only helper",
			"cmd/keyhole/main.go":                   "generated",
		}, []string{"cmd/keyhole/main.go"}},
		// The reason does not matter: a test-only label does not make a
		// compiled file excludable.
		{"a compiled file under a test-only reason", map[string]string{
			"internal/store/store.go": "test-only, it says",
		}, []string{"internal/store/store.go"}},
		{"several, sorted", map[string]string{
			"internal/store/store.go": "x",
			"cmd/keyhole/main.go":     "y",
		}, []string{"cmd/keyhole/main.go", "internal/store/store.go"}},
		// A path is matched whole: a prefix or a sibling is not the file.
		{"a near miss", map[string]string{
			"cmd/keyhole/main.go.orig": "x",
			"internal/store/store":     "x",
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := excludedInBuild(compiled, tc.excl)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("excludedInBuild = %q, want %q", got, tc.want)
			}
		})
	}
}

// commandFiles asks `go list -deps` for every .go file the commands under
// cmd/ compile from this module, as module-relative paths: each package's
// GoFiles and CgoFiles, never its TestGoFiles or XTestGoFiles. A file that
// carries a //go:embed directive is in GoFiles like any other; the embedded
// assets are not Go and the profile never measures them. Only the host's
// default build is listed: a file behind a build tag or GOOS/GOARCH
// constraint the host doesn't satisfy is not seen (the README's Limits say
// the same of testonly).
func commandFiles(t *testing.T, root string) map[string]bool {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			var stderr string
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = string(ee.Stderr)
			}
			t.Fatalf("go %s: %v: %s", strings.Join(args, " "), err, stderr)
		}
		return string(out)
	}
	module := strings.TrimSpace(run("list", "-m"))
	format := `{{.ImportPath}}{{"\t"}}{{.Dir}}{{"\t"}}{{join .GoFiles " "}} {{join .CgoFiles " "}}`
	files := map[string]bool{}
	pkgs := 0
	for _, line := range strings.Split(strings.TrimSpace(run("list", "-deps", "-f", format, "./cmd/...")), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) != 3 {
			t.Fatalf("go list line %q: want IMPORTPATH<TAB>DIR<TAB>FILES", line)
		}
		if f[0] != module && !strings.HasPrefix(f[0], module+"/") {
			continue
		}
		pkgs++
		dir, err := filepath.Rel(root, f[1])
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range strings.Fields(f[2]) {
			files[filepath.ToSlash(filepath.Join(dir, name))] = true
		}
	}
	// A silent empty answer (a wrong directory, a broken toolchain) would
	// let the check below pass while checking nothing.
	if pkgs < 5 || !files["cmd/keyhole/main.go"] {
		t.Fatalf("go list -deps ./cmd/... found %d module packages and %d files, without cmd/keyhole/main.go: want the commands' whole closure", pkgs, len(files))
	}
	return files
}

// TestNoCommandCompilesAnExcludedFile: every file a command under cmd/
// compiles is measured. An exclusion naming one fails here, whatever its
// reason, so it cannot leave the gate's population without this test
// changing in the same review.
func TestNoCommandCompilesAnExcludedFile(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	excl, err := readExclusionReasons(filepath.Join(root, "ci", "coverage", "exclusions"))
	if err != nil {
		t.Fatalf("ci/coverage/exclusions: %v", err)
	}
	for _, p := range excludedInBuild(commandFiles(t, root), excl) {
		t.Errorf("ci/coverage/exclusions names %s (%q), but a command under cmd/ compiles it: a shipped file is measured, so remove the entry", p, excl[p])
	}
}

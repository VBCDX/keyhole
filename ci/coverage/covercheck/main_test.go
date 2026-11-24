package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "example.com/m"

// A profile as -coverpkg writes it: blk "a.go:1" appears in two test
// binaries, covered only in the second, and must count once, as covered.
const profile = `mode: atomic
example.com/m/a.go:1.1,2.2 3 0
example.com/m/a.go:3.1,4.2 2 1
example.com/m/b.go:1.1,2.2 5 0
example.com/m/a.go:1.1,2.2 3 4
example.com/m/helper/h.go:1.1,2.2 10 0
`

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// check runs covercheck over the given files' bodies; "" for a file means
// it isn't written at all (a missing file).
func check(t *testing.T, prof, floor, excl string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	path := func(name, body string) string {
		if body == "\x00missing" {
			return filepath.Join(dir, name)
		}
		return write(t, dir, name, body)
	}
	var out bytes.Buffer
	err := run([]string{
		"-profile", path("cover.out", prof),
		"-floor", path("floor", floor),
		"-exclusions", path("exclusions", excl),
		"-module", mod,
	}, &out)
	return out.String(), err
}

const helperExcluded = "# test helpers\nhelper/h.go\ttest code, exercised by the tests that use it\n"

func TestPassesAtOrAboveTheFloor(t *testing.T) {
	// Without the helper: a.go 5/5, b.go 0/5 → 50.0%.
	for _, floor := range []string{"50.0", "50", "49.9", "0"} {
		out, err := check(t, profile, floor+"\n", helperExcluded)
		if err != nil {
			t.Fatalf("floor %s: %v", floor, err)
		}
		if !strings.HasPrefix(out, "statement coverage 50.0% (5 of 10 statements; 1 files excluded)") {
			t.Fatalf("floor %s: %q", floor, out)
		}
		// Uncovered files are named with their counts; the excluded helper isn't.
		if !strings.Contains(out, "  b.go 5\n") || strings.Contains(out, "helper/h.go") || strings.Contains(out, "a.go ") {
			t.Fatalf("floor %s, the uncovered list: %q", floor, out)
		}
	}
}

func TestFailsBelowTheFloor(t *testing.T) {
	_, err := check(t, profile, "50.1\n", helperExcluded)
	if err == nil || err.Error() != "coverage 50.0% is below the floor 50.1%" {
		t.Fatalf("err %v", err)
	}
	// The exclusion is what lifts it: with the helper measured it's 25.0%.
	_, err = check(t, profile, "50.0\n", "")
	if err == nil || !strings.Contains(err.Error(), "coverage 25.0% is below the floor 50.0%") {
		t.Fatalf("without the exclusion: %v", err)
	}
}

// 2 of 3 statements is 66.66…%: rounded down to 66.6, so a floor of 66.7
// fails. Rounding to nearest would let it pass.
func TestRoundsDown(t *testing.T) {
	p := "mode: set\nexample.com/m/a.go:1.1,2.2 2 1\nexample.com/m/a.go:3.1,4.2 1 0\n"
	if _, err := check(t, p, "66.6\n", ""); err != nil {
		t.Fatalf("66.6: %v", err)
	}
	if _, err := check(t, p, "66.7\n", ""); err == nil {
		t.Fatal("66.7 passed")
	}
}

func TestRefusesABadProfile(t *testing.T) {
	for name, c := range map[string]struct{ prof, want string }{
		"missing":       {"\x00missing", "profile: "},
		"empty":         {"", "profile: empty"},
		"no mode line":  {"example.com/m/a.go:1.1,2.2 1 1\n", "profile: line 1 is not a mode line"},
		"no blocks":     {"mode: set\n\n", "profile: no blocks"},
		"one field":     {"mode: set\nexample.com/m/a.go:1.1,2.2 1\n", "profile: line 2 is malformed"},
		"no position":   {"mode: set\na.go 1 1\n", "profile: line 2 is malformed"},
		"no space":      {"mode: set\nexample.com/m/a.go:1.1,2.2\n", "profile: line 2 is malformed"},
		"bad stmts":     {"mode: set\nexample.com/m/a.go:1.1,2.2 x 1\n", "profile: line 2 is malformed"},
		"bad count":     {"mode: set\nexample.com/m/a.go:1.1,2.2 1 y\n", "profile: line 2 is malformed"},
		"negative":      {"mode: set\nexample.com/m/a.go:1.1,2.2 -1 1\n", "profile: line 2 is malformed"},
		"neg count":     {"mode: set\nexample.com/m/a.go:1.1,2.2 1 -1\n", "profile: line 2 is malformed"},
		"three numbers": {"mode: set\nexample.com/m/a.go:1.1,2.2 1 1 1\n", "profile: line 2 is malformed"},
	} {
		_, err := check(t, c.prof, "0\n", "")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
}

// A profile line longer than the default scanner buffer still reads.
func TestReadsLongLines(t *testing.T) {
	long := "example.com/m/" + strings.Repeat("d/", 40000) + "a.go:1.1,2.2 1 1\n"
	if _, err := check(t, "mode: set\n"+long, "100\n", ""); err != nil {
		t.Fatal(err)
	}
	// Past the 1 MiB cap the scanner fails, and so does the gate.
	tooLong := "example.com/m/" + strings.Repeat("d/", 600000) + "a.go:1.1,2.2 1 1\n"
	if _, err := check(t, "mode: set\n"+tooLong, "0\n", ""); err == nil || !strings.Contains(err.Error(), "profile: ") {
		t.Fatalf("an over-long line: %v", err)
	}
}

func TestRefusesABadFloor(t *testing.T) {
	for _, c := range []struct{ floor, want string }{
		{"\x00missing", "floor: "},
		{"", "floor: "},
		{"# only a comment\n", "must hold exactly one percentage, found 0"},
		{"80\n90\n", "must hold exactly one percentage, found 2"},
		{"84.85\n", "not a percentage with at most one decimal"},
		{"84.\n", "not a percentage with at most one decimal"},
		{".5\n", "not a percentage with at most one decimal"},
		{"abc\n", "not a percentage with at most one decimal"},
		{"8a.5\n", "not a percentage with at most one decimal"},
		{"84.x\n", "not a percentage with at most one decimal"},
		{"84.-\n", "not a percentage with at most one decimal"},
		{"100.1\n", "not between 0 and 100"},
		{"101\n", "not between 0 and 100"},
		{"-1\n", "not between 0 and 100"},
	} {
		_, err := check(t, profile, c.floor, "")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("floor %q: %v (want %q)", c.floor, err, c.want)
		}
	}
	// 100.0 is a valid floor (and fails here, at 25.0%).
	if _, err := check(t, profile, "100.0\n", ""); err == nil || !strings.Contains(err.Error(), "below the floor 100.0%") {
		t.Fatalf("100.0: %v", err)
	}
}

func TestRefusesABadExclusion(t *testing.T) {
	for _, c := range []struct{ excl, want string }{
		{"\x00missing", "exclusions: "},
		{"helper/h.go\n", "line 1: want PATH<TAB>REASON"},
		{"helper/h.go\t  \n", "line 1: want PATH<TAB>REASON"},
		{"\treason\n", "is not one exact file path"},
		{"helper/\ta directory\n", "is not one exact file path"},
		{"helper/*.go\ta glob\n", "is not one exact file path"},
		{"helper/h?.go\ta glob\n", "is not one exact file path"},
		{"helper/[h].go\ta glob\n", "is not one exact file path"},
		{"/abs/h.go\tabsolute\n", "is not one exact file path"},
		{"helper/h.go\tone\nhelper/h.go\ttwo\n", "line 2: helper/h.go is listed twice"},
		{"gone.go\tno longer exists\n", "not in the profile (stale): gone.go"},
	} {
		_, err := check(t, profile, "0\n", c.excl)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("exclusions %q: %v (want %q)", c.excl, err, c.want)
		}
	}
	// Every file excluded: nothing left to measure is an error, not 100%.
	all := "a.go\tx\nb.go\tx\nhelper/h.go\tx\n"
	if _, err := check(t, profile, "0\n", all); err == nil || !strings.Contains(err.Error(), "no statements left") {
		t.Fatalf("all excluded: %v", err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"-profile", "p"},
		{"-profile", "p", "-floor", "f", "-exclusions", "e"},
		{"-profile", "p", "-floor", "f", "-exclusions", "e", "-module", "m", "extra"},
		{"-nope"},
	} {
		if err := run(args, &bytes.Buffer{}); err == nil || !strings.HasPrefix(err.Error(), "usage: covercheck") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// main passes run's error to stderr and exits 1; on success it returns.
func TestMain_(t *testing.T) {
	dir := t.TempDir()
	prof := write(t, dir, "cover.out", profile)
	floor := write(t, dir, "floor", "50.0\n")
	excl := write(t, dir, "exclusions", helperExcluded)
	savedArgs, savedExit, savedStderr := os.Args, exit, stderr
	t.Cleanup(func() { os.Args, exit, stderr = savedArgs, savedExit, savedStderr })
	code := -1
	exit = func(c int) { code = c }
	var errOut bytes.Buffer
	stderr = &errOut

	os.Args = []string{"covercheck", "-profile", prof, "-floor", floor, "-exclusions", excl, "-module", mod}
	main()
	if code != -1 || errOut.Len() != 0 {
		t.Fatalf("a pass exited %d, stderr %q", code, errOut.String())
	}
	os.Args = []string{"covercheck", "-profile", prof, "-floor", write(t, dir, "high", "99\n"), "-exclusions", excl, "-module", mod}
	main()
	if code != 1 || errOut.String() != "covercheck: coverage 50.0% is below the floor 99.0%\n" {
		t.Fatalf("a fail exited %d, stderr %q", code, errOut.String())
	}
}

// A first line past the scanner's cap is a read error, not "empty".
func TestRefusesAnOverLongFirstLine(t *testing.T) {
	_, err := check(t, strings.Repeat("m", 1100000)+"\n", "0\n", "")
	if err == nil || !strings.HasPrefix(err.Error(), "profile: ") || strings.Contains(err.Error(), "empty") {
		t.Fatalf("err %v", err)
	}
}

// Files with the same uncovered count are listed by name.
func TestListsTiesByName(t *testing.T) {
	p := "mode: set\nexample.com/m/z.go:1.1,2.2 2 0\nexample.com/m/y.go:1.1,2.2 2 0\nexample.com/m/x.go:1.1,2.2 4 1\n"
	out, err := check(t, p, "0\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "  y.go 2\n  z.go 2\n") {
		t.Fatalf("order: %q", out)
	}
}

// A block covered in one test binary stays covered whatever order the
// binaries' lines come in: covered first, then a zero count, is covered.
func TestMergesCoveredFirst(t *testing.T) {
	p := "mode: atomic\nexample.com/m/a.go:1.1,2.2 2 5\nexample.com/m/a.go:1.1,2.2 2 0\nexample.com/m/a.go:3.1,4.2 2 0\n"
	out, err := check(t, p, "50.0\n", "")
	if err != nil || !strings.HasPrefix(out, "statement coverage 50.0% (2 of 4 statements;") {
		t.Fatalf("%q, %v", out, err)
	}
}

// ratchetRun writes the four files and runs `covercheck ratchet`.
func ratchetRun(t *testing.T, floor, baseFloor, excl, baseExcl string, extra ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	path := func(name, body string) string {
		if body == "\x00missing" {
			return filepath.Join(dir, name)
		}
		return write(t, dir, name, body)
	}
	var out bytes.Buffer
	args := append([]string{"ratchet",
		"-floor", path("floor", floor), "-base-floor", path("base-floor", baseFloor),
		"-exclusions", path("excl", excl), "-base-exclusions", path("base-excl", baseExcl)}, extra...)
	err := run(args, &out)
	return out.String(), err
}

const twoExcl = "a.go\treason a\nb.go\treason b\n"
const oneExcl = "a.go\treason a\n"

func TestRatchetFloorNeverGoesDown(t *testing.T) {
	for _, c := range []struct{ floor, base string }{{"85.9\n", "85.9\n"}, {"86.0\n", "85.9\n"}, {"100\n", "0\n"}} {
		if out, err := ratchetRun(t, c.floor, c.base, oneExcl, oneExcl); err != nil || !strings.HasPrefix(out, "floor ") {
			t.Errorf("%q over %q: %q, %v", c.floor, c.base, out, err)
		}
	}
	_, err := ratchetRun(t, "85.8\n", "85.9\n", oneExcl, oneExcl)
	if err == nil || err.Error() != "the floor goes down, 85.9% → 85.8%: it is a ratchet and is never lowered" {
		t.Fatalf("a lower floor: %v", err)
	}
}

func TestRatchetNewExclusionNeedsItsOwnReview(t *testing.T) {
	out, err := ratchetRun(t, "85.9\n", "85.9\n", twoExcl, oneExcl)
	if err == nil || !strings.Contains(err.Error(), "this PR adds 1 exclusion(s): b.go") || !strings.Contains(out, "NEW EXCLUSIONS: b.go\n") {
		t.Fatalf("an added exclusion: %q, %v", out, err)
	}
	out, err = ratchetRun(t, "85.9\n", "85.9\n", twoExcl, oneExcl, "-allow-new-exclusions")
	if err != nil || !strings.Contains(out, "NEW EXCLUSIONS: b.go\n") {
		t.Fatalf("an added exclusion, allowed: %q, %v", out, err)
	}
	// Removing one is fine: more is measured.
	out, err = ratchetRun(t, "85.9\n", "85.9\n", oneExcl, twoExcl)
	if err != nil || strings.Contains(out, "NEW EXCLUSIONS") || !strings.Contains(out, "1 exclusions (base 2)") {
		t.Fatalf("a removed exclusion: %q, %v", out, err)
	}
}

func TestRatchetRefusesBadInput(t *testing.T) {
	for _, c := range []struct{ floor, base, excl, baseExcl, want string }{
		{"x\n", "85\n", oneExcl, oneExcl, "floor: "},
		{"85\n", "x\n", oneExcl, oneExcl, "base floor: "},
		{"85\n", "85\n", "a.go\n", oneExcl, "exclusions: line 1"},
		{"85\n", "85\n", oneExcl, "a.go\n", "base exclusions: line 1"},
		{"85\n", "\x00missing", oneExcl, oneExcl, "base floor: "},
	} {
		if _, err := ratchetRun(t, c.floor, c.base, c.excl, c.baseExcl); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, args := range [][]string{{"ratchet"}, {"ratchet", "-floor", "f"}, {"ratchet", "-nope"},
		{"ratchet", "-floor", "a", "-base-floor", "b", "-exclusions", "c", "-base-exclusions", "d", "extra"}} {
		if err := run(args, &bytes.Buffer{}); err == nil || !strings.HasPrefix(err.Error(), "usage: covercheck ratchet") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// testOnlyRun runs `covercheck testonly` with list as its stdin.
func testOnlyRun(t *testing.T, excl, list string) (string, error) {
	t.Helper()
	saved := stdin
	t.Cleanup(func() { stdin = saved })
	stdin = strings.NewReader(list)
	var out bytes.Buffer
	err := run([]string{"testonly", "-exclusions", write(t, t.TempDir(), "excl", excl), "-module", mod}, &out)
	return out.String(), err
}

const helperExcl = "h/h.go\ttest-only helper\nmain.go\ta reason that isn't test-only\n"

func TestTestOnlyRefusesAProductionImport(t *testing.T) {
	clean := "example.com/m\nexample.com/m/h example.com/m/h2 fmt\nexample.com/m/p fmt os\n"
	out, err := testOnlyRun(t, helperExcl, clean)
	if err != nil || out != "1 test-only excluded package(s), imported by no non-test build of the 3 packages\n" {
		t.Fatalf("clean: %q, %v", out, err)
	}
	bad := clean + "example.com/m/q fmt example.com/m/h\n"
	if _, err := testOnlyRun(t, helperExcl, bad); err == nil || err.Error() != "a non-test build imports a test-only excluded package: example.com/m/q imports example.com/m/h" {
		t.Fatalf("a production import: %v", err)
	}
	// A test-only file at the module root names the root package.
	rootExcl := "h.go\ttest-only helper at the root\n"
	if _, err := testOnlyRun(t, rootExcl, "example.com/m\nexample.com/m/p example.com/m\n"); err == nil || !strings.Contains(err.Error(), "example.com/m/p imports example.com/m") {
		t.Fatalf("a root helper: %v", err)
	}
}

func TestTestOnlyFailsClosed(t *testing.T) {
	for _, c := range []struct{ excl, list, want string }{
		{helperExcl, "", "go list output: no packages"},
		{helperExcl, "\n\n", "go list output: no packages"},
		{helperExcl, "example.com/m/p fmt\n", "test-only exclusion example.com/m/h is not a package in the go list output"},
		{helperExcl, strings.Repeat("x", 1100000) + "\n", "go list output: "},
		{"h/h.go\n", "example.com/m/h\n", "exclusions: line 1"},
	} {
		if _, err := testOnlyRun(t, c.excl, c.list); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%q: %v (want %q)", c.list[:min(len(c.list), 30)], err, c.want)
		}
	}
	for _, args := range [][]string{{"testonly"}, {"testonly", "-exclusions", "e"}, {"testonly", "-nope"},
		{"testonly", "-exclusions", "e", "-module", "m", "extra"}} {
		if err := run(args, &bytes.Buffer{}); err == nil || !strings.HasPrefix(err.Error(), "usage: covercheck testonly") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// One test-only package may import another (storetest-style helpers build
// on each other); only a non-test package importing one fails.
func TestTestOnlyHelpersMayImportEachOther(t *testing.T) {
	excl := "h/h.go\ttest-only one\nh2/h.go\ttest-only two\n"
	list := "example.com/m/h example.com/m/h2\nexample.com/m/h2 fmt\nexample.com/m/p fmt\n"
	if out, err := testOnlyRun(t, excl, list); err != nil || !strings.HasPrefix(out, "2 test-only excluded package(s)") {
		t.Fatalf("%q, %v", out, err)
	}
}

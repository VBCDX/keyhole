// Command covercheck is the CI coverage gate: it reads a Go cover profile
// (`go test -coverprofile`, any mode), drops the files listed in a reviewed
// exclusions file, and fails when the statement coverage that is left is
// below the floor.
//
//	covercheck -profile FILE -floor FILE -exclusions FILE -module PATH
//	covercheck ratchet -floor FILE -base-floor FILE -exclusions FILE -base-exclusions FILE [-allow-new-exclusions]
//	covercheck testonly -exclusions FILE -module PATH < (go list -f '{{.ImportPath}}{{range .Imports}} {{.}}{{end}}' ./...)
//
// The gate fails closed: a missing, empty or malformed profile, a floor or
// exclusions file that doesn't parse, or an exclusion naming a file that
// isn't in the profile (a stale entry) is an error, never a pass.
//
// ratchet compares a pull request's floor and exclusions with its base
// branch's: a lower floor fails, and so does a new exclusion unless the PR
// is marked for that review (-allow-new-exclusions).
//
// testonly checks the exclusions whose reason starts "test-only": no
// package outside the excluded test-only packages may import them in a
// non-test build, or real code would sit under an exclusion.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(stderr, "covercheck:", err)
		exit(1)
	}
}

// exit, stderr and stdin are variables so a test can run main in-process.
var (
	exit             = os.Exit
	stderr io.Writer = os.Stderr
	stdin  io.Reader = os.Stdin
)

// ratchet fails when the PR's floor is below its base's, or when the PR
// adds an exclusion the base doesn't have (unless allowed). Removed
// exclusions are fine: more is measured.
func ratchet(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("covercheck ratchet", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorFile := fs.String("floor", "", "the PR's floor file")
	baseFloorFile := fs.String("base-floor", "", "the base branch's floor file")
	exclusionsFile := fs.String("exclusions", "", "the PR's exclusions file")
	baseExclusionsFile := fs.String("base-exclusions", "", "the base branch's exclusions file")
	allowNew := fs.Bool("allow-new-exclusions", false, "the PR is marked for an exclusion review")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *floorFile == "" || *baseFloorFile == "" || *exclusionsFile == "" || *baseExclusionsFile == "" {
		return errors.New("usage: covercheck ratchet -floor FILE -base-floor FILE -exclusions FILE -base-exclusions FILE [-allow-new-exclusions]")
	}
	floor, err := readFloor(*floorFile)
	if err != nil {
		return err
	}
	baseFloor, err := readFloor(*baseFloorFile)
	if err != nil {
		return fmt.Errorf("base %w", err)
	}
	excl, err := readExclusions(*exclusionsFile)
	if err != nil {
		return err
	}
	baseExcl, err := readExclusions(*baseExclusionsFile)
	if err != nil {
		return fmt.Errorf("base %w", err)
	}
	if floor < baseFloor {
		return fmt.Errorf("the floor goes down, %s%% → %s%%: it is a ratchet and is never lowered", floorText(baseFloor), floorText(floor))
	}
	var added []string
	for p := range excl {
		if !baseExcl[p] {
			added = append(added, p)
		}
	}
	sort.Strings(added)
	fmt.Fprintf(stdout, "floor %s%% (base %s%%); %d exclusions (base %d)\n", floorText(floor), floorText(baseFloor), len(excl), len(baseExcl))
	if len(added) > 0 {
		fmt.Fprintf(stdout, "NEW EXCLUSIONS: %s\n", strings.Join(added, ", "))
		if !*allowNew {
			return fmt.Errorf("this PR adds %d exclusion(s): %s; an exclusion needs its own reviewed PR, marked for that review", len(added), strings.Join(added, ", "))
		}
	}
	return nil
}

// testOnly reads `go list -f '{{.ImportPath}}{{range .Imports}} {{.}}{{end}}'`
// (a non-test build: no test imports) and fails when a package that isn't
// itself one of the test-only excluded packages imports one.
func testOnly(args []string, in io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("covercheck testonly", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	exclusionsFile := fs.String("exclusions", "", "the exclusions file")
	module := fs.String("module", "", "the module path")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *exclusionsFile == "" || *module == "" {
		return errors.New("usage: covercheck testonly -exclusions FILE -module PATH < go-list-output")
	}
	reasons, err := readExclusionReasons(*exclusionsFile)
	if err != nil {
		return err
	}
	helpers := map[string]bool{}
	for p, reason := range reasons {
		if strings.HasPrefix(reason, "test-only") {
			dir := p
			if i := strings.LastIndex(p, "/"); i >= 0 {
				dir = p[:i]
			} else {
				dir = ""
			}
			helpers[strings.TrimSuffix(*module+"/"+dir, "/")] = true
		}
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var bad []string
	pkgs := 0
	listed := map[string]bool{}
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		pkgs++
		listed[f[0]] = true
		if helpers[f[0]] {
			continue
		}
		for _, imp := range f[1:] {
			if helpers[imp] {
				bad = append(bad, f[0]+" imports "+imp)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("go list output: %w", err)
	}
	if pkgs == 0 {
		return errors.New("go list output: no packages")
	}
	for h := range helpers {
		if !listed[h] {
			return fmt.Errorf("test-only exclusion %s is not a package in the go list output", h)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("a non-test build imports a test-only excluded package: %s", strings.Join(bad, "; "))
	}
	fmt.Fprintf(stdout, "%d test-only excluded package(s), imported by no non-test build of the %d packages\n", len(helpers), pkgs)
	return nil
}

func run(args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "ratchet" {
		return ratchet(args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "testonly" {
		return testOnly(args[1:], stdin, stdout)
	}
	fs := flag.NewFlagSet("covercheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := fs.String("profile", "", "the cover profile")
	floorFile := fs.String("floor", "", "the file holding the floor, a percentage")
	exclusionsFile := fs.String("exclusions", "", "the reviewed exclusions file")
	module := fs.String("module", "", "the module path, stripped from profile file names")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *profile == "" || *floorFile == "" || *exclusionsFile == "" || *module == "" {
		return errors.New("usage: covercheck -profile FILE -floor FILE -exclusions FILE -module PATH")
	}
	floor, err := readFloor(*floorFile)
	if err != nil {
		return err
	}
	excluded, err := readExclusions(*exclusionsFile)
	if err != nil {
		return err
	}
	f, err := os.Open(*profile)
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	defer f.Close()
	blocks, err := readProfile(f, *module)
	if err != nil {
		return err
	}
	r, err := measure(blocks, excluded)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "statement coverage %s%% (%d of %d statements; %d files excluded); floor %s%%\n",
		tenths(r.covered, r.total), r.covered, r.total, len(excluded), floorText(floor))
	if len(r.uncovered) > 0 {
		fmt.Fprintln(stdout, "files with uncovered statements (count):")
		for _, u := range r.uncovered {
			fmt.Fprintf(stdout, "  %s %d\n", u.file, u.n)
		}
	}
	// Compare in tenths of a percent, rounded down, so 84.79% is below 84.8.
	if pct10(r.covered, r.total) < floor {
		return fmt.Errorf("coverage %s%% is below the floor %s%%", tenths(r.covered, r.total), floorText(floor))
	}
	return nil
}

// readFloor reads a percentage with at most one decimal (e.g. "84.8"),
// returned in tenths of a percent. Comments (#) and blank lines are skipped;
// exactly one value must be left.
func readFloor(path string) (int64, error) {
	lines, err := contentLines(path)
	if err != nil {
		return 0, fmt.Errorf("floor: %w", err)
	}
	if len(lines) != 1 {
		return 0, fmt.Errorf("floor: %s must hold exactly one percentage, found %d values", path, len(lines))
	}
	v := lines[0].text
	whole, frac, hasFrac := strings.Cut(v, ".")
	if whole == "" || (hasFrac && len(frac) != 1) {
		return 0, fmt.Errorf("floor: %q is not a percentage with at most one decimal", v)
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("floor: %q is not a percentage with at most one decimal", v)
	}
	var d int64
	if hasFrac {
		if d, err = strconv.ParseInt(frac, 10, 64); err != nil || d < 0 {
			return 0, fmt.Errorf("floor: %q is not a percentage with at most one decimal", v)
		}
	}
	t := w*10 + d
	if w < 0 || t > 1000 {
		return 0, fmt.Errorf("floor: %q is not between 0 and 100", v)
	}
	return t, nil
}

// readExclusions reads "PATH<TAB>REASON" lines: an exact module-relative
// file path and why it isn't measured. No globs or directories: a path
// ending in "/" or holding "*", "?" or "[" is refused, as is an entry
// without a reason or a path listed twice.
func readExclusions(path string) (map[string]bool, error) {
	reasons, err := readExclusionReasons(path)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for p := range reasons {
		out[p] = true
	}
	return out, nil
}

// readExclusionReasons is readExclusions with each entry's reason.
func readExclusionReasons(path string) (map[string]string, error) {
	lines, err := contentLines(path)
	if err != nil {
		return nil, fmt.Errorf("exclusions: %w", err)
	}
	out := map[string]string{}
	for _, l := range lines {
		p, reason, ok := strings.Cut(l.text, "\t")
		if !ok || strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("exclusions: line %d: want PATH<TAB>REASON", l.n)
		}
		if p == "" || strings.HasSuffix(p, "/") || strings.ContainsAny(p, "*?[") || strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("exclusions: line %d: %q is not one exact file path", l.n, p)
		}
		if _, dup := out[p]; dup {
			return nil, fmt.Errorf("exclusions: line %d: %s is listed twice", l.n, p)
		}
		out[p] = strings.TrimSpace(reason)
	}
	return out, nil
}

type line struct {
	n    int
	text string
}

// contentLines returns the lines that aren't blank or a # comment, trimmed
// of trailing white space.
func contentLines(path string) ([]line, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []line
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, " \r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		out = append(out, line{i + 1, l})
	}
	return out, nil
}

type block struct {
	file  string
	stmts int64
	hit   bool
}

// readProfile reads a cover profile. The first line is "mode: X"; each other
// line is "FILE:START,END STMTS COUNT". With -coverpkg one block appears once
// per test binary, so blocks are merged by position: covered if any count
// is above zero, its statements counted once.
func readProfile(r io.Reader, module string) (map[string]*block, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("profile: %w", err)
		}
		return nil, errors.New("profile: empty")
	}
	if !strings.HasPrefix(sc.Text(), "mode: ") {
		return nil, errors.New("profile: line 1 is not a mode line")
	}
	blocks := map[string]*block{}
	n := 1
	for sc.Scan() {
		n++
		t := sc.Text()
		if t == "" {
			continue
		}
		pos, rest, ok := strings.Cut(t, " ")
		fields := strings.Fields(rest)
		colon := strings.LastIndex(pos, ":")
		if !ok || len(fields) != 2 || colon <= 0 {
			return nil, fmt.Errorf("profile: line %d is malformed", n)
		}
		stmts, err1 := strconv.ParseInt(fields[0], 10, 64)
		count, err2 := strconv.ParseInt(fields[1], 10, 64)
		if err1 != nil || err2 != nil || stmts < 0 || count < 0 {
			return nil, fmt.Errorf("profile: line %d is malformed", n)
		}
		file := strings.TrimPrefix(pos[:colon], module+"/")
		if b := blocks[pos]; b != nil {
			b.hit = b.hit || count > 0
			continue
		}
		blocks[pos] = &block{file: file, stmts: stmts, hit: count > 0}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if len(blocks) == 0 {
		return nil, errors.New("profile: no blocks")
	}
	return blocks, nil
}

type uncovered struct {
	file string
	n    int64
}

type result struct {
	covered, total int64
	uncovered      []uncovered
}

// measure totals the statements outside the excluded files. An exclusion
// that names no file in the profile is stale and refused.
func measure(blocks map[string]*block, excluded map[string]bool) (result, error) {
	seen := map[string]bool{}
	missing := map[string]int64{}
	var r result
	for _, b := range blocks {
		if excluded[b.file] {
			seen[b.file] = true
			continue
		}
		r.total += b.stmts
		if b.hit {
			r.covered += b.stmts
		} else if b.stmts > 0 {
			missing[b.file] += b.stmts
		}
	}
	var stale []string
	for p := range excluded {
		if !seen[p] {
			stale = append(stale, p)
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		return result{}, fmt.Errorf("exclusions: not in the profile (stale): %s", strings.Join(stale, ", "))
	}
	if r.total == 0 {
		return result{}, errors.New("profile: no statements left after the exclusions")
	}
	for f, n := range missing {
		r.uncovered = append(r.uncovered, uncovered{f, n})
	}
	sort.Slice(r.uncovered, func(i, j int) bool {
		if r.uncovered[i].n != r.uncovered[j].n {
			return r.uncovered[i].n > r.uncovered[j].n
		}
		return r.uncovered[i].file < r.uncovered[j].file
	})
	return r, nil
}

// pct10 is covered/total in tenths of a percent, rounded down.
func pct10(covered, total int64) int64 { return covered * 1000 / total }

func tenths(covered, total int64) string { return floorText(pct10(covered, total)) }

func floorText(t int64) string { return fmt.Sprintf("%d.%d", t/10, t%10) }

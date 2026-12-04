// Command keyhole-verbs checks that the commands the documentation names are
// commands the release's own help tree lists, and that the recorded tree is the
// build being released.
//
// It reads the help text from a file and never runs the binary: this module
// forbids os/exec (internal/egress), so the caller captures `keyhole help` in
// the shell and passes the file here. `go test ./...` runs the documentation
// half on every pull request against the recorded tree; the release job runs
// the whole check against the binary it just built.
//
//	go run ./cmd/keyhole-verbs --help-file F --docs . \
//		--fixture cmd/keyhole-verbs/testdata/release-help.json --check
//	go run ./cmd/keyhole-verbs --help-file F --docs . \
//		--fixture cmd/keyhole-verbs/testdata/release-help.json \
//		--write --source "keyhole <version>"
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// fixture is the recorded help tree: the release it was captured from, and
// every command that release's `keyhole help` lists, sorted.
type fixture struct {
	Source   string   `json:"source"`
	Commands []string `json:"commands"`
}

// mention is one `keyhole <words>` a page names, and where.
type mention struct {
	File  string
	Line  int
	Words []string
}

var (
	// A help line is two spaces, then a command: lowercase words, each of which
	// may offer alternatives (`disable|enable`). A flag, a placeholder or a
	// comma stops the match, and a description's continuation line does not
	// start that far left.
	helpLine = regexp.MustCompile(`^  ([a-z][a-z0-9-]*(?:\|[a-z][a-z0-9-]*)*(?: [a-z][a-z0-9-]*(?:\|[a-z][a-z0-9-]*)*)*)`)
	// A word in a mention has the same shape, so `--org`, `<ORG>` and a path
	// stop it.
	mentionWord = regexp.MustCompile(`^[a-z][a-z0-9-]*(?:\|[a-z][a-z0-9-]*)*`)
	// inlineCode is a code span on one line. Only spans and fenced blocks are
	// read: prose is not a command, so a page can say "`keyhole` has no
	// `bootstrap`" without naming one.
	inlineCode = regexp.MustCompile("`([^`\n]+)`")
)

// errUsage marks a bad invocation, which exits 2 rather than 1.
var errUsage = errors.New("usage")

// marshalFixture is json.MarshalIndent. A value of this shape cannot fail to
// encode, so the tests replace it to reach the error path.
var marshalFixture = json.MarshalIndent

// exit is os.Exit; the tests replace it to run main itself.
var exit = os.Exit

func main() {
	if code := exitCode(run(os.Args[1:], os.Stdout, os.Stderr), os.Stderr); code != 0 {
		exit(code)
	}
}

// exitCode reports err on stderr and is the process's exit status: 0 for none,
// 2 for a usage error, 1 for any other.
func exitCode(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "keyhole-verbs:", err)
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keyhole-verbs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keyhole-verbs --help-file F --docs DIR --fixture F [--write --source RELEASE | --check [--source RELEASE]]")
		fs.PrintDefaults()
	}
	helpFile := fs.String("help-file", "", "a file holding `keyhole help`'s output")
	docs := fs.String("docs", "", "the repository root: README.md, docs/ and the npm README")
	fixPath := fs.String("fixture", "", "the recorded help tree (JSON)")
	source := fs.String("source", "", `the release: "keyhole <version>"`)
	write := fs.Bool("write", false, "write the fixture from --help-file, then check it")
	checkFlag := fs.Bool("check", false, "check the docs and the recorded tree (the default)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	if *write && *checkFlag {
		return fmt.Errorf("%w: --write and --check are exclusive", errUsage)
	}
	if *helpFile == "" || *docs == "" || *fixPath == "" {
		return fmt.Errorf("%w: --help-file, --docs and --fixture are required", errUsage)
	}
	if *write {
		if err := writeFixture(*helpFile, *fixPath, *source); err != nil {
			return err
		}
	}
	cmds, err := check(*docs, *helpFile, *fixPath, *source)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "keyhole-verbs: %d commands; the docs name only those\n", len(cmds))
	return nil
}

// writeFixture records --help-file's command list as the release named by
// source. It refuses an empty tree: a fixture written from a broken capture
// would make every later check agree with nothing.
func writeFixture(helpFile, path, source string) error {
	if fields := strings.Fields(source); len(fields) != 2 || fields[0] != "keyhole" {
		return fmt.Errorf("%w: --write needs --source \"keyhole <version>\", not %q", errUsage, source)
	}
	text, err := os.ReadFile(helpFile)
	if err != nil {
		return fmt.Errorf("read the help text: %w", err)
	}
	cmds := helpCommands(string(text))
	if len(cmds) == 0 {
		return fmt.Errorf("%s lists no command: refusing to write an empty tree", helpFile)
	}
	b, err := marshalFixture(fixture{Source: source, Commands: cmds}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode the recorded tree: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// check is the gate: this build's help, the recorded tree and the pages must
// agree, and every input must be non-empty. It returns the build's commands.
func check(root, helpFile, fixPath, source string) ([]string, error) {
	text, err := os.ReadFile(helpFile)
	if err != nil {
		return nil, fmt.Errorf("read the help text: %w", err)
	}
	have := helpCommands(string(text))
	if len(have) == 0 {
		return nil, fmt.Errorf("%s lists no command: refusing to pass on an empty help tree", helpFile)
	}
	b, err := os.ReadFile(fixPath)
	if err != nil {
		return nil, fmt.Errorf("read the recorded tree: %w", err)
	}
	var fix fixture
	if err := json.Unmarshal(b, &fix); err != nil {
		return nil, fmt.Errorf("%s is not the recorded tree: %w", fixPath, err)
	}
	if len(fix.Commands) == 0 {
		return nil, fmt.Errorf("%s lists no command: write it from the release's help", fixPath)
	}
	if source != "" && fix.Source != source {
		return nil, fmt.Errorf("%s records %q, but this build is %q: regenerate it in the release commit", fixPath, fix.Source, source)
	}
	recorded := append([]string(nil), fix.Commands...)
	sort.Strings(recorded)
	if !slicesEqual(recorded, have) {
		return nil, fmt.Errorf("%s and this build's help differ: the build lists %s; the recorded tree lists %s",
			fixPath, quote(have), quote(recorded))
	}
	names, err := pages(root)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(have))
	for _, c := range have {
		known[c] = true
	}
	var bad []string
	seen := 0
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for _, m := range pageMentions(name, data) {
			seen++
			if _, ok := resolve(m.Words, known); !ok {
				bad = append(bad, fmt.Sprintf("%s:%d: keyhole %s", m.File, m.Line, strings.Join(m.Words, " ")))
			}
		}
	}
	if seen == 0 {
		return nil, fmt.Errorf("%s: no page names a `keyhole <command>`: refusing to pass on an empty scan", root)
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("the docs name %d command(s) this release does not list:\n\t%s", len(bad), strings.Join(bad, "\n\t"))
	}
	return have, nil
}

// pages is the tracked text a stranger reads: the root README, every page under
// docs/, and the README the npm package shows. A missing one is an error, so a
// rename cannot silently shrink what the gate reads.
func pages(root string) ([]string, error) {
	out := make([]string, 0, 3)
	for _, p := range []string{
		filepath.Join(root, "README.md"),
		filepath.Join(root, "internal", "npmreadme", "README.md"),
	} {
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("the page %s: %w", p, err)
		}
		out = append(out, p)
	}
	dir := filepath.Join(root, "docs")
	n := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".md") {
			out = append(out, p)
			n++
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", dir, err)
	}
	if n == 0 {
		return nil, fmt.Errorf("%s holds no page: refusing to pass on an empty doc set", dir)
	}
	sort.Strings(out)
	return out, nil
}

// helpCommands is every command the help text lists, `command` and
// `command subcommand` alike.
func helpCommands(text string) []string {
	set := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		m := helpLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, c := range expand(strings.Fields(m[1])) {
			set[c] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// pageMentions is every `keyhole <words>` a page names, from its fenced blocks
// and its inline code spans only.
func pageMentions(path string, data []byte) []mention {
	var out []mention
	fenced := false
	for i, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		spans := []string{line}
		if !fenced {
			spans = nil
			for _, m := range inlineCode.FindAllStringSubmatch(line, -1) {
				spans = append(spans, m[1])
			}
		}
		for _, span := range spans {
			for _, words := range spanMentions(span) {
				out = append(out, mention{File: path, Line: i + 1, Words: words})
			}
		}
	}
	return out
}

// spanMentions is every `keyhole <words>` in one line or span. A `keyhole` that
// continues a name (`@vbcdx/keyhole`, `vbcdx-keyhole`, `keyhole-server`) is not
// one, and neither is a bare `keyhole` with no command after it.
func spanMentions(span string) [][]string {
	var out [][]string
	for from := 0; ; {
		i := strings.Index(span[from:], "keyhole")
		if i < 0 {
			return out
		}
		at := from + i
		from = at + len("keyhole")
		if at > 0 && nameByte(span[at-1]) {
			continue
		}
		if from < len(span) && span[from] != ' ' && span[from] != '\t' {
			continue
		}
		rest := strings.TrimLeft(span[from:], " \t")
		var words []string
		for {
			w := mentionWord.FindString(rest)
			if w == "" {
				break
			}
			words = append(words, w)
			rest = rest[len(w):]
			trimmed := strings.TrimLeft(rest, " \t")
			if trimmed == rest {
				break
			}
			rest = trimmed
		}
		if len(words) > 0 {
			for _, c := range expand(words) {
				out = append(out, strings.Fields(c))
			}
		}
	}
}

// nameByte reports whether b can continue a name, so a bare `keyhole` inside
// one is not a mention.
func nameByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	switch b {
	case '_', '.', '/', '@', '-':
		return true
	}
	return false
}

// expand is every reading of a command whose words offer alternatives:
// `grants disable|enable` is `grants disable` and `grants enable`.
func expand(words []string) []string {
	out := []string{""}
	for _, w := range words {
		var next []string
		for _, prefix := range out {
			for _, alt := range strings.Split(w, "|") {
				if prefix == "" {
					next = append(next, alt)
				} else {
					next = append(next, prefix+" "+alt)
				}
			}
		}
		out = next
	}
	return out
}

// resolve is the longest prefix of words that is a known command, so
// `keyhole keys put --org O` is `keys put` and `keyhole bootstrap` is nothing.
func resolve(words []string, known map[string]bool) (string, bool) {
	for i := len(words); i > 0; i-- {
		if c := strings.Join(words[:i], " "); known[c] {
			return c, true
		}
	}
	return "", false
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// quote renders a command list for a refusal.
func quote(cmds []string) string {
	q := make([]string, len(cmds))
	for i, c := range cmds {
		q[i] = fmt.Sprintf("%q", c)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

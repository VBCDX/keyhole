package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDocsNameOnlyCommandsTheReleaseHas is the gate on every pull request: the
// pages are checked against the recorded tree, with no binary involved, so a
// page that documents a command the release does not list fails here.
func TestDocsNameOnlyCommandsTheReleaseHas(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "release-help.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fix fixture
	if err := json.Unmarshal(b, &fix); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^keyhole \d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`).MatchString(fix.Source) {
		t.Fatalf("the recorded tree names %q, not `keyhole <version>`", fix.Source)
	}
	if len(fix.Commands) == 0 {
		t.Fatal("the recorded tree lists no command")
	}
	root := filepath.Join("..", "..")
	names, err := pages(root)
	if err != nil {
		t.Fatal(err)
	}
	known := make(map[string]bool, len(fix.Commands))
	for _, c := range fix.Commands {
		known[c] = true
	}
	named := map[string]bool{}
	total := 0
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pageMentions(name, data) {
			total++
			c, ok := resolve(m.Words, known)
			if !ok {
				t.Errorf("%s:%d names `keyhole %s`, which %s does not list", name, m.Line, strings.Join(m.Words, " "), fix.Source)
				continue
			}
			named[c] = true
		}
	}
	if total == 0 {
		t.Fatal("no page names a `keyhole <command>`: the scan is broken")
	}
	// Anchors: if the scanner stops reading inline spans or fenced blocks, the
	// named set collapses and the check above would pass on nothing. These are
	// commands the pages name today.
	for _, want := range []string{"help", "keys create", "keys put", "grants list", "members add", "tools create"} {
		if !named[want] {
			t.Errorf("the docs no longer name %q, which %s lists", want, fix.Source)
		}
	}
}

// TestMentionRule pins what counts as a command: a bare `keyhole` followed by a
// command, never a package, a file name or a flag.
func TestMentionRule(t *testing.T) {
	for _, tc := range []struct {
		span string
		want []string
	}{
		{"keyhole keys create --org ORG", []string{"keys create"}},
		{"keyhole grants disable|enable --org ORG", []string{"grants disable", "grants enable"}},
		{"sudo keyhole check", []string{"check"}},
		{"keyhole --version", nil},
		{"keyhole <command> --help", nil},
		{"@vbcdx/keyhole install", nil},
		{"vbcdx-keyhole and keyhole-server", nil},
		{"akeyhole9keyholeAkeyhole", nil},
		{"keyholes", nil},
		{"keyhole keys put --org O; keyhole keys verify --key K", []string{"keys put", "keys verify"}},
		{"keyhole\tload --file F", []string{"load"}},
	} {
		got := spanMentions(tc.span)
		if len(got) != len(tc.want) {
			t.Errorf("spanMentions(%q) = %v, want %v", tc.span, got, tc.want)
			continue
		}
		for i := range got {
			if strings.Join(got[i], " ") != tc.want[i] {
				t.Errorf("spanMentions(%q)[%d] = %v, want %q", tc.span, i, got[i], tc.want[i])
			}
		}
	}
}

// TestPageMentionsReadsSpansAndFences checks where a mention is read: a code
// span or a fenced block, never prose.
func TestPageMentionsReadsSpansAndFences(t *testing.T) {
	page := strings.Join([]string{
		"# Keyhole",                     // 1
		"Run `keyhole check` first.",    // 2
		"",                              // 3
		"```sh",                         // 4
		"keyhole keys create --org ORG", // 5
		"```",                           // 6
		"",                              // 7
		"```text",                       // 8
		"keyhole bootstrap",             // 9
		"```",                           // 10
		"The `keyhole` process, `@vbcdx/keyhole`, `vbcdx-keyhole`.", // 11
	}, "\n")
	got := pageMentions("p.md", []byte(page))
	want := []mention{
		{File: "p.md", Line: 2, Words: []string{"check"}},
		{File: "p.md", Line: 5, Words: []string{"keys", "create"}},
		{File: "p.md", Line: 9, Words: []string{"bootstrap"}},
	}
	if len(got) != len(want) {
		t.Fatalf("pageMentions = %v, want %v", got, want)
	}
	for i := range got {
		if got[i].File != want[i].File || got[i].Line != want[i].Line || strings.Join(got[i].Words, " ") != strings.Join(want[i].Words, " ") {
			t.Errorf("mention %d = %v, want %v", i, got[i], want[i])
		}
	}
}

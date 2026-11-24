package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

const litellmFixture = "../../testdata/litellm.json"

func TestKeysPutStoresAValueFromStdin(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		kekPath := filepath.Join(t.TempDir(), "kek")
		var out bytes.Buffer
		canary := "sk-CANARY-k1-5e8d0a"

		if err := run(ctx, []string{"kek", "generate", "--out", kekPath}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "loaded 0 new rows") {
			t.Fatalf("a second load changed rows: %q", out.String())
		}
		put := []string{"keys", "put", "--org", "org_team", "--key", "k_litellm_test", "--kek-file", kekPath}
		if err := run(ctx, put, strings.NewReader(canary+"\n"), &out, nil); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, put, strings.NewReader("v2-"+canary+"\r\n"), &out, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "stored version 2 of key k_litellm_test") {
			t.Fatalf("output %q", out.String())
		}

		st := storetest.Open(t, b)
		kek, err := envelope.LoadKEK(kekPath)
		if err != nil {
			t.Fatal(err)
		}
		got, v, err := st.LocalValue(ctx, kek, "org_team", "k_litellm_test")
		if err != nil || v != 2 || string(got) != "v2-"+canary {
			t.Fatalf("LocalValue = %q v%d, %v", got, v, err)
		}
		g, err := st.ListGrants(ctx, "org_team", "ws_team")
		if err != nil || len(g) != 1 {
			t.Fatalf("grants = %+v, %v", g, err)
		}
		if strings.Contains(out.String(), "CANARY") {
			t.Fatalf("the value reached stdout: %q", out.String())
		}
	})
}

func TestKeysPutRefusals(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		dir := t.TempDir()
		kekPath := filepath.Join(dir, "kek")
		if err := envelope.GenerateKEK(kekPath); err != nil {
			t.Fatal(err)
		}
		loose := filepath.Join(dir, "loose")
		raw, _ := os.ReadFile(kekPath)
		if err := os.WriteFile(loose, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"seed"}, nil, &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
		canary := "sk-CANARY-refused-9c1f"
		put := func(org, key, kek string) []string {
			return []string{"keys", "put", "--org", org, "--key", key, "--kek-file", kek}
		}
		// Each refusal is for its own reason: want is a part of its message.
		cases := map[string]struct {
			args []string
			want string
		}{
			"openbao key":     {put("org_acme", "k_bao1", kekPath), "is not an active Local key"},
			"unknown key":     {put("org_acme", "k_nope", kekPath), "no key k_nope in organization org_acme"},
			"other org":       {put("org_nw", "k_stripe", kekPath), "no key k_stripe in organization org_nw"},
			"loose KEK file":  {put("org_acme", "k_stripe", loose), "must be 0600 or stricter"},
			"missing KEK":     {put("org_acme", "k_stripe", filepath.Join(dir, "none")), "no such file"},
			"no org":          {[]string{"keys", "put", "--key", "k_stripe", "--kek-file", kekPath}, "usage: keyhole keys put"},
			"value in argv":   {append(put("org_acme", "k_stripe", kekPath), canary), "usage: keyhole keys put"},
			"value flag":      {append(put("org_acme", "k_stripe", kekPath), "--value", canary), "unknown flag --value"},
			"not put":         {[]string{"keys", "get", "--org", "org_acme", "--key", "k_stripe"}, "usage: keyhole keys put"},
			"kek over a file": {[]string{"kek", "generate", "--out", kekPath}, "file exists"},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				var out bytes.Buffer
				err := run(ctx, c.args, strings.NewReader(canary+"\n"), &out, nil)
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("err = %v, want one containing %q", err, c.want)
				}
				if strings.Contains(err.Error()+out.String(), "CANARY-refused") {
					t.Fatalf("the value reached the error or output: %v / %q", err, out.String())
				}
			})
		}
		kek, _ := envelope.LoadKEK(kekPath)
		if _, _, err := storetest.Open(t, b).LocalValue(ctx, kek, "org_acme", "k_stripe"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a refused put stored a value for k_stripe: %v", err)
		}
	})
}

func TestReadValue(t *testing.T) {
	ok := map[string]string{
		"plain":            "abc",
		"one newline":      "abc\n",
		"crlf":             "abc\r\n",
		"only one dropped": "abc\n\n",
		"lone cr kept":     "abc\r",
		"inner newline":    "a\nb\n",
		"max":              strings.Repeat("x", envelope.MaxValue) + "\n",
	}
	want := map[string]string{
		"plain": "abc", "one newline": "abc", "crlf": "abc", "only one dropped": "abc\n",
		"lone cr kept": "abc\r", "inner newline": "a\nb", "max": strings.Repeat("x", envelope.MaxValue),
	}
	for name, in := range ok {
		got, err := readValue(strings.NewReader(in))
		if err != nil || string(got) != want[name] {
			t.Errorf("%s: readValue = %q, %v; want %q", name, got, err, want[name])
		}
	}
	for name, in := range map[string]string{
		"empty":        "",
		"just newline": "\n",
		"just crlf":    "\r\n",
		"over max":     strings.Repeat("x", envelope.MaxValue+1),
		"over max nl":  strings.Repeat("x", envelope.MaxValue+1) + "\r\n",
		"far over":     strings.Repeat("x", 4*envelope.MaxValue),
	} {
		if got, err := readValue(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted %d bytes", name, len(got))
		}
	}
}

func TestLoadRefusesSecretTables(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		dir := t.TempDir()
		for _, table := range []string{"local_key_values", "users", "identities", "sessions", "enrollment_tokens",
			"issuer_keys", "audit_events", "mfa_factors", "org_settings"} {
			t.Run(table, func(t *testing.T) {
				p := filepath.Join(dir, table+".json")
				fx := `{"description":"x","tables":[{"table":"orgs","rows":[{"id":"org_x","name":"X","status":"active",
				"audit_retention_days":365,"created_at":"@now","created_by_kind":"system","created_by_id":"t","updated_at":"@now","rev":0}]},
				{"table":"` + table + `","rows":[{"id":"x"}]}]}`
				if err := os.WriteFile(p, []byte(fx), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := run(ctx, []string{"load", "--file", p}, nil, &bytes.Buffer{}, nil); err == nil ||
					!strings.Contains(err.Error(), "can't be loaded") {
					t.Fatalf("err = %v, want a refusal", err)
				}
			})
		}
		if has, err := storetest.Open(t, b).HasOrgs(ctx); err != nil || has {
			t.Fatalf("a refused fixture loaded rows (orgs present: %v, %v)", has, err)
		}
		if err := run(ctx, []string{"load"}, nil, &bytes.Buffer{}, nil); err == nil {
			t.Fatal("load with no file succeeded")
		}
	})
}

// openPTY returns the follower side of a new pseudo-terminal.
func openPTY(t *testing.T) *os.File {
	t.Helper()
	leader, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx here: %v", err)
	}
	t.Cleanup(func() { leader.Close() })
	fd := int(leader.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("ptsname: %v", err)
	}
	f, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("open the pty follower: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestReadValueRefusesATerminal(t *testing.T) {
	tty := openPTY(t)
	if got, err := readValue(tty); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("readValue(terminal) = %q, %v; want a refusal", got, err)
	}
}

// endless is a stdin that never ends.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.n += len(p)
	return len(p), nil
}

func TestReadValueStopsAtTheLimit(t *testing.T) {
	in := &endless{}
	done := make(chan error, 1)
	go func() { _, err := readValue(in); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "over") {
			t.Fatalf("an endless stdin: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readValue kept reading an endless stdin")
	}
	if in.n > envelope.MaxValue+3 {
		t.Fatalf("read %d bytes of an endless stdin; the limit is %d", in.n, envelope.MaxValue+3)
	}
}

func TestPutErrorMessages(t *testing.T) {
	other := errors.New("disk on fire")
	for err, want := range map[error]string{
		store.ErrNotFound: "no key k in organization o",
		store.ErrExists:   "another put of key k ran at the same time",
		store.ErrNotLocal: "key k is not an active Local key",
		other:             "disk on fire",
	} {
		if got := putError(fmt.Errorf("wrapped: %w", err), "o", "k"); !strings.Contains(got.Error(), want) {
			t.Errorf("putError(%v) = %q, want it to contain %q", err, got, want)
		}
	}
}

func TestGrantsCommand(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
		g := func(args ...string) (string, error) {
			var out bytes.Buffer
			err := run(ctx, append([]string{"grants"}, args...), nil, &out, nil)
			return out.String(), err
		}
		for _, c := range []struct {
			args []string
			want string
		}{
			{[]string{"disable", "--org", "org_team", "--grant", "gr_team_litellm"}, "grant gr_team_litellm disabled\n"},
			{[]string{"disable", "--org", "org_team", "--grant", "gr_team_litellm"}, "grant gr_team_litellm already disabled; nothing changed\n"},
			{[]string{"enable", "--org", "org_team", "--grant", "gr_team_litellm"}, "grant gr_team_litellm enabled\n"},
			{[]string{"enable", "--org", "org_team", "--grant", "gr_team_litellm"}, "grant gr_team_litellm already enabled; nothing changed\n"},
		} {
			if out, err := g(c.args...); err != nil || out != c.want {
				t.Errorf("%v: %q, %v; want %q", c.args, out, err, c.want)
			}
		}
		for name, c := range map[string]struct {
			args []string
			want string
		}{
			"unknown grant": {[]string{"disable", "--org", "org_team", "--grant", "gr_nope"}, "no grant gr_nope in organization org_team"},
			"no verb":       {nil, "usage: keyhole grants"},
			"other verb":    {[]string{"delete", "--org", "org_team", "--grant", "gr_team_litellm"}, "usage: keyhole grants"},
			"no org":        {[]string{"disable", "--grant", "gr_team_litellm"}, "usage: keyhole grants"},
			"extra arg":     {[]string{"disable", "--org", "org_team", "--grant", "gr_team_litellm", "x"}, "usage: keyhole grants"},
		} {
			if _, err := g(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
	})
}

func TestMembersCommand(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
		m := func(args ...string) (string, error) {
			var out bytes.Buffer
			err := run(ctx, append([]string{"members"}, args...), nil, &out, nil)
			return out.String(), err
		}
		add := []string{"add", "--org", "org_team", "--ws", "ws_team", "--sub", "usr_eee6"}
		rm := []string{"remove", "--org", "org_team", "--ws", "ws_team", "--sub", "usr_eee6"}
		for _, c := range []struct {
			args []string
			want string
		}{
			{add, "user usr_eee6 added to workspace ws_team\n"},
			{add, "user usr_eee6 is already a member of workspace ws_team; nothing changed\n"},
			{rm, "user usr_eee6 removed from workspace ws_team\n"},
			{rm, "user usr_eee6 is not a member of workspace ws_team; nothing changed\n"},
			{append(add[:len(add):len(add)], "--kind", "agent"), "agent usr_eee6 added to workspace ws_team\n"},
			{append(rm[:len(rm):len(rm)], "--kind", "agent"), "agent usr_eee6 removed from workspace ws_team\n"},
		} {
			if out, err := m(c.args...); err != nil || out != c.want {
				t.Errorf("%v: %q, %v; want %q", c.args, out, err, c.want)
			}
		}
		for name, c := range map[string]struct {
			args []string
			want string
		}{
			"unknown ws": {[]string{"add", "--org", "org_team", "--ws", "ws_nope", "--sub", "u"}, "no active workspace ws_nope in organization org_team"},
			"bad kind":   {append(add[:len(add):len(add)], "--kind", "admin"), "--kind must be user or agent"},
			"bad sub":    {[]string{"add", "--org", "org_team", "--ws", "ws_team", "--sub", "a/b"}, "--sub an id"},
			"no verb":    {nil, "usage: keyhole members"},
			"other verb": {[]string{"list", "--org", "org_team", "--ws", "ws_team", "--sub", "usr_eee6"}, "usage: keyhole members"},
			"no sub":     {[]string{"add", "--org", "org_team", "--ws", "ws_team"}, "usage: keyhole members"},
			"extra arg":  {append(add[:len(add):len(add)], "x"), "usage: keyhole members"},
		} {
			if _, err := m(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
	})
}

func TestToolsPrivateAllowCommand(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
		pa := func(args ...string) (string, error) {
			var out bytes.Buffer
			err := run(ctx, append([]string{"tools", "private-allow", "--org", "org_team", "--tool", "t_litellm"}, args...), nil, &out, nil)
			return out.String(), err
		}
		for _, c := range []struct {
			args []string
			want string
		}{
			{[]string{"--cidr", "192.168.10.90"}, "tool t_litellm version 2 published: private addresses allowed: 192.168.10.90/32\n"},
			{[]string{"--cidr", "192.168.10.90/32"}, "tool t_litellm version 2 already allows 192.168.10.90/32; nothing changed\n"},
			{[]string{"--cidr", "10.20.0.0/16", "--cidr", "192.168.10.90"}, "tool t_litellm version 3 published: private addresses allowed: 10.20.0.0/16, 192.168.10.90/32\n"},
			{[]string{"--none"}, "tool t_litellm version 4 published: private addresses allowed: none\n"},
		} {
			if out, err := pa(c.args...); err != nil || out != c.want {
				t.Errorf("%v: %q, %v; want %q", c.args, out, err, c.want)
			}
		}
		for name, c := range map[string]struct {
			args []string
			want string
		}{
			"a /0":          {[]string{"--cidr", "0.0.0.0/0"}, "--cidr: store: a privateAllow entry"},
			"a name":        {[]string{"--cidr", "litellm.example.invalid"}, "--cidr: store: a privateAllow entry"},
			"both":          {[]string{"--cidr", "10.0.0.0/8", "--none"}, "usage: keyhole tools private-allow"},
			"neither":       {nil, "usage: keyhole tools private-allow"},
			"an extra word": {[]string{"--none", "x"}, "usage: keyhole tools private-allow"},
		} {
			if _, err := pa(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
		var out bytes.Buffer
		err := run(ctx, []string{"tools", "private-allow", "--org", "org_team", "--tool", "t_nope", "--none"}, nil, &out, nil)
		if err == nil || !strings.Contains(err.Error(), "no published tool t_nope in organization org_team") {
			t.Errorf("unknown tool: %v", err)
		}
		if err := run(ctx, []string{"tools", "list"}, nil, &out, nil); err == nil || !strings.Contains(err.Error(), "usage: keyhole tools create|publish|private-allow") {
			t.Errorf("another verb: %v", err)
		}
	})
}

// keys verify opens every current Local value with the KEK and reports only
// a count: the right KEK passes, another KEK fails naming the key id, and
// neither the value nor its length is ever printed (a restore test's check).
func TestKeysVerifyReportsOnlyWhetherValuesOpen(t *testing.T) {
	noNetwork(t)
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		dir := t.TempDir()
		kekPath, otherKEK := filepath.Join(dir, "kek"), filepath.Join(dir, "other")
		const canary = "sk-CANARY-verify-7c1e"
		var out bytes.Buffer
		for _, p := range []string{kekPath, otherKEK} {
			if err := run(ctx, []string{"kek", "generate", "--out", p}, nil, &out, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		verify := func(kek string, extra ...string) (string, error) {
			var o bytes.Buffer
			err := run(ctx, append([]string{"keys", "verify", "--org", "org_team", "--kek-file", kek}, extra...), nil, &o, nil)
			msg := o.String()
			if err != nil {
				msg += err.Error()
			}
			// Never the value, nor its length.
			if strings.Contains(msg, canary) || strings.Contains(msg, strconv.Itoa(len(canary))) {
				t.Fatalf("printed the value or its length: %q", msg)
			}
			return o.String(), err
		}
		// No value yet: nothing was opened, so nothing was proven; exit 1.
		if got, err := verify(kekPath); err == nil || exitCode(err) != exitFailure || got != "" || !strings.Contains(err.Error(), "nothing verified: no active Local key in organization org_team has a current value (1 keys without a value)") {
			t.Fatalf("before a put: %q, %v", got, err)
		}
		// An organization with no keys at all (a mistyped id): the same.
		var typo bytes.Buffer
		if err := run(ctx, []string{"keys", "verify", "--org", "org_typo", "--kek-file", kekPath}, nil, &typo, nil); err == nil || exitCode(err) != exitFailure || typo.Len() != 0 || !strings.Contains(err.Error(), "nothing verified: no active Local key in organization org_typo") {
			t.Fatalf("an unknown org: %q, %v", typo.String(), err)
		}
		put := []string{"keys", "put", "--org", "org_team", "--key", "k_litellm_test", "--kek-file", kekPath}
		if err := run(ctx, put, strings.NewReader(canary), &out, nil); err != nil {
			t.Fatal(err)
		}
		if got, err := verify(kekPath); err != nil || got != "ok: 1 of 1 values open (0 keys without a value)\n" {
			t.Fatalf("the right KEK: %q, %v", got, err)
		}
		if got, err := verify(kekPath, "--key", "k_litellm_test"); err != nil || !strings.HasPrefix(got, "ok: 1 of 1") {
			t.Fatalf("one key: %q, %v", got, err)
		}
		// Another KEK: exit 1, the id named, nothing printed on stdout.
		got, err := verify(otherKEK)
		if err == nil || exitCode(err) != exitFailure || got != "" || !strings.Contains(err.Error(), "failed: 1 of 1") || !strings.Contains(err.Error(), "k_litellm_test") {
			t.Fatalf("another KEK: %q, %v", got, err)
		}
		// A key with no current value, asked for by id, is an error.
		if _, err := verify(kekPath, "--key", "k_nope"); err == nil {
			t.Fatal("an unknown key passed")
		}
		// Another organization can't verify this one's key by id: the
		// lookup is scoped to --org.
		var other bytes.Buffer
		err = run(ctx, []string{"keys", "verify", "--org", "org_typo", "--kek-file", kekPath, "--key", "k_litellm_test"}, nil, &other, nil)
		if err == nil || other.Len() != 0 || !strings.Contains(err.Error(), "no current value for key k_litellm_test in organization org_typo") {
			t.Fatalf("another organization's key: %q, %v", other.String(), err)
		}
		// A store error is reported as one, not as a KEK that doesn't open.
		if _, err := rawDB(t, b).Exec(`DROP TABLE local_key_values`); err != nil {
			t.Fatal(err)
		}
		if _, err := verify(kekPath); err == nil || !strings.Contains(err.Error(), "keys verify: reading key k_litellm_test:") || strings.Contains(err.Error(), "don't open with this KEK") {
			t.Fatalf("a store error: %v", err)
		}
	})
}

// keys verify --help prints verify's own usage, not put's.
func TestKeysVerifyHasItsOwnHelp(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"keys", "verify", "--help"}, nil, &out, noServe(t)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "usage: keyhole keys verify") {
		t.Fatalf("printed %q", out.String())
	}
}

// noNetwork stands in for a host with only loopback up, as keys verify needs.
func noNetwork(t *testing.T) {
	t.Helper()
	saved := networkUp
	networkUp = func() ([]string, error) { return nil, nil }
	t.Cleanup(func() { networkUp = saved })
}

// keys verify refuses a network-capable context, and does so before it
// loads the KEK or opens the store.
func TestKeysVerifyRefusesANetworkCapableContext(t *testing.T) {
	saved := networkUp
	t.Cleanup(func() { networkUp = saved })
	networkUp = func() ([]string, error) { return []string{"eth0", "eth1", "wg0", "veth9"}, nil }
	// A KEK path that doesn't exist and no DATABASE_URL: if the refusal
	// came after either, the error would be about them instead.
	t.Setenv("DATABASE_URL", "")
	err := run(context.Background(), []string{"keys", "verify", "--org", "org_team", "--kek-file", filepath.Join(t.TempDir(), "absent")}, nil, &bytes.Buffer{}, nil)
	if err == nil || exitCode(err) != exitFailure || !strings.Contains(err.Error(), "runs only without a network (4 interfaces up: eth0, eth1, wg0, …)") {
		t.Fatalf("err %v", err)
	}
	networkUp = func() ([]string, error) { return nil, errors.New("no netlink") }
	if err := run(context.Background(), []string{"keys", "verify", "--org", "org_team", "--kek-file", "x"}, nil, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "can't list the network interfaces") {
		t.Fatalf("a failing interface list: %v", err)
	}
}

// keys verify must not change the store it checks: against a store one
// migration behind this release, it refuses and leaves the store
// unmigrated.
func TestKeysVerifyNeverMigratesTheStore(t *testing.T) {
	noNetwork(t)
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		kekPath := filepath.Join(t.TempDir(), "kek")
		if err := run(ctx, []string{"kek", "generate", "--out", kekPath}, nil, &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
		storetest.Open(t, b) // a current store
		raw := rawDB(t, b)
		if _, err := raw.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
			t.Fatal(err)
		}
		count := func() (n int) {
			if err := raw.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		err := run(ctx, []string{"keys", "verify", "--org", "org_team", "--kek-file", kekPath}, nil, &bytes.Buffer{}, nil)
		if err == nil || !strings.Contains(err.Error(), "the schema isn't this release's") {
			t.Fatalf("an older store: %v", err)
		}
		if count() != before {
			t.Fatal("keys verify migrated the store it was checking")
		}
	})
}

// rawDB opens b's database directly, for a test's own reads and writes.
func rawDB(t *testing.T, b storetest.Backend) *sql.DB {
	t.Helper()
	driver, dsn := "pgx", b.URL
	if path, ok := strings.CutPrefix(b.URL, "sqlite://"); ok {
		driver, dsn = "sqlite", path
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// members list and grants list print ids and states only, from a store
// opened read-only: the rows a grant reaches, never a value.
func TestMembersAndGrantsListPrintIdsOnly(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		dir := t.TempDir()
		kekPath := filepath.Join(dir, "kek")
		const canary = "sk-CANARY-list-41d9"
		var out bytes.Buffer
		if err := run(ctx, []string{"kek", "generate", "--out", kekPath}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"load", "--file", litellmFixture}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		put := []string{"keys", "put", "--org", "org_team", "--key", "k_litellm_test", "--kek-file", kekPath}
		if err := run(ctx, put, strings.NewReader(canary), &out, nil); err != nil {
			t.Fatal(err)
		}
		// The stderr check below is only as good as the capture.
		if got := captureStderr(t, func() { fmt.Fprint(os.Stderr, "probe") }); got != "probe" {
			t.Fatalf("captureStderr captured %q", got)
		}
		list := func(args ...string) (string, error) {
			t.Helper()
			var o bytes.Buffer
			var err error
			stderr := captureStderr(t, func() { err = run(ctx, args, nil, &o, nil) })
			if strings.Contains(o.String(), canary) || strings.Contains(stderr, canary) || (err != nil && strings.Contains(err.Error(), canary)) {
				t.Fatalf("%v printed the value", args)
			}
			return o.String(), err
		}
		members := []string{"members", "list", "--org", "org_team", "--ws", "ws_team"}
		if got, err := list(members...); err != nil || got != "agent ag_team_790 member\n" {
			t.Fatalf("members: %q, %v", got, err)
		}
		// An id that resolves to no user is listed as stored.
		if err := run(ctx, []string{"members", "add", "--org", "org_team", "--ws", "ws_team", "--sub", "usr_nobody"}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		if got, err := list(members...); err != nil || got != "user usr_nobody member\nagent ag_team_790 member\n" {
			t.Fatalf("with a stale user id: %q, %v", got, err)
		}
		for _, sub := range []string{"usr_nobody", "ag_team_790"} {
			kind := "user"
			if strings.HasPrefix(sub, "ag_") {
				kind = "agent"
			}
			if err := run(ctx, []string{"members", "remove", "--org", "org_team", "--ws", "ws_team", "--sub", sub, "--kind", kind}, nil, &out, nil); err != nil {
				t.Fatal(err)
			}
		}
		// An empty workspace is a valid answer: nothing printed, exit 0.
		if got, err := list(members...); err != nil || got != "" {
			t.Fatalf("an empty workspace: %q, %v", got, err)
		}

		const want = "gr_team_litellm ws=ws_team tool=t_litellm enabled litellm_key=k_litellm_test\n"
		if got, err := list("grants", "list", "--org", "org_team"); err != nil || got != want {
			t.Fatalf("grants: %q, %v", got, err)
		}
		if err := run(ctx, []string{"grants", "disable", "--org", "org_team", "--grant", "gr_team_litellm"}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		disabled := strings.Replace(want, " enabled ", " disabled ", 1)
		if got, err := list("grants", "list", "--org", "org_team", "--ws", "ws_team"); err != nil || got != disabled {
			t.Fatalf("one workspace, after a disable: %q, %v", got, err)
		}
		// A second workspace with its own grant (no slot filled): --ws keeps
		// to one workspace, and no --ws lists both, by workspace.
		second := filepath.Join(dir, "second.json")
		if err := os.WriteFile(second, []byte(secondWorkspaceFixture), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"load", "--file", second}, nil, &out, nil); err != nil {
			t.Fatal(err)
		}
		const two = "gr_two ws=ws_two tool=t_litellm disabled\n"
		if got, err := list("grants", "list", "--org", "org_team", "--ws", "ws_team"); err != nil || got != disabled {
			t.Fatalf("--ws ws_team with two workspaces: %q, %v", got, err)
		}
		if got, err := list("grants", "list", "--org", "org_team", "--ws", "ws_two"); err != nil || got != two {
			t.Fatalf("--ws ws_two: %q, %v", got, err)
		}
		// gr_a_pinned (ws_zed) is pinned to version 1 and has two slots, written
		// out of order, one with no key: the line shows the pin, "-" for the
		// empty slot, and the slots sorted.
		const pinned = "gr_a_pinned ws=ws_zed tool=t_litellm enabled pinned=1 alpha_key=- zeta_key=k_litellm_test\n"
		// Repeated: the slots come from a map, whose order Go randomises on
		// each range, so one call alone could pass unsorted by chance.
		for i := 0; i < 20; i++ {
			if got, err := list("grants", "list", "--org", "org_team", "--ws", "ws_zed"); err != nil || got != pinned {
				t.Fatalf("a pinned grant with an empty slot (call %d): %q, %v", i+1, got, err)
			}
		}
		// The whole organization, by workspace (ws_team, ws_two, ws_zed), not
		// by grant id or grant time (gr_a_pinned would come before gr_two).
		if got, err := list("grants", "list", "--org", "org_team"); err != nil || got != disabled+two+pinned {
			t.Fatalf("the whole organization: %q, %v", got, err)
		}
		// ListGrants filters by organization itself, not only behind the
		// CLI's workspace check: org_other asking for ws_team gets nothing.
		st := storetest.Open(t, b)
		if gs, err := st.ListGrants(ctx, "org_other", "ws_team"); err != nil || len(gs) != 0 {
			t.Fatalf("ListGrants(org_other, ws_team): %v, %v", gs, err)
		}
		if gs, err := st.ListGrants(ctx, "org_team", "ws_team"); err != nil || len(gs) != 1 {
			t.Fatalf("ListGrants(org_team, ws_team): %v, %v", gs, err)
		}
		// Another organization's grants stay its own, both ways.
		if got, err := list("grants", "list", "--org", "org_other"); err != nil || got != "gr_other ws=ws_other tool=t_litellm enabled\n" {
			t.Fatalf("the other organization: %q, %v", got, err)
		}

		// Unknown ids exit 1 with a fixed message; a workspace of another
		// organization is unknown there.
		for _, c := range []struct {
			args []string
			msg  string
		}{
			{[]string{"members", "list", "--org", "org_team", "--ws", "ws_nope"}, "no workspace ws_nope in organization org_team"},
			{[]string{"members", "list", "--org", "org_other", "--ws", "ws_team"}, "no workspace ws_team in organization org_other"},
			{[]string{"grants", "list", "--org", "org_nope"}, "no organization org_nope"},
			{[]string{"grants", "list", "--org", "org_team", "--ws", "ws_nope"}, "no workspace ws_nope in organization org_team"},
			{[]string{"grants", "list", "--org", "org_other", "--ws", "ws_team"}, "no workspace ws_team in organization org_other"},
		} {
			got, err := list(c.args...)
			if err == nil || exitCode(err) != exitFailure || got != "" || !strings.Contains(err.Error(), c.msg) {
				t.Errorf("%v: %q, %v", c.args, got, err)
			}
		}
		// members list needs --ws: it is a usage error, not "every workspace".
		if _, err := list("members", "list", "--org", "org_team"); exitCode(err) != exitUsage {
			t.Errorf("members list without --ws: %v", err)
		}
	})
}

// members list and grants list never migrate the store they read: against a
// store one migration behind this release, both refuse and leave it as it was.
func TestMembersAndGrantsListNeverMigrateTheStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		storetest.Open(t, b) // a current store
		raw := rawDB(t, b)
		if _, err := raw.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
			t.Fatal(err)
		}
		count := func() (n int) {
			if err := raw.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		for _, args := range [][]string{
			{"members", "list", "--org", "org_team", "--ws", "ws_team"},
			{"grants", "list", "--org", "org_team"},
		} {
			err := run(ctx, args, nil, &bytes.Buffer{}, nil)
			if err == nil || !strings.Contains(err.Error(), "the schema isn't this release's") {
				t.Fatalf("%v on an older store: %v", args, err)
			}
			if count() != before {
				t.Fatalf("%v migrated the store it read", args)
			}
		}
	})
}

// secondWorkspaceFixture adds a workspace with one disabled grant of the
// LiteLLM fixture's tool and no slot filled, to the LiteLLM fixture's
// organization; and another organization with a workspace and a grant of
// its own, which no listing of org_team may show; and ws_zed, whose grant is
// pinned and has one filled and one empty slot.
const secondWorkspaceFixture = `{"description": "a second workspace and organization for the list tests", "tables": [
 {"table": "orgs", "rows": [{"id": "org_other", "name": "Other", "status": "active", "audit_retention_days": 365,
   "created_at": "@now", "created_by_kind": "system", "created_by_id": "keyhole-cli", "updated_at": "@now", "rev": 0}]},
 {"table": "workspaces", "rows": [{"id": "ws_two", "org_id": "org_team", "name": "Second", "status": "active",
   "created_at": "@now", "created_by_kind": "system", "created_by_id": "keyhole-cli", "updated_at": "@now", "rev": 0},
  {"id": "ws_other", "org_id": "org_other", "name": "Other", "status": "active",
   "created_at": "@now", "created_by_kind": "system", "created_by_id": "keyhole-cli", "updated_at": "@now", "rev": 0},
  {"id": "ws_zed", "org_id": "org_team", "name": "Zed", "status": "active",
   "created_at": "@now", "created_by_kind": "system", "created_by_id": "keyhole-cli", "updated_at": "@now", "rev": 0}]},
 {"table": "workspace_availability", "rows": [{"workspace_id": "ws_two", "org_id": "org_team", "updated_at": "@now", "rev": 0},
  {"workspace_id": "ws_zed", "org_id": "org_team", "updated_at": "@now", "rev": 0}]},
 {"table": "workspace_available_tools", "rows": [{"workspace_id": "ws_two", "org_id": "org_team", "tool_id": "t_litellm"},
  {"workspace_id": "ws_zed", "org_id": "org_team", "tool_id": "t_litellm"}]},
 {"table": "grants", "rows": [{"id": "gr_two", "org_id": "org_team", "workspace_id": "ws_two", "tool_id": "t_litellm",
   "enabled": false, "per_minute": 30, "granted_at": "@now", "granted_by_kind": "system", "granted_by_id": "keyhole-cli",
   "updated_at": "@now", "rev": 0},
  {"id": "gr_other", "org_id": "org_other", "workspace_id": "ws_other", "tool_id": "t_litellm",
   "enabled": true, "per_minute": 30, "granted_at": "@now", "granted_by_kind": "system", "granted_by_id": "keyhole-cli",
   "updated_at": "@now", "rev": 0},
  {"id": "gr_a_pinned", "org_id": "org_team", "workspace_id": "ws_zed", "tool_id": "t_litellm", "pinned_version": 1,
   "enabled": true, "per_minute": 30, "granted_at": "@now", "granted_by_kind": "system", "granted_by_id": "keyhole-cli",
   "updated_at": "@now", "rev": 0}]},
 {"table": "grant_slots", "rows": [{"grant_id": "gr_a_pinned", "org_id": "org_team", "slot": "zeta_key", "key_id": "k_litellm_test"},
  {"grant_id": "gr_a_pinned", "org_id": "org_team", "slot": "alpha_key", "key_id": null}]}]}`

// captureStderr runs fn with os.Stderr going to a pipe and returns what was
// written there, so a test can check the store logger's output too.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() {
		os.Stderr = saved
	}()
	fn()
	os.Stderr = saved
	w.Close()
	out := <-done
	r.Close()
	return out
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/VBCDX/keyhole/internal/config"
	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/store"
)

// The admin commands work on the database directly, from
// the host Keyhole runs on. None of them has an HTTP route: writing a value
// or a grant is never reachable from the network.

// cliActor is the audit actor for a value written from the command line.
const cliActor = "keyhole-cli"

// loadable are the tables `keyhole load` may write: the non-secret rows a
// tool and its grant need. Accounts, sessions, tokens, issuer keys, audit
// history and every value table are refused; a value only ever comes in
// through `keyhole keys put`.
var loadable = []string{
	"orgs", "org_memberships", "workspaces", "agents", "workspace_memberships",
	"stores", "keys", "tools", "tool_versions",
	"workspace_availability", "workspace_available_keys", "workspace_available_tools",
	"grants", "grant_slots", "cabinets", "cabinet_keys", "cabinet_tools", "cabinet_access",
}

// loadKEK reads back the KEK kekCmd has just written, to print its ref. It
// can't fail on that file but by an I/O error, so the tests replace it.
var loadKEK = envelope.LoadKEK

func kekCmd(args []string, stdout io.Writer) error {
	const use = "usage: keyhole kek generate --out FILE"
	if len(args) == 0 || args[0] != "generate" {
		return usageErr("%s", use)
	}
	fs := flag.NewFlagSet("kek generate", flag.ContinueOnError)
	out := fs.String("out", "", "path of the new KEK file (must not exist; created 0600)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *out == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	if err := envelope.GenerateKEK(*out); err != nil {
		return err
	}
	k, err := loadKEK(*out)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote a new KEK to %s (%s)\n", *out, k.Ref())
	return nil
}

func keysCmd(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	const use = "usage: keyhole keys put --org ORG --key KEY --kek-file FILE   (the value is read from standard input)"
	if len(args) > 0 && args[0] == "verify" {
		return keysVerify(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "create" {
		return keysCreate(ctx, args[1:], stdout)
	}
	if len(args) == 0 || args[0] != "put" {
		return usageErr("%s", use)
	}
	fs := flag.NewFlagSet("keys put", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	key := fs.String("key", "", "key id of a Local key (required)")
	kekFile := fs.String("kek-file", "", "KEK file from `keyhole kek generate` (required)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *key == "" || *kekFile == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	kek, err := envelope.LoadKEK(*kekFile)
	if err != nil {
		return err
	}
	value, err := readValue(stdin)
	if err != nil {
		return err
	}
	defer clear(value)

	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	v, err := st.PutLocalValue(ctx, kek, *org, *key, value, cliActor, time.Now())
	if err != nil {
		return putError(err, *org, *key)
	}
	fmt.Fprintf(stdout, "stored version %d of key %s\n", v, *key)
	return nil
}

// putError says why a put was refused, in terms of the command's flags.
func putError(err error, org, key string) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no key %s in organization %s", key, org)
	case errors.Is(err, store.ErrExists):
		return fmt.Errorf("another put of key %s ran at the same time; nothing was stored by this one, run it again", key)
	case errors.Is(err, store.ErrNotLocal):
		return fmt.Errorf("key %s is not an active Local key; only Local keys hold values in Keyhole", key)
	}
	return err
}

// readValue reads a value from a pipe or file on stdin. A terminal is
// refused, so the value is never typed where it echoes. One trailing
// newline ("\n" or "\r\n") is dropped, as `echo` and most secret tools add
// one; anything else is kept byte for byte.
func readValue(stdin io.Reader) ([]byte, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("pipe the value on standard input; it is not read from a terminal")
	}
	// One fixed buffer, read once: io.ReadAll would grow it and leave
	// copies of the value behind that nothing clears. Nothing past the
	// buffer is read; a full buffer is over the limit by the check below.
	buf := make([]byte, envelope.MaxValue+3)
	n, err := io.ReadFull(stdin, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(buf)
		return nil, err
	}
	b := buf[:n]
	if t, ok := bytes.CutSuffix(b, []byte("\n")); ok {
		b = bytes.TrimSuffix(t, []byte("\r"))
	}
	if len(b) == 0 {
		clear(buf)
		return nil, errors.New("standard input held no value")
	}
	if len(b) > envelope.MaxValue {
		clear(buf)
		return nil, fmt.Errorf("the value is over %d bytes", envelope.MaxValue)
	}
	return b, nil
}

func grantsCmd(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole grants create|disable|enable|list … (keyhole grants <verb> --help)"
	if len(args) > 0 && args[0] == "list" {
		return grantsList(ctx, args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "create" {
		return grantsCreate(ctx, args[1:], stdout)
	}
	if len(args) == 0 || (args[0] != "disable" && args[0] != "enable") {
		return usageErr("%s", use)
	}
	enable := args[0] == "enable"
	fs := flag.NewFlagSet("grants "+args[0], flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	grant := fs.String("grant", "", "grant id (required)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *grant == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	changed, err := st.SetGrantEnabled(ctx, *org, *grant, enable, cliActor, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no grant %s in organization %s", *grant, *org)
	}
	if err != nil {
		return err
	}
	state := "disabled"
	if enable {
		state = "enabled"
	}
	if !changed {
		fmt.Fprintf(stdout, "grant %s already %s; nothing changed\n", *grant, state)
		return nil
	}
	fmt.Fprintf(stdout, "grant %s %s\n", *grant, state)
	return nil
}

func membersCmd(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole members add|remove --org ORG --ws WORKSPACE --sub ID [--kind user|agent] | members list --org ORG --ws WORKSPACE"
	if len(args) > 0 && args[0] == "list" {
		return membersList(ctx, args[1:], stdout)
	}
	if len(args) == 0 || (args[0] != "add" && args[0] != "remove") {
		return usageErr("%s", use)
	}
	add := args[0] == "add"
	fs := flag.NewFlagSet("members "+args[0], flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	ws := fs.String("ws", "", "workspace id (required)")
	sub := fs.String("sub", "", "the member as vbcdx-control names it: the assertion's sub, e.g. usr_… (required)")
	kind := fs.String("kind", "user", "user or agent: the assertion's kind")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *ws == "" || *sub == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	op, did, already := st.RemoveWorkspaceMember, "removed from", "is not a member of"
	if add {
		op, did, already = st.AddWorkspaceMember, "added to", "is already a member of"
	}
	changed, err := op(ctx, *org, *ws, *kind, *sub, cliActor, time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no active workspace %s in organization %s", *ws, *org)
	case errors.Is(err, store.ErrBadMember):
		return usageErr("--kind must be user or agent, and --sub an id (1-64 letters, digits, _ or -)")
	case err != nil:
		return err
	}
	if !changed {
		fmt.Fprintf(stdout, "%s %s %s workspace %s; nothing changed\n", *kind, *sub, already, *ws)
		return nil
	}
	fmt.Fprintf(stdout, "%s %s %s workspace %s\n", *kind, *sub, did, *ws)
	return nil
}

func loadCmd(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole load --file FIXTURE.json"
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	file := fs.String("file", "", "fixture file (required)")
	if err := parseFlags(fs, args, use); err != nil {
		return err
	}
	if *file == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	fx, err := store.ParseFixture(f)
	if err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	for _, t := range fx.Tables {
		if !slices.Contains(loadable, t.Table) {
			return fmt.Errorf("%s: table %q can't be loaded (values come in only through `keyhole keys put`)", *file, t.Table)
		}
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.LoadFixture(ctx, fx, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "loaded %d new rows from %s\n", n, *file)
	return nil
}

// cidrs is a repeatable --cidr flag.
type cidrs []string

func (c *cidrs) String() string     { return strings.Join(*c, ",") }
func (c *cidrs) Set(v string) error { *c = append(*c, v); return nil }

func toolsCmd(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	const use = "usage: keyhole tools private-allow --org ORG --tool TOOL (--cidr IP|CIDR ... | --none)"
	if len(args) > 0 && (args[0] == "create" || args[0] == "publish") {
		return toolsWrite(ctx, args[0], args[1:], stdin, stdout)
	}
	if len(args) == 0 || args[0] != "private-allow" {
		return usageErr("usage: keyhole tools create|publish|private-allow … (keyhole tools <verb> --help)")
	}
	fs := flag.NewFlagSet("tools private-allow", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	tool := fs.String("tool", "", "tool id (required)")
	var list cidrs
	fs.Var(&list, "cidr", "an IP address or CIDR the tool may reach although it is private (repeatable)")
	none := fs.Bool("none", false, "allow no private address (clears the list)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *tool == "" || fs.NArg() > 0 || (len(list) == 0) == !*none {
		return usageErr("%s", use)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	res, err := st.SetToolPrivateAllow(ctx, *org, *tool, list, cliActor, time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no published tool %s in organization %s", *tool, *org)
	case errors.Is(err, store.ErrBadPrivateAllow):
		return usageErr("--cidr: %w", err)
	case err != nil:
		return err
	}
	shown := strings.Join(res.PrivateAllow, ", ")
	if shown == "" {
		shown = "none"
	}
	if !res.Changed {
		fmt.Fprintf(stdout, "tool %s version %d already allows %s; nothing changed\n", *tool, res.Version, shown)
	} else {
		fmt.Fprintf(stdout, "tool %s version %d published: private addresses allowed: %s\n", *tool, res.Version, shown)
	}
	if res.Pinned > 0 {
		fmt.Fprintf(stdout, "note: %d grant(s) are pinned to a version and keep its list\n", res.Pinned)
	}
	return nil
}

const keysVerifyUse = "usage: keyhole keys verify --org ORG --kek-file FILE [--key KEY]"

// keysVerify opens the current value of each active Local key in org (or
// just key) with the KEK, in memory, and reports how many open. It is for
// checking a restored store or a KEK without reading any value: a value is
// cleared as soon as it has opened, and nothing about it (not its bytes,
// not its length, not its version) is printed. Exit 1 if any fails to open,
// or if nothing was opened: a check that opened no value proves nothing
// (a mistyped org, or a restored store without its values).
func keysVerify(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keys verify", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	key := fs.String("key", "", "check one Local key only")
	kekFile := fs.String("kek-file", "", "the KEK file to check with (required)")
	if err := parseFlags(fs, args, keysVerifyUse); err != nil {
		return err
	}
	if *org == "" || *kekFile == "" || fs.NArg() > 0 {
		return usageErr("%s", keysVerifyUse)
	}
	// It opens every value, so it runs only where nothing could carry one
	// off: no interface up but loopback, as under
	// `systemd-run -p PrivateNetwork=yes` or in a container with no NIC.
	if up, err := networkUp(); err != nil {
		return fmt.Errorf("keys verify: can't list the network interfaces: %w", err)
	} else if len(up) > 0 {
		shown := up
		if len(shown) > 3 {
			shown = append(shown[:3:3], "…")
		}
		return fmt.Errorf("keys verify runs only without a network (%d interfaces up: %s); run it under systemd-run -p PrivateNetwork=yes or with no NIC", len(up), strings.Join(shown, ", "))
	}
	kek, err := envelope.LoadKEK(*kekFile)
	if err != nil {
		return err
	}
	// Read-only, no migration: it must never change the store it checks (a
	// restored backup, or a live store under an older server).
	st, err := openReadOnlyStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	var ids []string
	if *key != "" {
		ids = []string{*key}
	} else {
		keys, err := st.ListKeys(ctx, *org)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.Provider == "local" && k.Status == "active" {
				ids = append(ids, k.ID)
			}
		}
	}
	var opened, empty int
	var failed []string
	for _, id := range ids {
		value, _, err := st.LocalValue(ctx, kek, *org, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			empty++
		case errors.Is(err, envelope.ErrOpen):
			failed = append(failed, id)
		case err != nil:
			// A store error says nothing about the KEK.
			return fmt.Errorf("keys verify: reading key %s: %w", id, err)
		default:
			clear(value)
			opened++
		}
	}
	withValue := opened + len(failed)
	if len(failed) > 0 {
		return fmt.Errorf("failed: %d of %d values don't open with this KEK: %s", len(failed), withValue, strings.Join(failed, ", "))
	}
	if *key != "" && opened == 0 {
		return fmt.Errorf("no current value for key %s in organization %s", *key, *org)
	}
	if opened == 0 {
		return fmt.Errorf("nothing verified: no active Local key in organization %s has a current value (%d keys without a value)", *org, empty)
	}
	fmt.Fprintf(stdout, "ok: %d of %d values open (%d keys without a value)\n", opened, withValue, empty)
	return nil
}

// orgsCmd and workspacesCmd create the rows a key, tool and grant belong
// to, so nothing needs a raw-row `keyhole load`.
func orgsCmd(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole orgs create --org ORG --name NAME   (ORG: the control plane's org id)"
	if len(args) == 0 || args[0] != "create" {
		return usageErr("%s", use)
	}
	fs := flag.NewFlagSet("orgs create", flag.ContinueOnError)
	org := fs.String("org", "", "the control plane's organization id, org_… (required)")
	name := fs.String("name", "", "a display name (required)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *name == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	return adminCreate(ctx, stdout, "organization "+*org, func(st *store.Store) error {
		return st.CreateOrg(ctx, *org, *name, cliActor, time.Now())
	})
}

func workspacesCmd(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole workspaces create --org ORG --ws WORKSPACE --name NAME"
	if len(args) == 0 || args[0] != "create" {
		return usageErr("%s", use)
	}
	fs := flag.NewFlagSet("workspaces create", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	ws := fs.String("ws", "", "the new workspace's id, ws_… (required)")
	name := fs.String("name", "", "a display name (required)")
	if err := parseFlags(fs, args[1:], use); err != nil {
		return err
	}
	if *org == "" || *ws == "" || *name == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	return adminCreate(ctx, stdout, "workspace "+*ws, func(st *store.Store) error {
		return st.CreateWorkspace(ctx, *org, *ws, *name, cliActor, time.Now())
	})
}

// keysCreate creates a Local key with no value; `keys put` stores one.
func keysCreate(ctx context.Context, args []string, stdout io.Writer) error {
	const use = "usage: keyhole keys create --org ORG --key KEY --name NAME [--notes TEXT]"
	fs := flag.NewFlagSet("keys create", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	key := fs.String("key", "", "the new key's id, k_… (required)")
	name := fs.String("name", "", "a display name, unique in the org's Local store (required)")
	notes := fs.String("notes", "", "notes about the key (never its value)")
	if err := parseFlags(fs, args, use); err != nil {
		return err
	}
	if *org == "" || *key == "" || *name == "" || fs.NArg() > 0 {
		return usageErr("%s", use)
	}
	if err := adminCreate(ctx, stdout, "key "+*key, func(st *store.Store) error {
		return st.CreateLocalKey(ctx, *org, *key, *name, *notes, cliActor, time.Now())
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "next: pipe its value into `keyhole keys put --org %s --key %s --kek-file FILE`\n", *org, *key)
	return nil
}

// adminCreate opens the store, runs create and reports it, mapping the
// store's refusals to the CLI's: a bad id is a usage error, an existing or
// missing row exits 1 with the store's message.
func adminCreate(ctx context.Context, stdout io.Writer, what string, create func(*store.Store) error) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	err = create(st)
	switch {
	case errors.Is(err, store.ErrBadID):
		return usageErr("%s", strings.TrimPrefix(err.Error(), "store: bad id: "))
	case errors.Is(err, store.ErrExists):
		return errors.New(strings.TrimPrefix(err.Error(), "store: already exists: ") + " already exists")
	case errors.Is(err, store.ErrNotFound):
		return errors.New(strings.TrimPrefix(err.Error(), "store: not found: "))
	case err != nil:
		return err
	}
	fmt.Fprintf(stdout, "%s created\n", what)
	return nil
}

// maxSpec caps a tool spec file: a definition is a few KiB.
const maxSpec = 1 << 20

const toolsWriteUse = "usage: keyhole tools create|publish --org ORG --tool TOOL --file SPEC.json|- [--move-grants]"

// toolsWrite creates a tool (version 1) or publishes its next version from
// a JSON spec: the tool definition (internalName, displayName, description,
// baseUrl, actions, slots, perMinute, timeoutMs). It is checked by
// store.ValidateToolSnapshot, the same check `keyhole load` uses. A spec
// never sets privateAllow; `tools private-allow` does that, as its own step.
func toolsWrite(ctx context.Context, verb string, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("tools "+verb, flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	tool := fs.String("tool", "", "tool id, t_… (required)")
	file := fs.String("file", "", "the tool spec, a JSON file, or - for standard input (required)")
	moveGrants := fs.Bool("move-grants", false, "publish: confirm that enabled grants follow the new version to another host")
	if err := parseFlags(fs, args, toolsWriteUse); err != nil {
		return err
	}
	if *org == "" || *tool == "" || *file == "" || fs.NArg() > 0 || (verb == "create" && *moveGrants) {
		return usageErr("%s", toolsWriteUse)
	}
	snap, err := readToolSpec(*file, stdin)
	if err != nil {
		return err
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	if verb == "create" {
		err := st.CreateTool(ctx, *org, *tool, snap, cliActor, time.Now())
		switch {
		case errors.Is(err, store.ErrExists):
			return fmt.Errorf("a tool %s already exists", *tool)
		case errors.Is(err, store.ErrBadTool), errors.Is(err, store.ErrBadPrivateAllow):
			return usageErr("%v", err)
		case err != nil:
			return err
		}
		fmt.Fprintf(stdout, "tool %s created: version 1 published; grant it with `keyhole grants create`\n", *tool)
		return nil
	}
	res, err := st.PublishTool(ctx, *org, *tool, snap, *moveGrants, cliActor, time.Now())
	switch {
	case errors.Is(err, store.ErrMovesGrants):
		return fmt.Errorf("the new version sends to another host, and %s; nothing published. Check them (`keyhole grants list --org %s`), then publish again with --move-grants",
			strings.TrimPrefix(err.Error(), store.ErrMovesGrants.Error()+": "), *org)
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no published tool %s in organization %s", *tool, *org)
	case errors.Is(err, store.ErrBadTool), errors.Is(err, store.ErrBadPrivateAllow):
		return usageErr("%v", err)
	case err != nil:
		return err
	}
	if !res.Changed {
		fmt.Fprintf(stdout, "tool %s version %d already has this definition; nothing changed\n", *tool, res.Version)
	} else {
		fmt.Fprintf(stdout, "tool %s version %d published; %d enabled grant(s) use it\n", *tool, res.Version, res.Following)
		if res.HostChanged {
			fmt.Fprintf(stdout, "note: a new host, so its private-address list was dropped; set it again with `keyhole tools private-allow` if it needs one\n")
		}
	}
	if res.Pinned > 0 {
		fmt.Fprintf(stdout, "note: %d grant(s) are pinned to a version and keep it\n", res.Pinned)
	}
	return nil
}

// readToolSpec reads one JSON tool definition from path, or from stdin for
// "-", with no unknown field and nothing after it. It is metadata, not a
// secret, but it is never taken from argv either, to keep one way in.
func readToolSpec(path string, stdin io.Reader) (store.ToolSnapshot, error) {
	var r io.Reader
	if path == "-" {
		if stdin == nil {
			return store.ToolSnapshot{}, usageErr("--file -: no standard input")
		}
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return store.ToolSnapshot{}, fmt.Errorf("--file: %w", err)
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxSpec+1))
	if err != nil {
		return store.ToolSnapshot{}, fmt.Errorf("--file: %w", err)
	}
	if len(raw) > maxSpec {
		return store.ToolSnapshot{}, usageErr("--file: the spec is over %d bytes", maxSpec)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var snap store.ToolSnapshot
	if err := dec.Decode(&snap); err != nil {
		return store.ToolSnapshot{}, usageErr("--file: not a tool spec: %s", jsonProblem(err))
	}
	if dec.More() {
		return store.ToolSnapshot{}, usageErr("--file: more than one JSON value")
	}
	return snap, nil
}

// jsonProblem names what was wrong with a spec without quoting its text:
// the field for an unknown or mistyped one, the offset for a syntax error.
func jsonProblem(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("invalid JSON at byte %d", syn.Offset)
	case errors.As(err, &typ):
		return fmt.Sprintf("field %s has the wrong type", typ.Field)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "an unknown field " + strings.TrimPrefix(err.Error(), "json: unknown field ")
	case errors.Is(err, io.EOF):
		return "empty"
	default:
		return "invalid JSON"
	}
}

// slotKeys is the repeatable --slot NAME=KEY flag.
type slotKeys map[string]string

func (s slotKeys) String() string { return "" }

func (s slotKeys) Set(v string) error {
	name, key, ok := strings.Cut(v, "=")
	if !ok || name == "" || key == "" {
		return errors.New("want NAME=KEY")
	}
	if _, dup := s[name]; dup {
		return errors.New("a slot named twice")
	}
	s[name] = key
	return nil
}

const grantsCreateUse = "usage: keyhole grants create --org ORG --ws WORKSPACE --tool TOOL --grant GRANT --slot NAME=KEY [--slot …]"

// grantsCreate grants a published tool to a workspace, filling its slots
// with keys of the organization. The grant starts disabled: `grants enable`
// turns it on, a separate audited step, after its members are checked
// (`members list`).
func grantsCreate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("grants create", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	ws := fs.String("ws", "", "workspace id (required)")
	tool := fs.String("tool", "", "tool id (required)")
	grant := fs.String("grant", "", "the new grant's id, gr_… (required)")
	slots := slotKeys{}
	fs.Var(slots, "slot", "a slot of the tool and the key that fills it, NAME=KEY (repeatable)")
	if err := parseFlags(fs, args, grantsCreateUse); err != nil {
		return err
	}
	if *org == "" || *ws == "" || *tool == "" || *grant == "" || len(slots) == 0 || fs.NArg() > 0 {
		return usageErr("%s", grantsCreateUse)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg, nil)
	if err != nil {
		return err
	}
	defer st.Close()
	err = st.CreateGrant(ctx, *org, *ws, *tool, *grant, slots, cliActor, time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrExists):
		return errors.New(strings.TrimPrefix(strings.TrimPrefix(err.Error(), "store: not found: "), "store: already exists: "))
	case errors.Is(err, store.ErrBadTool):
		return usageErr("%v", err)
	case err != nil:
		return err
	}
	fmt.Fprintf(stdout, "grant %s created, DISABLED: check its members (`keyhole members list --org %s --ws %s`), then `keyhole grants enable --org %s --grant %s`\n",
		*grant, *org, *ws, *org, *grant)
	return nil
}

const membersListUse = "usage: keyhole members list --org ORG --ws WORKSPACE"

// membersList prints a workspace's explicit members, one "<kind> <id>
// <role>" line each, in the store's order (people, then agents). Ids only:
// no names, sessions or tokens. A member id that no longer resolves is
// listed as stored, so a stale one can be seen and removed. Read-only.
func membersList(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("members list", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	ws := fs.String("ws", "", "workspace id (required)")
	if err := parseFlags(fs, args, membersListUse); err != nil {
		return err
	}
	if *org == "" || *ws == "" || fs.NArg() > 0 {
		return usageErr("%s", membersListUse)
	}
	st, err := openReadOnlyStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	if _, err := st.GetWorkspace(ctx, *org, *ws); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no workspace %s in organization %s", *ws, *org)
	} else if err != nil {
		return err
	}
	members, err := st.ListWorkspaceMembers(ctx, *org, *ws)
	if err != nil {
		return err
	}
	for _, m := range members {
		fmt.Fprintf(stdout, "%s %s %s\n", m.Member.Kind, m.Member.ID, m.Role)
	}
	return nil
}

const grantsListUse = "usage: keyhole grants list --org ORG [--ws WORKSPACE]"

// grantsList prints an organization's grants (or one workspace's), one line
// each: id, workspace, tool, enabled or disabled, a pinned version if any,
// and each slot with the key it fills ("-" for none). Ids only: never a
// value. Read-only.
func grantsList(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("grants list", flag.ContinueOnError)
	org := fs.String("org", "", "organization id (required)")
	ws := fs.String("ws", "", "only this workspace's grants")
	if err := parseFlags(fs, args, grantsListUse); err != nil {
		return err
	}
	if *org == "" || fs.NArg() > 0 {
		return usageErr("%s", grantsListUse)
	}
	st, err := openReadOnlyStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	if _, err := st.GetOrg(ctx, *org); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no organization %s", *org)
	} else if err != nil {
		return err
	}
	var grants []store.Grant
	if *ws != "" {
		if _, err := st.GetWorkspace(ctx, *org, *ws); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no workspace %s in organization %s", *ws, *org)
		} else if err != nil {
			return err
		}
		grants, err = st.ListGrants(ctx, *org, *ws)
	} else {
		grants, err = st.ListOrgGrants(ctx, *org)
	}
	if err != nil {
		return err
	}
	for _, g := range grants {
		state := "disabled"
		if g.Enabled {
			state = "enabled"
		}
		line := fmt.Sprintf("%s ws=%s tool=%s %s", g.ID, g.WorkspaceID, g.ToolID, state)
		if g.PinnedVersion != nil {
			line += fmt.Sprintf(" pinned=%d", *g.PinnedVersion)
		}
		slots := make([]string, 0, len(g.SlotMap))
		for name := range g.SlotMap {
			slots = append(slots, name)
		}
		slices.Sort(slots)
		for _, name := range slots {
			key := "-"
			if k := g.SlotMap[name]; k != nil {
				key = *k
			}
			line += fmt.Sprintf(" %s=%s", name, key)
		}
		fmt.Fprintln(stdout, line)
	}
	return nil
}

// openReadOnlyStore opens the configured store read-only, with no
// migration (store.OpenReadOnly): for the commands that only read it.
func openReadOnlyStore(ctx context.Context) (*store.Store, error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return nil, err
	}
	return store.OpenReadOnly(ctx, cfg.DatabaseURL, store.WithDataDir(cfg.DataDir),
		store.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))))
}

// interfaces is net.Interfaces; the tests replace it to reach a listing
// that fails.
var interfaces = net.Interfaces

// networkUp lists the interfaces that are up other than loopback. A
// variable so tests can stand in for the host's network.
var networkUp = func() ([]string, error) {
	ifs, err := interfaces()
	if err != nil {
		return nil, err
	}
	var up []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			up = append(up, i.Name)
		}
	}
	return up, nil
}

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/store"
)

// adminRig is a fresh SQLite store with the demo data, a KEK, a tool spec
// (the demo's t_stripe version 2) and a fixture, for the admin commands.
type adminRig struct {
	kek, spec, changedSpec, fixture string
}

func newAdminRig(t *testing.T) adminRig {
	t.Helper()
	serveEnv(t)
	ctx := context.Background()
	st, err := store.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SeedDemo(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	vs, err := st.ListToolVersions(ctx, store.DemoOrgID, "t_stripe")
	if err != nil || len(vs) == 0 {
		t.Fatalf("the demo's t_stripe versions: %v %v", vs, err)
	}
	st.Close()
	dir := t.TempDir()
	r := adminRig{kek: filepath.Join(dir, "kek"), spec: filepath.Join(dir, "spec.json"), changedSpec: filepath.Join(dir, "spec2.json"), fixture: filepath.Join(dir, "fx.json")}
	if err := envelope.GenerateKEK(r.kek); err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(vs[len(vs)-1].Snapshot)
	if err := os.WriteFile(r.spec, spec, 0o600); err != nil {
		t.Fatal(err)
	}
	changed := vs[len(vs)-1].Snapshot
	changed.Description = "a changed description, so publishing makes a new version"
	spec2, _ := json.Marshal(changed)
	if err := os.WriteFile(r.changedSpec, spec2, 0o600); err != nil {
		t.Fatal(err)
	}
	fx := `{"tables":[{"table":"workspaces","rows":[{"id":"ws_fx","org_id":"org_acme","name":"FX","status":"active","created_at":"@now","created_by_kind":"system","created_by_id":"t","updated_at":"@now","rev":0}]}]}`
	if err := os.WriteFile(r.fixture, []byte(fx), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// exec runs SQL on the rig's database directly, to make it refuse a write
// or lose a table: a real database failure for the command to pass on.
func execDB(t *testing.T, q string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+strings.TrimPrefix(os.Getenv("DATABASE_URL"), "sqlite://"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

func refuseSQL(table, op string) string {
	return "CREATE TRIGGER refuse_" + table + " BEFORE " + op + " ON " + table + " BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
}

// Every admin command passes on a flag it doesn't know, a config it can't
// use, a store it can't open, and a database that refuses its step.
func TestAdminCommandsPassFailuresOn(t *testing.T) {
	saved := networkUp
	networkUp = func() ([]string, error) { return nil, nil }
	defer func() { networkUp = saved }()
	ctx := context.Background()
	type row struct {
		args  func(r adminRig) []string
		stdin string
		prep  func(t *testing.T, r adminRig)
		env   map[string]string
		want  string
	}
	badConfig := map[string]string{"AUTH_MODE": "neither"}
	noStore := map[string]string{"DATABASE_URL": "mysql://h/k"}
	keysPut := func(r adminRig) []string {
		return []string{"keys", "put", "--org", "org_acme", "--key", "k_stripe", "--kek-file", r.kek}
	}
	grantsDisable := func(adminRig) []string {
		return []string{"grants", "disable", "--org", "org_acme", "--grant", "gr_prod_stripe"}
	}
	membersAdd := func(adminRig) []string {
		return []string{"members", "add", "--org", "org_acme", "--ws", "ws_prod", "--sub", "usr_x"}
	}
	membersList := func(adminRig) []string { return []string{"members", "list", "--org", "org_acme", "--ws", "ws_prod"} }
	load := func(r adminRig) []string { return []string{"load", "--file", r.fixture} }
	privateAllow := func(adminRig) []string {
		return []string{"tools", "private-allow", "--org", "org_acme", "--tool", "t_stripe", "--cidr", "10.0.0.5"}
	}
	orgsCreate := func(adminRig) []string { return []string{"orgs", "create", "--org", "org_new", "--name", "New"} }
	toolsCreate := func(r adminRig) []string {
		return []string{"tools", "create", "--org", "org_acme", "--tool", "t_new", "--file", r.spec}
	}
	toolsPublish := func(r adminRig) []string {
		return []string{"tools", "publish", "--org", "org_acme", "--tool", "t_stripe", "--file", r.changedSpec}
	}
	grantsCreate := func(adminRig) []string {
		return []string{"grants", "create", "--org", "org_acme", "--ws", "ws_staging", "--tool", "t_stripe", "--grant", "gr_new", "--slot", "stripe_secret=k_stripe"}
	}
	grantsList := func(adminRig) []string { return []string{"grants", "list", "--org", "org_acme"} }
	grantsListWS := func(adminRig) []string { return []string{"grants", "list", "--org", "org_acme", "--ws", "ws_prod"} }
	keysVerify := func(r adminRig) []string { return []string{"keys", "verify", "--org", "org_acme", "--kek-file", r.kek} }
	withFlag := func(f func(adminRig) []string) func(adminRig) []string {
		return func(r adminRig) []string { return append(f(r), "--nope") }
	}
	put := func(t *testing.T, r adminRig) {
		if err := run(ctx, keysPut(r), strings.NewReader("v1\n"), &bytes.Buffer{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	rows := map[string]row{}
	for name, f := range map[string]func(adminRig) []string{
		"kek generate": func(adminRig) []string { return []string{"kek", "generate"} }, "keys put": keysPut,
		"grants disable": grantsDisable, "members add": membersAdd, "members list": membersList, "load": load,
		"tools private-allow": privateAllow, "orgs create": orgsCreate, "tools create": toolsCreate,
		"grants create": grantsCreate, "grants list": grantsList, "keys verify": keysVerify,
		"workspaces create": func(adminRig) []string { return []string{"workspaces", "create"} },
		"keys create":       func(adminRig) []string { return []string{"keys", "create"} },
		"service csr":       func(adminRig) []string { return []string{"service", "csr"} },
	} {
		rows[name+", an unknown flag"] = row{args: withFlag(f), want: "usage"}
	}
	for name, f := range map[string]func(adminRig) []string{
		"keys put": keysPut, "grants disable": grantsDisable, "members add": membersAdd, "members list": membersList,
		"load": load, "tools private-allow": privateAllow, "orgs create": orgsCreate, "tools create": toolsCreate,
		"grants create": grantsCreate, "grants list": grantsList, "keys verify": keysVerify,
	} {
		rows[name+", a bad config"] = row{args: f, stdin: "v1\n", env: badConfig, want: "AUTH_MODE"}
		rows[name+", no store"] = row{args: f, stdin: "v1\n", env: noStore, want: "must start with"}
	}
	for name, r := range map[string]row{
		"keys verify, no org": {args: func(r adminRig) []string { return []string{"keys", "verify", "--kek-file", r.kek} }, want: "usage"},
		"grants list, no org": {args: func(adminRig) []string { return []string{"grants", "list"} }, want: "usage"},
		"keys put, a bad KEK file": {args: func(adminRig) []string {
			return []string{"keys", "put", "--org", "o", "--key", "k", "--kek-file", "/nonexistent"}
		}, want: "no such file"},
		"keys put, a value it refuses": {args: keysPut, stdin: "v1\n", prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("local_key_values", "INSERT")) }, want: "refused by the test"},
		"grants disable, refused":      {args: grantsDisable, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("grants", "UPDATE")) }, want: "refused by the test"},
		"members add, refused":         {args: membersAdd, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("workspace_memberships", "INSERT")) }, want: "refused by the test"},
		"load, refused":                {args: load, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("workspaces", "INSERT")) }, want: "refused by the test"},
		"private-allow, refused":       {args: privateAllow, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("tool_versions", "INSERT")) }, want: "refused by the test"},
		"orgs create, refused":         {args: orgsCreate, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("orgs", "INSERT")) }, want: "refused by the test"},
		"tools create, refused":        {args: toolsCreate, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("tools", "INSERT")) }, want: "refused by the test"},
		"tools publish, refused":       {args: toolsPublish, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("tool_versions", "INSERT")) }, want: "refused by the test"},
		"grants create, refused":       {args: grantsCreate, prep: func(t *testing.T, _ adminRig) { execDB(t, refuseSQL("grants", "INSERT")) }, want: "refused by the test"},
		"members list, no workspaces":  {args: membersList, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE workspaces RENAME TO workspaces_gone") }, want: "workspaces"},
		"members list, no members":     {args: membersList, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE workspace_memberships RENAME TO wm_gone") }, want: "workspace_memberships"},
		"grants list, no orgs":         {args: grantsList, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE orgs RENAME TO orgs_gone") }, want: "orgs"},
		"grants list, no workspaces":   {args: grantsListWS, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE workspaces RENAME TO workspaces_gone") }, want: "workspaces"},
		"grants list, no grants":       {args: grantsList, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE grants RENAME TO grants_gone") }, want: "grants"},
		"keys verify, no keys":         {args: keysVerify, prep: func(t *testing.T, _ adminRig) { execDB(t, "ALTER TABLE keys RENAME TO keys_gone") }, want: "keys"},
		"keys verify, no values": {args: keysVerify, prep: func(t *testing.T, r adminRig) {
			put(t, r)
			execDB(t, "ALTER TABLE local_key_values RENAME TO lkv_gone")
		}, want: "reading key"},
	} {
		rows[name] = r
	}
	for name, c := range rows {
		t.Run(name, func(t *testing.T) {
			r := newAdminRig(t)
			if c.prep != nil {
				c.prep(t, r)
			}
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			err := run(ctx, c.args(r), strings.NewReader(c.stdin), &bytes.Buffer{}, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
}

// A grant pinned to a version is named by private-allow and publish, which
// leave it on its version.
func TestPinnedGrantsAreNamed(t *testing.T) {
	ctx := context.Background()
	for name, args := range map[string]func(r adminRig) []string{
		"private-allow": func(adminRig) []string {
			return []string{"tools", "private-allow", "--org", "org_acme", "--tool", "t_stripe", "--cidr", "10.0.0.5"}
		},
		"publish": func(r adminRig) []string {
			return []string{"tools", "publish", "--org", "org_acme", "--tool", "t_stripe", "--file", r.spec}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAdminRig(t)
			execDB(t, `UPDATE grants SET pinned_version = 1 WHERE id = 'gr_prod_stripe'`)
			var out bytes.Buffer
			if err := run(ctx, args(r), nil, &out, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "1 grant(s) are pinned") {
				t.Fatalf("output %q", out.String())
			}
		})
	}
}

// The helpers' own refusals: a spec or value stdin that fails, a JSON
// error of no known kind, the KEK just written that won't load, and the
// real interface listing.
func TestAdminHelpers(t *testing.T) {
	failure := errors.New("injected read failure")
	if _, err := readToolSpec("-", iotest.ErrReader(failure)); !errors.Is(err, failure) {
		t.Fatalf("a spec stdin that fails: %v", err)
	}
	if _, err := readValue(iotest.ErrReader(failure)); !errors.Is(err, failure) {
		t.Fatalf("a value stdin that fails: %v", err)
	}
	if got := jsonProblem(errors.New("something else")); got != "invalid JSON" {
		t.Fatalf("jsonProblem = %q", got)
	}
	defer func(l func(string) (*envelope.KEK, error)) { loadKEK = l }(loadKEK)
	loadKEK = func(string) (*envelope.KEK, error) { return nil, failure }
	if err := run(context.Background(), []string{"kek", "generate", "--out", filepath.Join(t.TempDir(), "kek")}, nil, io.Discard, nil); !errors.Is(err, failure) {
		t.Fatalf("a KEK that won't load after it is written: %v", err)
	}
	if _, err := networkUp(); err != nil {
		t.Fatalf("listing the interfaces: %v", err)
	}
}

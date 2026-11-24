package server

import (
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// rawDB is a second handle on the test database, for breaking its schema
// from outside the store.
func rawDB(t *testing.T, b storetest.Backend) *sql.DB {
	t.Helper()
	name, dsn := "pgx", b.URL
	if path, ok := strings.CutPrefix(b.URL, "sqlite://"); ok {
		name, dsn = "sqlite", "file:"+path+"?_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// without and refuse build their SQL from the test's own literal table,
// column and operation names, never from input.
//
// without renames a table ("keys") or a column ("keys.address") for the
// length of fn, so every statement that reads it fails as a real database
// error.
func without(t *testing.T, db *sql.DB, name string, fn func()) {
	t.Helper()
	rename := func(from, to string) {
		t.Helper()
		q := "ALTER TABLE " + from + " RENAME TO " + to
		if table, _, ok := strings.Cut(name, "."); ok {
			q = "ALTER TABLE " + table + " RENAME COLUMN " + strings.TrimPrefix(from, table+".") + " TO " + strings.TrimPrefix(to, table+".")
		}
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rename(name, name+"_gone")
	defer rename(name+"_gone", name)
	fn()
}

// Each organization and store read answers 500 when one of its queries
// fails, logs which one, and never answers with part of the data.
func TestAPIReadsFailWhole(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		h, acme, _, _ := apiFixture(t, b)
		db := rawDB(t, b)
		logs := &lockedBuffer{}
		h.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		for _, c := range []struct{ path, table, what string }{ // table: a table, or table.column
			{"/api/v1/orgs", "org_memberships", "list organizations"},
			{"/api/v1/orgs/org_acme", "org_memberships", "load membership"},
			{"/api/v1/orgs/org_acme/stores", "stores", "list stores"},
			{"/api/v1/orgs/org_acme/stores", "connectors", "list connectors"},
			{"/api/v1/orgs/org_acme/stores", "keys.address", "list keys"}, // the store list reads keys too, but not this column
			{"/api/v1/orgs/org_acme/stores", "grant_slots", "list keys"},  // the removed-source keys' usage
			{"/api/v1/orgs/org_acme/stores/st_local", "stores", "load store"},
			{"/api/v1/orgs/org_acme/stores/st_local", "connectors", "list connectors"},
			{"/api/v1/orgs/org_acme/stores/st_local", "keys.address", "list keys"},
			{"/api/v1/orgs/org_acme/stores/st_local", "grant_slots", "list keys"},
			{"/api/v1/orgs/org_acme/stores/st_local", "cabinets", "list keys"}, // a key's cabinet
			{"/api/v1/orgs/org_acme/stores/st_local", "store_connection_tests", "list connection tests"},
		} {
			// The read works with the table in place.
			if res, body := h.get(acme, c.path); res.StatusCode != http.StatusOK {
				t.Fatalf("%s = %d before the failure: %s", c.path, res.StatusCode, body)
			}
			before := len(logs.String())
			without(t, db, c.table, func() {
				res, body := h.get(acme, c.path)
				logged := logs.String()[before:]
				if res.StatusCode != http.StatusInternalServerError {
					t.Errorf("%s without %s = %d, want 500", c.path, c.table, res.StatusCode)
				}
				onlyError(t, c.path+" without "+c.table, body, c.what+" failed")
				if !strings.Contains(logged, `msg="`+c.what+` failed"`) || !strings.Contains(logged, c.table[strings.LastIndex(c.table, ".")+1:]) {
					t.Errorf("%s without %s logged %q, want %q naming %s", c.path, c.table, logged, c.what+" failed", c.table)
				}
			})
		}
	})
}

// refuse makes the database refuse op ("INSERT", "UPDATE" or "DELETE") on
// table for the length of fn, with a trigger in the backend's own syntax:
// a write fails as a real database error while the table's reads still
// work.
func refuse(t *testing.T, db *sql.DB, b storetest.Backend, table, op string, fn func()) {
	t.Helper()
	name := "refuse_" + table + "_" + strings.ToLower(op)
	var create, drop []string
	if b.Name == "postgres" {
		create = []string{
			"CREATE FUNCTION " + name + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$",
			"CREATE TRIGGER " + name + " BEFORE " + op + " ON " + table + " FOR EACH STATEMENT EXECUTE FUNCTION " + name + "()",
		}
		drop = []string{"DROP TRIGGER " + name + " ON " + table, "DROP FUNCTION " + name + "()"}
	} else {
		create = []string{"CREATE TRIGGER " + name + " BEFORE " + op + " ON " + table + " BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"}
		drop = []string{"DROP TRIGGER " + name}
	}
	for _, q := range create {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, q := range drop {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}()
	fn()
}

// onlyError fails unless body is exactly one error object with message msg
// and nothing after it: a handler that went on past its error would append
// a second reply (the status can't change once written).
func onlyError(t *testing.T, name, body, msg string) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(body))
	var e struct{ Error, Message string }
	if err := dec.Decode(&e); err != nil || e.Message != msg {
		t.Errorf("%s: body %q, want one error %q", name, body, msg)
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Errorf("%s: more after the error: %q", name, body)
	}
}

package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A closed port: the open succeeds (it connects lazily), the ping fails.
const deadPostgres = "postgres://keyhole@127.0.0.1:1/keyhole?connect_timeout=2&sslmode=disable"

func TestOpenRefusesWhatItCannotUse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(empty, link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		open func(context.Context, string, ...store.Option) (*store.Store, error)
		url  string
		want string
	}{
		"open, no Postgres":                 {store.Open, deadPostgres, "connect postgres"},
		"open, a directory that's a file":   {store.Open, "sqlite://" + filepath.Join(notADir, "k.db"), "create sqlite directory"},
		"read-only, no Postgres":            {store.OpenReadOnly, deadPostgres, "connect postgres"},
		"read-only, a URL that won't parse": {store.OpenReadOnly, "postgres://h/%zz", "invalid URL escape"},
		"read-only, a symlink":              {store.OpenReadOnly, "sqlite://" + link, "symlink"},
		"read-only, no path":                {store.OpenReadOnly, "sqlite://?mode=rw", "no file path"},
		"read-only, no such file":           {store.OpenReadOnly, "sqlite://" + filepath.Join(dir, "none.db"), "no such file"},
		"read-only, another scheme":         {store.OpenReadOnly, "mysql://h/k", "must start with"},
		"read-only, not a Keyhole store":    {store.OpenReadOnly, "sqlite://" + empty, "is this a Keyhole store?"},
	} {
		s, err := c.open(ctx, c.url)
		if err == nil {
			s.Close()
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A query string after the path is the driver's, not part of the file
	// name, on both opens.
	p := filepath.Join(dir, "q.db")
	for _, open := range []func(context.Context, string, ...store.Option) (*store.Store, error){store.Open, store.OpenReadOnly} {
		s, err := open(ctx, "sqlite://"+p+"?ignored=1")
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if _, err := os.Stat(p + "?ignored=1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the query string became part of the file name: %v", err)
	}
}

// A migration that fails part-way leaves nothing applied: the next open
// applies every migration cleanly, which a half-applied one (a table
// already made) would refuse.
func TestMigrateFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, f := range []*store.Faults{
		{Match: "CREATE TABLE IF NOT EXISTS schema_migrations", Nth: 1},
		{Match: "SELECT version FROM schema_migrations", Nth: 1},
		{Match: "SELECT version FROM schema_migrations", Nth: 1, RowsErr: true},
		{Begin: true},
		{Match: "CREATE TABLE", Nth: 2}, // the first migration's first table
		{Match: "INSERT INTO schema_migrations", Nth: 1},
		{Commit: true},
	} {
		name := f.Match
		switch {
		case f.Begin:
			name = "BEGIN"
		case f.Commit:
			name = "COMMIT"
		case f.RowsErr:
			name += " (rows)"
		}
		t.Run(name, func(t *testing.T) {
			url := "sqlite://" + filepath.Join(t.TempDir(), "k.db")
			fs, err := store.OpenWithFaultsUnmigrated(url, f)
			if err != nil {
				t.Fatal(err)
			}
			err = store.MigrateOf(ctx, fs)
			fs.Close()
			if !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Fatalf("err %v, hit %q", err, f.Hit)
			}
			s, err := store.Open(ctx, url)
			if err != nil {
				t.Fatalf("the open after the failure: %v", err)
			}
			s.Close()
		})
	}
	// A version that doesn't scan, read by migrate or by the read-only
	// check, is refused, not taken as applied.
	url := "sqlite://" + filepath.Join(t.TempDir(), "k.db")
	for name, check := range map[string]func(context.Context, *store.Store) error{"migrate": store.MigrateOf, "schema check": store.SchemaIsCurrentOf} {
		for _, f := range []*store.Faults{
			{Match: "SELECT version FROM schema_migrations", Nth: 1, BadValue: true},
			{Match: "SELECT version FROM schema_migrations", Nth: 1, RowsErr: true},
		} {
			fs, err := store.OpenWithFaults(ctx, url, f)
			if err != nil {
				t.Fatal(err)
			}
			err = check(ctx, fs)
			fs.Close()
			if err == nil || len(f.Hit) != 1 {
				t.Errorf("%s, bad value %v: err %v, hit %q", name, f.BadValue, err, f.Hit)
			}
		}
	}
	// A closed store has no connection to migrate on.
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := store.MigrateOf(ctx, s); err == nil {
		t.Fatal("migrate on a closed store")
	}
	// A store whose record of applied migrations was lost refuses to open,
	// rather than half-applying the schema over what is there.
	s, err = store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DBOf(s).Exec(`DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err := store.Open(ctx, url); err == nil || !strings.Contains(err.Error(), "migration 0001") {
		if err == nil {
			s.Close()
		}
		t.Fatalf("an open over a lost migration record: %v", err)
	}
}

// On Postgres, a migration that can't take its advisory lock runs nothing
// and says why. (SQLite takes no lock: the statement never runs there.)
func TestMigrateRefusesWithoutItsLock(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		if b.Name != "postgres" {
			return
		}
		f := &store.Faults{Match: "pg_advisory_lock", Nth: 1}
		fs, err := store.OpenWithFaultsUnmigrated(b.URL, f)
		if err != nil {
			t.Fatal(err)
		}
		defer fs.Close()
		if err := store.MigrateOf(context.Background(), fs); !errors.Is(err, store.ErrInjected) || !strings.Contains(err.Error(), "migration lock") || len(f.Hit) != 1 {
			t.Fatalf("%v, hit %q", err, f.Hit)
		}
	})
}

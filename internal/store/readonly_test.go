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

// OpenReadOnly reads a store and changes nothing: a write through it fails,
// and a store not at this release's schema is refused without a migration.
func TestOpenReadOnlyChangesNothing(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b) // a current store, made by the normal path
		raw := store.DBOf(st)
		versions := func() int {
			var n int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		all := versions()

		ro, err := store.OpenReadOnly(ctx, b.URL)
		if err != nil {
			t.Fatalf("a current store: %v", err)
		}
		if n, err := ro.CountUsers(ctx); err != nil || n != 0 {
			t.Fatalf("a read through it: %d, %v", n, err)
		}
		// Refused as a read-only write, not for some other reason.
		readOnly := "25006" // Postgres: read_only_sql_transaction
		if strings.HasPrefix(b.URL, "sqlite://") {
			readOnly = "readonly database" // SQLite: SQLITE_READONLY
		}
		if _, err := store.DBOf(ro).Exec(`DELETE FROM schema_migrations`); err == nil || !strings.Contains(err.Error(), readOnly) {
			t.Fatalf("a write through the read-only store: %v (want %q)", err, readOnly)
		}
		ro.Close()
		if versions() != all {
			t.Fatal("the read-only store changed schema_migrations")
		}

		// One migration not applied (an older store): refused, and not migrated.
		if _, err := raw.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
			t.Fatal(err)
		}
		if _, err := store.OpenReadOnly(ctx, b.URL); err == nil || !strings.Contains(err.Error(), "the schema isn't this release's") || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("an older schema: %v", err)
		}
		if versions() != all-1 {
			t.Fatal("OpenReadOnly migrated the older store")
		}
		// A migration this release doesn't know (a newer store): refused too.
		if _, err := raw.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (9999, 0)`); err != nil {
			t.Fatal(err)
		}
		if _, err := store.OpenReadOnly(ctx, b.URL); err == nil || !strings.Contains(err.Error(), "unknown to this release: [9999]") {
			t.Fatalf("a newer schema: %v", err)
		}
	})
}

// A missing SQLite file is refused, never created.
func TestOpenReadOnlyRefusesAMissingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "absent.db")
	// Refused up front as missing, not left to the driver.
	if _, err := store.OpenReadOnly(context.Background(), "sqlite://"+p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused open left a file behind: %v", err)
	}
}

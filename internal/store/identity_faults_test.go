package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

func openFaults(t *testing.T, b storetest.Backend, f *store.Faults) *store.Store {
	t.Helper()
	fs, err := store.OpenWithFaults(context.Background(), b.URL, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	return fs
}

// The sign-in writes fail closed: no user, identity or sign-in stamp is
// left by a failure at any statement, the commit or the begin.
func TestSignInWritesFailClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		if want := map[string]store.Dialect{"sqlite": store.SQLite, "postgres": store.Postgres}[b.Name]; st.Dialect() != want {
			t.Fatalf("Dialect = %v on %s", st.Dialect(), b.Name)
		}
		users := baseline(t, st, `SELECT COUNT(*) FROM users`, `SELECT COUNT(*) FROM identities`)
		t.Run("local user", func(t *testing.T) {
			faults := append(each("INSERT INTO users", "INSERT INTO identities"),
				&store.Faults{Match: "INSERT INTO identities", Nth: 1, RowsAffectedErr: true}, &store.Faults{Begin: true})
			failTable(t, b, st, faults, users, func(fs *store.Store) error {
				_, err := fs.CreateLocalUser(ctx, "a@example.invalid", "A", "hash")
				return err
			})
		})
		if _, err := st.CreateLocalUser(ctx, "a@example.invalid", "A", "hash"); err != nil {
			t.Fatal(err)
		}
		t.Run("local credentials", func(t *testing.T) {
			f := &store.Faults{Match: "SELECT user_id, password_hash", Nth: 1}
			if _, _, err := openFaults(t, b, f).LocalCredentials(ctx, "a@example.invalid"); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Fatalf("%v, hit %q", err, f.Hit)
			}
		})
		t.Run("touch", func(t *testing.T) {
			if err := st.TouchLocalIdentity(ctx, "nobody@example.invalid"); err != nil {
				t.Fatalf("touching an unknown account: %v", err)
			}
			failTable(t, b, st, each("SELECT user_id FROM identities", "UPDATE identities SET last_used_at", "UPDATE users SET last_sign_in_at"),
				map[string]int{
					`SELECT COUNT(*) FROM identities WHERE last_used_at IS NOT NULL`: 0,
					`SELECT COUNT(*) FROM users WHERE last_sign_in_at IS NOT NULL`:   0,
				}, func(fs *store.Store) error { return fs.TouchLocalIdentity(ctx, "a@example.invalid") })
		})
		users = baseline(t, st, `SELECT COUNT(*) FROM users`, `SELECT COUNT(*) FROM identities`)
		upsert := func(fs *store.Store) error {
			_, err := fs.UpsertOIDCUser(ctx, "https://idp.example.invalid", "sub-1", "o@example.invalid", "O")
			return err
		}
		t.Run("first OIDC sign-in", func(t *testing.T) {
			failTable(t, b, st, append(each("SELECT user_id FROM identities WHERE provider", "INSERT INTO users", "INSERT INTO identities"),
				&store.Faults{Match: "INSERT INTO identities", Nth: 1, RowsAffectedErr: true}), users, upsert)
		})
		// Two lost races in a row (the identity insert taken both times)
		// give up, and leave no orphan user behind.
		t.Run("two lost races", func(t *testing.T) {
			f := &store.Faults{Match: "INSERT INTO identities", All: true, ZeroRows: true}
			if err := upsert(openFaults(t, b, f)); err == nil || !strings.Contains(err.Error(), "could not link identity") || len(f.Hit) != 2 {
				t.Fatalf("%v, hit %q", err, f.Hit)
			}
			for q, want := range users {
				if n := count(t, st, q); n != want {
					t.Errorf("%s = %d, want %d", q, n, want)
				}
			}
		})
		if err := upsert(st); err != nil {
			t.Fatal(err)
		}
		t.Run("a later OIDC sign-in", func(t *testing.T) {
			again := func(fs *store.Store) error {
				_, err := fs.UpsertOIDCUser(ctx, "https://idp.example.invalid", "sub-1", "new@example.invalid", "N")
				return err
			}
			failTable(t, b, st, each("UPDATE users SET email", "UPDATE identities SET last_used_at"),
				map[string]int{`SELECT COUNT(*) FROM users WHERE email = 'new@example.invalid'`: 0}, again)
		})
	})
}

// The session reads and writes pass their failures on; back-channel
// logout fails closed (the jti isn't recorded, no session is removed).
func TestSessionWritesFailClosed(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		u, err := st.UpsertOIDCUser(ctx, "https://idp.example.invalid", "sub-1", "o@example.invalid", "O")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := st.CreateSession(ctx, store.Session{IDHash: "h1", UserID: u.ID, Method: "zitadel", CSRFToken: "c", OIDCSID: "sid-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		f := &store.Faults{Match: "FROM sessions s JOIN users", Nth: 1}
		if _, _, err := openFaults(t, b, f).GetSession(ctx, "h1", now); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
			t.Fatalf("GetSession: %v, hit %q", err, f.Hit)
		}
		for name, args := range map[string][3]string{"no jti": {"", "sid-1", ""}, "no sid or subject": {"j", "", ""}} {
			if _, err := st.EndOIDCSessions(ctx, args[0], now.Add(time.Hour), args[1], args[2]); err == nil || !strings.Contains(err.Error(), "needs a jti") {
				t.Errorf("%s: %v", name, err)
			}
		}
		failTable(t, b, st, append(each("INSERT INTO oidc_logout_jtis", "DELETE FROM sessions WHERE method"),
			&store.Faults{Match: "INSERT INTO oidc_logout_jtis", Nth: 1, RowsAffectedErr: true}),
			map[string]int{`SELECT COUNT(*) FROM oidc_logout_jtis`: 0, `SELECT COUNT(*) FROM sessions`: 1},
			func(fs *store.Store) error {
				_, err := fs.EndOIDCSessions(ctx, "j1", now.Add(time.Hour), "sid-1", "")
				return err
			})
		// The sweeps remove what expired, and pass a failure on.
		if _, err := st.EndOIDCSessions(ctx, "j-old", now.Add(-time.Minute), "", "sub-other"); err != nil {
			t.Fatal(err)
		}
		if n, err := st.DeleteExpiredLogoutJTIs(ctx, now); err != nil || n != 1 {
			t.Fatalf("DeleteExpiredLogoutJTIs = %d, %v", n, err)
		}
		for m, sweep := range map[string]func(*store.Store) (int64, error){
			"DELETE FROM oidc_logout_jtis":          func(s *store.Store) (int64, error) { return s.DeleteExpiredLogoutJTIs(ctx, now) },
			"DELETE FROM sessions WHERE expires_at": func(s *store.Store) (int64, error) { return s.DeleteExpiredSessions(ctx, now) },
		} {
			f := &store.Faults{Match: m, Nth: 1}
			if _, err := sweep(openFaults(t, b, f)); !errors.Is(err, store.ErrInjected) || len(f.Hit) != 1 {
				t.Errorf("%s: %v, hit %q", m, err, f.Hit)
			}
		}
	})
}

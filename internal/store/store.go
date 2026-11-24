// Package store is Keyhole's system of record for users, identities and
// sessions. One set of queries and one migration set serve both Postgres and
// SQLite; the database is picked by the DATABASE_URL scheme.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver
)

// Dialect is the SQL database behind a Store.
type Dialect string

const (
	Postgres Dialect = "postgres"
	SQLite   Dialect = "sqlite"
)

var (
	// ErrNotFound is returned when a row does not exist (or a session is not
	// live: expired, revoked or idle-expired).
	ErrNotFound = errors.New("store: not found")
	// ErrExists is returned when creating something whose unique key is taken.
	ErrExists = errors.New("store: already exists")
)

// Store wraps a database handle with Keyhole's queries.
type Store struct {
	db      *sql.DB
	dialect Dialect
}

// Open connects to the database named by rawURL and applies pending migrations.
//
//	postgres://user:pass@host:5432/db?sslmode=disable  (or postgresql://)
//	sqlite://data/keyhole.db                          (relative path)
//	sqlite:///var/lib/keyhole/keyhole.db             (absolute path)
//
// For SQLite, before the database is opened, its files (and, with
// WithDataDir, keyhole's own data directory) are checked and any group or
// other permission bits taken off, each with one warning on WithLogger.
// A symlink or another
// user's file refuses to open.
func Open(ctx context.Context, rawURL string, opts ...Option) (*Store, error) {
	var o openOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.log == nil {
		o.log = slog.Default()
	}
	s, err := open(rawURL, o)
	if err != nil {
		return nil, err
	}
	if err := s.db.PingContext(ctx); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("store: connect %s: %w", s.dialect, err)
	}
	if err := s.migrate(ctx); err != nil {
		s.db.Close()
		return nil, err
	}
	return s, nil
}

func open(rawURL string, o openOptions) (*Store, error) {
	switch {
	case strings.HasPrefix(rawURL, "postgres://"), strings.HasPrefix(rawURL, "postgresql://"):
		db, _ := sql.Open("pgx", rawURL) // pgx's OpenConnector never fails: sql.Open can't
		return &Store{db: db, dialect: Postgres}, nil
	case strings.HasPrefix(rawURL, "sqlite://"):
		path := strings.TrimPrefix(rawURL, "sqlite://")
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		if path == "" {
			return nil, errors.New("store: sqlite URL has no file path")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("store: create sqlite directory: %w", err)
		}
		// A database made by an older release
		// may be readable by others: fix ours, refuse what isn't ours. SQLite
		// then opens the file again by path; a symlink swapped in between
		// isn't covered here, which takes write access to DATA_DIR, the
		// owner's own 0700 directory.
		findings, err := SQLitePermissions(path, o.dataDir, true)
		if err != nil {
			return nil, err
		}
		for _, f := range findings {
			o.log.Warn(f.Message())
		}
		db, _ := sql.Open("sqlite", sqliteDSN(path)) // the sqlite driver has no OpenConnector: sql.Open can't fail
		return &Store{db: db, dialect: SQLite}, nil
	default:
		return nil, errors.New("store: DATABASE_URL must start with postgres://, postgresql:// or sqlite://")
	}
}

// sqliteDSN is the connection string the store opens a SQLite file with.
// BEGIN IMMEDIATE (_txlock) takes the write lock up front, so a
// transaction that reads then writes waits on busy_timeout instead of
// failing with SQLITE_BUSY when another writer got there first.
func sqliteDSN(path string) string {
	q := url.Values{}
	for _, p := range []string{"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(1)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	return "file:" + path + "?" + q.Encode()
}

// OpenReadOnly opens an existing store to read it and nothing else, for
// checks that must not change what they check (`keyhole keys verify`
// against a restored backup, or a live store under a running server):
//   - no migration runs, and the store must already be at exactly this
//     binary's schema (every migration applied, none unknown), or it is
//     refused, so a newer binary never reads a schema it doesn't know and
//     never upgrades one;
//   - SQLite opens with mode=ro and sets no journal mode; its file modes are
//     checked (a symlink or another user's file is refused) but not changed,
//     and the file must exist;
//   - Postgres sessions run with default_transaction_read_only.
func OpenReadOnly(ctx context.Context, rawURL string, opts ...Option) (*Store, error) {
	var o openOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.log == nil {
		o.log = slog.Default()
	}
	s, err := openReadOnly(rawURL, o)
	if err != nil {
		return nil, err
	}
	if err := s.db.PingContext(ctx); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("store: connect %s: %w", s.dialect, err)
	}
	if err := s.schemaIsCurrent(ctx); err != nil {
		s.db.Close()
		return nil, err
	}
	return s, nil
}

func openReadOnly(rawURL string, o openOptions) (*Store, error) {
	switch {
	case strings.HasPrefix(rawURL, "postgres://"), strings.HasPrefix(rawURL, "postgresql://"):
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		db, _ := sql.Open("pgx", u.String()) // as in open: it can't fail
		return &Store{db: db, dialect: Postgres}, nil
	case strings.HasPrefix(rawURL, "sqlite://"):
		path := strings.TrimPrefix(rawURL, "sqlite://")
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		if path == "" {
			return nil, errors.New("store: sqlite URL has no file path")
		}
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		findings, err := SQLitePermissions(path, o.dataDir, false)
		if err != nil {
			return nil, err
		}
		for _, f := range findings {
			o.log.Warn(f.Message())
		}
		q := url.Values{}
		q.Set("mode", "ro")
		for _, p := range []string{"busy_timeout(5000)", "foreign_keys(1)"} {
			q.Add("_pragma", p)
		}
		db, _ := sql.Open("sqlite", "file:"+path+"?"+q.Encode()) // as in open: it can't fail
		return &Store{db: db, dialect: SQLite}, nil
	default:
		return nil, errors.New("store: DATABASE_URL must start with postgres://, postgresql:// or sqlite://")
	}
}

// schemaIsCurrent refuses a store whose applied migrations aren't exactly
// this binary's.
func (s *Store) schemaIsCurrent(ctx context.Context) error {
	ms := migrations
	want := map[int]bool{}
	for _, m := range ms {
		want[m.version] = true
	}
	rows, err := s.db.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("store: read the schema version (is this a Keyhole store?): %w", err)
	}
	defer rows.Close()
	have := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return err
		}
		have[v] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var missing, unknown []string
	for v := range want {
		if !have[v] {
			missing = append(missing, strconv.Itoa(v))
		}
	}
	for v := range have {
		if !want[v] {
			unknown = append(unknown, strconv.Itoa(v))
		}
	}
	sort.Strings(missing)
	sort.Strings(unknown)
	if len(missing) > 0 || len(unknown) > 0 {
		return fmt.Errorf("store: the schema isn't this release's (not applied: [%s]; unknown to this release: [%s]); read it with the keyhole release that wrote it, nothing was changed", strings.Join(missing, " "), strings.Join(unknown, " "))
	}
	return nil
}

// Dialect reports which database is in use.
func (s *Store) Dialect() Dialect { return s.dialect }

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database is reachable; used by /readyz.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// q rewrites ? placeholders to $1, $2, … for Postgres. Queries in this
// package never contain a literal question mark.
func (s *Store) q(query string) string {
	if s.dialect != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// newPrefixedID returns a schema-style ID: the record's prefix, an
// underscore and 16 random base62 characters ("u_3fK9…").
func newPrefixedID(prefix string) string {
	var buf [16]byte
	_, _ = rand.Read(buf[:]) // crypto/rand.Read never fails (Go 1.24+)
	b := make([]byte, 0, len(prefix)+1+len(buf))
	b = append(b, prefix...)
	b = append(b, '_')
	for _, c := range buf {
		b = append(b, base62[int(c)%len(base62)])
	}
	return string(b)
}

// auditIDSeqMax is the largest per-millisecond counter an audit id carries, in
// the six digits newAuditID formats it with: a full counter carries into the
// millisecond field, so two ids never share an ordered prefix.
const auditIDSeqMax = 999999

// auditClock is the clock audit ids are minted from. It is package state, not
// a Store field: every store and every org of one process writes audit rows,
// and one clock is what keeps their ids in insertion order.
var auditClock struct {
	mu  sync.Mutex
	ms  int64
	seq int
}

// newAuditID returns an audit row's id: "ev_", the millisecond it runs in and
// a per-millisecond counter as fixed-width decimal digits (13 and 6, so that
// "9" cannot sort after "10"), then 12 random base62 characters — about 71
// bits — to keep the id unguessable.
//
// ListAuditEvents sorts and pages by (at DESC, id DESC), and one millisecond
// can hold several rows, so this prefix is what puts those rows in insertion
// order. It is decimal because ASCII digits compare in order under every
// collation, where a mixed-case base62 part would let a linguistic Postgres
// collation reorder two ids.
//
// The clock only moves forward, so a now earlier than the last id's cannot
// reorder later rows, and a counter that fills its digits carries into the
// millisecond field rather than repeating a prefix. Rows written by two
// processes in the same millisecond can still come back in either order:
// nothing in one process sees the other's counter, and the id stays a total
// order for paging either way.
func newAuditID(now time.Time) string {
	ms := now.UnixMilli()
	auditClock.mu.Lock()
	switch {
	case ms > auditClock.ms:
		auditClock.ms, auditClock.seq = ms, 0
	case auditClock.seq == auditIDSeqMax:
		auditClock.ms++
		auditClock.seq = 0
	default:
		auditClock.seq++
	}
	ms, seq := auditClock.ms, auditClock.seq
	auditClock.mu.Unlock()
	return fmt.Sprintf("ev_%013d%06d%s", ms, seq, randomBase62(12))
}

// randomBase62 returns n random base62 characters. Modulo biases the
// distribution slightly, as newPrefixedID's does: the characters are there to
// make an id unguessable, not to be uniform.
func randomBase62(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf) // crypto/rand.Read never fails (Go 1.24+)
	for i, c := range buf {
		buf[i] = base62[int(c)%len(base62)]
	}
	return string(buf)
}

func millis(t time.Time) int64 { return t.UnixMilli() }

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

// User is a Keyhole account.
type User struct {
	ID        string
	Email     string
	Name      string
	CreatedAt time.Time
}

// Identity providers, as the shared auth schema names them. A password
// identity has connection_id ” and subject = the lower-cased email; an OIDC
// identity has connection_id = the issuer URL and subject = the token's "sub".
const (
	ProviderPassword = "password"
	ProviderOIDC     = "oidc"
)

// CountUsers returns how many users exist.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// CreateLocalUser creates a user with an email-and-password identity. The
// email must already be normalised (trimmed and lower-cased). It returns
// ErrExists if a local account with that email already exists.
func (s *Store) CreateLocalUser(ctx context.Context, email, name, passwordHash string) (User, error) {
	now := time.Now()
	u := User{ID: newPrefixedID("u"), Email: email, Name: name, CreatedAt: now.UTC()}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.q(
			"INSERT INTO users (id, email, email_lower, name, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'active', ?, ?)"),
			u.ID, u.Email, strings.ToLower(u.Email), u.Name, millis(now), millis(now)); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, s.q(
			`INSERT INTO identities (id, user_id, provider, connection_id, subject, email_at_link, password_hash, linked_at)
			 VALUES (?, ?, ?, '', ?, ?, ?, ?)
			 ON CONFLICT (provider, connection_id, subject) DO NOTHING`),
			newPrefixedID("idn"), u.ID, ProviderPassword, email, email, passwordHash, millis(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrExists
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// LocalCredentials returns the user ID and password hash for a local account.
func (s *Store) LocalCredentials(ctx context.Context, email string) (userID, passwordHash string, err error) {
	var hash sql.NullString
	err = s.db.QueryRowContext(ctx, s.q(
		"SELECT user_id, password_hash FROM identities WHERE provider = ? AND connection_id = '' AND subject = ?"),
		ProviderPassword, email).Scan(&userID, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	return userID, hash.String, nil
}

// TouchLocalIdentity records a successful local sign-in on the identity and
// the user.
func (s *Store) TouchLocalIdentity(ctx context.Context, email string) error {
	now := millis(time.Now())
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var userID string
		err := tx.QueryRowContext(ctx, s.q(
			"SELECT user_id FROM identities WHERE provider = ? AND connection_id = '' AND subject = ?"),
			ProviderPassword, email).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(
			"UPDATE identities SET last_used_at = ? WHERE provider = ? AND connection_id = '' AND subject = ?"),
			now, ProviderPassword, email); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.q("UPDATE users SET last_sign_in_at = ? WHERE id = ?"), now, userID)
		return err
	})
}

// UpsertOIDCUser finds the user linked to issuer+subject, creating the user
// and identity on first sign-in. Email and name are refreshed from the
// provider on every sign-in. Users are linked by issuer and subject only,
// never by email: an email match is not proof the same person owns both.
func (s *Store) UpsertOIDCUser(ctx context.Context, issuer, subject, email, name string) (User, error) {
	for attempt := 0; attempt < 2; attempt++ {
		u, err := s.upsertOIDCUser(ctx, issuer, subject, email, name)
		if !errors.Is(err, ErrExists) {
			return u, err
		}
		// A concurrent first sign-in created the identity; the retry finds it.
	}
	return User{}, fmt.Errorf("store: could not link identity %s/%s", issuer, subject)
}

func (s *Store) upsertOIDCUser(ctx context.Context, issuer, subject, email, name string) (User, error) {
	now := time.Now()
	var u User
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var userID string
		err := tx.QueryRowContext(ctx, s.q(
			"SELECT user_id FROM identities WHERE provider = ? AND connection_id = ? AND subject = ?"),
			ProviderOIDC, issuer, subject).Scan(&userID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			userID = newPrefixedID("u")
			if _, err := tx.ExecContext(ctx, s.q(
				`INSERT INTO users (id, email, email_lower, name, status, created_at, updated_at, last_sign_in_at)
				 VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`),
				userID, email, strings.ToLower(email), name, millis(now), millis(now), millis(now)); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, s.q(
				`INSERT INTO identities (id, user_id, provider, connection_id, subject, email_at_link, linked_at, last_used_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT (provider, connection_id, subject) DO NOTHING`),
				newPrefixedID("idn"), userID, ProviderOIDC, issuer, subject, nullable(email), millis(now), millis(now))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				return ErrExists
			}
		case err != nil:
			return err
		default:
			if _, err := tx.ExecContext(ctx, s.q(
				"UPDATE users SET email = ?, email_lower = ?, name = ?, updated_at = ?, last_sign_in_at = ? WHERE id = ?"),
				email, strings.ToLower(email), name, millis(now), millis(now), userID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.q(
				"UPDATE identities SET last_used_at = ? WHERE provider = ? AND connection_id = ? AND subject = ?"),
				millis(now), ProviderOIDC, issuer, subject); err != nil {
				return err
			}
		}
		u, err = getUser(ctx, tx, s, userID)
		return err
	})
	return u, err
}

// GetUser loads a user by ID.
func (s *Store) GetUser(ctx context.Context, id string) (User, error) {
	return getUser(ctx, s.db, s, id)
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getUser(ctx context.Context, db queryer, s *Store, id string) (User, error) {
	var u User
	var created int64
	err := db.QueryRowContext(ctx, s.q("SELECT id, email, name, created_at FROM users WHERE id = ?"), id).
		Scan(&u.ID, &u.Email, &u.Name, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	u.CreatedAt = fromMillis(created)
	return u, err
}

// Session is a signed-in browser session.
type Session struct {
	IDHash      string // SHA-256 of the cookie value, hex encoded
	UserID      string
	Method      string // "local" or "zitadel"
	CSRFToken   string
	IDTokenHint string // the OIDC ID token, sent back to the provider on sign-out
	OIDCSID     string // the provider's session ID ("sid"), for back-channel logout
	OIDCSub     string // the provider's subject, for a logout token without a sid
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// CreateSession stores a new session.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx, s.q(
		`INSERT INTO sessions (id_hash, user_id, method, amr, csrf_token, id_token_hint, oidc_sid, oidc_sub, created_at, last_seen_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		sess.IDHash, sess.UserID, sess.Method, sessionAMR(sess.Method), sess.CSRFToken, nullable(sess.IDTokenHint),
		nullable(sess.OIDCSID), nullable(sess.OIDCSub),
		millis(sess.CreatedAt), millis(sess.CreatedAt), millis(sess.ExpiresAt))
	return err
}

// sessionAMR is the schema's amr list for a sign-in method: a password for
// local accounts, single sign-on for Zitadel.
func sessionAMR(method string) string {
	if method == "zitadel" {
		return `["sso"]`
	}
	return `["pwd"]`
}

// GetSession loads a live session and its user. Unknown, expired, revoked or
// idle-expired sessions return ErrNotFound. Revocation is enforced here on the
// authentication path itself. ListUserSessions also filters revoked and
// expired rows, but not idle_expires_at: until an idle-expiry writer lands it
// can still list an idle-expired-but-unrevoked session that this query rejects.
func (s *Store) GetSession(ctx context.Context, idHash string, now time.Time) (Session, User, error) {
	var sess Session
	var u User
	var hint, sid, sub sql.NullString
	var created, expires, userCreated int64
	err := s.db.QueryRowContext(ctx, s.q(
		`SELECT s.id_hash, s.user_id, s.method, s.csrf_token, s.id_token_hint, s.oidc_sid, s.oidc_sub, s.created_at, s.expires_at,
		        u.id, u.email, u.name, u.created_at
		   FROM sessions s JOIN users u ON u.id = s.user_id
		  WHERE s.id_hash = ? AND s.expires_at > ?
		    AND s.revoked_at IS NULL
		    AND (s.idle_expires_at IS NULL OR s.idle_expires_at > ?)`), idHash, millis(now), millis(now)).
		Scan(&sess.IDHash, &sess.UserID, &sess.Method, &sess.CSRFToken, &hint, &sid, &sub, &created, &expires,
			&u.ID, &u.Email, &u.Name, &userCreated)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, ErrNotFound
	}
	if err != nil {
		return Session{}, User{}, err
	}
	sess.IDTokenHint, sess.OIDCSID, sess.OIDCSub = hint.String, sid.String, sub.String
	sess.CreatedAt, sess.ExpiresAt, u.CreatedAt = fromMillis(created), fromMillis(expires), fromMillis(userCreated)
	return sess, u, nil
}

// DeleteSession removes a session; deleting a missing session is not an error.
func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, s.q("DELETE FROM sessions WHERE id_hash = ?"), idHash)
	return err
}

// ErrReplayedLogout is returned for a logout token whose jti was used before.
var ErrReplayedLogout = errors.New("store: logout token already used")

// EndOIDCSessions applies a validated back-channel logout token in one
// transaction: it records the token's jti (kept until expires) and removes
// the Zitadel sessions the token ends, those with its sid or, when it has
// no sid, every one for its subject. A jti seen before returns
// ErrReplayedLogout and removes nothing. It returns how many sessions went.
func (s *Store) EndOIDCSessions(ctx context.Context, jti string, expires time.Time, sid, sub string) (int64, error) {
	if jti == "" || (sid == "" && sub == "") {
		return 0, errors.New("store: EndOIDCSessions needs a jti and a sid or subject")
	}
	var n int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, s.q(
			"INSERT INTO oidc_logout_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING"),
			jti, millis(expires))
		if err != nil {
			return err
		}
		if added, err := res.RowsAffected(); err != nil {
			return err
		} else if added != 1 {
			return ErrReplayedLogout
		}
		if sid != "" {
			res, err = tx.ExecContext(ctx, s.q("DELETE FROM sessions WHERE method = 'zitadel' AND oidc_sid = ?"), sid)
		} else {
			res, err = tx.ExecContext(ctx, s.q("DELETE FROM sessions WHERE method = 'zitadel' AND oidc_sub = ?"), sub)
		}
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// ErrReplayedAssertion is RememberAssertionJTI's answer for a jti it
// already holds.
var ErrReplayedAssertion = errors.New("store: assertion jti already used")

// RememberAssertionJTI records the jti of an accepted control-plane
// assertion until until, in one statement: a jti already held is refused
// with ErrReplayedAssertion and nothing is written. Every instance on this
// store, and every restart, sees it.
func (s *Store) RememberAssertionJTI(ctx context.Context, jti string, until time.Time) error {
	res, err := s.db.ExecContext(ctx, s.q(
		"INSERT INTO assertion_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING"),
		jti, millis(until))
	if err != nil {
		return err
	}
	added, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if added != 1 {
		return ErrReplayedAssertion
	}
	return nil
}

// DeleteExpiredAssertionJTIs forgets the jtis of assertions that can no
// longer verify; such an assertion would be refused as expired anyway.
func (s *Store) DeleteExpiredAssertionJTIs(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM assertion_jtis WHERE expires_at <= ?"), millis(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SignInFailures is how many recent failed sign-ins the local account with
// this email has, as of now: 0 for an unknown email, an account with none,
// or failures older than their window. Known and unknown emails run the
// same one statement.
func (s *Store) SignInFailures(ctx context.Context, email string, now time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.q(
		"SELECT b.failures FROM signin_backoff b JOIN identities i ON i.user_id = b.user_id "+
			"WHERE i.provider = ? AND i.connection_id = '' AND i.subject = ? AND b.forget_at > ?"),
		ProviderPassword, email, millis(now)).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return n, nil
}

// RecordSignInFailure counts one failed sign-in on userID in one
// statement: it starts again at 1 when the last failure's window has
// ended, and each failure pushes the window to now plus window, as the
// in-memory slow-down does.
func (s *Store) RecordSignInFailure(ctx context.Context, userID string, now time.Time, window time.Duration) error {
	_, err := s.db.ExecContext(ctx, s.q(
		"INSERT INTO signin_backoff (user_id, failures, forget_at) VALUES (?, 1, ?) "+
			"ON CONFLICT (user_id) DO UPDATE SET "+
			"failures = CASE WHEN signin_backoff.forget_at <= ? THEN 1 ELSE signin_backoff.failures + 1 END, "+
			"forget_at = excluded.forget_at"),
		userID, millis(now.Add(window)), millis(now))
	return err
}

// ClearSignInFailures forgets userID's failed sign-ins after a successful
// one.
func (s *Store) ClearSignInFailures(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, s.q("DELETE FROM signin_backoff WHERE user_id = ?"), userID)
	return err
}

// DeleteExpiredSignInFailures forgets failed sign-ins whose window ended;
// SignInFailures already ignores them.
func (s *Store) DeleteExpiredSignInFailures(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM signin_backoff WHERE forget_at <= ?"), millis(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredLogoutJTIs forgets logout token IDs whose tokens expired
// before now; such a token would be refused as expired anyway.
func (s *Store) DeleteExpiredLogoutJTIs(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM oidc_logout_jtis WHERE expires_at <= ?"), millis(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredSessions removes sessions that expired before now.
func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM sessions WHERE expires_at <= ?"), millis(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

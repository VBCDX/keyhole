package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"strings"
	"sync"
)

// ErrInjected is the error a Faults plan makes a statement or a commit
// return; ErrInjectedRollback is a failed rollback's, kept apart so a test
// can tell that the first failure wasn't masked by the rollback's.
var (
	ErrInjected         = errors.New("store test: injected database failure")
	ErrInjectedRollback = errors.New("store test: injected rollback failure")
)

// Faults is a plan of database failures for one store opened with
// OpenWithFaults: the Nth statement whose text contains Match fails (N from
// 1), or every Commit or Rollback. Hit records what actually failed, so a
// test can assert the failure landed on the statement it names.
type Faults struct {
	Match    string // a substring of the SQL statement to fail
	Nth      int    // which matching statement fails (1 = the first)
	All      bool   // every matching statement, not only the Nth
	Commit   bool   // fail every Commit
	Rollback bool   // fail every Rollback
	Begin    bool   // fail every BeginTx
	// Instead of failing the matched statement (an exec only):
	ZeroRows        bool // run nothing and report 0 rows affected (a lost race)
	RowsAffectedErr bool // run it, then fail RowsAffected
	// Instead of failing the matched query:
	RowsErr  bool // run it, then fail reading its first row (rows.Err)
	BadValue bool // run it, then hand back each row's first column as text that is no number

	mu   sync.Mutex
	seen int
	Hit  []string // the statements (or "COMMIT"/"ROLLBACK") that were failed
}

func (f *Faults) statement(query string) error {
	if f.matched(query) {
		return ErrInjected
	}
	return nil
}

// matched counts a statement against the plan and reports (and records)
// whether it is the one the plan names.
func (f *Faults) matched(query string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Match == "" || !strings.Contains(query, f.Match) {
		return false
	}
	f.seen++
	if f.seen != f.Nth && !f.All {
		return false
	}
	f.Hit = append(f.Hit, query)
	return true
}

func (f *Faults) end(what string, fail bool, err error) error {
	if !fail {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Hit = append(f.Hit, what)
	return err
}

// OpenWithFaults opens the store at rawURL as Open does (migrations and
// file checks included), then swaps its database handle for one whose
// statements, commits and rollbacks follow f. Test code only: nothing
// outside a _test.go file can reach it.
func OpenWithFaults(ctx context.Context, rawURL string, f *Faults) (*Store, error) {
	s, err := Open(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	return withFaults(s, rawURL, f)
}

// OpenWithFaultsUnmigrated is OpenWithFaults without the migrations, so
// a test can run them (MigrateOf) under the plan.
func OpenWithFaultsUnmigrated(rawURL string, f *Faults) (*Store, error) {
	s, err := open(rawURL, openOptions{log: slog.Default()})
	if err != nil {
		return nil, err
	}
	return withFaults(s, rawURL, f)
}

func withFaults(s *Store, rawURL string, f *Faults) (*Store, error) {
	name, dsn := "pgx", rawURL
	if path, ok := strings.CutPrefix(rawURL, "sqlite://"); ok {
		name, dsn = "sqlite", sqliteDSN(path)
	}
	base, err := sql.Open(name, dsn)
	if err != nil {
		return nil, err
	}
	drv := base.Driver()
	base.Close()
	s.db.Close()
	s.db = sql.OpenDB(faultConnector{drv: drv, dsn: dsn, f: f})
	return s, nil
}

type faultConnector struct {
	drv driver.Driver
	dsn string
	f   *Faults
}

func (c faultConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn, f: c.f}, nil
}

func (c faultConnector) Driver() driver.Driver { return c.drv }

// faultConn passes everything to the real connection, failing what the
// plan names. It implements the context interfaces database/sql prefers, so
// no statement bypasses the plan.
type faultConn struct {
	driver.Conn
	f *Faults
}

func (c *faultConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if err := c.f.statement(query); err != nil {
		return nil, err
	}
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip // database/sql then prepares, through PrepareContext
	}
	if !c.f.matched(query) {
		return e.ExecContext(ctx, query, args)
	}
	switch {
	case c.f.ZeroRows:
		return driver.RowsAffected(0), nil
	case c.f.RowsAffectedErr:
		r, err := e.ExecContext(ctx, query, args)
		if err != nil {
			return nil, err
		}
		return errRowsAffected{r}, nil
	default:
		return nil, ErrInjected
	}
}

// errRowsAffected is a result whose RowsAffected fails.
type errRowsAffected struct{ driver.Result }

func (errRowsAffected) RowsAffected() (int64, error) { return 0, ErrInjected }

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !c.f.matched(query) {
		return q.QueryContext(ctx, query, args)
	}
	if !c.f.RowsErr && !c.f.BadValue {
		return nil, ErrInjected
	}
	r, err := q.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	if c.f.BadValue {
		return badValueRows{r}, nil
	}
	return errRows{r}, nil
}

// badValueRows is a result set whose first column reads as text that no
// number scans from.
type badValueRows struct{ driver.Rows }

func (r badValueRows) Next(dest []driver.Value) error {
	if err := r.Rows.Next(dest); err != nil {
		return err
	}
	dest[0] = "not a number"
	return nil
}

// errRows is a result set whose rows can't be read.
type errRows struct{ driver.Rows }

func (errRows) Next([]driver.Value) error { return ErrInjected }

func (c *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := c.f.end("BEGIN", c.f.Begin, ErrInjected); err != nil {
		return nil, err
	}
	var tx driver.Tx
	var err error
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		tx, err = b.BeginTx(ctx, opts)
	} else {
		tx, err = c.Conn.Begin() //nolint:staticcheck // the fallback database/sql itself uses
	}
	if err != nil {
		return nil, err
	}
	return &faultTx{Tx: tx, f: c.f}, nil
}

// ResetSession and IsValid pass through when the real connection has them.
func (c *faultConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *faultConn) CheckNamedValue(v *driver.NamedValue) error {
	if n, ok := c.Conn.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

type faultTx struct {
	driver.Tx
	f *Faults
}

func (t *faultTx) Commit() error {
	if err := t.f.end("COMMIT", t.f.Commit, ErrInjected); err != nil {
		_ = t.Tx.Rollback()
		return err
	}
	return t.Tx.Commit()
}

func (t *faultTx) Rollback() error {
	err := t.Tx.Rollback()
	if ferr := t.f.end("ROLLBACK", t.f.Rollback, ErrInjectedRollback); ferr != nil {
		return ferr
	}
	return err
}

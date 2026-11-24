package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DefaultAuditRetentionDays is the audit retention of an organization made
// with CreateOrg.
const DefaultAuditRetentionDays = 365

// ErrBadID is returned for an id or name that isn't the expected shape.
var ErrBadID = errors.New("store: bad id")

// prefixedName is prefix then a name (lower-case letters, digits, '.', '_'
// or '-', starting with a letter or digit), 64 bytes at most in all.
func prefixedName(id, prefix string) bool {
	rest, ok := strings.CutPrefix(id, prefix)
	return ok && isName(rest) && len(id) <= maxNameLen
}

// cleanLabel is a display name: 1-200 bytes, not only spaces, no control
// characters.
func cleanLabel(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxDisplayLen && !hasControl(s)
}

// CreateOrg creates an active organization with the control plane's org id
// (org_…: every row Keyhole resolves must carry the id vbcdx-control
// asserts) and a display name. A used id is ErrExists. Its audit retention
// is DefaultAuditRetentionDays. It writes an admin audit row.
func (s *Store) CreateOrg(ctx context.Context, orgID, name, actorID string, now time.Time) error {
	if !prefixedName(orgID, "org_") {
		return fmt.Errorf("%w: an organization id is org_ then 1-%d lower-case letters, digits, '.', '_' or '-' (the control plane's id)", ErrBadID, maxNameLen-4)
	}
	if !cleanLabel(name) {
		return fmt.Errorf("%w: a name is 1-%d characters, with no control characters", ErrBadID, maxDisplayLen)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM orgs WHERE id = ?`), orgID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: organization %s", ErrExists, orgID)
		}
		at := millis(now)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO orgs (id, name, status, audit_retention_days, created_at, created_by_kind, created_by_id, updated_at, rev)
			VALUES (?, ?, 'active', ?, ?, 'system', ?, ?, 0)`), orgID, name, DefaultAuditRetentionDays, at, actorID, at); err != nil {
			return err
		}
		return adminAudit(ctx, s, tx, orgID, "org", orgID, "organization created", orgID, actorID, now, DefaultAuditRetentionDays)
	})
}

// CreateWorkspace creates an active workspace (ws_…) in an active
// organization. A used id is ErrExists; an unknown or inactive organization
// is ErrNotFound. It writes an admin audit row.
func (s *Store) CreateWorkspace(ctx context.Context, orgID, workspaceID, name, actorID string, now time.Time) error {
	if !prefixedName(workspaceID, "ws_") {
		return fmt.Errorf("%w: a workspace id is ws_ then 1-%d lower-case letters, digits, '.', '_' or '-'", ErrBadID, maxNameLen-3)
	}
	if !cleanLabel(name) {
		return fmt.Errorf("%w: a name is 1-%d characters, with no control characters", ErrBadID, maxDisplayLen)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		retention, err := activeOrgRetention(ctx, s, tx, orgID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM workspaces WHERE id = ?`), workspaceID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: workspace %s", ErrExists, workspaceID)
		}
		at := millis(now)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO workspaces (id, org_id, name, status, created_at, created_by_kind, created_by_id, updated_at, rev)
			VALUES (?, ?, ?, 'active', ?, 'system', ?, ?, 0)`), workspaceID, orgID, name, at, actorID, at); err != nil {
			return err
		}
		return adminAudit(ctx, s, tx, orgID, "workspace", workspaceID, "workspace created", workspaceID, actorID, now, retention)
	})
}

// CreateLocalKey creates an active Local key (k_…) with no value yet: the
// value goes in with PutLocalValue (`keyhole keys put`, on stdin). The key
// lives in the organization's Local store, which is created, named "Local
// store", the first time. A used id, or a key name already used in that
// store, is ErrExists; an unknown or inactive organization is ErrNotFound.
// It writes an admin audit row.
func (s *Store) CreateLocalKey(ctx context.Context, orgID, keyID, name, notes, actorID string, now time.Time) error {
	if !prefixedName(keyID, "k_") {
		return fmt.Errorf("%w: a key id is k_ then 1-%d lower-case letters, digits, '.', '_' or '-'", ErrBadID, maxNameLen-2)
	}
	if !cleanLabel(name) {
		return fmt.Errorf("%w: a name is 1-%d characters, with no control characters", ErrBadID, maxDisplayLen)
	}
	if len(notes) > maxDescription || hasControl(strings.ReplaceAll(notes, "\n", "")) {
		return fmt.Errorf("%w: notes are at most %d characters, with no control characters but newlines", ErrBadID, maxDescription)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		retention, err := activeOrgRetention(ctx, s, tx, orgID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM keys WHERE id = ?`), keyID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: key %s", ErrExists, keyID)
		}
		at := millis(now)
		var storeID string
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM stores WHERE org_id = ? AND provider = 'local' AND status = 'active' ORDER BY created_at, id LIMIT 1`),
			orgID).Scan(&storeID)
		if errors.Is(err, sql.ErrNoRows) {
			storeID = newPrefixedID("st")
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO stores
				(id, org_id, name, provider, status, route_mode, network_exposure, health_status, health_code,
				 health_checked_at, cache_default_ttl_seconds, created_at, created_by_kind, created_by_id, updated_at, rev)
				VALUES (?, ?, 'Local store', 'local', 'active', 'internal', 'unknown', 'healthy', 'ok', ?, 300, ?, 'system', ?, ?, 0)`),
				storeID, orgID, at, at, actorID, at); err != nil {
				return err
			}
			if err := adminAudit(ctx, s, tx, orgID, "store", storeID, "store created", "Local store", actorID, now, retention); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM keys WHERE org_id = ? AND store_id = ? AND name = ?`),
			orgID, storeID, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: a key named %q in the Local store", ErrExists, name)
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO keys
			(id, org_id, name, store_id, provider, pinned, notes, status, created_at, created_by_kind, created_by_id, updated_at, rev)
			VALUES (?, ?, ?, ?, 'local', FALSE, ?, 'active', ?, 'system', ?, ?, 0)`),
			keyID, orgID, name, storeID, notes, at, actorID, at); err != nil {
			return err
		}
		return adminAudit(ctx, s, tx, orgID, "key", keyID, "key created", name, actorID, now, retention)
	})
}

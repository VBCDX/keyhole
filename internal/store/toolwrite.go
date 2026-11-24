package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrPrivateAllowInSpec is returned when a tool spec sets privateAllow:
// creating or publishing a tool never widens where it may reach. The
// private addresses are set by SetToolPrivateAllow only (`keyhole tools
// private-allow`), its own audited step.
var ErrPrivateAllowInSpec = fmt.Errorf("%w: privateAllow isn't set by a tool spec; use `keyhole tools private-allow` after the tool is published", ErrBadTool)

// isToolID is an id the CLI may give a tool: "t_" then a name.
func isToolID(id string) bool {
	rest, ok := strings.CutPrefix(id, "t_")
	return ok && isName(rest) && len(id) <= maxNameLen
}

// isGrantID is an id the CLI may give a grant: "gr_" then a name.
func isGrantID(id string) bool {
	rest, ok := strings.CutPrefix(id, "gr_")
	return ok && isName(rest) && len(id) <= maxNameLen
}

// CreateTool creates a published tool at version 1 from snap, after
// ValidateToolSnapshot. snap may not set privateAllow (ErrPrivateAllowInSpec).
// The tool's id must be "t_" and a name, unused in any organization
// (ErrExists). An unknown or inactive organization is ErrNotFound. It
// writes an admin audit row.
func (s *Store) CreateTool(ctx context.Context, orgID, toolID string, snap ToolSnapshot, actorID string, now time.Time) error {
	if !isToolID(toolID) {
		return fmt.Errorf("%w: a tool id is t_ then 1-%d lower-case letters, digits, '.', '_' or '-'", ErrBadTool, maxNameLen-2)
	}
	if len(snap.PrivateAllow) > 0 {
		return ErrPrivateAllowInSpec
	}
	snap, err := ValidateToolSnapshot(snap)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		retention, err := activeOrgRetention(ctx, s, tx, orgID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM tools WHERE id = ?`), toolID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		actions, slots := draftJSON(snap)
		at := millis(now)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO tools
			(id, org_id, status, draft_internal_name, draft_display_name, draft_description, draft_base_url,
			 draft_actions, draft_slots, draft_per_minute, draft_timeout_ms, published_version,
			 created_at, created_by_kind, created_by_id, updated_at, rev)
			VALUES (?, ?, 'published', ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'system', ?, ?, 0)`),
			toolID, orgID, snap.InternalName, snap.DisplayName, snap.Description, snap.BaseURL,
			actions, slots, snap.PerMinute, snap.TimeoutMs, at, actorID, at); err != nil {
			return err
		}
		if err := insertToolVersion(ctx, s, tx, orgID, toolID, 1, snap, []string{"created"}, actorID, at); err != nil {
			return err
		}
		return adminAudit(ctx, s, tx, orgID, "tool", toolID, "tool created", fmt.Sprintf("version 1: %s", snap.BaseURL), actorID, now, retention)
	})
}

// PublishedTool is the result of PublishTool.
type PublishedTool struct {
	Version     int  // the tool's published version after the call
	Changed     bool // whether a new version was published
	Pinned      int  // grants pinned to an older version, which keep it
	HostChanged bool // the new version sends to another host
	Following   int  // enabled, unpinned grants that now use the new version
}

// ErrMovesGrants is returned when a publish would send live keys to another
// host: the new version's base URL has another host than the current one,
// and enabled grants follow the published version. The caller confirms
// with moveGrants.
var ErrMovesGrants = errors.New("store: the new version sends to another host, and enabled grants follow it")

// hostOf is the authority of an https base URL (host and port), lower-cased:
// what a change of destination is judged by.
func hostOf(baseURL string) string {
	rest := strings.TrimPrefix(baseURL, "https://")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}

// PublishTool publishes snap as the tool's next version, after
// ValidateToolSnapshot. snap may not set privateAllow
// (ErrPrivateAllowInSpec). If the definition equals the published one,
// nothing changes.
//
// Publishing never widens where a key goes without saying so. On the same
// host, the new version keeps the current privateAllow. On another host
// (hostOf the base URL differs) it DROPS privateAllow, to be set again with
// SetToolPrivateAllow; and if enabled, unpinned grants follow the published
// version, it refuses with ErrMovesGrants unless moveGrants is true. The
// result and the audit row carry whether the host changed and how many
// grants follow. An unknown, deleted or unpublished tool, or one in another
// organization, is ErrNotFound.
func (s *Store) PublishTool(ctx context.Context, orgID, toolID string, snap ToolSnapshot, moveGrants bool, actorID string, now time.Time) (PublishedTool, error) {
	if len(snap.PrivateAllow) > 0 {
		return PublishedTool{}, ErrPrivateAllowInSpec
	}
	var res PublishedTool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		retention, err := activeOrgRetention(ctx, s, tx, orgID)
		if err != nil {
			return err
		}
		var version int
		var raw []byte
		err = tx.QueryRowContext(ctx, s.q(`SELECT t.published_version, tv.snapshot FROM tools t
			JOIN tool_versions tv ON tv.org_id = t.org_id AND tv.tool_id = t.id AND tv.version = t.published_version
			WHERE t.org_id = ? AND t.id = ? AND t.status = 'published' AND t.deleted_at IS NULL`),
			orgID, toolID).Scan(&version, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var current ToolSnapshot
		if err := json.Unmarshal(raw, &current); err != nil {
			return fmt.Errorf("store: tool %s version %d snapshot: %w", toolID, version, err)
		}
		hostChanged := hostOf(snap.BaseURL) != hostOf(current.BaseURL)
		if !hostChanged {
			snap.PrivateAllow = current.PrivateAllow
		}
		snap, err = ValidateToolSnapshot(snap)
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM grants
			WHERE org_id = ? AND tool_id = ? AND pinned_version IS NOT NULL`), orgID, toolID).Scan(&res.Pinned); err != nil {
			return err
		}
		if sameSnapshot(current, snap) {
			res.Version = version
			return nil
		}
		var following int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM grants
			WHERE org_id = ? AND tool_id = ? AND pinned_version IS NULL AND enabled = TRUE`), orgID, toolID).Scan(&following); err != nil {
			return err
		}
		if hostChanged && following > 0 && !moveGrants {
			return fmt.Errorf("%w: %d enabled grant(s)", ErrMovesGrants, following)
		}
		var next int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COALESCE(MAX(version), 0) + 1 FROM tool_versions WHERE org_id = ? AND tool_id = ?`),
			orgID, toolID).Scan(&next); err != nil {
			return err
		}
		at := millis(now)
		if err := insertToolVersion(ctx, s, tx, orgID, toolID, next, snap, []string{"published"}, actorID, at); err != nil {
			return err
		}
		actions, slots := draftJSON(snap)
		// The UPDATE is the guard: a concurrent publish moved
		// published_version, so this one changes no row.
		r, err := tx.ExecContext(ctx, s.q(`UPDATE tools SET draft_internal_name = ?, draft_display_name = ?, draft_description = ?,
			draft_base_url = ?, draft_actions = ?, draft_slots = ?, draft_per_minute = ?, draft_timeout_ms = ?,
			published_version = ?, updated_at = ?, updated_by_kind = 'system', updated_by_id = ?, rev = rev + 1
			WHERE org_id = ? AND id = ? AND published_version = ?`),
			snap.InternalName, snap.DisplayName, snap.Description, snap.BaseURL, actions, slots, snap.PerMinute, snap.TimeoutMs,
			next, at, actorID, orgID, toolID, version)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return fmt.Errorf("store: tool %s changed while publishing; try again", toolID)
		}
		res = PublishedTool{Version: next, Changed: true, Pinned: res.Pinned, HostChanged: hostChanged, Following: following}
		object := fmt.Sprintf("version %d: %s; %d enabled grant(s) follow", next, snap.BaseURL, following)
		if hostChanged {
			object += "; new host, privateAllow dropped"
		}
		return adminAudit(ctx, s, tx, orgID, "tool", toolID, "tool version published", object, actorID, now, retention)
	})
	return res, err
}

// CreateGrant grants a published tool to a workspace, filling slots (slot
// name → key id), and returns nothing else: the grant starts DISABLED, and
// `keyhole grants enable` is the separate, audited step that turns it on.
// Every slot named must be one of the tool's published slots, and its key
// an active key of the same organization; the workspace must be an active
// workspace of that organization (each otherwise ErrNotFound, the message
// naming which). The tool and keys are made available to the workspace, as
// a grant needs. A second grant of the same tool to the same workspace, or
// a used grant id, is ErrExists. It writes an admin audit row.
func (s *Store) CreateGrant(ctx context.Context, orgID, workspaceID, toolID, grantID string, slots map[string]string, actorID string, now time.Time) error {
	if !isGrantID(grantID) {
		return fmt.Errorf("%w: a grant id is gr_ then 1-%d lower-case letters, digits, '.', '_' or '-'", ErrBadTool, maxNameLen-3)
	}
	if len(slots) == 0 {
		return fmt.Errorf("%w: a grant fills at least one slot", ErrBadTool)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		retention, err := activeOrgRetention(ctx, s, tx, orgID)
		if err != nil {
			return err
		}
		var ws int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM workspaces WHERE org_id = ? AND id = ? AND status = 'active'`),
			orgID, workspaceID).Scan(&ws); err != nil {
			return err
		}
		if ws == 0 {
			return fmt.Errorf("%w: no active workspace %s in organization %s", ErrNotFound, workspaceID, orgID)
		}
		var raw []byte
		var perMinute int
		err = tx.QueryRowContext(ctx, s.q(`SELECT tv.snapshot, t.draft_per_minute FROM tools t
			JOIN tool_versions tv ON tv.org_id = t.org_id AND tv.tool_id = t.id AND tv.version = t.published_version
			WHERE t.org_id = ? AND t.id = ? AND t.status = 'published' AND t.deleted_at IS NULL`),
			orgID, toolID).Scan(&raw, &perMinute)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: no published tool %s in organization %s", ErrNotFound, toolID, orgID)
		}
		if err != nil {
			return err
		}
		var snap ToolSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return fmt.Errorf("store: tool %s snapshot: %w", toolID, err)
		}
		names := make([]string, 0, len(slots))
		for name := range slots {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if !slices.ContainsFunc(snap.Slots, func(sl KeySlot) bool { return sl.Name == name }) {
				return fmt.Errorf("%w: tool %s has no slot %s", ErrNotFound, toolID, name)
			}
			var k int
			if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM keys WHERE org_id = ? AND id = ? AND status = 'active'`),
				orgID, slots[name]).Scan(&k); err != nil {
				return err
			}
			if k == 0 {
				return fmt.Errorf("%w: no active key %s in organization %s", ErrNotFound, slots[name], orgID)
			}
		}
		var taken int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM grants WHERE id = ? OR (org_id = ? AND workspace_id = ? AND tool_id = ?)`),
			grantID, orgID, workspaceID, toolID).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w: grant %s, or a grant of %s to %s", ErrExists, grantID, toolID, workspaceID)
		}
		at := millis(now)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO workspace_availability (workspace_id, org_id, updated_at, rev)
			VALUES (?, ?, ?, 0) ON CONFLICT (workspace_id) DO NOTHING`), workspaceID, orgID, at); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO workspace_available_tools (workspace_id, org_id, tool_id)
			VALUES (?, ?, ?) ON CONFLICT (workspace_id, tool_id) DO NOTHING`), workspaceID, orgID, toolID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO grants
			(id, org_id, workspace_id, tool_id, enabled, per_minute, granted_at, granted_by_kind, granted_by_id, updated_at, rev)
			VALUES (?, ?, ?, ?, FALSE, ?, ?, 'system', ?, ?, 0)`),
			grantID, orgID, workspaceID, toolID, perMinute, at, actorID, at); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO workspace_available_keys (workspace_id, org_id, key_id)
				VALUES (?, ?, ?) ON CONFLICT (workspace_id, key_id) DO NOTHING`), workspaceID, orgID, slots[name]); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO grant_slots (grant_id, org_id, slot, key_id) VALUES (?, ?, ?, ?)`),
				grantID, orgID, name, slots[name]); err != nil {
				return err
			}
		}
		return adminAudit(ctx, s, tx, orgID, "grant", grantID, "grant created (disabled)",
			fmt.Sprintf("%s to %s, slots %s", toolID, workspaceID, strings.Join(names, ",")), actorID, now, retention)
	})
}

// activeOrgRetention is an active organization's audit retention in days;
// ErrNotFound for an unknown or inactive one.
func activeOrgRetention(ctx context.Context, s *Store, tx *sql.Tx, orgID string) (int, error) {
	var retention int
	err := tx.QueryRowContext(ctx, s.q(`SELECT audit_retention_days FROM orgs WHERE id = ? AND status = 'active'`), orgID).Scan(&retention)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: no active organization %s", ErrNotFound, orgID)
	}
	return retention, err
}

// draftJSON is a definition's actions and slots as the tools row stores
// them. Marshalling these plain structs of strings, ints and bools can't
// fail, so there is no error to return.
func draftJSON(snap ToolSnapshot) (actions, slots string) {
	a, _ := json.Marshal(nonNilActions(snap.Actions))
	sl, _ := json.Marshal(snap.Slots)
	return string(a), string(sl)
}

func nonNilActions(as []ToolAction) []ToolAction {
	out := make([]ToolAction, len(as))
	for i, a := range as {
		if a.Inputs == nil {
			a.Inputs = []ToolInput{}
		}
		out[i] = a
	}
	return out
}

func insertToolVersion(ctx context.Context, s *Store, tx *sql.Tx, orgID, toolID string, version int, snap ToolSnapshot, changes []string, actorID string, at int64) error {
	// snap passed ValidateToolSnapshot, so its privateAllow is a non-nil
	// list; marshalling plain structs and a []string can't fail.
	snap.Actions = nonNilActions(snap.Actions)
	body, _ := json.Marshal(snap)
	ch, _ := json.Marshal(changes)
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO tool_versions
		(id, org_id, tool_id, version, snapshot, changes, published_at, published_by_kind, published_by_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'system', ?)`),
		fmt.Sprintf("%s@%d", toolID, version), orgID, toolID, version, string(body), string(ch), at, actorID)
	return err
}

func adminAudit(ctx context.Context, s *Store, tx *sql.Tx, orgID, subjectKind, subjectID, result, object, actorID string, now time.Time, retention int) error {
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO audit_events
		(id, org_id, workspace_id, app, shared, type, severity, at, actor_kind, actor_id, actor_label,
		 subject_kind, subject_id, subject_label, object, result, trk, expire_at)
		VALUES (?, ?, NULL, 'keyhole', FALSE, 'admin', 'ok', ?, 'system', ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		newAuditID(now), orgID, millis(now), actorID, actorID, subjectKind, subjectID, subjectID,
		object, result, newPrefixedID("trk"), millis(now.AddDate(0, 0, retention)))
	return err
}

// sameSnapshot reports whether two definitions are equal as resolve and the
// seal see them.
func sameSnapshot(a, b ToolSnapshot) bool {
	ja, errA := json.Marshal(normalForCompare(a))
	jb, errB := json.Marshal(normalForCompare(b))
	return errA == nil && errB == nil && string(ja) == string(jb)
}

func normalForCompare(t ToolSnapshot) ToolSnapshot {
	t.Actions = nonNilActions(t.Actions)
	if t.PrivateAllow == nil {
		t.PrivateAllow = []string{}
	}
	return t
}

package store

import (
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	InviteScopeUser   = "user"
	InviteScopeServer = "server"
)

var (
	ErrInvalidInvite          = errors.New("invite is invalid or unavailable")
	ErrDuplicatePendingInvite = errors.New("a pending invite already exists for this username")
)

// Invite is the non-secret metadata for an issued user or Server Admin invite.
// The token hash is intentionally not exported and is never serialized.
type Invite struct {
	ID          string
	Scope       string
	CreatorType string
	CreatorID   string
	Username    string
	Role        string
	MaxUses     int
	UseCount    int
	ExpiresAt   *time.Time
	CreatedAt   time.Time
	UsedAt      *time.Time
	RevokedAt   *time.Time
	TokenHash   string `json:"-"`
}

// InviteDraft contains the one-way token digest and immutable invite binding.
type InviteDraft struct {
	Scope       string
	CreatorType string
	CreatorID   string
	Username    string
	Role        string
	TokenHash   string
	MaxUses     int
	ExpiresAt   *time.Time
}

// InviteStatus returns the public status without exposing the stored token hash.
func (invite Invite) InviteStatus(now time.Time) string {
	switch {
	case invite.RevokedAt != nil:
		return "revoked"
	case invite.ExpiresAt != nil && !invite.ExpiresAt.After(now):
		return "expired"
	case invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses:
		return "used"
	default:
		return "active"
	}
}

// EnsureInviteSchema creates the user and Server Admin invite tables in their
// owning databases. This keeps invite acceptance transactional with account
// creation when SQLite uses separate server and user database files.
func (db *DB) EnsureInviteSchema() error {
	return ensureSchemaPhases(db.ensureInviteSchemaPhase)
}

func (db *DB) ensureInviteSchemaPhase(phase schemaPhase) error {
	for _, scope := range []string{InviteScopeUser, InviteScopeServer} {
		handle, table, err := db.inviteDatabase(scope)
		if err != nil {
			return err
		}
		if err := db.ensureDatabaseWritable(databaseForHandle(db, handle)); err != nil {
			return err
		}
		if phase == schemaPhaseTables {
			statement := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id VARCHAR(64) PRIMARY KEY,
			scope VARCHAR(16) NOT NULL,
			created_by_type VARCHAR(16) NOT NULL,
			created_by_id VARCHAR(128) NOT NULL,
			username VARCHAR(39),
			role VARCHAR(64) NOT NULL DEFAULT 'user',
			token_hash CHAR(64) NOT NULL UNIQUE,
			max_uses INTEGER NOT NULL CHECK (max_uses >= 0),
			use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
			expires_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP,
			revoked_at TIMESTAMP
		)`, table)
			if db.Driver == "sqlserver" {
				statement = db.adaptSQL(statement)
			}
			if _, err := handle.Exec(statement); err != nil {
				return fmt.Errorf("create %s invite schema: %w", scope, err)
			}
			db.recordExpectedSchema(databaseForHandle(db, handle), statement)
			continue
		}
		if phase == schemaPhaseColumns {
			hasRole, err := db.tableColumnExists("invites", "role")
			if err != nil {
				return fmt.Errorf("inspect %s invite role column: %w", scope, err)
			}
			if hasRole {
				continue
			}
			var widenUsername string
			switch db.Driver {
			case "postgres", "pgx":
				widenUsername = fmt.Sprintf("ALTER TABLE %s ALTER COLUMN username TYPE VARCHAR(39)", table)
			case "mysql":
				widenUsername = fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN username VARCHAR(39) NULL", table)
			case "sqlserver":
				widenUsername = fmt.Sprintf("ALTER TABLE %s ALTER COLUMN username VARCHAR(39) NULL", table)
			}
			if widenUsername != "" {
				if _, err := handle.Exec(widenUsername); err != nil {
					return fmt.Errorf("widen %s invite username column: %w", scope, err)
				}
				db.recordExpectedSchema(databaseForHandle(db, handle), widenUsername)
			}
			addRoleColumn := fmt.Sprintf("ALTER TABLE %s ADD COLUMN role VARCHAR(64) NOT NULL DEFAULT 'user'", table)
			if db.Driver == "sqlserver" {
				addRoleColumn = fmt.Sprintf("IF COL_LENGTH(N'%s', N'role') IS NULL ALTER TABLE %s ADD role VARCHAR(64) NOT NULL DEFAULT 'user'", table, table)
			}
			if _, err := handle.Exec(addRoleColumn); err != nil {
				return fmt.Errorf("add %s invite role column: %w", scope, err)
			}
			db.recordExpectedSchema(databaseForHandle(db, handle), addRoleColumn)
			continue
		}
		if phase != schemaPhaseIndexes {
			continue
		}
		for _, index := range []struct{ name, fields string }{
			{"idx_" + scope + "_invites_hash", "token_hash"},
			{"idx_" + scope + "_invites_creator", "created_by_type, created_by_id, created_at"},
			{"idx_" + scope + "_invites_username", "username, use_count, revoked_at"},
		} {
			if err := ensureInviteIndex(db, handle, table, index.name, index.fields); err != nil {
				return fmt.Errorf("create %s invite index %s: %w", scope, index.name, err)
			}
		}
	}
	return nil
}

// CreateInvitedUserTx inserts a Regular User on the same transaction that
// consumes the invitation, so failed account creation cannot use the code.
func (db *DB) CreateInvitedUserTx(tx *sql.Tx, user *User) error {
	if tx == nil || user == nil {
		return errors.New("invite user transaction and account are required")
	}
	keyType, err := db.AccountKeyType("user")
	if err != nil {
		return err
	}
	if keyType == AccountKeyText && user.ID == "" {
		return errors.New("text user key requires an explicit ID")
	}
	table := db.tableName("users")
	var roleID int64
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT id FROM %s WHERE name = ?`, db.tableName("server_roles"))), user.Role).Scan(&roleID); err != nil {
		return fmt.Errorf("resolve regular-user role %q: %w", user.Role, err)
	}
	createdAt, updatedAt := db.BindTime(user.CreatedAt), db.BindTime(user.UpdatedAt)
	query := fmt.Sprintf(`INSERT INTO %s (username, email, password_hash, role, role_id, status, email_verified, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, table)
	args := []any{user.Username, user.Email, user.PasswordHash, user.Role, roleID, user.Status, user.EmailVerified, createdAt, updatedAt}
	if keyType == AccountKeyText {
		query = fmt.Sprintf(`INSERT INTO %s (id, username, email, password_hash, role, role_id, status, email_verified, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, table)
		args = append([]any{user.ID}, args...)
	}
	if keyType == AccountKeyInteger && (db.Driver == "pgx" || db.Driver == "postgres") {
		return tx.QueryRow(db.Rebind(query+" RETURNING id"), args...).Scan(&user.ID)
	}
	if keyType == AccountKeyInteger && db.Driver == "sqlserver" {
		return tx.QueryRow(db.Rebind(sqlServerInsertOutputID(query)), args...).Scan(&user.ID)
	}
	result, err := tx.Exec(db.Rebind(query), args...)
	if err != nil {
		return err
	}
	if keyType == AccountKeyInteger {
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		user.ID = strconv.FormatInt(id, 10)
	}
	return nil
}

// CreateInvite persists only a SHA-256 digest. User invites are fixed to one use
// and one exact username; unlimited uses are reserved for Server Admin invites.
func (db *DB) CreateInvite(draft InviteDraft) (*Invite, error) {
	if strings.TrimSpace(draft.Role) == "" {
		draft.Role = "user"
	}
	if err := validateInviteDraft(draft); err != nil {
		return nil, err
	}
	handle, table, err := db.inviteDatabase(draft.Scope)
	if err != nil {
		return nil, err
	}
	if err := db.ensureDatabaseWritable(databaseForHandle(db, handle)); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if draft.ExpiresAt != nil && !draft.ExpiresAt.After(now) {
		return nil, errors.New("invite expiry must be in the future")
	}
	tx, err := handle.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin invite creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if draft.Scope == InviteScopeUser {
		query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE scope = ? AND username = ? AND revoked_at IS NULL AND use_count = 0 AND (expires_at IS NULL OR expires_at > ?)`, table)
		var pending int
		if err := tx.QueryRow(db.Rebind(query), draft.Scope, draft.Username, now).Scan(&pending); err != nil {
			return nil, fmt.Errorf("check pending username invite: %w", err)
		}
		if pending > 0 {
			return nil, ErrDuplicatePendingInvite
		}
	}
	invite := &Invite{
		ID:          generateUUID(),
		Scope:       draft.Scope,
		CreatorType: draft.CreatorType,
		CreatorID:   draft.CreatorID,
		Username:    draft.Username,
		Role:        draft.Role,
		MaxUses:     draft.MaxUses,
		ExpiresAt:   cloneInviteTime(draft.ExpiresAt),
		CreatedAt:   now,
		TokenHash:   strings.ToLower(draft.TokenHash),
	}
	query := fmt.Sprintf(`INSERT INTO %s (id, scope, created_by_type, created_by_id, username, role, token_hash, max_uses, use_count, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`, table)
	if _, err := tx.Exec(db.Rebind(query), invite.ID, invite.Scope, invite.CreatorType, invite.CreatorID, nullableInviteUsername(invite), invite.Role, invite.TokenHash, invite.MaxUses, invite.ExpiresAt, invite.CreatedAt); err != nil {
		return nil, fmt.Errorf("insert invite: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit invite creation: %w", err)
	}
	return invite, nil
}

// ListInvites returns metadata only. Empty creator filters are allowed for the
// user-invite administrator list; Server Admin callers must pass their identity.
func (db *DB) ListInvites(scope, creatorType, creatorID string) ([]Invite, error) {
	handle, table, err := db.inviteDatabase(scope)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, scope, created_by_type, created_by_id, COALESCE(username, ''), role, max_uses, use_count, expires_at, created_at, used_at, revoked_at FROM %s WHERE scope = ?`, table)
	args := []any{scope}
	if creatorType != "" || creatorID != "" {
		if creatorType == "" || creatorID == "" {
			return nil, errors.New("invite creator type and ID must be supplied together")
		}
		query += ` AND created_by_type = ? AND created_by_id = ?`
		args = append(args, creatorType, creatorID)
	}
	query += ` ORDER BY created_at DESC, id`
	rows, err := handle.Query(db.Rebind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var invites []Invite
	for rows.Next() {
		invite, err := scanInvite(rows)
		if err != nil {
			return nil, fmt.Errorf("scan invite: %w", err)
		}
		invites = append(invites, invite)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read invites: %w", err)
	}
	return invites, nil
}

// GetInvite returns metadata by opaque ID. Supplying both creator fields scopes
// the lookup to one Server Admin; a missing or foreign ID returns sql.ErrNoRows.
func (db *DB) GetInvite(scope, id, creatorType, creatorID string) (*Invite, error) {
	handle, table, err := db.inviteDatabase(scope)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, scope, created_by_type, created_by_id, COALESCE(username, ''), role, max_uses, use_count, expires_at, created_at, used_at, revoked_at FROM %s WHERE scope = ? AND id = ?`, table)
	args := []any{scope, id}
	if creatorType != "" || creatorID != "" {
		if creatorType == "" || creatorID == "" {
			return nil, errors.New("invite creator type and ID must be supplied together")
		}
		query += ` AND created_by_type = ? AND created_by_id = ?`
		args = append(args, creatorType, creatorID)
	}
	invite, err := scanInvite(handle.QueryRow(db.Rebind(query), args...))
	if err != nil {
		return nil, err
	}
	return &invite, nil
}

// FindUsableInviteByHash returns the fixed invite binding only when the
// token is active, unexpired, and below its use limit.
func (db *DB) FindUsableInviteByHash(scope, tokenHash string, now time.Time) (*Invite, error) {
	if !validInviteHash(tokenHash) {
		return nil, ErrInvalidInvite
	}
	handle, table, err := db.inviteDatabase(scope)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, scope, created_by_type, created_by_id, COALESCE(username, ''), role, max_uses, use_count, expires_at, created_at, used_at, revoked_at, token_hash FROM %s WHERE scope = ? AND token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)`, table)
	invite, err := scanInviteWithHash(handle.QueryRow(db.Rebind(query), scope, strings.ToLower(tokenHash), now))
	if err != nil {
		return nil, ErrInvalidInvite
	}
	return &invite, nil
}

// RevokeInvite retains the audit row and immediately disables its token. When
// creator identity is supplied, other administrators' invites are indistinct
// from missing IDs.
func (db *DB) RevokeInvite(scope, id, creatorType, creatorID string) (bool, error) {
	handle, table, err := db.inviteDatabase(scope)
	if err != nil {
		return false, err
	}
	if err := db.ensureDatabaseWritable(databaseForHandle(db, handle)); err != nil {
		return false, err
	}
	now := time.Now().UTC()
	query := fmt.Sprintf(`UPDATE %s SET revoked_at = ? WHERE scope = ? AND id = ? AND revoked_at IS NULL`, table)
	args := []any{now, scope, id}
	if creatorType != "" || creatorID != "" {
		if creatorType == "" || creatorID == "" {
			return false, errors.New("invite creator type and ID must be supplied together")
		}
		query += ` AND created_by_type = ? AND created_by_id = ?`
		args = append(args, creatorType, creatorID)
	}
	result, err := handle.Exec(db.Rebind(query), args...)
	if err != nil {
		return false, fmt.Errorf("revoke invite: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check invite revocation: %w", err)
	}
	return count == 1, nil
}

// ConsumeInvite increments use_count and invokes accept in the same transaction
// against the invite's owning database. Any callback failure rolls back both the
// use and the account changes, so callers cannot consume an invite without
// completing acceptance.
func (db *DB) ConsumeInvite(scope, tokenHash string, now time.Time, accept func(*sql.Tx, Invite) error) (*Invite, error) {
	if accept == nil || !validInviteHash(tokenHash) {
		return nil, ErrInvalidInvite
	}
	handle, table, err := db.inviteDatabase(scope)
	if err != nil {
		return nil, err
	}
	if err := db.ensureDatabaseWritable(databaseForHandle(db, handle)); err != nil {
		return nil, err
	}
	tx, err := handle.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin invite acceptance: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := fmt.Sprintf(`SELECT id, scope, created_by_type, created_by_id, COALESCE(username, ''), role, max_uses, use_count, expires_at, created_at, used_at, revoked_at, token_hash FROM %s WHERE token_hash = ?`, table)
	invite, err := scanInviteWithHash(tx.QueryRow(db.Rebind(query), strings.ToLower(tokenHash)))
	if err != nil || subtle.ConstantTimeCompare([]byte(invite.TokenHash), []byte(strings.ToLower(tokenHash))) != 1 || invite.Scope != scope {
		return nil, ErrInvalidInvite
	}
	if invite.RevokedAt != nil || (invite.ExpiresAt != nil && !invite.ExpiresAt.After(now)) || (invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses) {
		return nil, ErrInvalidInvite
	}
	update := fmt.Sprintf(`UPDATE %s SET use_count = use_count + 1, used_at = CASE WHEN max_uses > 0 AND use_count + 1 >= max_uses THEN ? ELSE used_at END WHERE id = ? AND scope = ? AND token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)`, table)
	result, err := tx.Exec(db.Rebind(update), now, invite.ID, scope, strings.ToLower(tokenHash), now)
	if err != nil {
		return nil, fmt.Errorf("consume invite: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("check invite consumption: %w", err)
	}
	if count != 1 {
		return nil, ErrInvalidInvite
	}
	invite.UseCount++
	if invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses {
		usedAt := now
		invite.UsedAt = &usedAt
	}
	if err := accept(tx, invite); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit invite acceptance: %w", err)
	}
	return &invite, nil
}

func (db *DB) inviteDatabase(scope string) (*sql.DB, string, error) {
	var selector, physical string
	switch scope {
	case InviteScopeUser:
		selector, physical = "SELECT 1 FROM users", "invites"
		if !db.usesSplitSQLite() {
			physical = db.tableName("invites")
		}
	case InviteScopeServer:
		selector, physical = "SELECT 1 FROM server_admins", "invites"
		if !db.usesSplitSQLite() {
			physical = db.tableName("invites")
		}
	default:
		return nil, "", errors.New("invite scope is invalid")
	}
	handle, _ := db.routeSQL(selector)
	if handle == nil {
		return nil, "", errors.New("invite database is unavailable")
	}
	return handle, physical, nil
}

func validateInviteDraft(draft InviteDraft) error {
	if !validInviteHash(draft.TokenHash) || draft.CreatorType == "" || draft.CreatorID == "" {
		return errors.New("invite creator and SHA-256 token hash are required")
	}
	switch draft.Scope {
	case InviteScopeUser:
		if draft.CreatorType != "admin" || strings.TrimSpace(draft.Username) == "" || strings.TrimSpace(draft.Role) == "" || draft.MaxUses != 1 {
			return errors.New("user invites require an admin creator, username, role, and exactly one use")
		}
	case InviteScopeServer:
		if draft.CreatorType != "admin" || draft.Username != "" || draft.MaxUses < 0 {
			return errors.New("invites for server administrators require an admin creator, no username, and a non-negative use limit")
		}
	default:
		return errors.New("invite scope is invalid")
	}
	return nil
}

func validInviteHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func cloneInviteTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := value.UTC()
	return &copy
}

func nullableInviteUsername(invite *Invite) any {
	if invite.Username == "" {
		return nil
	}
	return invite.Username
}

type inviteScanner interface {
	Scan(dest ...any) error
}

func scanInvite(row inviteScanner) (Invite, error) {
	var invite Invite
	var expiresAt, usedAt, revokedAt sql.NullTime
	err := row.Scan(&invite.ID, &invite.Scope, &invite.CreatorType, &invite.CreatorID, &invite.Username, &invite.Role, &invite.MaxUses, &invite.UseCount, &expiresAt, &invite.CreatedAt, &usedAt, &revokedAt)
	if err != nil {
		return Invite{}, err
	}
	invite.ExpiresAt = nullableInviteTime(expiresAt)
	invite.UsedAt = nullableInviteTime(usedAt)
	invite.RevokedAt = nullableInviteTime(revokedAt)
	return invite, nil
}

func scanInviteWithHash(row inviteScanner) (Invite, error) {
	var invite Invite
	var expiresAt, usedAt, revokedAt sql.NullTime
	err := row.Scan(&invite.ID, &invite.Scope, &invite.CreatorType, &invite.CreatorID, &invite.Username, &invite.Role, &invite.MaxUses, &invite.UseCount, &expiresAt, &invite.CreatedAt, &usedAt, &revokedAt, &invite.TokenHash)
	if err != nil {
		return Invite{}, err
	}
	invite.ExpiresAt = nullableInviteTime(expiresAt)
	invite.UsedAt = nullableInviteTime(usedAt)
	invite.RevokedAt = nullableInviteTime(revokedAt)
	return invite, nil
}

func nullableInviteTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}

func ensureInviteIndex(db *DB, handle *sql.DB, table, name, fields string) error {
	if db.Driver == "mysql" {
		var count int
		if err := handle.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, name).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		_, err := handle.Exec(fmt.Sprintf("CREATE INDEX %s ON %s(%s)", name, table, fields))
		return err
	}
	if db.Driver == "sqlserver" {
		statement := fmt.Sprintf("IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'%s' AND object_id = OBJECT_ID(N'%s')) CREATE INDEX %s ON %s(%s)", name, table, name, table, fields)
		_, err := handle.Exec(statement)
		return err
	}
	statement := fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s(%s)", name, table, fields)
	_, err := handle.Exec(statement)
	return err
}

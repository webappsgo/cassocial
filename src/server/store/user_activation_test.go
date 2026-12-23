package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestEnsureUserActivationSchemaMigratesExistingAccounts(t *testing.T) {
	db := newTestDB(t)
	legacyUser := &User{Username: "legacyactivation", Email: "legacy-activation@example.invalid", PasswordHash: "existing-hash", Role: "user", Status: "active"}
	if err := db.CreateUser(legacyUser); err != nil {
		t.Fatalf("insert legacy account: %v", err)
	}
	for _, column := range []string{"account_status", "password_changed_at"} {
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE users DROP COLUMN %s", column)); err != nil {
			t.Fatalf("remove %s for legacy schema fixture: %v", column, err)
		}
	}
	if err := db.EnsureUserActivationSchema(); err != nil {
		t.Fatalf("ensure user activation schema: %v", err)
	}
	var accountStatus, passwordHash string
	if err := db.QueryRowR(`SELECT account_status, password_hash FROM users WHERE id = ?`, accountTestID(t, db, "user", legacyUser.ID)).Scan(&accountStatus, &passwordHash); err != nil {
		t.Fatalf("read migrated account: %v", err)
	}
	if accountStatus != "active" || passwordHash != "existing-hash" {
		t.Fatalf("migrated account status=%q password hash=%q", accountStatus, passwordHash)
	}
	var tableCount int
	if err := db.userWrite.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'user_activations'`).Scan(&tableCount); err != nil {
		t.Fatalf("inspect activation table: %v", err)
	}
	if tableCount != 1 {
		t.Fatalf("user_activations tables = %d, want 1", tableCount)
	}
	if err := db.EnsureUserActivationSchema(); err != nil {
		t.Fatalf("repeat user activation migration: %v", err)
	}
}

func TestUserActivationLifecycleConsumesTokenOnce(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	user := &User{ID: "pending-user", Username: "pendinguser", Email: "pending@example.invalid", Role: "user", Status: "active"}
	if err := db.CreatePendingUserActivation(user, "raw-activation-secret", now); err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	var roleID int64
	if err := db.QueryRowR(`SELECT role_id FROM users WHERE id = ?`, user.ID).Scan(&roleID); err != nil {
		t.Fatalf("read pending user role: %v", err)
	}
	if roleID != 3 {
		t.Fatalf("pending user role_id = %d, want built-in user role id 3", roleID)
	}
	var accountStatus, passwordHash string
	if err := db.QueryRowR(`SELECT account_status, COALESCE(password_hash, '') FROM users WHERE id = ?`, user.ID).Scan(&accountStatus, &passwordHash); err != nil {
		t.Fatalf("read pending user: %v", err)
	}
	if accountStatus != "pending_activation" || passwordHash != "" {
		t.Fatalf("pending state=(%q, %q), want pending_activation and no password hash", accountStatus, passwordHash)
	}
	if err := db.ActivateUser("raw-activation-secret", "argon2id-hash", now.Add(time.Hour)); err != nil {
		t.Fatalf("activate user: %v", err)
	}
	if err := db.QueryRowR(`SELECT account_status, password_hash FROM users WHERE id = ?`, user.ID).Scan(&accountStatus, &passwordHash); err != nil {
		t.Fatalf("read activated user: %v", err)
	}
	if accountStatus != "active" || passwordHash != "argon2id-hash" {
		t.Fatalf("activated state=(%q, %q)", accountStatus, passwordHash)
	}
	if err := db.ActivateUser("raw-activation-secret", "another-hash", now.Add(2*time.Hour)); !errors.Is(err, ErrInvalidUserActivation) {
		t.Fatalf("replay activation error = %v, want ErrInvalidUserActivation", err)
	}
}

func TestEnsureUserRoleAssignmentsBackfillsAndRejectsUnknownRoles(t *testing.T) {
	db := newTestDB(t)
	moderator := &User{Username: "rolebackfill", Email: "role-backfill@example.invalid", PasswordHash: "legacy-hash", Role: "user", Status: "active"}
	if err := db.CreateUser(moderator); err != nil {
		t.Fatalf("insert legacy account: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET role = 'moderator' WHERE id = ?`, accountTestID(t, db, "user", moderator.ID)); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureUserRoleAssignments(nil); err != nil {
		t.Fatalf("backfill known role: %v", err)
	}
	var roleID int64
	if err := db.QueryRowR(`SELECT role_id FROM users WHERE id = ?`, accountTestID(t, db, "user", moderator.ID)).Scan(&roleID); err != nil {
		t.Fatalf("read backfilled role: %v", err)
	}
	if roleID != 2 {
		t.Fatalf("moderator role_id = %d, want 2", roleID)
	}
	unknown := &User{Username: "unknownrole", Email: "unknown-role@example.invalid", PasswordHash: "legacy-hash", Role: "user", Status: "active"}
	if err := db.CreateUser(unknown); err != nil {
		t.Fatalf("insert custom role fixture: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET role = 'viewer' WHERE id = ?`, accountTestID(t, db, "user", unknown.ID)); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureUserRoleAssignments(nil); err == nil {
		t.Fatal("unknown legacy role should stop role assignment migration")
	}
	var unchanged int64
	if err := db.QueryRowR(`SELECT role_id FROM users WHERE id = ?`, accountTestID(t, db, "user", unknown.ID)).Scan(&unchanged); err != nil {
		t.Fatalf("read unknown role assignment: %v", err)
	}
	if unchanged != 3 {
		t.Fatalf("unknown role_id was changed to %d, want the unchanged default assignment 3", unchanged)
	}
}

func TestConfiguredRolesPersistEditsAndDeleteWithReassignment(t *testing.T) {
	db := newTestDB(t)
	var roleIDNotNull int
	var roleIDDefault sql.NullString
	columns, err := db.userWrite.Query(`PRAGMA table_info(users)`)
	if err != nil {
		t.Fatalf("inspect users schema: %v", err)
	}
	for columns.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan users schema: %v", err)
		}
		if name == "role_id" {
			roleIDNotNull, roleIDDefault = notNull, defaultValue
		}
	}
	if err := columns.Close(); err != nil {
		t.Fatalf("close users schema: %v", err)
	}
	if roleIDNotNull != 1 || !roleIDDefault.Valid || roleIDDefault.String != "3" {
		t.Fatalf("role_id schema not-null=%d default=%v; want NOT NULL DEFAULT 3", roleIDNotNull, roleIDDefault)
	}
	configured := map[string][]string{"readonly": {"read"}}
	if err := db.EnsureUserRoleAssignments(configured); err != nil {
		t.Fatalf("seed configured role: %v", err)
	}
	roles, err := db.ListServerRoles()
	if err != nil {
		t.Fatalf("list roles: %v", err)
	}
	var custom ServerRole
	for _, role := range roles {
		if role.Name == "readonly" {
			custom = role
		}
	}
	if custom.ID == 0 || custom.Builtin || len(custom.Permissions) != 1 || custom.Permissions[0] != "read" {
		t.Fatalf("configured role = %+v", custom)
	}
	custom, err = db.UpdateServerRole(custom.ID, custom.Name, []string{"write"})
	if err != nil {
		t.Fatalf("update custom role: %v", err)
	}
	if err := db.EnsureUserRoleAssignments(configured); err != nil {
		t.Fatalf("reseed configured role: %v", err)
	}
	custom, err = db.GetServerRole(custom.ID)
	if err != nil || len(custom.Permissions) != 1 || custom.Permissions[0] != "write" {
		t.Fatalf("configured permissions overwrote saved role edit: role=%+v err=%v", custom, err)
	}
	assigned := &User{Username: "customroleuser", Email: "custom-role-user@example.invalid", PasswordHash: "hash", Role: custom.Name, Status: "active"}
	if err := db.CreateUser(assigned); err != nil {
		t.Fatalf("insert assigned user: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET role_id = ? WHERE id = ?`, custom.ID, accountTestID(t, db, "user", assigned.ID)); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteServerRole(custom.ID, 3); err != nil {
		t.Fatalf("delete custom role with reassignment: %v", err)
	}
	var roleName string
	var roleID int64
	if err := db.QueryRowR(`SELECT role, role_id FROM users WHERE id = ?`, accountTestID(t, db, "user", assigned.ID)).Scan(&roleName, &roleID); err != nil {
		t.Fatalf("read reassigned user: %v", err)
	}
	if roleName != "user" || roleID != 3 {
		t.Fatalf("reassigned user role=(%q,%d), want (user,3)", roleName, roleID)
	}
	if err := db.EnsureUserRoleAssignments(configured); err != nil {
		t.Fatalf("seed config after deletion: %v", err)
	}
	if exists, err := db.ServerRoleNameExists("readonly"); err != nil || exists {
		t.Fatalf("deleted configured role was restored on startup: exists=%t err=%v", exists, err)
	}
	if err := db.DeleteServerRole(3, 2); !errors.Is(err, ErrBuiltinRole) {
		t.Fatalf("delete built-in error=%v, want ErrBuiltinRole", err)
	}
}

func TestUserActivationRejectsExpiredToken(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	user := &User{ID: "expired-user", Username: "expireduser", Email: "expired@example.invalid", Role: "user", Status: "active"}
	if err := db.CreatePendingUserActivation(user, "expired-token", now); err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	if err := db.ActivateUser("expired-token", "argon2id-hash", now.Add(userActivationLifetime)); !errors.Is(err, ErrInvalidUserActivation) {
		t.Fatalf("expired activation error = %v, want ErrInvalidUserActivation", err)
	}
}

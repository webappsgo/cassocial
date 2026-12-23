package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestInviteStorageKeepsOnlyHashAndScopesListing(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	digest := inviteTestHash("one-time-code")
	created, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeUser, CreatorType: "admin", CreatorID: "admin-1",
		Username: "alice", Role: "moderator", TokenHash: digest, MaxUses: 1,
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if created.ID == "" || created.Username != "alice" || created.Role != "moderator" || created.MaxUses != 1 {
		t.Fatalf("created invite metadata = %#v", created)
	}
	handle, table, err := db.inviteDatabase(InviteScopeUser)
	if err != nil {
		t.Fatalf("resolve invite database: %v", err)
	}
	var persistedHash string
	if err := handle.QueryRow("SELECT token_hash FROM "+table+" WHERE id = ?", created.ID).Scan(&persistedHash); err != nil {
		t.Fatalf("read persisted token hash: %v", err)
	}
	if persistedHash != digest {
		t.Fatalf("persisted token hash = %q, want digest %q", persistedHash, digest)
	}
	all, err := db.ListInvites(InviteScopeUser, "", "")
	if err != nil || len(all) != 1 {
		t.Fatalf("list all user invites = %#v, err=%v", all, err)
	}
	owned, err := db.ListInvites(InviteScopeUser, "admin", "other-admin")
	if err != nil || len(owned) != 0 {
		t.Fatalf("list another admin's user invites = %#v, err=%v", owned, err)
	}
	if _, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeUser, CreatorType: "admin", CreatorID: "admin-2",
		Username: "alice", Role: "moderator", TokenHash: inviteTestHash("second-code"), MaxUses: 1,
	}); !errors.Is(err, ErrDuplicatePendingInvite) {
		t.Fatalf("duplicate pending username error = %v", err)
	}
}

func TestEnsureInviteSchemaAddsRoleToExistingInvites(t *testing.T) {
	db := newTestDB(t)
	handle, table, err := db.inviteDatabase(InviteScopeUser)
	if err != nil {
		t.Fatalf("resolve invite database: %v", err)
	}
	if _, err := handle.Exec(fmt.Sprintf("DROP TABLE %s", table)); err != nil {
		t.Fatalf("drop current invite table: %v", err)
	}
	legacy := fmt.Sprintf(`CREATE TABLE %s (
		id VARCHAR(64) PRIMARY KEY, scope VARCHAR(16) NOT NULL,
		created_by_type VARCHAR(16) NOT NULL, created_by_id VARCHAR(128) NOT NULL,
		username VARCHAR(30), token_hash CHAR(64) NOT NULL UNIQUE,
		max_uses INTEGER NOT NULL, use_count INTEGER NOT NULL DEFAULT 0,
		expires_at TIMESTAMP, created_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP, revoked_at TIMESTAMP
	)`, table)
	if _, err := handle.Exec(legacy); err != nil {
		t.Fatalf("create legacy invite table: %v", err)
	}
	if _, err := handle.Exec(fmt.Sprintf(`INSERT INTO %s (id, scope, created_by_type, created_by_id, username, token_hash, max_uses, created_at) VALUES ('legacy', 'user', 'admin', 'admin-1', 'legacy-user', ?, 1, CURRENT_TIMESTAMP)`, table), inviteTestHash("legacy-invite")); err != nil {
		t.Fatalf("insert legacy invite: %v", err)
	}
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("migrate invite schema: %v", err)
	}
	var role string
	if err := handle.QueryRow("SELECT role FROM " + table + " WHERE id = 'legacy'").Scan(&role); err != nil {
		t.Fatalf("read migrated invite role: %v", err)
	}
	if role != "user" {
		t.Fatalf("migrated invite role = %q, want user", role)
	}
}

func TestConsumeInviteIsAtomicWithAcceptanceAndSingleUse(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	now := time.Now().UTC()
	digest := inviteTestHash("single-use-code")
	created, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeUser, CreatorType: "admin", CreatorID: "admin-1",
		Username: "alice", Role: "moderator", TokenHash: digest, MaxUses: 1,
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	acceptFailure := errors.New("account creation failed")
	if _, err := db.ConsumeInvite(InviteScopeUser, digest, now, func(_ *sql.Tx, got Invite) error {
		if got.ID != created.ID || got.Username != "alice" || got.Role != "moderator" {
			t.Fatalf("accept callback received invite %#v", got)
		}
		return acceptFailure
	}); !errors.Is(err, acceptFailure) {
		t.Fatalf("failed acceptance error = %v", err)
	}
	unchanged, err := db.GetInvite(InviteScopeUser, created.ID, "", "")
	if err != nil || unchanged.UseCount != 0 {
		t.Fatalf("invite after failed acceptance = %#v, err=%v", unchanged, err)
	}
	consumed, err := db.ConsumeInvite(InviteScopeUser, digest, now, func(_ *sql.Tx, _ Invite) error { return nil })
	if err != nil || consumed.UseCount != 1 || consumed.InviteStatus(now) != "used" {
		t.Fatalf("successful consumption = %#v, err=%v", consumed, err)
	}
	if _, err := db.ConsumeInvite(InviteScopeUser, digest, now, func(_ *sql.Tx, _ Invite) error { return nil }); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("replayed invite error = %v", err)
	}
}

func TestServerInviteSupportsUnlimitedUsesAndCreatorScopedRevocation(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	now := time.Now().UTC()
	digest := inviteTestHash("admin-link")
	created, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeServer, CreatorType: "admin", CreatorID: "admin-1",
		TokenHash: digest, MaxUses: 0,
	})
	if err != nil {
		t.Fatalf("create unlimited Server Admin invite: %v", err)
	}
	for range 2 {
		consumed, err := db.ConsumeInvite(InviteScopeServer, digest, now, func(_ *sql.Tx, _ Invite) error { return nil })
		if err != nil || consumed.UseCount < 1 {
			t.Fatalf("consume unlimited invite = %#v, err=%v", consumed, err)
		}
	}
	if revoked, err := db.RevokeInvite(InviteScopeServer, created.ID, "admin", "admin-2"); err != nil || revoked {
		t.Fatalf("foreign revoke = %v, err=%v; want false, nil", revoked, err)
	}
	if revoked, err := db.RevokeInvite(InviteScopeServer, created.ID, "admin", "admin-1"); err != nil || !revoked {
		t.Fatalf("owner revoke = %v, err=%v; want true, nil", revoked, err)
	}
	if _, err := db.ConsumeInvite(InviteScopeServer, digest, now, func(_ *sql.Tx, _ Invite) error { return nil }); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("revoked invite error = %v", err)
	}
}

func TestInviteExpiryAndHashValidation(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(time.Minute)
	digest := inviteTestHash("expiring-code")
	if _, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeServer, CreatorType: "admin", CreatorID: "admin-1",
		TokenHash: digest, MaxUses: 1, ExpiresAt: &expires,
	}); err != nil {
		t.Fatalf("create expiring invite: %v", err)
	}
	if _, err := db.ConsumeInvite(InviteScopeServer, digest, expires, func(_ *sql.Tx, _ Invite) error { return nil }); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expired invite error = %v", err)
	}
	if _, err := db.CreateInvite(InviteDraft{
		Scope: InviteScopeServer, CreatorType: "admin", CreatorID: "admin-1",
		TokenHash: "not-a-sha256", MaxUses: 1,
	}); err == nil {
		t.Fatal("invalid hash was accepted")
	}
}

func TestInvitedAccountCreationSharesInviteTransaction(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	now := time.Now().UTC()
	digest := inviteTestHash("bound-user-invite")
	invite, err := db.CreateInvite(InviteDraft{Scope: InviteScopeUser, CreatorType: "admin", CreatorID: "admin-1", Username: "bound-user", Role: "moderator", TokenHash: digest, MaxUses: 1})
	if err != nil {
		t.Fatalf("create user invite: %v", err)
	}
	user := &User{ID: generateUUID(), Username: "bound-user", Email: "bound@example.invalid", PasswordHash: "argon-hash", Role: invite.Role, Status: "active", EmailVerified: true}
	acceptFailure := errors.New("reject account")
	if _, err := db.ConsumeInvite(InviteScopeUser, digest, now, func(tx *sql.Tx, got Invite) error {
		if got.ID != invite.ID || got.Role != "moderator" {
			t.Fatalf("callback invite = %#v, want ID %q with moderator role", got, invite.ID)
		}
		if err := db.CreateInvitedUserTx(tx, user); err != nil {
			return err
		}
		return acceptFailure
	}); !errors.Is(err, acceptFailure) {
		t.Fatalf("failed account transaction error = %v", err)
	}
	var userCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, user.ID).Scan(&userCount); err != nil || userCount != 0 {
		t.Fatalf("rolled-back user count = %d, err=%v", userCount, err)
	}
	if _, err := db.ConsumeInvite(InviteScopeUser, digest, now, func(tx *sql.Tx, _ Invite) error { return db.CreateInvitedUserTx(tx, user) }); err != nil {
		t.Fatalf("accept invite with account creation: %v", err)
	}
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, user.ID).Scan(&userCount); err != nil || userCount != 1 {
		t.Fatalf("committed user count = %d, err=%v", userCount, err)
	}
	var role string
	if err := db.QueryRowR(`SELECT role FROM users WHERE id = ?`, user.ID).Scan(&role); err != nil || role != "moderator" {
		t.Fatalf("invited account role = %q, err=%v; want moderator", role, err)
	}
}

func TestInvitedServerAdminCreationUsesConsumingTransaction(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureInviteSchema(); err != nil {
		t.Fatalf("ensure invite schema: %v", err)
	}
	if _, err := db.ExecR(`CREATE TABLE IF NOT EXISTS server_admins (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'admin',
		is_primary BOOLEAN DEFAULT 0,
		two_factor_enabled BOOLEAN DEFAULT 0,
		two_factor_secret TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_login TIMESTAMP
	)`); err != nil {
		t.Fatalf("create Server Admin table: %v", err)
	}
	digest := inviteTestHash("server-admin-invite")
	if _, err := db.CreateInvite(InviteDraft{Scope: InviteScopeServer, CreatorType: "admin", CreatorID: "1", TokenHash: digest, MaxUses: 1}); err != nil {
		t.Fatalf("create Server Admin invite: %v", err)
	}
	admin := &ServerAdmin{Username: "invited-admin", Email: "invited-admin@example.invalid", PasswordHash: "argon-hash"}
	if _, err := db.ConsumeInvite(InviteScopeServer, digest, time.Now().UTC(), func(tx *sql.Tx, _ Invite) error {
		return db.CreateInvitedServerAdminTx(tx, admin)
	}); err != nil {
		t.Fatalf("create invited Server Admin: %v", err)
	}
	if admin.ID == "" {
		t.Fatal("invited Server Admin has no assigned ID")
	}
	loaded, err := db.GetServerAdminByID(admin.ID)
	if err != nil || loaded.Username != admin.Username {
		t.Fatalf("read invited Server Admin = %#v, err=%v", loaded, err)
	}
}

func inviteTestHash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

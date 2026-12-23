package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func createAccountIDTestUser(t *testing.T, db *DB, requestedID, username, email, passwordHash string) string {
	t.Helper()
	user := &User{ID: requestedID, Username: username, Email: email, PasswordHash: passwordHash, Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create test user %s: %v", username, err)
	}
	return user.ID
}

func TestCanonicalMFACredentialPersistence(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA credential schema: %v", err)
	}
	key := []byte(strings.Repeat("k", 32))
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	expires := now.Add(mfaEnrollmentLifetime)
	userID := createAccountIDTestUser(t, db, "", "mfa-storage-test", "mfa-storage@example.invalid", "hash")
	id, err := db.StoreTOTPSecret("user", userID, "JBSWY3DPEHPK3PXP", "pending_setup", &expires, key, now)
	if err != nil {
		t.Fatalf("store TOTP secret: %v", err)
	}
	var persisted string
	if err := db.QueryRowR(`SELECT secret FROM totp_secrets WHERE id = ?`, id).Scan(&persisted); err != nil {
		t.Fatalf("read encrypted TOTP secret: %v", err)
	}
	if !strings.HasPrefix(persisted, "enc:v1:") || strings.Contains(persisted, "JBSWY3DPEHPK3PXP") {
		t.Fatalf("persisted TOTP secret is not encrypted: %q", persisted)
	}
	credential, err := db.GetTOTPSecret(id, userID, "user", key)
	if err != nil || credential.Secret != "JBSWY3DPEHPK3PXP" || credential.State != "pending_setup" {
		t.Fatalf("read TOTP credential = %#v, err=%v", credential, err)
	}
	recoveryKeys := []string{
		"00000000-0001", "00000000-0002", "00000000-0003", "00000000-0004", "00000000-0005",
		"00000000-0006", "00000000-0007", "00000000-0008", "00000000-0009", "00000000-0010",
	}
	acknowledgementID, err := db.PrepareTOTPRecoveryAcknowledgement("user", userID, id, recoveryKeys, now)
	if err != nil {
		t.Fatalf("prepare recovery keys: %v", err)
	}
	if err := db.AcknowledgeTOTPRecoveryKeys("user", userID, acknowledgementID, now.Add(time.Minute)); err != nil {
		t.Fatalf("acknowledge recovery keys: %v", err)
	}
	if err := db.AcknowledgeTOTPRecoveryKeys("user", userID, acknowledgementID, now.Add(2*time.Minute)); !errors.Is(err, ErrMFAEnrollmentNotAcknowledgable) {
		t.Fatalf("replay acknowledgement error = %v; want not-acknowledgeable", err)
	}
	remaining, consumed, err := db.ConsumeRecoveryKey("user", userID, "00000000-0001", now.Add(2*time.Minute))
	if err != nil || remaining != 9 || !consumed {
		t.Fatalf("consume recovery key remaining=%d consumed=%v err=%v; want 9 and consumed", remaining, consumed, err)
	}
	remaining, consumed, err = db.ConsumeRecoveryKey("user", userID, "00000000-0001", now.Add(2*time.Minute))
	if err != nil || remaining != 0 || consumed {
		t.Fatalf("replay recovery key remaining=%d consumed=%v err=%v; want rejection", remaining, consumed, err)
	}
}

func TestMigrateLegacyMFACredentialsIsIdempotentAndClearsLegacyValues(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`ALTER TABLE users ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("add previous-release users.two_factor_enabled: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE users ADD COLUMN two_factor_secret TEXT`); err != nil {
		t.Fatalf("add previous-release users.two_factor_secret: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE admins ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("add previous-release admins.two_factor_enabled: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE admins ADD COLUMN two_factor_secret TEXT`); err != nil {
		t.Fatalf("add previous-release admins.two_factor_secret: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "legacy-mfa-user", "legacy-mfa@example.invalid", "hash")
	pendingID := createAccountIDTestUser(t, db, "", "legacy-mfa-pending", "legacy-mfa-pending@example.invalid", "hash")
	admin := &ServerAdmin{Username: "legacy-mfa-admin", Email: "legacy-mfa-admin@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create legacy MFA admin: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET two_factor_enabled = TRUE, two_factor_secret = ? WHERE id = ?`, "JBSWY3DPEHPK3PXP", userID); err != nil {
		t.Fatalf("seed legacy MFA user: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET two_factor_secret = ? WHERE id = ?`, "JBSWY3DPEHPK3PXP", pendingID); err != nil {
		t.Fatalf("seed unfinished MFA user: %v", err)
	}
	if _, err := db.ExecR(`UPDATE admins SET two_factor_enabled = TRUE, two_factor_secret = ? WHERE id = ?`, "KRUGS4ZANFZSAYJA", admin.ID); err != nil {
		t.Fatalf("seed legacy MFA admin: %v", err)
	}
	key := []byte(strings.Repeat("m", 32))
	if err := db.MigrateLegacyMFACredentials(key); err != nil {
		t.Fatalf("migrate legacy MFA: %v", err)
	}
	credential, err := db.GetTOTPSecretForOwner("user", userID, []string{"active"}, key)
	if err != nil || credential.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("migrated credential = %#v, err=%v", credential, err)
	}
	if _, err := db.GetTOTPSecretForOwner("user", pendingID, []string{"active"}, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unfinished legacy enrollment error = %v; want no rows", err)
	}
	adminCredential, err := db.GetTOTPSecretForOwner("admin", admin.ID, []string{"active"}, key)
	if err != nil || adminCredential.Secret != "KRUGS4ZANFZSAYJA" {
		t.Fatalf("migrated admin credential = %#v, err=%v", adminCredential, err)
	}
	var enabled bool
	var legacySecret sql.NullString
	if err := db.QueryRowR(`SELECT two_factor_enabled, two_factor_secret FROM users WHERE id = ?`, userID).Scan(&enabled, &legacySecret); err != nil {
		t.Fatalf("read cleared legacy fields: %v", err)
	}
	if enabled || legacySecret.Valid {
		t.Fatalf("legacy fields after migration = (%v, %#v); want (false, NULL)", enabled, legacySecret)
	}
	if err := db.MigrateLegacyMFACredentials(key); err != nil {
		t.Fatalf("repeat legacy MFA migration: %v", err)
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("canonical credential count = %d, err=%v; want one", count, err)
	}
}

func TestMigrateLegacyMFACredentialsRollsBackWhenLegacyClearFails(t *testing.T) {
	db := newTestDB(t)
	for _, statement := range []string{
		`ALTER TABLE users ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE users ADD COLUMN two_factor_secret TEXT`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("prepare previous-release user columns: %v", err)
		}
	}
	userID := createAccountIDTestUser(t, db, "", "legacy-mfa-rollback", "legacy-mfa-rollback@example.invalid", "hash")
	if _, err := db.ExecR(`UPDATE users SET two_factor_enabled = TRUE, two_factor_secret = ? WHERE id = ?`, "JBSWY3DPEHPK3PXP", userID); err != nil {
		t.Fatalf("seed legacy MFA user: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER fail_legacy_totp_clear BEFORE UPDATE OF two_factor_secret ON users BEGIN SELECT RAISE(ABORT, 'forced migration failure'); END`); err != nil {
		t.Fatalf("create migration failure trigger: %v", err)
	}
	if err := db.MigrateLegacyMFACredentials([]byte(strings.Repeat("m", 32))); err == nil {
		t.Fatal("legacy MFA migration succeeded despite the forced clear failure")
	}
	var enabled bool
	var secret sql.NullString
	if err := db.QueryRowR(`SELECT two_factor_enabled, two_factor_secret FROM users WHERE id = ?`, userID).Scan(&enabled, &secret); err != nil {
		t.Fatalf("read rolled-back legacy MFA row: %v", err)
	}
	if !enabled || !secret.Valid || secret.String != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("legacy MFA row after failed migration = (%v, %#v); want original values", enabled, secret)
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("canonical MFA rows after rollback = %d, err=%v; want zero", count, err)
	}
}

func TestMigrateLegacyMFACredentialsEmptiesNonNullableSecret(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`ALTER TABLE users ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("add legacy MFA flag: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE users ADD COLUMN two_factor_secret TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatalf("add non-nullable legacy MFA secret: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "legacy-mfa-not-null", "legacy-mfa-not-null@example.invalid", "hash")
	if _, err := db.ExecR(`UPDATE users SET two_factor_enabled = TRUE, two_factor_secret = ? WHERE id = ?`, "JBSWY3DPEHPK3PXP", userID); err != nil {
		t.Fatalf("seed legacy MFA user: %v", err)
	}
	if err := db.MigrateLegacyMFACredentials([]byte(strings.Repeat("m", 32))); err != nil {
		t.Fatalf("migrate legacy MFA: %v", err)
	}
	var enabled bool
	var secret string
	if err := db.QueryRowR(`SELECT two_factor_enabled, two_factor_secret FROM users WHERE id = ?`, userID).Scan(&enabled, &secret); err != nil {
		t.Fatalf("read cleared legacy MFA row: %v", err)
	}
	if enabled || secret != "" {
		t.Fatalf("legacy MFA fields after migration = (%v, %q); want (false, empty)", enabled, secret)
	}
}

func TestPasskeyAcknowledgementUsesCanonicalRecoveryKeys(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "passkey-mfa-owner", "passkey-mfa@example.invalid", "hash")
	keys := []string{"00000000-1001", "00000000-1002", "00000000-1003", "00000000-1004", "00000000-1005", "00000000-1006", "00000000-1007", "00000000-1008", "00000000-1009", "00000000-1010"}
	hashes := make([]string, len(keys))
	var digestInput []byte
	for i, key := range keys {
		digest := sha256.Sum256([]byte(key))
		hashes[i] = hex.EncodeToString(digest[:])
		digestInput = append(digestInput, hashes[i]...)
		digestInput = append(digestInput, '\n')
	}
	digest := sha256.Sum256(digestInput)
	ackID := "one-time-passkey-acknowledgement"
	now := time.Now().UTC()
	passkey := PasskeyCredential{ID: "passkey-row", CredentialID: "credential-id", UserType: "user", UserID: userID, RPID: "example.test", Name: "Laptop", PublicKey: "public-key", CredentialJSON: `{}`, CreatedAt: now}
	if err := db.CreatePendingUserPasskey(passkey, hashMFAValue(ackID), hashes, hex.EncodeToString(digest[:]), now.Add(15*time.Minute)); err != nil {
		t.Fatalf("create pending passkey: %v", err)
	}
	if err := db.AcknowledgeUserPasskey(userID, hashMFAValue(ackID), now); err != nil {
		t.Fatalf("acknowledge passkey: %v", err)
	}
	remaining, configured, err := db.RecoveryKeyStatus("user", userID)
	if err != nil || !configured || remaining != 10 {
		t.Fatalf("canonical recovery status configured=%v remaining=%d err=%v", configured, remaining, err)
	}
	consumed, err := db.ConsumeUserBackupCode(userID, hashes[0], now.Add(time.Second))
	if err != nil || !consumed {
		t.Fatalf("consume passkey recovery code consumed=%v err=%v", consumed, err)
	}
	remaining, _, err = db.RecoveryKeyStatus("user", userID)
	if err != nil || remaining != 9 {
		t.Fatalf("consumed canonical recovery count=%d err=%v; want 9", remaining, err)
	}
}

func TestMigrateLegacyPasskeyTimestampsToUnixSeconds(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`DROP TABLE passkeys`); err != nil {
		t.Fatalf("drop current passkeys table: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE passkeys (
		id TEXT PRIMARY KEY,
		credential_id TEXT NOT NULL UNIQUE,
		user_type TEXT NOT NULL DEFAULT 'user',
		user_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		public_key TEXT NOT NULL,
		rp_id TEXT NOT NULL DEFAULT '',
		sign_count INTEGER NOT NULL DEFAULT 0,
		transports TEXT,
		aaguid TEXT,
		credential_json TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'active',
		pending_expires_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_used_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create previous-release passkeys table: %v", err)
	}
	createdAt := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	pendingExpiresAt := createdAt.Add(15 * time.Minute)
	lastUsedAt := createdAt.Add(-time.Minute)
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, credential_json, status, pending_expires_at, created_at, last_used_at) VALUES (?, ?, 'user', ?, ?, ?, ?, 'pending_ack', ?, ?, ?)`, "legacy-time-passkey", "legacy-time-credential", 1, "Legacy key", "public-key", `{}`, db.BindTime(pendingExpiresAt), db.BindTime(createdAt), db.BindTime(lastUsedAt)); err != nil {
		t.Fatalf("seed legacy passkey timestamps: %v", err)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("migrate legacy passkey timestamps: %v", err)
	}
	var state string
	var created, pending, lastUsed int64
	if err := db.QueryRowR(`SELECT state, created_at, pending_expires_at, last_used FROM passkeys WHERE id = ?`, "legacy-time-passkey").Scan(&state, &created, &pending, &lastUsed); err != nil {
		t.Fatalf("read migrated passkey timestamps: %v", err)
	}
	if state != "pending_ack" || created != createdAt.Unix() || pending != pendingExpiresAt.Unix() || lastUsed != lastUsedAt.Unix() {
		t.Fatalf("migrated passkey state/timestamps = (%q, %d, %d, %d); want (%q, %d, %d, %d)", state, created, pending, lastUsed, "pending_ack", createdAt.Unix(), pendingExpiresAt.Unix(), lastUsedAt.Unix())
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("repeat passkey timestamp migration: %v", err)
	}
	var repeated int64
	if err := db.QueryRowR(`SELECT created_at FROM passkeys WHERE id = ?`, "legacy-time-passkey").Scan(&repeated); err != nil || repeated != createdAt.Unix() {
		t.Fatalf("repeated passkey timestamp migration value=%d error=%v; want %d", repeated, err, createdAt.Unix())
	}
}

func TestTypedAdminPasskeyLoginPersistence(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "passkey-admin", Username: "passkey-admin", Email: "passkey-admin@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin passkey owner: %v", err)
	}
	now := time.Now().UTC()
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active', ?)`, "admin-passkey-row", "admin-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`, now.Unix()); err != nil {
		t.Fatalf("create admin passkey: %v", err)
	}
	if enabled, err := db.HasActiveMFA("admin", admin.ID); err != nil || !enabled {
		t.Fatalf("admin active MFA = %v, err=%v; want passkey to count", enabled, err)
	}
	credentials, err := db.GetPasskeyCredentials("admin", admin.ID)
	if err != nil || len(credentials) != 1 || credentials[0].ID != "admin-passkey-row" {
		t.Fatalf("get admin passkeys = %#v, %v; want the owner's active credential", credentials, err)
	}
	stored, err := db.GetPasskeyByCredentialID("admin-credential")
	if err != nil || stored.UserType != "admin" || stored.UserID != admin.ID {
		t.Fatalf("get typed passkey owner = %#v, %v; want admin %q", stored, err, admin.ID)
	}
	if _, err := db.GetUserPasskeyByCredentialID("admin-credential"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("user-only credential lookup error = %v; want no rows for an admin credential", err)
	}
	if err := db.UpdatePasskeyCredential(stored.ID, stored.UserType, `{"updated":true}`, 1, now.Add(time.Second)); err != nil {
		t.Fatalf("update admin passkey use: %v", err)
	}
	challengeID := strings.Repeat("a", 64)
	if err := db.SavePasskeyChallenge(challengeID, "admin", "", "login", `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}`, now.Add(time.Minute)); err != nil {
		t.Fatalf("save admin discoverable-login challenge: %v", err)
	}
	challenge, err := db.ConsumePasskeyLoginChallenge(challengeID, now)
	if err != nil || challenge.UserType != "admin" {
		t.Fatalf("consume admin passkey challenge = %#v, %v; want admin challenge", challenge, err)
	}
	if _, err := db.ConsumePasskeyLoginChallenge(challengeID, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("replay admin passkey challenge error = %v; want no rows", err)
	}
}

func TestUserFactorRemovalSerializesAndKeepsLastAllowedFactor(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("ensure user account schema: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "factor-race-user", "factor-race@example.invalid", "hash")
	key := []byte(strings.Repeat("r", 32))
	if _, err := db.StoreTOTPSecret("user", userID, "JBSWY3DPEHPK3PXP", "active", nil, key, time.Now().UTC()); err != nil {
		t.Fatalf("store active TOTP: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, credential_json, state, created_at) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, 'active', ?)`, "factor-race-passkey", "factor-race-credential", userID, "Security key", "public-key", "example.invalid", `{}`, time.Now().UTC().Unix()); err != nil {
		t.Fatalf("store active passkey: %v", err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		results <- db.DisableUserTOTPWithPolicy(userID, "", false, true, []string{"totp", "passkey"}, time.Now().UTC())
	}()
	go func() {
		defer wait.Done()
		<-start
		_, err := db.DeleteUserPasskeyWithPolicy(userID, "factor-race-passkey", true, []string{"totp", "passkey"})
		results <- err
	}()
	close(start)
	wait.Wait()
	close(results)
	succeeded, rejected := 0, 0
	for err := range results {
		if err == nil {
			succeeded++
		} else if errors.Is(err, ErrMFARequired) {
			rejected++
		} else {
			t.Fatalf("factor removal failed unexpectedly: %v", err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("concurrent factor removals succeeded=%d rejected=%d; want one each", succeeded, rejected)
	}
	if active, err := db.HasActiveMFAForMethods("user", userID, []string{"totp", "passkey"}); err != nil || !active {
		t.Fatalf("account active MFA=%v err=%v after concurrent removals; want one allowed factor", active, err)
	}
}

func TestDisableAdminTOTPKeepsRecoveryKeysWhenPasskeyRemains(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "mfa-disable-admin", Username: "mfa-disable-admin", Email: "mfa-disable@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active', ?)`, "mfa-disable-passkey", "mfa-disable-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StoreTOTPSecret("admin", admin.ID, "JBSWY3DPEHPK3PXP", "active", nil, []byte(strings.Repeat("k", 32)), now); err != nil {
		t.Fatal(err)
	}
	keys := []string{"00000000-0001", "00000000-0002", "00000000-0003", "00000000-0004", "00000000-0005", "00000000-0006", "00000000-0007", "00000000-0008", "00000000-0009", "00000000-0010"}
	if err := db.ReplaceRecoveryKeys("admin", admin.ID, keys, now); err != nil {
		t.Fatal(err)
	}
	if err := db.DisableTOTP("admin", admin.ID); err != nil {
		t.Fatal(err)
	}
	remaining, configured, err := db.RecoveryKeyStatus("admin", admin.ID)
	if err != nil || !configured || remaining != len(keys) {
		t.Fatalf("Admin recovery keys after TOTP disable: remaining=%d configured=%v err=%v", remaining, configured, err)
	}
}

func TestBoundPasskeyChallengeIsTypedToAdminOwner(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "", Username: "bound-admin", Email: "bound-admin@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	idHash, binding := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := db.SaveBoundPasskeyChallengeForOwner(idHash, "admin", admin.ID, "reauth", `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}`, binding, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeBoundPasskeyChallengeForOwner(idHash, "user", admin.ID, "reauth", binding, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("wrong owner type challenge consume error=%v; want no rows", err)
	}
	challenge, err := db.ConsumeBoundPasskeyChallengeForOwner(idHash, "admin", admin.ID, "reauth", binding, now)
	if err != nil || challenge.UserType != "admin" || challenge.UserID != admin.ID {
		t.Fatalf("Admin challenge consume=%#v err=%v", challenge, err)
	}
}

func TestLegacyPasskeyChallengeMigratesToWebAuthnSchema(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "legacy-webauthn-admin", Username: "legacy-webauthn-admin", Email: "legacy-webauthn@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Minute)
	session := `{"challenge":"legacy-challenge","rpId":"example.test","origin":"https://example.test"}`
	if _, err := db.ExecR(`CREATE TABLE passkey_challenges (id_hash CHAR(64) PRIMARY KEY, user_type TEXT NOT NULL, user_id TEXT, kind TEXT NOT NULL, session_data TEXT NOT NULL, binding_hash CHAR(64) NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL, consumed_at TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy challenge table: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO passkey_challenges (id_hash, user_type, user_id, kind, session_data, binding_hash, expires_at) VALUES (?, 'admin', ?, 'registration', ?, '', ?)`, "legacy-challenge-hash", admin.ID, session, db.BindTime(expires)); err != nil {
		t.Fatalf("insert legacy challenge: %v", err)
	}
	if err := db.migrateLegacyPasskeyChallenges(); err != nil {
		t.Fatalf("migrate legacy challenge: %v", err)
	}
	if err := db.migrateLegacyPasskeyChallenges(); err != nil {
		t.Fatalf("repeat legacy challenge migration: %v", err)
	}
	challenge, err := db.ConsumePasskeyChallenge("legacy-challenge-hash", "admin", admin.ID, "registration", now)
	if err != nil || challenge.UserType != "admin" || challenge.UserID != admin.ID || challenge.SessionData != session {
		t.Fatalf("consume migrated challenge = %#v, %v", challenge, err)
	}
}

func TestWebAuthnUserHandleIsStablePerRelyingParty(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "stable-webauthn-admin", Username: "stable-webauthn-admin", Email: "stable-webauthn@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	handle, err := db.GetOrCreateWebAuthnUserHandle("admin", admin.ID, "example.test")
	if err != nil || len(handle) != 43 {
		t.Fatalf("first handle = %q, %v; want a 32-byte base64url handle", handle, err)
	}
	repeated, err := db.GetOrCreateWebAuthnUserHandle("admin", admin.ID, "example.test")
	if err != nil || repeated != handle {
		t.Fatalf("repeated handle = %q, %v; want %q", repeated, err, handle)
	}
	otherRP, err := db.GetOrCreateWebAuthnUserHandle("admin", admin.ID, "other.example.test")
	if err != nil || otherRP == handle {
		t.Fatalf("other RP handle = %q, %v; want a distinct handle", otherRP, err)
	}

	legacyUserID := createAccountIDTestUser(t, db, "", "legacy-webauthn-user", "legacy-webauthn-user@example.invalid", "hash")
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, ?, 'active', ?)`, "legacy-user-handle-passkey", "legacy-user-handle-credential", legacyUserID, "Key", "key", "[]", "aaguid", `{}`, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	legacy := &ServerAdmin{ID: "legacy-webauthn-handle", Username: "legacy-webauthn-handle", Email: "legacy-webauthn-handle@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active', ?)`, "legacy-handle-passkey", "legacy-handle-credential", legacy.ID, "Key", "key", "[]", "aaguid", `{}`, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	if count, err := db.CountUnscopedPasskeys(); err != nil || count != 2 {
		t.Fatalf("count unscoped legacy passkeys = %d, %v; want 2", count, err)
	}
	if count, err := db.BindUnscopedPasskeysToRP("example.test"); err != nil || count != 2 {
		t.Fatalf("bind all legacy passkeys to startup RP = %d, %v; want 2", count, err)
	}
	if count, err := db.CountUnscopedPasskeys(); err != nil || count != 0 {
		t.Fatalf("unscoped legacy passkeys after binding = %d, %v; want 0", count, err)
	}
	legacyUserHandle, err := db.GetOrCreateWebAuthnUserHandle("user", legacyUserID, "example.test")
	if err != nil || legacyUserHandle != legacyUserID {
		t.Fatalf("existing Regular User credential handle = %q, %v; want preserved legacy account handle %q", legacyUserHandle, err, legacyUserID)
	}
	legacyHandle, err := db.GetOrCreateWebAuthnUserHandle("admin", legacy.ID, "example.test")
	if err != nil || legacyHandle != legacy.ID {
		t.Fatalf("existing credential handle = %q, %v; want preserved legacy account handle %q", legacyHandle, err, legacy.ID)
	}
	otherRPHandle, err := db.GetOrCreateWebAuthnUserHandle("admin", legacy.ID, "different.example.test")
	if err != nil || otherRPHandle == legacyHandle {
		t.Fatalf("other RP handle = %q, %v; want a new RP-scoped handle", otherRPHandle, err)
	}
}

func TestAdminPasskeyAcknowledgementCreatesTypedRecoveryKeys(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "admin-passkey-ack", Username: "admin-passkey-ack", Email: "admin-passkey-ack@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create server admin: %v", err)
	}
	keys := make([]string, 10)
	hashes := make([]string, 10)
	var digestData []byte
	for index := range keys {
		keys[index] = fmt.Sprintf("00000000-%04d", index+1)
		digest := sha256.Sum256([]byte(keys[index]))
		hashes[index] = hex.EncodeToString(digest[:])
		digestData = append(digestData, hashes[index]...)
		digestData = append(digestData, '\n')
	}
	now := time.Now().UTC()
	passkey := PasskeyCredential{ID: "admin-pending-passkey", CredentialID: "admin-pending-credential", UserType: "admin", UserID: admin.ID, RPID: "example.test", Name: "Security key", PublicKey: "public-key", Transports: "[]", AAGUID: "test-aaguid", CredentialJSON: `{}`, CreatedAt: now}
	acknowledgementHash := hashMFAValue("admin-passkey-acknowledgement")
	digest := sha256.Sum256(digestData)
	if err := db.CreatePendingPasskey(passkey, acknowledgementHash, hashes, hex.EncodeToString(digest[:]), now.Add(15*time.Minute)); err != nil {
		t.Fatalf("create pending admin passkey: %v", err)
	}
	if err := db.AcknowledgePasskey("admin", admin.ID, acknowledgementHash, now); err != nil {
		t.Fatalf("acknowledge admin passkey: %v", err)
	}
	remaining, configured, err := db.RecoveryKeyStatus("admin", admin.ID)
	if err != nil || !configured || remaining != 10 {
		t.Fatalf("admin recovery status configured=%v remaining=%d err=%v; want 10 active keys", configured, remaining, err)
	}
	if _, err := db.GetPasskeyByCredentialID(passkey.CredentialID); err != nil {
		t.Fatalf("acknowledged admin credential unavailable for login: %v", err)
	}
}

func TestRenamePasskeyRequiresActiveCredentialOwnedByTypedAccount(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "admin-passkey-rename", Username: "passkey-rename-admin", Email: "passkey-rename@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create server admin: %v", err)
	}
	now := time.Now().UTC()
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active', ?)`, "rename-passkey", "rename-credential", admin.ID, "Old label", "public-key", "[]", "test-aaguid", `{}`, now.Unix()); err != nil {
		t.Fatalf("insert active passkey: %v", err)
	}
	updated, err := db.RenamePasskey("admin", admin.ID, "rename-passkey", "New label")
	if err != nil || updated == nil || updated.Name != "New label" || updated.PreviousName != "Old label" {
		t.Fatalf("rename passkey = %#v, %v; want old and new names", updated, err)
	}
	if _, err := db.RenamePasskey("user", admin.ID, "rename-passkey", "Wrong owner"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("rename through another owner type error = %v; want no rows", err)
	}
}

func TestClearPendingMFAEnrollmentPreservesActivePasskeys(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "pending-mfa-admin", Username: "pendingmfa", Email: "pendingmfa@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create server admin: %v", err)
	}
	now := time.Now().UTC()
	for _, item := range []struct {
		id, credentialID, state string
	}{
		{"active-passkey", "active-credential", "active"},
		{"pending-passkey", "pending-credential", "pending_ack"},
	} {
		if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, ?, ?)`, item.id, item.credentialID, admin.ID, item.id, "public-key", "[]", "test-aaguid", `{}`, item.state, now.Unix()); err != nil {
			t.Fatalf("insert %s passkey: %v", item.state, err)
		}
	}
	expires := now.Add(10 * time.Minute)
	if _, err := db.StoreTOTPSecret("admin", admin.ID, "JBSWY3DPEHPK3PXP", "pending_setup", &expires, []byte(strings.Repeat("k", 32)), now); err != nil {
		t.Fatalf("store pending TOTP: %v", err)
	}
	if err := db.SavePasskeyChallenge("pending-registration-challenge", "admin", admin.ID, "registration", `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}`, expires); err != nil {
		t.Fatalf("save pending passkey challenge: %v", err)
	}
	if err := db.ClearPendingMFAEnrollment("admin", admin.ID); err != nil {
		t.Fatalf("clear pending enrollment: %v", err)
	}
	var activePasskeys, pendingPasskeys, pendingTOTP, registrationChallenges int
	queries := []struct {
		query string
		args  []any
		count *int
	}{
		{`SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, []any{admin.ID}, &activePasskeys},
		{`SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, []any{admin.ID}, &pendingPasskeys},
		{`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state <> 'active'`, []any{admin.ID}, &pendingTOTP},
		{`SELECT COUNT(*) FROM webauthn_challenges WHERE user_type = 'admin' AND user_id = ? AND purpose = 'register' AND used_at IS NULL`, []any{admin.ID}, &registrationChallenges},
	}
	for _, item := range queries {
		if err := db.QueryRowR(item.query, item.args...).Scan(item.count); err != nil {
			t.Fatal(err)
		}
	}
	if activePasskeys != 1 || pendingPasskeys != 0 || pendingTOTP != 0 || registrationChallenges != 0 {
		t.Fatalf("remaining enrollment state active=%d pending_passkeys=%d pending_totp=%d challenges=%d", activePasskeys, pendingPasskeys, pendingTOTP, registrationChallenges)
	}
}

func TestEnsureUserAccountSchemaMigratesLegacyReauthenticationProofs(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`DROP TABLE reauth_proofs`); err != nil {
		t.Fatalf("drop canonical reauthentication proofs: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE user_reauth_proofs (
		id_hash CHAR(64) PRIMARY KEY,
		user_id VARCHAR(128) NOT NULL,
		binding_hash CHAR(64) NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		consumed_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create legacy reauthentication proofs: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "reauthlegacy", "reauthlegacy@example.invalid", "hash")
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	used := expires.Add(-time.Minute)
	if _, err := db.Exec(`INSERT INTO user_reauth_proofs (id_hash, user_id, binding_hash, expires_at, consumed_at) VALUES (?, ?, ?, ?, ?)`, "legacy-id", userID, "legacy-binding", db.BindTime(expires), db.BindTime(used)); err != nil {
		t.Fatalf("insert legacy reauthentication proof: %v", err)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("migrate legacy reauthentication proofs: %v", err)
	}
	var id, migratedUserID, binding string
	var gotExpires, gotUsed time.Time
	if err := db.QueryRowR(`SELECT id, user_id, binding, expires_at, used_at FROM reauth_proofs WHERE id = ?`, "legacy-id").Scan(&id, &migratedUserID, &binding, &gotExpires, &gotUsed); err != nil {
		t.Fatalf("read migrated reauthentication proof: %v", err)
	}
	if id != "legacy-id" || migratedUserID != userID || binding != "legacy-binding" || !gotExpires.Equal(expires) || !gotUsed.Equal(used) {
		t.Fatalf("migrated proof = (%q, %q, %q, %s, %s)", id, migratedUserID, binding, gotExpires, gotUsed)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("repeat reauthentication proof migration: %v", err)
	}
	var rows int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM reauth_proofs WHERE id = ?`, "legacy-id").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("migrated proof count = %d, err=%v; want 1", rows, err)
	}
}

func TestSQLiteUserTimezoneMigrationStoresAutoDetectAsNull(t *testing.T) {
	dir := t.TempDir()
	databasePath := filepath.Join(dir, "users.db")
	raw, err := sql.Open("sqlite", sqliteDSN(databasePath, false))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetMaxOpenConns(1)
	db := &DB{writeDB: raw, userWrite: raw, Driver: "sqlite", usersPath: databasePath, backupDir: filepath.Join(dir, "backup")}
	if _, err := raw.Exec(`CREATE TABLE users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL,
		timezone VARCHAR(100) NOT NULL DEFAULT 'auto'
	)`); err != nil {
		t.Fatalf("create legacy users table: %v", err)
	}
	if _, err := raw.Exec(`CREATE INDEX idx_users_timezone ON users(timezone)`); err != nil {
		t.Fatalf("create legacy index: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO users (id, username) VALUES ('legacy', 'legacy-user')`); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	if err := db.migrateSQLiteUserTimezone(); err != nil {
		t.Fatalf("migrate timezone column: %v", err)
	}
	snapshots, err := os.ReadDir(filepath.Join(db.backupDir, "premigration"))
	if err != nil || len(snapshots) != 1 {
		t.Fatalf("pre-migration snapshots = %d, err=%v; want 1", len(snapshots), err)
	}
	info, err := snapshots[0].Info()
	if err != nil {
		t.Fatalf("inspect snapshot mode: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode = %v; want 0600", info.Mode().Perm())
	}
	directoryInfo, err := os.Stat(filepath.Join(db.backupDir, "premigration"))
	if err != nil {
		t.Fatalf("inspect snapshot directory mode: %v", err)
	}
	if directoryInfo.Mode().Perm() != 0700 {
		t.Fatalf("snapshot directory mode = %v; want 0700", directoryInfo.Mode().Perm())
	}
	snapshotDB, err := sql.Open("sqlite", sqliteDSN(filepath.Join(db.backupDir, "premigration", snapshots[0].Name()), true))
	if err != nil {
		t.Fatalf("open pre-migration snapshot: %v", err)
	}
	defer func() { _ = snapshotDB.Close() }()
	var snapshotUsers int
	var integrity string
	if err := snapshotDB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&snapshotUsers); err != nil || snapshotUsers != 1 {
		t.Fatalf("snapshot user count = %d, err=%v; want 1", snapshotUsers, err)
	}
	if err := snapshotDB.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("snapshot integrity = %q, err=%v; want ok", integrity, err)
	}
	var timezone sql.NullString
	if err := raw.QueryRow(`SELECT timezone FROM users WHERE id='legacy'`).Scan(&timezone); err != nil {
		t.Fatalf("read migrated timezone: %v", err)
	}
	if timezone.Valid {
		t.Fatalf("legacy auto-detect timezone = %q; want NULL", timezone.String)
	}
	var indexCount int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_users_timezone'`).Scan(&indexCount); err != nil || indexCount != 1 {
		t.Fatalf("timezone index count = %d, err=%v; want 1", indexCount, err)
	}
	var notNull int
	var timezoneDefault sql.NullString
	rows, err := raw.Query(`PRAGMA table_info(users)`)
	if err != nil {
		t.Fatalf("inspect migrated users table: %v", err)
	}
	for rows.Next() {
		var cid, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatalf("scan migrated users schema: %v", err)
		}
		if name == "timezone" {
			timezoneDefault = defaultValue
			break
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close users schema rows: %v", err)
	}
	if notNull != 0 {
		t.Fatalf("timezone not-null flag = %d; want nullable", notNull)
	}
	if timezoneDefault.Valid {
		t.Fatalf("timezone default = %q; want no default", timezoneDefault.String)
	}
	if err := db.migrateSQLiteUserTimezone(); err != nil {
		t.Fatalf("repeat timezone migration: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO users (id, username) VALUES ('new', 'new-user')`); err != nil {
		t.Fatalf("insert account without timezone: %v", err)
	}
	if err := raw.QueryRow(`SELECT timezone FROM users WHERE id='new'`).Scan(&timezone); err != nil {
		t.Fatalf("read new account timezone: %v", err)
	}
	if timezone.Valid {
		t.Fatalf("new account timezone = %q; want SQL NULL", timezone.String)
	}
}

func TestCleanupPremigrationSnapshotsOnlyRemovesExpiredMatchingFiles(t *testing.T) {
	backupDir := t.TempDir()
	directory := filepath.Join(backupDir, "premigration")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	old := now.Add(-8 * 24 * time.Hour).Format("20060102T150405Z")
	recent := now.Add(-6 * 24 * time.Hour).Format("20060102T150405Z")
	for _, name := range []string{
		"users.db." + old + ".db",
		"server.db." + recent + ".db",
		"users.db.not-a-timestamp.db",
		"other.db." + old + ".db",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{backupDir: backupDir}
	if err := db.CleanupPremigrationSnapshots(now); err != nil {
		t.Fatalf("cleanup pre-migration snapshots: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "users.db."+old+".db")); !os.IsNotExist(err) {
		t.Fatalf("expired snapshot still exists, stat error=%v", err)
	}
	for _, name := range []string{"server.db." + recent + ".db", "users.db.not-a-timestamp.db", "other.db." + old + ".db"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Fatalf("unmatched or recent file %q missing: %v", name, err)
		}
	}
}

func TestLibSQLUserTableRebuildCreatesSnapshotAndCleansOnlyExpiredTables(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	db := &DB{writeDB: raw, Driver: "libsql"}
	if _, err := raw.Exec(`CREATE TABLE usr_users (id TEXT PRIMARY KEY, username TEXT NOT NULL, timezone TEXT NOT NULL DEFAULT 'auto')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO usr_users (id, username) VALUES ('remote-user', 'remote-user')`); err != nil {
		t.Fatal(err)
	}
	if err := db.migrateSQLiteUserTimezone(); err != nil {
		t.Fatalf("migrate prefixed libSQL users table: %v", err)
	}
	var snapshotName string
	if err := raw.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'usr_users_premigration_%'`).Scan(&snapshotName); err != nil {
		t.Fatalf("find libSQL pre-migration snapshot: %v", err)
	}
	var snapshotRows int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM "` + snapshotName + `"`).Scan(&snapshotRows); err != nil || snapshotRows != 1 {
		t.Fatalf("libSQL snapshot row count = %d, err=%v; want 1", snapshotRows, err)
	}
	oldTimestamp := time.Now().UTC().Add(-8 * 24 * time.Hour).Format("20060102T150405Z")
	for _, name := range []string{"usr_users_premigration_" + oldTimestamp, "usr_users_premigration_bad"} {
		if _, err := raw.Exec(`CREATE TABLE "` + name + `" (id TEXT)`); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CleanupPremigrationSnapshots(time.Now().UTC()); err != nil {
		t.Fatalf("cleanup libSQL snapshots: %v", err)
	}
	var oldCount, recentCount int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, "usr_users_premigration_"+oldTimestamp).Scan(&oldCount); err != nil {
		t.Fatal(err)
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, snapshotName).Scan(&recentCount); err != nil {
		t.Fatal(err)
	}
	if oldCount != 0 || recentCount != 1 {
		t.Fatalf("expired snapshot count=%d, recent snapshot count=%d; want 0, 1", oldCount, recentCount)
	}
	var malformedCount int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='usr_users_premigration_bad'`).Scan(&malformedCount); err != nil || malformedCount != 1 {
		t.Fatalf("malformed snapshot-like table count=%d, err=%v; want 1", malformedCount, err)
	}
}

func TestUserTableRebuildRollsBackWhenForeignKeyCheckFails(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	db := &DB{writeDB: raw, Driver: "libsql"}
	if _, err := raw.Exec(`CREATE TABLE srv_server_roles (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE usr_users (id TEXT PRIMARY KEY, username TEXT NOT NULL, role_id INTEGER NOT NULL REFERENCES srv_server_roles(id), timezone TEXT NOT NULL DEFAULT 'auto')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO usr_users (id, username, role_id) VALUES ('orphan', 'orphan-user', 99)`); err != nil {
		t.Fatal(err)
	}
	if err := db.migrateSQLiteUserTimezone(); err == nil || !strings.Contains(err.Error(), "foreign-key check failed") {
		t.Fatalf("migration error = %v; want foreign-key check failure", err)
	}
	var exists int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='usr_users'`).Scan(&exists); err != nil || exists != 1 {
		t.Fatalf("original users table exists=%d, err=%v; want 1", exists, err)
	}
	var notNull int
	rows, err := raw.Query(`PRAGMA table_info("usr_users")`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if name == "timezone" {
			break
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if notNull != 1 {
		t.Fatalf("original timezone NOT NULL flag = %d; want 1 after rollback", notNull)
	}
}

func TestLibSQLAccountConstraintMigrationsUsePrefixedUsersRebuild(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	db := &DB{writeDB: raw, Driver: "libsql"}
	if _, err := raw.Exec(`CREATE TABLE usr_users (id TEXT PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('user', 'admin')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO usr_users (id, username, password_hash, role) VALUES ('legacy', 'legacy-user', 'hash', 'user')`); err != nil {
		t.Fatal(err)
	}
	if err := db.ensureNullableUserPasswordHash(); err != nil {
		t.Fatalf("migrate legacy libSQL password hash constraint: %v", err)
	}
	if err := db.ensureCustomUserRolesConstraint(); err != nil {
		t.Fatalf("migrate legacy libSQL role constraint: %v", err)
	}
	var createSQL string
	if err := raw.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='usr_users'`).Scan(&createSQL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(createSQL), "check (role in") {
		t.Fatalf("legacy role constraint remains in libSQL users schema: %s", createSQL)
	}
	var passwordHashNotNull int
	rows, err := raw.Query(`PRAGMA table_info("usr_users")`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if name == "password_hash" {
			passwordHashNotNull = notNull
			break
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if passwordHashNotNull != 0 {
		t.Fatalf("password_hash NOT NULL flag = %d; want 0", passwordHashNotNull)
	}
}

func TestUserSettingsDefaultsAndUpdate(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT 'en'`); err != nil {
		t.Fatalf("add legacy language column: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "settingsuser", "settings@cassocial.invalid", "hash")
	settings, err := db.GetUserSettings(userID)
	if err != nil {
		t.Fatalf("GetUserSettings: %v", err)
	}
	if settings.Account.Timezone != "" || settings.Privacy.Visibility != "public" {
		t.Fatalf("unexpected account defaults: %+v", settings.Account)
	}
	if settings.Privacy.UseTorNetwork != nil {
		t.Fatalf("default Tor preference = %v, want inherited nil", *settings.Privacy.UseTorNetwork)
	}
	var storedTimezone sql.NullString
	if err := db.QueryRowR(`SELECT timezone FROM users WHERE id = ?`, userID).Scan(&storedTimezone); err != nil {
		t.Fatalf("read unset timezone: %v", err)
	}
	if storedTimezone.Valid {
		t.Fatalf("unset timezone stored as %q; want SQL NULL", storedTimezone.String)
	}
	if len(settings.Notifications.WebUI) != 0 || len(settings.Notifications.Email) != 0 {
		t.Fatalf("unexpected notification defaults: %+v", settings.Notifications)
	}
	if settings.Appearance.DateFormat != "auto" || settings.Appearance.TimeFormat != "auto" {
		t.Fatalf("unexpected appearance defaults: %+v", settings.Appearance)
	}
	settings.Account.DisplayName = "Test Display"
	settings.Appearance.DateFormat = "auto"
	settings.Appearance.TimeFormat = "auto"
	settings.Privacy.Visibility = "private"
	settings.Privacy.ShowEmail = true
	torPreference := true
	settings.Privacy.UseTorNetwork = &torPreference
	settings.Notifications.WebUI["profile_updated"] = false
	settings.Notifications.Email["welcome"] = false
	settings.Appearance.Theme = "light"
	if err := db.UpdateUserSettings(userID, settings); err != nil {
		t.Fatalf("UpdateUserSettings: %v", err)
	}
	if _, err := db.Exec(`UPDATE users SET language = 'fr' WHERE id = ?`, userID); err != nil {
		t.Fatalf("seed previous-release users.language value: %v", err)
	}
	got, err := db.GetUserSettings(userID)
	if err != nil {
		t.Fatalf("GetUserSettings after update: %v", err)
	}
	if got.Account.DisplayName != "Test Display" || got.Appearance.DateFormat != "auto" || got.Appearance.TimeFormat != "auto" || got.Privacy.Visibility != "private" || !got.Privacy.ShowEmail || got.Privacy.UseTorNetwork == nil || !*got.Privacy.UseTorNetwork || got.Notifications.WebUI["profile_updated"] || got.Notifications.Email["welcome"] || got.Appearance.Theme != "light" {
		t.Fatalf("updated settings mismatch: %+v", got)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("EnsureUserAccountSchema is not idempotent: %v", err)
	}
	if exists, err := db.userColumnExists("language"); err != nil || !exists {
		t.Fatalf("legacy language column exists=%v, err=%v; want preserved", exists, err)
	}
	var legacyLanguage string
	if err := db.QueryRow(`SELECT language FROM users WHERE id = ?`, userID).Scan(&legacyLanguage); err != nil {
		t.Fatalf("read preserved legacy language value: %v", err)
	}
	if legacyLanguage != "fr" {
		t.Fatalf("preserved legacy language value = %q, want %q", legacyLanguage, "fr")
	}
}

func TestEnsureUserAccountSchemaAddsNotificationDocumentToLegacyPreferences(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`DROP TABLE user_preferences`); err != nil {
		t.Fatalf("drop current preferences table: %v", err)
	}
	legacySchema := `CREATE TABLE user_preferences (
		user_id VARCHAR(128) PRIMARY KEY,
		show_email BOOLEAN NOT NULL DEFAULT FALSE,
		show_activity BOOLEAN NOT NULL DEFAULT TRUE,
		searchable BOOLEAN NOT NULL DEFAULT TRUE,
		email_security BOOLEAN NOT NULL DEFAULT TRUE,
		email_mentions BOOLEAN NOT NULL DEFAULT TRUE,
		email_updates BOOLEAN NOT NULL DEFAULT FALSE,
		email_digest VARCHAR(16) NOT NULL DEFAULT 'weekly',
		push_enabled BOOLEAN NOT NULL DEFAULT FALSE,
		push_mentions BOOLEAN NOT NULL DEFAULT TRUE,
		theme VARCHAR(16) NOT NULL DEFAULT 'dark',
		font_size VARCHAR(16) NOT NULL DEFAULT 'medium',
		reduce_motion BOOLEAN NOT NULL DEFAULT FALSE,
		date_format VARCHAR(16) NOT NULL DEFAULT 'YYYY-MM-DD',
		time_format VARCHAR(8) NOT NULL DEFAULT '24h',
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`
	if _, err := db.Exec(legacySchema); err != nil {
		t.Fatalf("create legacy preferences table: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "legacyprefuser", "legacy-pref@cassocial.invalid", "hash")
	if _, err := db.Exec(`INSERT INTO user_preferences (user_id) VALUES (?)`, userID); err != nil {
		t.Fatalf("insert legacy preference row: %v", err)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("migrate user preference schema: %v", err)
	}
	settings, err := db.GetUserSettings(userID)
	if err != nil {
		t.Fatalf("read migrated settings: %v", err)
	}
	if len(settings.Notifications.WebUI) != 0 || len(settings.Notifications.Email) != 0 {
		t.Fatalf("legacy preference migration did not initialize event overrides: %+v", settings.Notifications)
	}
}

func TestCreateAdminAPITokenStoresAdminOwnershipAndHashOnly(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "admin-token-owner", Username: "tokenadmin", Email: "tokenadmin@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("CreateServerAdmin: %v", err)
	}
	rawToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	hash := sha256.Sum256([]byte(rawToken))
	metadata := &UserAPIToken{Name: "setup", TokenPrefix: rawToken[:8], Scope: "global"}
	if err := db.CreateAdminAPIToken(metadata, hex.EncodeToString(hash[:]), admin.ID); err != nil {
		t.Fatalf("CreateAdminAPIToken: %v", err)
	}
	if metadata.ID == 0 || metadata.OwnerType != "admin" || metadata.OwnerID != admin.ID {
		t.Fatalf("token metadata after create: %+v", metadata)
	}
	lookup, err := db.LookupAPIToken(hex.EncodeToString(hash[:]))
	if err != nil || lookup.OwnerType != "admin" || lookup.OwnerID != admin.ID || lookup.TokenPrefix != rawToken[:8] {
		t.Fatalf("LookupAPIToken = %+v, %v", lookup, err)
	}
	var stored string
	if err := db.QueryRowR(`SELECT token_hash FROM tokens WHERE id = ?`, metadata.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == rawToken || stored != hex.EncodeToString(hash[:]) {
		t.Fatalf("stored token value=%q, want SHA-256 digest", stored)
	}
}

func TestUserAPITokenLifecycleIsOwnerScopedAndHashOnly(t *testing.T) {
	db := newTestDB(t)
	userA := createAccountIDTestUser(t, db, "", "tokenusera", "a@cassocial.invalid", "hash")
	userB := createAccountIDTestUser(t, db, "", "tokenuserb", "b@cassocial.invalid", "hash")
	rawToken := "usr_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	hash := sha256.Sum256([]byte(rawToken))
	metadata := &UserAPIToken{Name: "automation", TokenPrefix: rawToken[:8], Scope: "read"}
	if err := db.CreateUserAPIToken(metadata, hex.EncodeToString(hash[:]), userA); err != nil {
		t.Fatalf("CreateUserAPIToken: %v", err)
	}
	if metadata.ID < 1 {
		t.Fatalf("CreateUserAPIToken returned invalid ID: %d", metadata.ID)
	}
	listed, err := db.ListUserAPITokens(userA)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListUserAPITokens = %d, %v; want 1 token", len(listed), err)
	}
	if listed[0].TokenPrefix != "usr_0123" || listed[0].Name != "automation" || listed[0].Scope != "read" {
		t.Fatalf("unexpected token metadata: %+v", listed[0])
	}
	if _, err := db.GetUserAPIToken(userB, metadata.ID); err == nil {
		t.Fatal("another user was able to read token metadata")
	}
	lookup, err := db.LookupAPIToken(hex.EncodeToString(hash[:]))
	if err != nil || lookup.OwnerType != "user" || lookup.OwnerID != userA {
		t.Fatalf("LookupAPIToken = %+v, %v", lookup, err)
	}
	if err := db.MarkAPITokenUsed(metadata.ID); err != nil {
		t.Fatalf("MarkAPITokenUsed: %v", err)
	}
	got, err := db.GetUserAPIToken(userA, metadata.ID)
	if err != nil || got.LastUsedAt == nil {
		t.Fatalf("last use was not recorded: %+v, %v", got, err)
	}
	deleted, err := db.DeleteUserAPIToken(userB, metadata.ID)
	if err != nil || deleted {
		t.Fatalf("non-owner revoke = %v, %v; want false", deleted, err)
	}
	deleted, err = db.DeleteUserAPIToken(userA, metadata.ID)
	if err != nil || !deleted {
		t.Fatalf("owner revoke = %v, %v; want true", deleted, err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(hash[:])); err == nil {
		t.Fatal("revoked token still validates")
	}
}

func TestLookupAPITokenRejectsExpiredToken(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "expiredtoken", "expired@cassocial.invalid", "hash")
	expired := time.Now().UTC().Add(-time.Hour)
	metadata := &UserAPIToken{Name: "expired", TokenPrefix: "usr_test", Scope: "global", ExpiresAt: &expired}
	hash := sha256.Sum256([]byte("expired-token"))
	if err := db.CreateUserAPIToken(metadata, hex.EncodeToString(hash[:]), userID); err != nil {
		t.Fatalf("CreateUserAPIToken: %v", err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(hash[:])); err == nil {
		t.Fatal("expired token validated")
	}
}

func TestRotateUserAPITokenRetainsTokenSettings(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "rotatetoken", "rotate@cassocial.invalid", "hash")
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	firstRaw := "usr_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	firstHash := sha256.Sum256([]byte(firstRaw))
	metadata := &UserAPIToken{Name: "automation", TokenPrefix: firstRaw[:8], TokenLast4: firstRaw[len(firstRaw)-4:], Scope: "read-write", ExpiresAt: &expires}
	if err := db.CreateUserAPIToken(metadata, hex.EncodeToString(firstHash[:]), userID); err != nil {
		t.Fatalf("CreateUserAPIToken: %v", err)
	}
	secondRaw := "usr_ABCDEFGHIJKLMNOPQRSTUV0123456789"
	secondHash := sha256.Sum256([]byte(secondRaw))
	updated, err := db.RotateUserAPIToken(userID, metadata.ID, hex.EncodeToString(secondHash[:]), secondRaw[:8], secondRaw[len(secondRaw)-4:])
	if err != nil || !updated {
		t.Fatalf("RotateUserAPIToken = %v, %v", updated, err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(firstHash[:])); err == nil {
		t.Fatal("old secret remains valid after rotation")
	}
	rotated, err := db.LookupAPIToken(hex.EncodeToString(secondHash[:]))
	if err != nil {
		t.Fatalf("rotated token does not validate: %v", err)
	}
	if rotated.Name != metadata.Name || rotated.Scope != metadata.Scope || rotated.TokenLast4 != secondRaw[len(secondRaw)-4:] || rotated.ExpiresAt == nil || !rotated.ExpiresAt.Equal(expires) {
		t.Fatalf("rotation changed token settings: %+v", rotated)
	}
}

func TestEnsureUserAccountSchemaAddsLegacyTokenLastFourColumn(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`ALTER TABLE tokens DROP COLUMN token_last4`); err != nil {
		t.Fatalf("remove token_last4 to simulate a legacy schema: %v", err)
	}
	if err := db.EnsureUserAccountSchema(); err != nil {
		t.Fatalf("EnsureUserAccountSchema did not migrate token_last4: %v", err)
	}
	if exists, err := db.tableColumnExists("tokens", "token_last4"); err != nil || !exists {
		t.Fatalf("tokens.token_last4 exists=%v, err=%v; want migrated column", exists, err)
	}
}

func TestSQLServerUnqualifiedTable(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"dbo.usr_users", "usr_users"},
		{"usr_users", "usr_users"},
		{" dbo.srv_server_roles ", "srv_server_roles"},
	} {
		if got := sqlServerUnqualifiedTable(test.input); got != test.want {
			t.Errorf("sqlServerUnqualifiedTable(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

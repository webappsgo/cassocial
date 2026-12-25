package store

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestServerAdminTokensAreOwnerScoped(t *testing.T) {
	db := newTestDB(t)
	admins := []*ServerAdmin{
		{ID: "scoped-admin-a", Username: "scopedadmina", Email: "scopedadmina@cassocial.invalid", PasswordHash: "hash", IsPrimary: true},
		{ID: "scoped-admin-b", Username: "scopedadminb", Email: "scopedadminb@cassocial.invalid", PasswordHash: "hash"},
	}
	for _, admin := range admins {
		if err := db.CreateServerAdmin(admin); err != nil {
			t.Fatalf("CreateServerAdmin(%s): %v", admin.ID, err)
		}
	}
	addAdminToken := func(adminID, name, raw string) *UserAPIToken {
		t.Helper()
		hash := sha256.Sum256([]byte(raw))
		metadata := &UserAPIToken{Name: name, TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global"}
		if err := db.CreateAdminAPIToken(metadata, hex.EncodeToString(hash[:]), adminID); err != nil {
			t.Fatalf("CreateAdminAPIToken(%s): %v", adminID, err)
		}
		return metadata
	}
	owned := addAdminToken(admins[0].ID, "profile", "adm_owner_0123456789ABCDEFG")
	foreign := addAdminToken(admins[1].ID, "profile", "adm_other_0123456789ABCDEFG")

	userID := createAccountIDTestUser(t, db, "scoped-token-user", "scopedtokenuser", "scopedtokenuser@cassocial.invalid", "hash")
	userRaw := "usr_scoped_0123456789ABCDEFG"
	userHash := sha256.Sum256([]byte(userRaw))
	userToken := &UserAPIToken{Name: "same-name", TokenPrefix: userRaw[:8], TokenLast4: userRaw[len(userRaw)-4:], Scope: "read"}
	if err := db.CreateUserAPIToken(userToken, hex.EncodeToString(userHash[:]), userID); err != nil {
		t.Fatalf("CreateUserAPIToken: %v", err)
	}

	listed, err := db.ListAdminAPITokens(admins[0].ID)
	if err != nil || len(listed) != 1 || listed[0].ID != owned.ID || listed[0].OwnerType != "admin" || listed[0].OwnerID != admins[0].ID {
		t.Fatalf("ListAdminAPITokens = %+v, %v; want only the owner's admin token", listed, err)
	}
	byName, err := db.GetAdminAPITokenByName(admins[0].ID, "profile")
	if err != nil || byName.ID != owned.ID {
		t.Fatalf("GetAdminAPITokenByName = %+v, %v; want owner's profile token", byName, err)
	}
	if _, err := db.GetAdminAPIToken(admins[0].ID, foreign.ID); err == nil {
		t.Fatal("GetAdminAPIToken exposed another admin's token")
	}
	newRaw := "adm_rotated_0123456789ABCDEFG"
	newHash := sha256.Sum256([]byte(newRaw))
	rotated, err := db.RotateAdminAPIToken(admins[0].ID, foreign.ID, hex.EncodeToString(newHash[:]), newRaw[:8], newRaw[len(newRaw)-4:])
	if err != nil || rotated {
		t.Fatalf("foreign RotateAdminAPIToken = %v, %v; want no update", rotated, err)
	}
	deleted, err := db.DeleteAdminAPIToken(admins[0].ID, foreign.ID)
	if err != nil || deleted {
		t.Fatalf("foreign DeleteAdminAPIToken = %v, %v; want no deletion", deleted, err)
	}
	foreignHash := sha256.Sum256([]byte("adm_other_0123456789ABCDEFG"))
	if _, err := db.LookupAPIToken(hex.EncodeToString(foreignHash[:])); err != nil {
		t.Fatalf("foreign token changed or was deleted: %v", err)
	}

	rotated, err = db.RotateAdminAPIToken(admins[0].ID, owned.ID, hex.EncodeToString(newHash[:]), newRaw[:8], newRaw[len(newRaw)-4:])
	if err != nil || !rotated {
		t.Fatalf("owner RotateAdminAPIToken = %v, %v; want update", rotated, err)
	}
	deleted, err = db.DeleteAdminAPIToken(admins[0].ID, owned.ID)
	if err != nil || !deleted {
		t.Fatalf("owner DeleteAdminAPIToken = %v, %v; want deletion", deleted, err)
	}
}

func TestAdoptAdminAPITokenReplacesProfileWithoutChangingSettings(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "adopt-admin", Username: "adoptadmin", Email: "adoptadmin@cassocial.invalid", PasswordHash: "hash"}
	other := &ServerAdmin{ID: "adopt-other", Username: "adoptother", Email: "adoptother@cassocial.invalid", PasswordHash: "hash"}
	for _, account := range []*ServerAdmin{admin, other} {
		if err := db.CreateServerAdmin(account); err != nil {
			t.Fatal(err)
		}
	}
	oldRaw := "adm_oldprofile_0123456789ABCDEFG"
	oldHash := sha256.Sum256([]byte(oldRaw))
	old := &UserAPIToken{Name: "profile", TokenPrefix: oldRaw[:8], TokenLast4: oldRaw[len(oldRaw)-4:], Scope: "global"}
	if err := db.CreateAdminAPIToken(old, hex.EncodeToString(oldHash[:]), admin.ID); err != nil {
		t.Fatal(err)
	}
	newRaw := "adm_candidate_0123456789ABCDEFG"
	newHash := sha256.Sum256([]byte(newRaw))
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	candidate := &UserAPIToken{Name: "automation", TokenPrefix: newRaw[:8], TokenLast4: newRaw[len(newRaw)-4:], Scope: "read", ExpiresAt: &expires}
	if err := db.CreateAdminAPIToken(candidate, hex.EncodeToString(newHash[:]), admin.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.AdoptAdminAPIToken(admin.ID, hex.EncodeToString(newHash[:])); err != nil || !ok {
		t.Fatalf("AdoptAdminAPIToken = %v, %v", ok, err)
	}
	profile, err := db.GetAdminAPITokenByName(admin.ID, "profile")
	if err != nil || profile.ID != candidate.ID || profile.Scope != candidate.Scope || profile.TokenLast4 != candidate.TokenLast4 || profile.ExpiresAt == nil || !profile.ExpiresAt.Equal(expires) {
		t.Fatalf("adopted profile token = %+v, %v", profile, err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(oldHash[:])); err == nil {
		t.Fatal("replaced profile token remained active")
	}
	foreignRaw := "adm_foreign_0123456789ABCDEFG"
	foreignHash := sha256.Sum256([]byte(foreignRaw))
	foreign := &UserAPIToken{Name: "foreign", TokenPrefix: foreignRaw[:8], Scope: "global"}
	if err := db.CreateAdminAPIToken(foreign, hex.EncodeToString(foreignHash[:]), other.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.AdoptAdminAPIToken(admin.ID, hex.EncodeToString(foreignHash[:])); err != nil || ok {
		t.Fatalf("foreign token adoption = %v, %v; want generic rejection", ok, err)
	}
}

func TestAdministrativeTokenInventoryRotateAndRevoke(t *testing.T) {
	db := newTestDB(t)
	admin := &ServerAdmin{ID: "token-inventory-admin", Username: "tokeninventory", Email: "tokeninventory@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("CreateServerAdmin: %v", err)
	}
	oldRaw := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	oldHash := sha256.Sum256([]byte(oldRaw))
	metadata := &UserAPIToken{Name: "inventory", TokenPrefix: oldRaw[:8], Scope: "read-write"}
	if err := db.CreateAdminAPIToken(metadata, hex.EncodeToString(oldHash[:]), admin.ID); err != nil {
		t.Fatalf("CreateAdminAPIToken: %v", err)
	}
	tokens, err := db.ListAllAPITokens()
	if err != nil || len(tokens) != 1 {
		t.Fatalf("ListAllAPITokens = %d, %v; want one token", len(tokens), err)
	}
	if tokens[0].OwnerType != "admin" || tokens[0].OwnerID != admin.ID || tokens[0].TokenPrefix != oldRaw[:8] {
		t.Fatalf("listed token metadata = %+v", tokens[0])
	}
	updated, err := db.GetAPITokenByID(metadata.ID)
	if err != nil || updated.Name != metadata.Name {
		t.Fatalf("GetAPITokenByID = %+v, %v", updated, err)
	}
	newRaw := "adm_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	newHash := sha256.Sum256([]byte(newRaw))
	rotated, err := db.RotateAPIToken(metadata.ID, hex.EncodeToString(newHash[:]), newRaw[:8], newRaw[len(newRaw)-4:])
	if err != nil || !rotated {
		t.Fatalf("RotateAPIToken = %v, %v", rotated, err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(oldHash[:])); err == nil {
		t.Fatal("old token remained valid after rotation")
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(newHash[:])); err != nil {
		t.Fatalf("rotated token lookup: %v", err)
	}
	deleted, err := db.DeleteAPITokenByID(metadata.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteAPITokenByID = %v, %v", deleted, err)
	}
	if _, err := db.LookupAPIToken(hex.EncodeToString(newHash[:])); err == nil {
		t.Fatal("deleted token remained valid")
	}
}

func TestRecoverPrimaryAdminCredentialsIsAtomicAndOwnerScoped(t *testing.T) {
	db := newTestDB(t)
	primary := &ServerAdmin{ID: "recovery-primary", Username: "recoveryprimary", Email: "recoveryprimary@cassocial.invalid", PasswordHash: "old-hash", IsPrimary: true}
	other := &ServerAdmin{ID: "recovery-other", Username: "recoveryother", Email: "recoveryother@cassocial.invalid", PasswordHash: "other-hash"}
	for _, admin := range []*ServerAdmin{primary, other} {
		if err := db.CreateServerAdmin(admin); err != nil {
			t.Fatalf("CreateServerAdmin(%s): %v", admin.ID, err)
		}
	}
	addToken := func(adminID, name, raw string) {
		t.Helper()
		hash := sha256.Sum256([]byte(raw))
		metadata := &UserAPIToken{Name: name, TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global"}
		if err := db.CreateAdminAPIToken(metadata, hex.EncodeToString(hash[:]), adminID); err != nil {
			t.Fatalf("CreateAdminAPIToken(%s, %s): %v", adminID, name, err)
		}
	}
	oldProfile := "adm_oldprofile_0123456789ABCDEFG"
	otherToken := "adm_otherprofile_0123456789ABCDEFG"
	addToken(primary.ID, "profile", oldProfile)
	addToken(primary.ID, "automation", "adm_automation_0123456789ABCDEFG")
	addToken(other.ID, "profile", otherToken)

	newProfile := "adm_recovered_0123456789ABCDEFG"
	profileHash := sha256.Sum256([]byte(newProfile))
	changedAt := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	if err := db.RecoverPrimaryAdminCredentials(primary.ID, "new-password-hash", hex.EncodeToString(profileHash[:]), newProfile[:8], newProfile[len(newProfile)-4:], changedAt); err != nil {
		t.Fatalf("RecoverPrimaryAdminCredentials: %v", err)
	}
	updated, err := db.GetPrimaryAdmin()
	if err != nil || updated.PasswordHash != "new-password-hash" || updated.Username != primary.Username || updated.Email != primary.Email || !updated.IsPrimary {
		t.Fatalf("recovered primary admin = %+v, %v", updated, err)
	}
	passwordChangedAt, err := db.GetAccountPasswordChangedAt("admin", primary.ID)
	if err != nil || !passwordChangedAt.Equal(changedAt) {
		t.Fatalf("GetAccountPasswordChangedAt = %v, %v; want %v", passwordChangedAt, err, changedAt)
	}
	if _, err := db.GetAdminAPITokenByName(primary.ID, "profile"); err != nil {
		t.Fatalf("new profile token was not stored: %v", err)
	}
	if _, err := db.LookupAPIToken(hexHash(oldProfile)); err == nil {
		t.Fatal("old primary profile token remained active")
	}
	if _, err := db.LookupAPIToken(hexHash(newProfile)); err != nil {
		t.Fatalf("new primary profile token is not active: %v", err)
	}
	if _, err := db.LookupAPIToken(hexHash("adm_automation_0123456789ABCDEFG")); err != nil {
		t.Fatalf("unrelated primary admin token changed during recovery: %v", err)
	}
	if _, err := db.LookupAPIToken(hexHash(otherToken)); err != nil {
		t.Fatalf("other admin token changed during recovery: %v", err)
	}

	collision := "adm_collision_0123456789ABCDEFG"
	addToken(other.ID, "collision", collision)
	collisionHash := hexHash(collision)
	if err := db.RecoverPrimaryAdminCredentials(primary.ID, "must-not-commit", collisionHash, collision[:8], collision[len(collision)-4:], changedAt.Add(time.Minute)); err == nil {
		t.Fatal("recovery committed a profile token hash already owned by another admin")
	}
	unchanged, err := db.GetPrimaryAdmin()
	if err != nil || unchanged.PasswordHash != "new-password-hash" {
		t.Fatalf("failed recovery changed primary password: %+v, %v", unchanged, err)
	}
	if _, err := db.LookupAPIToken(hexHash(newProfile)); err != nil {
		t.Fatalf("failed recovery removed the prior profile token: %v", err)
	}
}

func hexHash(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func TestClearPrimaryAdminMFAForRecoveryPreservesOtherFactors(t *testing.T) {
	db := newTestDB(t)
	primary := &ServerAdmin{ID: "mfa-recovery-primary", Username: "mfarecoveryprimary", Email: "mfarecoveryprimary@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(primary); err != nil {
		t.Fatalf("CreateServerAdmin: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "mfa-recovery-user", "mfarecoveryuser", "mfarecoveryuser@cassocial.invalid", "hash")
	primaryID, err := db.polymorphicAccountIDArg("admin", primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	userOwnerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		userType string
		userID   any
	}{
		{userType: "admin", userID: primaryID},
		{userType: "user", userID: userOwnerID},
	} {
		if _, err := db.ExecR(`INSERT INTO totp_secrets (user_type, user_id, secret, state, created_at) VALUES (?, ?, ?, 'active', ?)`, row.userType, row.userID, "encrypted-secret", time.Now().Unix()); err != nil {
			t.Fatalf("insert TOTP for %s: %v", row.userType, err)
		}
		if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, credential_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, row.userType+"-recovery-passkey", row.userType+"-recovery-credential", row.userType, row.userID, "recovery", "public-key", "{}", time.Now().Unix()); err != nil {
			t.Fatalf("insert passkey for %s: %v", row.userType, err)
		}
		keyHash := hexHash(row.userType + "-recovery-key")
		if _, err := db.ExecR(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, created_at) VALUES (?, ?, 'active', ?, 'active', ?)`, row.userType, row.userID, keyHash, time.Now().Unix()); err != nil {
			t.Fatalf("insert recovery key for %s: %v", row.userType, err)
		}
	}
	if err := db.ClearPrimaryAdminMFAForRecovery(primary.ID); err != nil {
		t.Fatalf("ClearPrimaryAdminMFAForRecovery: %v", err)
	}
	for _, table := range []string{"totp_secrets", "passkeys", "recovery_keys"} {
		var adminRows, userRows int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM `+table+` WHERE user_type = 'admin' AND user_id = ?`, primaryID).Scan(&adminRows); err != nil {
			t.Fatalf("count admin %s rows: %v", table, err)
		}
		if err := db.QueryRowR(`SELECT COUNT(*) FROM `+table+` WHERE user_type = 'user' AND user_id = ?`, userOwnerID).Scan(&userRows); err != nil {
			t.Fatalf("count user %s rows: %v", table, err)
		}
		if adminRows != 0 || userRows != 1 {
			t.Errorf("%s rows after recovery: admin=%d user=%d, want 0 and 1", table, adminRows, userRows)
		}
	}
}

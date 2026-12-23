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

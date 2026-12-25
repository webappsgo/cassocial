package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestRevokeUserPasskeyRequiresCurrentPasswordAndOwner(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	ownerID := createTestUser(t, db, "passkey-owner", "passkey-owner@example.invalid")
	otherID := createTestUser(t, db, "passkey-other", "passkey-other@example.invalid")
	hash, err := server.HashPassword("Passkey test password 123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, ownerID); err != nil {
		t.Fatalf("set owner password: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO passkeys (id, user_id, name, credential_id, public_key, credential_json) VALUES (?, ?, ?, ?, ?, ?)`, "owned-passkey", ownerID, "Laptop", "credential-owned", "public-key", `{"id":"credential-owned"}`); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	rt := &Router{db: db}

	foreign := httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/owned-passkey", strings.NewReader(`{"current_password":"Passkey test password 123!"}`))
	foreign.Header.Set("Content-Type", "application/json")
	foreign = foreign.WithContext(context.WithValue(foreign.Context(), server.ContextKeyUserID, otherID))
	foreign.SetPathValue("passkey_id", "owned-passkey")
	foreignResponse := httptest.NewRecorder()
	rt.revokeUserPasskey(foreignResponse, foreign)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign revoke status=%d body=%s, want 404", foreignResponse.Code, foreignResponse.Body.String())
	}

	wrongPassword := httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/owned-passkey", strings.NewReader(`{"current_password":"wrong"}`))
	wrongPassword.Header.Set("Content-Type", "application/json")
	wrongPassword = wrongPassword.WithContext(context.WithValue(wrongPassword.Context(), server.ContextKeyUserID, ownerID))
	wrongPassword.SetPathValue("passkey_id", "owned-passkey")
	wrongPasswordResponse := httptest.NewRecorder()
	rt.revokeUserPasskey(wrongPasswordResponse, wrongPassword)
	if wrongPasswordResponse.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status=%d body=%s, want 401", wrongPasswordResponse.Code, wrongPasswordResponse.Body.String())
	}

	request := httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/passkeys/owned-passkey", strings.NewReader(`{"current_password":"Passkey test password 123!"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, ownerID))
	request.SetPathValue("passkey_id", "owned-passkey")
	response := httptest.NewRecorder()
	rt.revokeUserPasskey(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("owner revoke status=%d body=%s, want empty 204", response.Code, response.Body.String())
	}
}

func TestRequiredUserMFAProtectsLastAllowedPasskey(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "last-factor-user", "last-factor@example.invalid")
	if _, err := db.ExecR(`INSERT INTO passkeys (id, user_id, name, credential_id, public_key, credential_json) VALUES (?, ?, ?, ?, ?, ?)`, "last-factor-passkey", userID, "Security key", "last-factor-credential", "public-key", `{"id":"last-factor-credential"}`); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	deleted, err := db.DeleteUserPasskeyWithPolicy(userID, "last-factor-passkey", true, []string{"totp", "passkey"})
	if err != store.ErrMFARequired || deleted {
		t.Fatalf("last allowed passkey removal deleted=%v err=%v; want MFA_REQUIRED", deleted, err)
	}
	if _, err := db.ExecR(`INSERT INTO passkeys (id, user_id, name, credential_id, public_key, credential_json) VALUES (?, ?, ?, ?, ?, ?)`, "backup-factor-passkey", userID, "Backup key", "backup-factor-credential", "public-key", `{"id":"backup-factor-credential"}`); err != nil {
		t.Fatalf("insert backup passkey: %v", err)
	}
	deleted, err = db.DeleteUserPasskeyWithPolicy(userID, "last-factor-passkey", true, []string{"totp", "passkey"})
	if err != nil || !deleted {
		t.Fatalf("passkey removal with an alternative factor deleted=%v err=%v", deleted, err)
	}
}

func TestUserPasskeyChallengeIsSingleUseAndOwnerBound(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	ownerID := createTestUser(t, db, "passkey-challenge-owner", "passkey-challenge-owner@example.invalid")
	otherID := createTestUser(t, db, "passkey-challenge-other", "passkey-challenge-other@example.invalid")
	challengeID := strings.Repeat("a", 64)
	expires := time.Now().UTC().Add(time.Minute)
	if err := db.SavePasskeyChallenge(challengeID, "user", ownerID, "registration", `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}`, expires); err != nil {
		t.Fatalf("SavePasskeyChallenge: %v", err)
	}
	if _, err := db.ConsumePasskeyChallenge(challengeID, "user", otherID, "registration", time.Now().UTC()); err == nil {
		t.Fatal("foreign user consumed another user's passkey challenge")
	}
	challenge, err := db.ConsumePasskeyChallenge(challengeID, "user", ownerID, "registration", time.Now().UTC())
	if err != nil || challenge.SessionData != `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}` {
		t.Fatalf("owner consume = (%v, %v), want stored session", challenge, err)
	}
	if _, err := db.ConsumePasskeyChallenge(challengeID, "user", ownerID, "registration", time.Now().UTC()); err == nil {
		t.Fatal("passkey challenge was consumed more than once")
	}
}

func TestPasskeyPrincipalForLoginResolvesServerAdminOwner(t *testing.T) {
	rt := newTestRouter(t)
	rpID := "example.com"
	admin := &store.ServerAdmin{ID: "passkey-admin-login", Username: "passkey-admin-login", Email: "passkey-admin-login@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create server admin: %v", err)
	}
	if _, err := rt.db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, transports, aaguid, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, ?, 'active')`, "admin-login-passkey", "admin-login-credential", admin.ID, "Security key", "public-key", rpID, "[]", "test-aaguid", `{}`); err != nil {
		t.Fatalf("insert server admin passkey: %v", err)
	}
	principal, err := rt.passkeyPrincipalForLogin("admin", admin.ID, rpID)
	if err != nil {
		t.Fatalf("resolve admin passkey principal: %v", err)
	}
	if principal.ID != admin.ID || principal.Username != admin.Username || len(principal.Credentials) != 1 {
		t.Fatalf("admin passkey principal = %+v; want account %q and one credential", principal, admin.ID)
	}
}

func TestPasskeyLoginTransportUsesRoutePath(t *testing.T) {
	for _, test := range []struct {
		path string
		api  bool
	}{
		{path: "/server/auth/passkey/verify", api: false},
		{path: "/api/v1/server/auth/passkey/verify", api: true},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, nil)
		request.Header.Set("Content-Type", "application/json")
		if got := isPasskeyAPIRequest(request); got != test.api {
			t.Errorf("isPasskeyAPIRequest(%q) = %t, want %t", test.path, got, test.api)
		}
	}
}

func TestFinishUserPasskeyLoginAcceptsCredentialObject(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/server/auth/passkey/verify", strings.NewReader(`{"challenge_id":"missing","credential":{"id":"credential","rawId":"credential","type":"public-key","response":{}}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.finishUserPasskeyLogin(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("credential object response status = %d, body = %s; want challenge rejection after decoding", response.Code, response.Body.String())
	}
}

func TestStartupBindsLegacyPasskeysToResolvedRP(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "startup-rp-admin", Username: "startup-rp-admin", Email: "startup-rp-admin@example.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active')`, "startup-rp-passkey", "startup-rp-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`); err != nil {
		t.Fatalf("insert legacy passkey: %v", err)
	}
	bindLegacyPasskeysToStartupRP(rt.db, "example.com")
	credentials, err := rt.db.GetPasskeyCredentialsForRP("admin", admin.ID, "example.com")
	if err != nil || len(credentials) != 1 || credentials[0].RPID != "example.com" {
		t.Fatalf("startup RP migration credentials = %#v, %v; want one example.com credential", credentials, err)
	}
}

func TestPasskeyRequestBindingHashesSessionSecrets(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate/passkey/challenge", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "opaque-session-token"})
	binding, err := passkeyRequestBinding(request)
	if err != nil {
		t.Fatalf("passkeyRequestBinding: %v", err)
	}
	want := sha256.Sum256([]byte("session:opaque-session-token"))
	if binding != hex.EncodeToString(want[:]) || strings.Contains(binding, "opaque-session-token") {
		t.Fatalf("session binding = %q; expected SHA-256 fingerprint", binding)
	}
}

func TestBoundPasskeyChallengeAndReauthenticationProofAreSingleUse(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "passkey-reauth-owner", "passkey-reauth-owner@example.invalid")
	now := time.Now().UTC()
	challengeHash := strings.Repeat("b", 64)
	bindingHash := strings.Repeat("c", 64)
	if err := db.SaveBoundPasskeyChallenge(challengeHash, userID, "reauth", `{"challenge":"test","rpId":"example.test","origin":"https://example.test"}`, bindingHash, now.Add(time.Minute)); err != nil {
		t.Fatalf("SaveBoundPasskeyChallenge: %v", err)
	}
	if _, err := db.ConsumeBoundPasskeyChallenge(challengeHash, userID, "reauth", strings.Repeat("d", 64), now); err == nil {
		t.Fatal("challenge accepted a different session fingerprint")
	}
	if _, err := db.ConsumeBoundPasskeyChallenge(challengeHash, userID, "reauth", bindingHash, now); err != nil {
		t.Fatalf("ConsumeBoundPasskeyChallenge: %v", err)
	}
	if _, err := db.ConsumeBoundPasskeyChallenge(challengeHash, userID, "reauth", bindingHash, now); err == nil {
		t.Fatal("challenge was consumed more than once")
	}
	proofID := strings.Repeat("e", 64)
	if err := db.SaveUserReauthenticationProof(proofID, userID, bindingHash, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("SaveUserReauthenticationProof: %v", err)
	}
	if consumed, err := db.ConsumeUserReauthenticationProof(strings.Repeat("d", 64), userID, bindingHash, now); err != nil || consumed {
		t.Fatalf("foreign proof handle consume = (%v, %v), want false", consumed, err)
	}
	if consumed, err := db.ConsumeUserReauthenticationProof(proofID, userID, strings.Repeat("d", 64), now); err != nil || consumed {
		t.Fatalf("foreign binding consume = (%v, %v), want false", consumed, err)
	}
	if consumed, err := db.ConsumeUserReauthenticationProof(proofID, userID, bindingHash, now); err != nil || !consumed {
		t.Fatalf("owner proof consume = (%v, %v), want true", consumed, err)
	}
	if consumed, err := db.ConsumeUserReauthenticationProof(proofID, userID, bindingHash, now); err != nil || consumed {
		t.Fatalf("replayed proof consume = (%v, %v), want false", consumed, err)
	}
	expiredProofID := strings.Repeat("f", 64)
	if err := db.SaveUserReauthenticationProof(expiredProofID, userID, bindingHash, now.Add(-time.Second)); err != nil {
		t.Fatalf("Save expired reauthentication proof: %v", err)
	}
	if consumed, err := db.ConsumeUserReauthenticationProof(expiredProofID, userID, bindingHash, now); err != nil || consumed {
		t.Fatalf("expired proof consume = (%v, %v), want false", consumed, err)
	}
}

func TestVerifyUserReauthenticationReturnsSingleUseSessionBoundProof(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "reauth-proof-owner", "reauth-proof-owner@example.invalid")
	password := "Current password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatalf("set test password: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":"Current password 123!"}`))
	request = withUserID(request, userID)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "reauth-session-token"})
	response := httptest.NewRecorder()
	(&Router{db: db}).verifyUserReauthentication(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("verifyUserReauthentication status = %d, body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Verified  bool   `json:"verified"`
			ExpiresAt string `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode reauthentication response: %v", err)
	}
	if !result.Data.Verified || result.Data.ExpiresAt == "" || strings.Contains(response.Body.String(), "proof_id") {
		t.Fatalf("reauthentication response does not match the public contract: %+v", result.Data)
	}
	binding, err := passkeyRequestBinding(request)
	if err != nil {
		t.Fatalf("passkeyRequestBinding: %v", err)
	}
	var storedBinding string
	if err := db.QueryRowR(`SELECT binding FROM reauth_proofs WHERE user_id = ?`, userID).Scan(&storedBinding); err != nil {
		t.Fatalf("read stored proof binding: %v", err)
	}
	if storedBinding != binding {
		t.Fatal("reauthentication proof is not bound to the current session")
	}
}

func TestVerifyUserReauthenticationAcceptsTOTPAndRecoveryKey(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	password := "Current password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	auth := server.NewAuth(db, "reauth-factor-test-secret")
	key := []byte(strings.Repeat("k", 32))
	auth.SetEncryptionKey(key)
	router := &Router{db: db, authHandlers: NewAuthHandlers(auth, db, nil, "https://test.example")}
	makeRequest := func(userID string, factor any) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"password": password}
		if factor != nil {
			body["second_factor"] = factor
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal reauthentication request: %v", err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(string(encoded)))
		request = withUserID(request, userID)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-" + userID})
		response := httptest.NewRecorder()
		router.verifyUserReauthentication(response, request)
		return response
	}
	enable2FA := func(username string) (string, []string) {
		t.Helper()
		userID := createTestUser(t, db, username, username+"@example.invalid")
		if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
			t.Fatalf("set password for %s: %v", username, err)
		}
		const secret = "JBSWY3DPEHPK3PXP"
		if _, err := db.StoreTOTPSecret("user", userID, secret, "active", nil, key, time.Now().UTC()); err != nil {
			t.Fatalf("store test TOTP for %s: %v", username, err)
		}
		codes, err := server.GenerateRecoveryKeys()
		if err != nil {
			t.Fatalf("generate recovery keys for %s: %v", username, err)
		}
		if err := db.ReplaceRecoveryKeys("user", userID, codes, time.Now().UTC()); err != nil {
			t.Fatalf("store recovery keys for %s: %v", username, err)
		}
		return userID, codes
	}

	t.Run("totp accepts string proof and forbids challenge id", func(t *testing.T) {
		userID, _ := enable2FA("reauth-totp-owner")
		const secret = "JBSWY3DPEHPK3PXP"
		code := computeTOTP(secret)
		if response := makeRequest(userID, map[string]any{"type": "totp", "proof": code, "challenge_id": "forbidden"}); response.Code != http.StatusUnauthorized {
			t.Fatalf("TOTP with challenge_id status = %d, want 401", response.Code)
		}
		if response := makeRequest(userID, map[string]any{"type": "totp", "proof": code}); response.Code != http.StatusOK {
			t.Fatalf("valid TOTP status = %d, body=%s", response.Code, response.Body.String())
		}
		if response := makeRequest(userID, nil); response.Code != http.StatusUnauthorized {
			t.Fatalf("missing MFA proof status = %d, want 401", response.Code)
		}
	})

	t.Run("recovery key is single use", func(t *testing.T) {
		userID, codes := enable2FA("reauth-recovery-owner")
		factor := map[string]any{"type": "recovery_key", "proof": codes[0]}
		if response := makeRequest(userID, map[string]any{"type": "recovery_key", "proof": codes[1], "challenge_id": "forbidden"}); response.Code != http.StatusUnauthorized {
			t.Fatalf("recovery key with challenge_id status = %d, want 401", response.Code)
		}
		if response := makeRequest(userID, factor); response.Code != http.StatusOK {
			t.Fatalf("valid recovery key status = %d, body=%s", response.Code, response.Body.String())
		}
		if response := makeRequest(userID, factor); response.Code != http.StatusUnauthorized {
			t.Fatalf("replayed recovery key status = %d, want 401", response.Code)
		}
	})

	t.Run("non-string factor proof is rejected", func(t *testing.T) {
		userID, _ := enable2FA("reauth-invalid-factor-owner")
		if response := makeRequest(userID, map[string]any{"type": "totp", "proof": map[string]string{"code": "123456"}}); response.Code != http.StatusUnauthorized {
			t.Fatalf("object factor proof status = %d, want 401", response.Code)
		}
	})
}

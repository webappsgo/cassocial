package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestUserTOTPEnrollmentRequiresRecoveryAcknowledgement(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "mfa-enrollment", "mfa-enrollment@example.invalid")
	password := "MFA test password 123!"
	hash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID); err != nil {
		t.Fatalf("set password: %v", err)
	}
	key := []byte(strings.Repeat("m", 32))
	auth := server.NewAuth(db, "test-jwt-secret")
	auth.SetEncryptionKey(key)
	rt := &Router{db: db, cfg: &config.Config{}, authHandlers: &AuthHandlers{auth: auth}}
	rt.cfg.Server.Security.EncryptionKey = key
	rt.cfg.Server.Auth.Allow2FA = true
	request := func(path, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, userID))
	}
	startResponse := httptest.NewRecorder()
	rt.startUserTOTP(startResponse, request("/api/v1/users/security/2fa/start", `{"current_password":"`+password+`"}`))
	if startResponse.Code != http.StatusOK {
		t.Fatalf("start status=%d body=%s", startResponse.Code, startResponse.Body.String())
	}
	var start struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(startResponse.Body.Bytes(), &start); err != nil || start.Data.Secret == "" {
		t.Fatalf("decode enrollment response: %v body=%s", err, startResponse.Body.String())
	}
	var stored string
	if err := db.QueryRowR(`SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID).Scan(&stored); err != nil {
		t.Fatalf("read stored secret: %v", err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, start.Data.Secret) {
		t.Fatalf("TOTP secret was not encrypted: %q", stored)
	}

	verifyResponse := httptest.NewRecorder()
	rt.verifyUserTOTP(verifyResponse, request("/api/v1/users/security/2fa/verify", `{"code":"`+computeTOTP(start.Data.Secret)+`"}`))
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", verifyResponse.Code, verifyResponse.Body.String())
	}
	var verification struct {
		Data struct {
			Keys  []string `json:"recovery_keys"`
			AckID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verifyResponse.Body.Bytes(), &verification); err != nil || len(verification.Data.Keys) != 10 || verification.Data.AckID == "" {
		t.Fatalf("decode recovery response: %v body=%s", err, verifyResponse.Body.String())
	}
	enabled, err := db.HasActiveMFA("user", userID)
	if err != nil || enabled {
		t.Fatalf("pending TOTP active=%v err=%v; want false", enabled, err)
	}

	ackBody, _ := json.Marshal(map[string]any{"acknowledgement_id": verification.Data.AckID, "acknowledged": true})
	ackResponse := httptest.NewRecorder()
	rt.acknowledgeUserMFARecovery(ackResponse, request("/api/v1/users/security/recovery-keys/ack", string(ackBody)))
	if ackResponse.Code != http.StatusOK {
		t.Fatalf("acknowledge status=%d body=%s", ackResponse.Code, ackResponse.Body.String())
	}
	enabled, err = db.HasActiveMFA("user", userID)
	if err != nil || !enabled {
		t.Fatalf("acknowledged TOTP active=%v err=%v; want true", enabled, err)
	}
	if _, _, err := auth.Login("mfa-enrollment", password); err != server.Err2FARequired {
		t.Fatalf("password login error=%v; want Err2FARequired", err)
	}
	if _, _, err := auth.LoginWith2FA(userID, computeTOTP(start.Data.Secret)); err != nil {
		t.Fatalf("TOTP login: %v", err)
	}
	if _, _, err := auth.LoginWith2FA(userID, verification.Data.Keys[0]); err != nil {
		t.Fatalf("recovery-key login: %v", err)
	}
	_, consumed, err := db.ConsumeRecoveryKey("user", userID, verification.Data.Keys[0], time.Now().UTC())
	if err != nil || consumed {
		t.Fatalf("recovery-key replay consumed=%v err=%v", consumed, err)
	}
	regenBody := `{"current_password":"` + password + `","totp_code":"` + computeTOTP(start.Data.Secret) + `"}`
	regenResponse := httptest.NewRecorder()
	rt.regenerateUserRecoveryKeys(regenResponse, request("/api/v1/users/security/recovery/regenerate", regenBody))
	if regenResponse.Code != http.StatusOK {
		t.Fatalf("regenerate status=%d body=%s", regenResponse.Code, regenResponse.Body.String())
	}
	var regenerated struct {
		Data struct {
			Keys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(regenResponse.Body.Bytes(), &regenerated); err != nil || len(regenerated.Data.Keys) != 10 {
		t.Fatalf("decode regenerated recovery keys: %v body=%s", err, regenResponse.Body.String())
	}
	_, consumed, err = db.ConsumeRecoveryKey("user", userID, verification.Data.Keys[1], time.Now().UTC())
	if err != nil || consumed {
		t.Fatalf("superseded recovery key consumed=%v err=%v", consumed, err)
	}
	disableBody := `{"current_password":"` + password + `","recovery_key":"` + regenerated.Data.Keys[0] + `"}`
	disableResponse := httptest.NewRecorder()
	rt.disableUserTOTP(disableResponse, request("/api/v1/users/security/2fa/disable", disableBody))
	if disableResponse.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", disableResponse.Code, disableResponse.Body.String())
	}
	enabled, err = db.HasActiveMFA("user", userID)
	if err != nil || enabled {
		t.Fatalf("disabled TOTP active=%v err=%v; want false", enabled, err)
	}
}

func TestUserTOTPEnrollmentRespectsDisabledUserMFA(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "mfa-disabled-user", "mfa-disabled@example.invalid")
	key := []byte(strings.Repeat("d", 32))
	auth := server.NewAuth(db, "test-jwt-secret")
	auth.SetEncryptionKey(key)
	rt := &Router{db: db, cfg: &config.Config{}, authHandlers: &AuthHandlers{auth: auth}}
	rt.cfg.Server.Security.EncryptionKey = key
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"unused"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	rt.startUserTOTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("TOTP enrollment status=%d body=%s; want 403", response.Code, response.Body.String())
	}
	if _, err := db.GetTOTPSecretForOwner("user", userID, []string{"pending_setup", "active"}, key); err != sql.ErrNoRows {
		t.Fatalf("disabled enrollment left a credential behind: %v", err)
	}
}

func TestPasskeyOnlyRecoveryRegenerationRequiresReauthentication(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "passkey-recovery-reauth", "passkey-recovery-reauth@example.invalid")
	password := "Passkey recovery password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatal(err)
	}
	originalKeys := []string{"00000000-0000", "00000000-0001", "00000000-0002", "00000000-0003", "00000000-0004", "00000000-0005", "00000000-0006", "00000000-0007", "00000000-0008", "00000000-0009"}
	if err := db.ReplaceRecoveryKeys("user", userID, originalKeys, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, credential_json, state) VALUES (?, ?, 'user', ?, ?, ?, ?, ?, 'active')`, "passkey-recovery-factor", "passkey-recovery-credential", userID, "Security key", "public-key", "example.invalid", `{}`); err != nil {
		t.Fatal(err)
	}
	key := []byte(strings.Repeat("k", 32))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery/regenerate", strings.NewReader(`{"current_password":"`+password+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	rt := &Router{db: db, cfg: &config.Config{}, authHandlers: &AuthHandlers{auth: server.NewAuth(db, "test-jwt-secret")}}
	rt.cfg.Server.Security.EncryptionKey = key
	rt.regenerateUserRecoveryKeys(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("passkey-only recovery regeneration without proof status=%d body=%s", response.Code, response.Body.String())
	}
	_, consumed, err := db.ConsumeRecoveryKey("user", userID, originalKeys[0], time.Now().UTC())
	if err != nil || !consumed {
		t.Fatalf("rejected regeneration changed the existing recovery key: consumed=%v err=%v", consumed, err)
	}
}

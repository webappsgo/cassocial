package handler

import (
	"context"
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

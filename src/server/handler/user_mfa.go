package handler

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userMFARequest struct {
	CurrentPassword string          `json:"current_password"`
	Code            string          `json:"code"`
	TOTPCode        string          `json:"totp_code"`
	RecoveryKey     string          `json:"recovery_key"`
	Acknowledgement string          `json:"acknowledgement_id"`
	Acknowledged    bool            `json:"acknowledged"`
	ChallengeID     string          `json:"challenge_id"`
	Credential      json.RawMessage `json:"credential"`
}

func (rt *Router) userMFAOwner(r *http.Request) (string, string, bool) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		return "", "", false
	}
	return userID, userID, userID != ""
}

func (rt *Router) userMFAStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active", "pending_setup", "pending_ack"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil && err != sql.ErrNoRows {
		respondError(w, http.StatusInternalServerError, "unable to load two-factor status")
		return
	}
	remaining, configured, err := rt.db.RecoveryKeyStatus("user", numericID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load recovery-key status")
		return
	}
	passkeys, err := rt.db.ListUserPasskeys(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load passkey status")
		return
	}
	data := map[string]any{"totp_enabled": credential != nil && credential.State == "active", "totp_pending": credential != nil && credential.State != "active", "recovery_keys_configured": configured, "recovery_keys_remaining": remaining, "passkeys": len(passkeys)}
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	respondJSON(w, http.StatusOK, data)
}

func (rt *Router) startUserTOTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if !rt.cfg.Server.Auth.Allow2FA {
		rt.userMFAError(w, r, http.StatusForbidden, rt.userAccountMessage(r, "users.security.mfa_enrollment_disabled"))
		return
	}
	userID, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		rt.userMFAError(w, r, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.userMFAError(w, r, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	user, err := rt.authHandlers.auth.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(request.CurrentPassword, user.PasswordHash) {
		rt.userMFAError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	if err := rt.db.DeleteExpiredMFAState(time.Now().UTC()); err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to clear expired enrollment")
		return
	}
	if credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey); err == nil && credential != nil {
		rt.userMFAError(w, r, http.StatusConflict, "two-factor authentication is already enabled")
		return
	} else if err != nil && err != sql.ErrNoRows {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to load two-factor status")
		return
	}
	if err := rt.db.ClearPendingMFAEnrollment("user", userID); err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to replace pending enrollment")
		return
	}
	setup, err := rt.authHandlers.auth.Generate2FASecret(user)
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to generate enrollment secret")
		return
	}
	now := time.Now().UTC()
	expires := now.Add(15 * time.Minute)
	if _, err := rt.db.StoreTOTPSecret("user", numericID, setup.Secret, "pending_setup", &expires, rt.cfg.Server.Security.EncryptionKey, now); err != nil {
		rt.userMFAError(w, r, http.StatusConflict, "unable to start TOTP enrollment")
		return
	}
	qrImage, err := qrcode.Encode(setup.QRCodeURL, qrcode.Medium, 256)
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to generate enrollment QR code")
		return
	}
	qrCode := base64.StdEncoding.EncodeToString(qrImage)
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"secret": setup.Secret, "qr_code": qrCode, "qr_payload": setup.QRCodeURL, "status": "pending_setup", "expires_at": expires}})
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	rt.renderUserSecurity(w, r, userPasskeysPageData{BaseTemplateData: base, TOTPSecret: setup.Secret, TOTPQRCode: "data:image/png;base64," + qrCode})
}

func (rt *Router) verifyUserTOTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if !rt.cfg.Server.Auth.Allow2FA {
		rt.userMFAError(w, r, http.StatusForbidden, rt.userAccountMessage(r, "users.security.mfa_enrollment_disabled"))
		return
	}
	_, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		rt.userMFAError(w, r, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.userMFAError(w, r, http.StatusBadRequest, "invalid verification request")
		return
	}
	credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"pending_setup"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil || credential.PendingExpiresAt == nil || !credential.PendingExpiresAt.After(time.Now()) || !rt.authHandlers.auth.VerifyTOTPSecret(credential.Secret, request.Code) {
		rt.userMFAError(w, r, http.StatusUnprocessableEntity, "TOTP code is invalid or enrollment expired")
		return
	}
	keys, _, _, err := passkeyRecoveryKeys()
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	ackID, err := rt.db.PrepareTOTPRecoveryAcknowledgement("user", numericID, credential.ID, keys, time.Now().UTC())
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to prepare recovery keys")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": ackID, "status": "pending_ack"}})
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	rt.renderUserSecurity(w, r, userPasskeysPageData{BaseTemplateData: base, RecoveryKeys: keys, AcknowledgementID: ackID})
}

func (rt *Router) acknowledgeUserMFARecovery(w http.ResponseWriter, r *http.Request) {
	_, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		rt.userMFAError(w, r, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil || request.Acknowledgement == "" || !request.Acknowledged {
		rt.userMFAError(w, r, http.StatusBadRequest, "recovery-key acknowledgement is invalid")
		return
	}
	if err := rt.db.AcknowledgeTOTPRecoveryKeys("user", numericID, request.Acknowledgement, time.Now().UTC()); err == nil {
		rt.userMFAAckResponse(w, r)
		return
	}
	userID, _, _ := rt.userMFAOwner(r)
	if err := rt.db.AcknowledgeUserPasskey(userID, passkeySecretHash(request.Acknowledgement), time.Now().UTC()); err != nil {
		rt.userMFAError(w, r, http.StatusConflict, "recovery-key acknowledgement is invalid or expired")
		return
	}
	rt.userMFAAckResponse(w, r)
}

func (rt *Router) disableUserTOTP(w http.ResponseWriter, r *http.Request) {
	userID, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		rt.userMFAError(w, r, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.userMFAError(w, r, http.StatusBadRequest, "invalid request")
		return
	}
	if (request.TOTPCode == "") == (request.RecoveryKey == "") {
		rt.userMFAError(w, r, http.StatusUnprocessableEntity, "provide exactly one second factor")
		return
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(request.CurrentPassword, user.PasswordHash) {
		rt.userMFAError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil {
		rt.userMFAError(w, r, http.StatusConflict, "two-factor authentication is not enabled")
		return
	}
	if request.TOTPCode != "" {
		if !rt.authHandlers.auth.VerifyTOTPSecret(credential.Secret, request.TOTPCode) {
			rt.userMFAError(w, r, http.StatusUnprocessableEntity, "TOTP code is invalid")
			return
		}
	}
	required := rt.cfg != nil && rt.cfg.Server.Auth.Require2FA
	err = rt.db.DisableUserTOTPWithPolicy(userID, request.RecoveryKey, request.RecoveryKey != "", required, rt.userMFAMethods(), time.Now().UTC())
	if err == store.ErrMFARequired {
		rt.userMFAError(w, r, http.StatusConflict, rt.userAccountMessage(r, "users.security.mfa_required"))
		return
	}
	if err == store.ErrRecoveryKeyInvalid {
		rt.userMFAError(w, r, http.StatusUnprocessableEntity, "recovery key is invalid")
		return
	}
	if err == sql.ErrNoRows {
		rt.userMFAError(w, r, http.StatusConflict, "two-factor authentication is not enabled")
		return
	}
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to disable two-factor authentication")
		return
	}
	rt.userMFAAckResponse(w, r)
}

func (rt *Router) userMFAMethods() []string {
	if rt.cfg == nil || len(rt.cfg.Server.Security.MFA.Methods) == 0 {
		return []string{"totp", "passkey"}
	}
	return rt.cfg.Server.Security.MFA.Methods
}

func (rt *Router) userRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	_, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	remaining, configured, err := rt.db.RecoveryKeyStatus("user", numericID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load recovery status")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"configured": configured, "remaining": remaining}})
}

func (rt *Router) regenerateUserRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	userID, numericID, ok := rt.userMFAOwner(r)
	if !ok {
		rt.userMFAError(w, r, http.StatusUnauthorized, "authentication required")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.userMFAError(w, r, http.StatusBadRequest, "invalid request")
		return
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(request.CurrentPassword, user.PasswordHash) {
		rt.userMFAError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	hasTOTP := err == nil
	if hasTOTP && !rt.authHandlers.auth.VerifyTOTPSecret(credential.Secret, request.TOTPCode) {
		rt.userMFAError(w, r, http.StatusUnprocessableEntity, "TOTP code is invalid")
		return
	}
	if err != nil && err != sql.ErrNoRows {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to load second factor")
		return
	}
	passkeys, err := rt.db.ListUserPasskeys(userID)
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to load passkeys")
		return
	}
	if !hasTOTP && len(passkeys) > 0 {
		if !rt.verifyUserMFAReauthPasskey(r, userID, request) {
			rt.userMFAError(w, r, http.StatusUnauthorized, "passkey reauthentication is required")
			return
		}
	}
	if hasTOTP && request.TOTPCode == "" {
		rt.userMFAError(w, r, http.StatusUnprocessableEntity, "TOTP code is required")
		return
	}
	keys, _, _, err := passkeyRecoveryKeys()
	if err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	if err := rt.db.ReplaceRecoveryKeys("user", numericID, keys, time.Now().UTC()); err != nil {
		rt.userMFAError(w, r, http.StatusInternalServerError, "unable to replace recovery keys")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys}})
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	rt.renderUserSecurity(w, r, userPasskeysPageData{BaseTemplateData: base, RecoveryKeys: keys})
}

func (rt *Router) decodeUserMFARequest(r *http.Request, request *userMFARequest) error {
	if isJSONRequest(r) {
		return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(request)
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	request.CurrentPassword = r.FormValue("current_password")
	request.Code = r.FormValue("code")
	request.TOTPCode = r.FormValue("totp_code")
	request.RecoveryKey = r.FormValue("recovery_key")
	request.Acknowledgement = r.FormValue("acknowledgement_id")
	request.Acknowledged = r.FormValue("acknowledged") == "true" || r.FormValue("acknowledged") == "on"
	request.ChallengeID = r.FormValue("challenge_id")
	request.Credential = json.RawMessage(r.FormValue("credential"))
	return nil
}

func (rt *Router) verifyUserMFAReauthPasskey(r *http.Request, userID string, request userMFARequest) bool {
	if request.ChallengeID == "" || len(request.Credential) == 0 || len(request.Credential) > 1<<20 {
		return false
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		return false
	}
	challenge, err := rt.db.ConsumeBoundPasskeyChallenge(passkeySecretHash(request.ChallengeID), userID, "reauth", binding, time.Now().UTC())
	if err != nil {
		return false
	}
	var session webauthn.SessionData
	if json.Unmarshal([]byte(challenge.SessionData), &session) != nil || session.UserID == nil || session.Expires.Before(time.Now()) {
		return false
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, session.Origin)
	if err != nil || session.RelyingPartyID == "" {
		return false
	}
	originURL, err := url.Parse(origin)
	if err != nil || originURL.Hostname() != session.RelyingPartyID {
		return false
	}
	principal, err := rt.userPasskeyPrincipal(userID, session.RelyingPartyID)
	if err != nil || string(session.UserID) != principal.ID {
		return false
	}
	assertion := r.Clone(r.Context())
	assertion.Body = io.NopCloser(bytes.NewReader(request.Credential))
	assertion.Header.Set("Content-Type", "application/json")
	credential, err := instance.FinishLogin(principal, session, assertion)
	if err != nil {
		return false
	}
	credentialJSON, err := json.Marshal(credential)
	return err == nil && updateUserPasskeyCredentialByCredential(rt.db, principal, credential, string(credentialJSON), time.Now().UTC()) == nil
}

func (rt *Router) userMFAError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	messageKey := "error.invalid_form"
	if status == http.StatusUnauthorized {
		messageKey = "error.unauthorized"
	}
	if status >= http.StatusInternalServerError {
		messageKey = "error.server"
	}
	base.FlashError = rt.userAccountMessage(r, messageKey)
	rt.renderUserSecurityStatus(w, r, status, userPasskeysPageData{BaseTemplateData: base})
}

func (rt *Router) userMFAAckResponse(w http.ResponseWriter, r *http.Request) {
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"acknowledged": true}})
		return
	}
	http.Redirect(w, r, "/users/security?acknowledged=1", http.StatusSeeOther)
}

func (rt *Router) renderUserSecurity(w http.ResponseWriter, r *http.Request, page userPasskeysPageData) {
	userID, numericID, _ := rt.userMFAOwner(r)
	page.Passkeys, _ = rt.db.ListUserPasskeys(userID)
	page.HasPasskeys = len(page.Passkeys) > 0
	if credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey); err == nil && credential != nil {
		page.TOTPEnabled = true
	}
	page.PasskeyOnly = page.HasPasskeys && !page.TOTPEnabled
	if remaining, _, err := rt.db.RecoveryKeyStatus("user", numericID); err == nil {
		page.RecoveryKeysRemaining = remaining
	}
	page.ExtraScripts = append(page.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	renderTemplate(w, "user_passkeys", page)
}

func (rt *Router) renderUserSecurityStatus(w http.ResponseWriter, r *http.Request, status int, page userPasskeysPageData) {
	userID, numericID, _ := rt.userMFAOwner(r)
	page.Passkeys, _ = rt.db.ListUserPasskeys(userID)
	page.HasPasskeys = len(page.Passkeys) > 0
	if credential, err := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey); err == nil && credential != nil {
		page.TOTPEnabled = true
	}
	page.PasskeyOnly = page.HasPasskeys && !page.TOTPEnabled
	if remaining, _, err := rt.db.RecoveryKeyStatus("user", numericID); err == nil {
		page.RecoveryKeysRemaining = remaining
	}
	page.ExtraScripts = append(page.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	renderTemplateStatus(w, "user_passkeys", page, status)
}

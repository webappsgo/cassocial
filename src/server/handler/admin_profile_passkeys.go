package handler

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminPasskeysPageData struct {
	BaseTemplateData
	Passkeys          []store.UserPasskey
	RegistrationJSON  string
	ChallengeID       string
	PasskeyName       string
	RecoveryKeys      []string
	AcknowledgementID string
	BaseURL           string
	TOTPSecret        string
	TOTPQRCode        string
	TOTPEnabled       bool
	TOTPConfigured    bool
	RecoveryRemaining int
	PasskeyOnly       bool
}

func adminMFAMethodAllowed(rt *Router, method string) bool {
	methods := rt.cfg.Server.Security.MFA.Methods
	if len(methods) == 0 {
		methods = []string{"totp", "passkey"}
	}
	for _, allowed := range methods {
		if allowed == method {
			return true
		}
	}
	return false
}

func (rt *Router) startAdminProfileTOTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	adminID, username, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	if !adminMFAMethodAllowed(rt, "totp") {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusForbidden, "TOTP enrollment is disabled by the server policy")
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	if !server.VerifyPassword(request.CurrentPassword, admin.PasswordHash) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "current password is invalid")
		return
	}
	if err := rt.db.DeleteExpiredMFAState(time.Now().UTC()); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to clear expired enrollment")
		return
	}
	if credential, err := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey); err == nil && credential != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "two-factor authentication is already enabled")
		return
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load two-factor status")
		return
	}
	if err := rt.db.ClearPendingMFAEnrollment("admin", adminID); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to replace pending enrollment")
		return
	}
	setup, err := rt.authHandlers.auth.Generate2FASecret(&model.User{Username: admin.Username})
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to generate enrollment secret")
		return
	}
	now := time.Now().UTC()
	expires := now.Add(15 * time.Minute)
	if _, err := rt.db.StoreTOTPSecret("admin", adminID, setup.Secret, "pending_setup", &expires, rt.cfg.Server.Security.EncryptionKey, now); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "unable to start TOTP enrollment")
		return
	}
	qrImage, err := qrcode.Encode(setup.QRCodeURL, qrcode.Medium, 256)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to generate enrollment QR code")
		return
	}
	qrCode := base64.StdEncoding.EncodeToString(qrImage)
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"secret": setup.Secret, "qr_code": qrCode, "qr_payload": setup.QRCodeURL, "status": "pending_setup", "expires_at": expires}})
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.TOTPSecret, data.TOTPQRCode = setup.Secret, "data:image/png;base64,"+qrCode
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) verifyAdminProfileTOTPSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid verification request")
		return
	}
	credential, err := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"pending_setup"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil || credential.PendingExpiresAt == nil || !credential.PendingExpiresAt.After(time.Now()) || !rt.authHandlers.auth.VerifyTOTPSecret(credential.Secret, request.Code) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "TOTP code is invalid or enrollment expired")
		return
	}
	keys, _, _, err := passkeyRecoveryKeys()
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	acknowledgementID, err := rt.db.PrepareTOTPRecoveryAcknowledgement("admin", adminID, credential.ID, keys, time.Now().UTC())
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to prepare recovery keys")
		return
	}
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"}})
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.RecoveryKeys, data.AcknowledgementID = keys, acknowledgementID
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) disableAdminProfileTOTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	adminID, username, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil || (request.TOTPCode == "") == (request.RecoveryKey == "") {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "provide exactly one second factor")
		return
	}
	if !server.VerifyPassword(request.CurrentPassword, admin.PasswordHash) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "current password is invalid")
		return
	}
	totp, err := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil || totp == nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "TOTP is not enabled")
		return
	}
	if rt.cfg.Server.Security.MFA.Enabled {
		if !adminMFAMethodAllowed(rt, "passkey") {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "MFA_REQUIRED: the last allowed factor cannot be removed")
			return
		}
		passkeys, listErr := rt.db.ListPasskeys("admin", adminID)
		if listErr != nil {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load passkey status")
			return
		}
		if len(passkeys) == 0 {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "MFA_REQUIRED: the last allowed factor cannot be removed")
			return
		}
	}
	if request.TOTPCode != "" {
		if !rt.authHandlers.auth.VerifyTOTPSecret(totp.Secret, request.TOTPCode) {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "TOTP code is invalid")
			return
		}
	} else {
		_, consumed, consumeErr := rt.db.ConsumeRecoveryKey("admin", adminID, request.RecoveryKey, time.Now().UTC())
		if consumeErr != nil || !consumed {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "recovery key is invalid")
			return
		}
	}
	if err := rt.db.DisableTOTP("admin", adminID); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to disable TOTP")
		return
	}
	source := "web"
	if strings.HasPrefix(r.URL.Path, "/api/") || isJSONRequest(r) {
		source = "api"
	}
	rt.logger.LogAuditSource(adminID, "admin.mfa_disabled", "admin", source, map[string]any{"username": username, "method": "TOTP"})
	if strings.HasPrefix(r.URL.Path, "/api/") || isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": false}})
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/"+url.PathEscape(username)+"/profile/security?result=totp_disabled", http.StatusSeeOther)
}

func (rt *Router) beginAdminPasskeyReauthentication(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	binding, err := adminPasskeyRequestBinding(r)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "authenticated admin session is unavailable")
		return
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, "")
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "request origin is not valid for passkey reauthentication")
		return
	}
	principal, err := rt.passkeyPrincipalForLogin("admin", adminID, instance.Config.RPID)
	if err != nil || len(principal.Credentials) == 0 {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "passkey reauthentication is unavailable")
		return
	}
	options, session, err := instance.BeginLogin(principal, webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to start passkey reauthentication")
		return
	}
	session.Expires = time.Now().UTC().Add(5 * time.Minute)
	encoded, err := json.Marshal(session)
	challengeID, randomErr := randomPasskeySecret()
	if err != nil || randomErr != nil || rt.db.SaveBoundPasskeyChallengeForOwner(passkeySecretHash(challengeID), "admin", adminID, "reauth", string(encoded), binding, session.Expires) != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": challengeID, "public_key": options}})
}

func (rt *Router) regenerateAdminRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	adminID, username, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request userMFARequest
	if err := rt.decodeUserMFARequest(r, &request); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid recovery-key request")
		return
	}
	if !server.VerifyPassword(request.CurrentPassword, admin.PasswordHash) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "current password is invalid")
		return
	}
	totpCredential, totpErr := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	if totpErr != nil && totpErr != sql.ErrNoRows {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load second factor")
		return
	}
	passkeys, err := rt.db.ListPasskeys("admin", adminID)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load passkeys")
		return
	}
	if totpCredential != nil {
		if request.TOTPCode == "" || !rt.authHandlers.auth.VerifyTOTPSecret(totpCredential.Secret, request.TOTPCode) {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "valid TOTP code is required")
			return
		}
	} else if len(passkeys) > 0 {
		if !rt.verifyAdminPasskeyReauthentication(r, adminID, request) {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "passkey reauthentication is required")
			return
		}
	}
	keys, _, _, err := passkeyRecoveryKeys()
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	if err := rt.db.ReplaceRecoveryKeys("admin", adminID, keys, time.Now().UTC()); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to replace recovery keys")
		return
	}
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys}})
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.RecoveryKeys = keys
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) verifyAdminPasskeyReauthentication(r *http.Request, adminID string, request userMFARequest) bool {
	if request.ChallengeID == "" || len(request.Credential) == 0 || len(request.Credential) > 1<<20 {
		return false
	}
	binding, err := adminPasskeyRequestBinding(r)
	if err != nil {
		return false
	}
	challenge, err := rt.db.ConsumeBoundPasskeyChallengeForOwner(passkeySecretHash(request.ChallengeID), "admin", adminID, "reauth", binding, time.Now().UTC())
	if err != nil {
		return false
	}
	var session webauthn.SessionData
	if json.Unmarshal([]byte(challenge.SessionData), &session) != nil || session.Expires.Before(time.Now()) {
		return false
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, session.Origin)
	originURL, originErr := url.Parse(origin)
	if err != nil || originErr != nil || session.RelyingPartyID == "" || originURL.Hostname() != session.RelyingPartyID {
		return false
	}
	principal, err := rt.passkeyPrincipalForLogin("admin", adminID, session.RelyingPartyID)
	if err != nil || string(session.UserID) != principal.ID {
		return false
	}
	ceremony := r.Clone(r.Context())
	ceremony.Body = io.NopCloser(strings.NewReader(string(request.Credential)))
	ceremony.Header.Set("Content-Type", "application/json")
	credential, err := instance.FinishLogin(principal, session, ceremony)
	if err != nil {
		return false
	}
	credentialJSON, err := json.Marshal(credential)
	return err == nil && updateUserPasskeyCredentialByCredential(rt.db, principal, credential, string(credentialJSON), time.Now().UTC()) == nil
}

func adminPasskeyRequestBinding(r *http.Request) (string, error) {
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return passkeySecretHash(strings.TrimSpace(authorization[len("Bearer "):])), nil
	}
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" {
		return "", fmt.Errorf("authenticated admin session binding is unavailable")
	}
	return passkeySecretHash("session:" + cookie.Value), nil
}

type adminPasskeySetupRequest struct {
	CurrentPassword string `json:"current_password"`
	Name            string `json:"name"`
}

type adminPasskeyRegisterRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
	Name        string          `json:"name"`
}

func (rt *Router) serveAdminProfileSecurity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	switch r.URL.Query().Get("result") {
	case "acknowledged":
		data.FlashSuccess = rt.userAccountMessage(r, "users.passkeys.acknowledged")
	case "revoked":
		data.FlashSuccess = rt.userAccountMessage(r, "users.passkeys.revoked")
	case "totp_disabled":
		data.FlashSuccess = rt.userAccountMessage(r, "users.security.disabled")
	}
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) getAdminProfileSecurityAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, _, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	passkeys, err := rt.db.ListPasskeys("admin", adminID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load passkeys")
		return
	}
	totp, err := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		respondError(w, http.StatusInternalServerError, "unable to load two-factor settings")
		return
	}
	remaining, configured, err := rt.db.RecoveryKeyStatus("admin", adminID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load recovery-key status")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": totp != nil, "passkeys": passkeys, "recovery_keys_remaining": remaining, "recovery_keys_configured": configured}})
}

func (rt *Router) setupAdminProfilePasskey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	adminID, username, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	if !adminMFAMethodAllowed(rt, "passkey") {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusForbidden, "passkey enrollment is disabled by the server policy")
		return
	}
	var request adminPasskeySetupRequest
	if err := decodeRequest(r, &request); err != nil || !server.VerifyPassword(request.CurrentPassword, admin.PasswordHash) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "current password is invalid")
		return
	}
	name, err := validatePasskeyName(request.Name)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := rt.db.DeleteExpiredPasskeyState(time.Now().UTC()); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to clear expired passkey ceremonies")
		return
	}
	if err := rt.db.ClearPendingMFAEnrollment("admin", adminID); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to replace pending enrollment")
		return
	}
	instance, origin, err := rt.userPasskeyRelyingParty(r, "")
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "request origin is not valid for passkey registration")
		return
	}
	principal, err := rt.passkeyPrincipalForLogin("admin", adminID, instance.Config.RPID)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load passkey account")
		return
	}
	residentKey := true
	options, session, err := instance.BeginRegistration(principal,
		webauthn.WithRegistrationOrigin(origin),
		webauthn.WithAuthenticatorSelection(webauthn.SelectAuthenticator("", &residentKey, string(protocol.VerificationRequired))),
	)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to start passkey registration")
		return
	}
	session.Expires = time.Now().UTC().Add(5 * time.Minute)
	encodedSession, err := json.Marshal(session)
	challengeID, randomErr := randomPasskeySecret()
	if err != nil || randomErr != nil || rt.db.SavePasskeyChallenge(passkeySecretHash(challengeID), "admin", adminID, "registration", string(encodedSession), session.Expires) != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to save passkey challenge")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": challengeID, "public_key": options}})
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.RegistrationJSON, data.ChallengeID, data.PasskeyName = string(mustJSON(options)), challengeID, name
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) registerAdminProfilePasskey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request adminPasskeyRegisterRequest
	var decodeErr error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		decodeErr = json.NewDecoder(r.Body).Decode(&request)
	} else if decodeErr = r.ParseForm(); decodeErr == nil {
		request.ChallengeID = r.FormValue("challenge_id")
		request.Name = r.FormValue("name")
		request.Credential = json.RawMessage(r.FormValue("credential"))
	}
	if decodeErr != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid passkey response")
		return
	}
	if request.ChallengeID == "" || len(request.Credential) == 0 || len(request.Credential) > 1<<20 {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "passkey response is incomplete")
		return
	}
	name, err := validatePasskeyName(request.Name)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, err.Error())
		return
	}
	challenge, err := rt.db.ConsumePasskeyChallenge(passkeySecretHash(request.ChallengeID), "admin", adminID, "registration", time.Now().UTC())
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "passkey challenge is invalid or expired")
		return
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil || session.Expires.Before(time.Now()) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "passkey challenge is invalid or expired")
		return
	}
	principal, err := rt.passkeyPrincipalForLogin("admin", adminID, session.RelyingPartyID)
	if err != nil || string(session.UserID) != principal.ID {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to load passkey account")
		return
	}
	instance, expectedOrigin, err := rt.userPasskeyRelyingParty(r, session.Origin)
	originURL, originErr := url.Parse(expectedOrigin)
	if err != nil || originErr != nil || session.RelyingPartyID == "" || originURL.Hostname() != session.RelyingPartyID {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "passkey relying party is invalid")
		return
	}
	ceremonyRequest := r.Clone(r.Context())
	ceremonyRequest.Body = io.NopCloser(strings.NewReader(string(request.Credential)))
	ceremonyRequest.Header.Set("Content-Type", "application/json")
	credential, err := instance.FinishRegistration(principal, session, ceremonyRequest)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnprocessableEntity, "passkey registration could not be verified")
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	credentialData, err := json.Marshal(credential)
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to save passkey credential")
		return
	}
	keys, hashes, digest, err := passkeyRecoveryKeys()
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to generate recovery keys")
		return
	}
	acknowledgementID, err := randomPasskeySecret()
	if err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusInternalServerError, "unable to prepare recovery-key acknowledgement")
		return
	}
	transportJSON, _ := json.Marshal(credential.Transport)
	passkey := store.PasskeyCredential{ID: generateUUID(), CredentialID: credentialID, UserType: "admin", UserID: adminID, RPID: session.RelyingPartyID, Name: name,
		PublicKey: base64.StdEncoding.EncodeToString(credential.PublicKey), SignCount: credential.Authenticator.SignCount,
		Transports: string(transportJSON), AAGUID: hex.EncodeToString(credential.Authenticator.AAGUID),
		CredentialJSON: string(credentialData), CreatedAt: time.Now().UTC()}
	if err := rt.db.CreatePendingPasskey(passkey, passkeySecretHash(acknowledgementID), hashes, digest, time.Now().UTC().Add(15*time.Minute)); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "passkey could not be saved; it may already be registered")
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkey_id": passkey.ID, "recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"}})
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.RecoveryKeys, data.AcknowledgementID = keys, acknowledgementID
	renderTemplate(w, "admin_passkeys", data)
}

func (rt *Router) acknowledgeAdminProfilePasskey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if err := decodeRequest(r, &request); err != nil || request.AcknowledgementID == "" || !request.Acknowledged {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "recovery-key acknowledgement is invalid")
		return
	}
	method := "TOTP"
	if err := rt.db.AcknowledgeTOTPRecoveryKeys("admin", adminID, request.AcknowledgementID, time.Now().UTC()); err != nil {
		method = "WebAuthn"
		if err := rt.db.AcknowledgePasskey("admin", adminID, passkeySecretHash(request.AcknowledgementID), time.Now().UTC()); err != nil {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusConflict, "recovery-key acknowledgement is invalid or expired")
			return
		}
	}
	source := "web"
	if strings.HasPrefix(r.URL.Path, "/api/") || isJSONRequest(r) {
		source = "api"
	}
	rt.logger.LogAuditSource(adminID, "admin.mfa_enabled", "admin", source, map[string]any{"username": username, "method": method})
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"acknowledged": true}})
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/"+url.PathEscape(username)+"/profile/security?result=acknowledged", http.StatusSeeOther)
}

func (rt *Router) revokeAdminProfilePasskey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	adminID, username, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request adminPasskeyRevokeRequest
	if isJSONRequest(r) {
		if err := decodeRequest(r, &request); err != nil {
			rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid passkey revocation request")
			return
		}
	} else if err := r.ParseForm(); err != nil {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusBadRequest, "invalid passkey revocation request")
		return
	} else {
		request.CurrentPassword = r.FormValue("current_password")
	}
	if !server.VerifyPassword(request.CurrentPassword, admin.PasswordHash) {
		rt.adminPasskeyError(w, r, adminID, username, http.StatusUnauthorized, "current password is invalid")
		return
	}
	passkeyID := r.PathValue("id")
	owned, err := rt.db.OwnsPasskey("admin", adminID, passkeyID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to revoke passkey")
		return
	}
	if !owned {
		http.NotFound(w, r)
		return
	}
	if rt.cfg.Server.Security.MFA.Enabled && adminMFAMethodAllowed(rt, "passkey") {
		passkeys, listErr := rt.db.ListPasskeys("admin", adminID)
		if listErr != nil {
			respondError(w, http.StatusInternalServerError, "unable to load passkey status")
			return
		}
		if len(passkeys) == 1 {
			totp, totpErr := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
			if !adminMFAMethodAllowed(rt, "totp") || totpErr != nil || totp == nil {
				respondError(w, http.StatusConflict, "MFA_REQUIRED: the last allowed factor cannot be removed")
				return
			}
		}
	}
	deleted, err := rt.db.DeletePasskey("admin", adminID, passkeyID)
	if err != nil || !deleted {
		respondError(w, http.StatusInternalServerError, "unable to revoke passkey")
		return
	}
	activeMFA, statusErr := rt.db.HasActiveMFA("admin", adminID)
	if statusErr == nil && !activeMFA {
		source := "web"
		if strings.HasPrefix(r.URL.Path, "/api/") || isJSONRequest(r) {
			source = "api"
		}
		rt.logger.LogAuditSource(adminID, "admin.mfa_disabled", "admin", source, map[string]any{"username": username, "method": "WebAuthn"})
	}
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/"+url.PathEscape(username)+"/profile/security?result=revoked", http.StatusSeeOther)
}

type adminPasskeyRevokeRequest struct {
	CurrentPassword string `json:"current_password"`
}

func (rt *Router) renameAdminProfilePasskey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, username, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var request struct {
		Name string `json:"name"`
	}
	if err := decodeRequest(r, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid passkey name")
		return
	}
	name, err := validatePasskeyName(request.Name)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	updated, err := rt.db.RenamePasskey("admin", adminID, r.PathValue("id"), name)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to rename passkey")
		return
	}
	if updated == nil {
		http.NotFound(w, r)
		return
	}
	rt.logger.LogAuditSource(adminID, "admin.passkey_renamed", "passkey", "web", map[string]any{"passkey_id": updated.ID, "old_name": updated.PreviousName, "new_name": updated.Name})
	if !isJSONRequest(r) && !strings.HasPrefix(r.URL.Path, "/api/") {
		http.Redirect(w, r, adminPageBase(rt)+"/"+url.PathEscape(username)+"/profile/security", http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
}

func (rt *Router) adminPasskeysPageData(r *http.Request, adminID, username string) (adminPasskeysPageData, error) {
	passkeys, err := rt.db.ListPasskeys("admin", adminID)
	if err != nil {
		return adminPasskeysPageData{}, err
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.ActiveNav = "profile"
	base.ExtraScripts = append(base.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	data := adminPasskeysPageData{BaseTemplateData: base, Passkeys: passkeys, BaseURL: adminPageBase(rt) + "/" + url.PathEscape(username) + "/profile/security"}
	if credential, err := rt.db.GetTOTPSecretForOwner("admin", adminID, []string{"active", "pending_setup", "pending_ack"}, rt.cfg.Server.Security.EncryptionKey); err == nil && credential != nil {
		data.TOTPEnabled = credential.State == "active"
	}
	data.PasskeyOnly = !data.TOTPEnabled && len(passkeys) > 0
	remaining, configured, err := rt.db.RecoveryKeyStatus("admin", adminID)
	if err != nil {
		return adminPasskeysPageData{}, err
	}
	data.RecoveryRemaining, data.TOTPConfigured = remaining, configured
	return data, nil
}

func (rt *Router) adminPasskeyError(w http.ResponseWriter, r *http.Request, adminID, username string, status int, message string) {
	if isJSONRequest(r) || strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	data, err := rt.adminPasskeysPageData(r, adminID, username)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.FlashError = message
	renderTemplateStatus(w, "admin_passkeys", data, status)
}

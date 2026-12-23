package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userPasskeysPageData struct {
	BaseTemplateData
	Passkeys              []store.UserPasskey
	RegistrationJSON      string
	ChallengeID           string
	PasskeyName           string
	RecoveryKeys          []string
	AcknowledgementID     string
	TOTPSecret            string
	TOTPQRCode            string
	TOTPEnabled           bool
	RecoveryKeysRemaining int
	HasPasskeys           bool
	PasskeyOnly           bool
}

func (rt *Router) listUserPasskeysAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	passkeys, err := rt.db.ListUserPasskeys(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load passkeys")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": passkeys})
}

func (rt *Router) serveUserPasskeysPage(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	passkeys, err := rt.db.ListUserPasskeys(userID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	_, numericID, numeric := rt.userMFAOwner(r)
	pageStatus := userPasskeysPageData{}
	if numeric {
		_, credentialErr := rt.db.GetTOTPSecretForOwner("user", numericID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
		pageStatus.TOTPEnabled = credentialErr == nil
		remaining, _, statusErr := rt.db.RecoveryKeyStatus("user", numericID)
		if statusErr == nil {
			pageStatus.RecoveryKeysRemaining = remaining
		}
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.ExtraScripts = append(base.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	if r.URL.Query().Get("revoked") == "1" {
		base.FlashSuccess = rt.userAccountMessage(r, "users.passkeys.revoked")
	}
	if r.URL.Query().Get("acknowledged") == "1" {
		base.FlashSuccess = rt.userAccountMessage(r, "users.passkeys.acknowledged")
	}
	pageStatus.BaseTemplateData, pageStatus.Passkeys = base, passkeys
	pageStatus.HasPasskeys = len(passkeys) > 0
	pageStatus.PasskeyOnly = pageStatus.HasPasskeys && !pageStatus.TOTPEnabled
	renderTemplate(w, "user_passkeys", pageStatus)
}

func (rt *Router) revokeUserPasskey(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, "invalid request")
			return
		}
	} else if err := r.ParseForm(); err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.invalid_form"), http.StatusBadRequest)
		return
	} else {
		request.CurrentPassword = r.FormValue("current_password")
	}
	if request.CurrentPassword == "" {
		rt.passkeyRevokeError(w, r, http.StatusBadRequest, "current password is required")
		return
	}
	passkeyID := r.PathValue("passkey_id")
	owned, err := rt.db.UserOwnsPasskey(userID, passkeyID)
	if err != nil {
		rt.passkeyRevokeError(w, r, http.StatusInternalServerError, "unable to revoke passkey")
		return
	}
	if !owned {
		rt.passkeyRevokeError(w, r, http.StatusNotFound, "passkey not found")
		return
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil {
		rt.passkeyRevokeError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	if !server.VerifyPassword(request.CurrentPassword, user.PasswordHash) {
		rt.passkeyRevokeError(w, r, http.StatusUnauthorized, "current password is invalid")
		return
	}
	required := rt.cfg != nil && rt.cfg.Server.Auth.Require2FA
	deleted, err := rt.db.DeleteUserPasskeyWithPolicy(userID, passkeyID, required, rt.userMFAMethods())
	if err == store.ErrMFARequired {
		rt.passkeyRevokeError(w, r, http.StatusConflict, rt.userAccountMessage(r, "users.security.mfa_required"))
		return
	}
	if err != nil {
		rt.passkeyRevokeError(w, r, http.StatusInternalServerError, "unable to revoke passkey")
		return
	}
	if !deleted {
		rt.passkeyRevokeError(w, r, http.StatusNotFound, "passkey not found")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/users/security/passkeys?revoked=1", http.StatusSeeOther)
}

func (rt *Router) passkeyRevokeError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	if status == http.StatusNotFound {
		http.NotFound(w, r)
		return
	}
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	passkeys, err := rt.db.ListUserPasskeys(userID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "users.passkeys.title")
	base.FlashError = message
	renderTemplateStatus(w, "user_passkeys", userPasskeysPageData{BaseTemplateData: base, Passkeys: passkeys}, status)
}

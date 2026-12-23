package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminProfileTokenCredentials struct {
	CurrentPassword string `json:"current_password"`
	TOTPCode        string `json:"totp_code"`
}

func (rt *Router) getAdminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, _, _, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	token, err := rt.db.GetAdminAPITokenByName(adminID, "profile")
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load profile token")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": adminTokenMetadata(token)})
}

func (rt *Router) createAdminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	adminID, _, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	var credentials adminProfileTokenCredentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil || strings.TrimSpace(credentials.CurrentPassword) == "" {
		respondError(w, http.StatusBadRequest, "invalid credentials")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, "invalid credentials")
		return
	}
	if !server.VerifyPassword(credentials.CurrentPassword, admin.PasswordHash) || !rt.verifyAdminProfileTOTP(admin, credentials.TOTPCode) {
		respondError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	status, token, err := rt.issueAdminProfileToken(adminID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to issue profile token")
		return
	}
	metadata, err := rt.db.GetAdminAPITokenByName(adminID, "profile")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load profile token")
		return
	}
	respondJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"token": token, "metadata": adminTokenMetadata(metadata)}})
}

func (rt *Router) createAdminProfileTokenForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminProfileTokenResult(w, r, "", "admin.tokens.create_failed")
		return
	}
	if !validAdminProfileTokenForm(r.PostForm, false) {
		rt.renderAdminProfileTokenResult(w, r, "", "users.email.invalid_credentials")
		return
	}
	adminID, _, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	password := r.PostForm.Get("current_password")
	if !server.VerifyPassword(password, admin.PasswordHash) || !rt.verifyAdminProfileTOTP(admin, r.PostForm.Get("totp_code")) {
		rt.renderAdminProfileTokenResult(w, r, "", "users.email.invalid_credentials")
		return
	}
	_, token, err := rt.issueAdminProfileToken(adminID)
	if err != nil {
		rt.renderAdminProfileTokenResult(w, r, "", "admin.tokens.create_failed")
		return
	}
	rt.renderAdminProfileTokenResult(w, r, token, "admin.tokens.created_once")
}

func (rt *Router) issueAdminProfileToken(adminID string) (int, string, error) {
	metadata, err := rt.db.GetAdminAPITokenByName(adminID, "profile")
	status := http.StatusCreated
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	raw, err := server.GenerateAdminAPIToken()
	if err != nil {
		return 0, "", err
	}
	if metadata == nil {
		token := &store.UserAPIToken{Name: "profile", TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global", CreatedAt: time.Now().UTC()}
		if err := rt.db.CreateAdminAPIToken(token, server.HashToken(raw), adminID); err != nil {
			return 0, "", err
		}
	} else {
		status = http.StatusOK
		rotated, err := rt.db.RotateAdminAPIToken(adminID, metadata.ID, server.HashToken(raw), raw[:8], raw[len(raw)-4:])
		if err != nil {
			return 0, "", err
		}
		if !rotated {
			return 0, "", store.ErrAPITokenRevoked
		}
	}
	return status, raw, nil
}

func (rt *Router) verifyAdminProfileTOTP(admin *store.ServerAdmin, code string) bool {
	if !admin.TwoFactorEnabled {
		return strings.TrimSpace(code) == ""
	}
	if rt.authHandlers == nil || rt.authHandlers.auth == nil {
		return false
	}
	user := &model.User{ID: admin.ID, Username: admin.Username, Email: admin.Email, TwoFactorEnabled: true, AccountType: "admin"}
	valid, err := rt.authHandlers.auth.Verify2FACode(user, strings.TrimSpace(code))
	return err == nil && valid
}

func adminTokenMetadata(token *store.UserAPIToken) map[string]any {
	return map[string]any{"id": token.ID, "name": token.Name, "prefix": token.TokenPrefix, "token_last4": token.TokenLast4, "scopes": []string{token.Scope}, "created_at": token.CreatedAt, "last_used_at": token.LastUsedAt, "expires_at": token.ExpiresAt, "revoked_at": nil}
}

func (rt *Router) renderAdminProfileTokenResult(w http.ResponseWriter, r *http.Request, token, message string) {
	adminID, _, admin, email, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.profile.title")
	base.ActiveNav = "profile"
	data := adminProfilePageData{BaseTemplateData: base, Admin: admin, Email: email, TwoFactor: admin.TwoFactorEnabled, CreatedToken: token}
	data.ProfileToken, _ = rt.db.GetAdminAPITokenByName(adminID, "profile")
	if token != "" {
		data.SuccessMessage = base.T(message)
	} else {
		data.ErrorMessage = base.T(message)
	}
	renderTemplate(w, "admin_profile", data)
}

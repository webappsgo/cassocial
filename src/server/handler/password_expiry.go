package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
)

type passwordChangeRequest struct {
	NewPassword string `json:"new_password"`
}

func (h *AuthHandlers) mustChangePassword(user *model.User) (bool, error) {
	if user == nil {
		return false, errors.New("authenticated account is required")
	}
	_, expired, err := h.passwordExpired(user.ID)
	if err != nil {
		return false, err
	}
	return expired, nil
}

func (h *AuthHandlers) passwordExpired(accountID string) (string, bool, error) {
	kind := "user"
	isAdmin, err := h.auth.IsServerAdmin(accountID)
	if err != nil {
		return "", false, err
	}
	if isAdmin {
		kind = "admin"
	}
	expired, err := h.auth.PasswordExpired(kind, accountID, time.Now().UTC())
	return kind, expired, err
}

func (h *AuthHandlers) translate(r *http.Request, key string) string {
	if h.templateData != nil {
		if translate := h.templateData(r).T; translate != nil {
			return translate(key)
		}
	}
	return key
}

// ChangeRequiredPage renders the only authenticated browser page available
// while an account's configured password age has expired.
func (h *AuthHandlers) ChangeRequiredPage(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(server.ContextKeyUserID).(string)
	_, expired, err := h.passwordExpired(userID)
	if err != nil {
		http.Error(w, h.translate(r, "errors.password_status_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if !expired {
		h.redirectToDashboard(w, r)
		return
	}
	data := BaseTemplateData{SiteName: "Cassocial", AppVersion: appVersionString, CurrentYear: time.Now().Year()}
	if h.templateData != nil {
		data = h.templateData(r)
	}
	data.MetaTitle = h.translate(r, "auth.password_change_required.title")
	data.AuthBase = h.authBase()
	data.CSRFToken = server.CSRFTokenFromContext(r)
	if data.Stats == nil {
		data.Stats = map[string]int{}
	}
	if name, err := h.db.GetSetting("site_name"); err == nil && name != "" {
		data.SiteName = name
	}
	renderTemplate(w, "password_change_required", data)
}

// ChangeRequired changes an expired password for either account type.
func (h *AuthHandlers) ChangeRequired(w http.ResponseWriter, r *http.Request) {
	var request passwordChangeRequest
	if isJSONRequest(r) {
		if err := decodeRequest(r, &request); err != nil {
			respondError(w, http.StatusBadRequest, h.translate(r, "errors.form_invalid"))
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, h.translate(r, "errors.form_invalid"), http.StatusBadRequest)
			return
		}
		if len(r.PostForm) != 2 || len(r.PostForm["new_password"]) != 1 || len(r.PostForm["csrf_token"]) != 1 {
			h.renderAuthFormError(w, r, "password_change_required", http.StatusBadRequest, h.translate(r, "errors.form_invalid"))
			return
		}
		request.NewPassword = r.PostForm.Get("new_password")
	}
	accountID, _ := r.Context().Value(server.ContextKeyUserID).(string)
	accountKind, _ := r.Context().Value(server.ContextKeyUserType).(string)
	if accountID == "" || (accountKind != "admin" && accountKind != "user") {
		respondError(w, http.StatusUnauthorized, h.translate(r, "errors.authentication_required"))
		return
	}
	expired, err := h.auth.PasswordExpired(accountKind, accountID, time.Now().UTC())
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, h.translate(r, "errors.password_status_unavailable"))
		return
	}
	if !expired {
		if isJSONRequest(r) {
			respondError(w, http.StatusConflict, h.translate(r, "errors.password_change_not_required"))
		} else {
			h.redirectToDashboard(w, r)
		}
		return
	}
	if err := h.auth.ChangeExpiredPassword(accountKind, accountID, request.NewPassword, time.Now().UTC()); err != nil {
		if errors.Is(err, server.ErrWeakPassword) || errors.Is(err, server.ErrPasswordRecentlyUsed) || strings.Contains(err.Error(), server.ErrWeakPassword.Error()) {
			if isJSONRequest(r) {
				respondError(w, http.StatusUnprocessableEntity, err.Error())
			} else {
				h.renderAuthFormError(w, r, "password_change_required", http.StatusUnprocessableEntity, err.Error())
			}
			return
		}
		respondError(w, http.StatusInternalServerError, h.translate(r, "errors.password_change_failed"))
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]bool{"changed": true})
		return
	}
	h.rotateBrowserSession(w, r, accountKind, accountID)
}

func (h *AuthHandlers) rotateBrowserSession(w http.ResponseWriter, r *http.Request, accountKind, accountID string) {
	if h.sessions == nil {
		http.Error(w, h.translate(r, "errors.browser_session_unavailable"), http.StatusServiceUnavailable)
		return
	}
	cookieName := "user_session"
	if accountKind == "admin" {
		cookieName = "admin_session"
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, h.translate(r, "errors.browser_session_unavailable"), http.StatusUnauthorized)
		return
	}
	old, ok := h.sessions.ValidateTypedSession(cookie.Value, accountKind)
	if !ok {
		http.Error(w, h.translate(r, "errors.browser_session_unavailable"), http.StatusUnauthorized)
		return
	}
	newSession, err := h.sessions.CreateTypedSession(accountID, accountKind, old.Username, old.Role, old.IPAddress, old.UserAgent)
	if err != nil {
		http.Error(w, h.translate(r, "errors.browser_session_rotation_failed"), http.StatusInternalServerError)
		return
	}
	if err := h.sessions.DestroyTypedSession(old.ID, accountKind); err != nil {
		http.Error(w, h.translate(r, "errors.browser_session_rotation_failed"), http.StatusInternalServerError)
		return
	}
	h.setSessionCookie(w, r, newSession.CookieToken, accountKind == "admin")
	h.redirectToDashboard(w, r)
}

func (h *AuthHandlers) redirectToDashboard(w http.ResponseWriter, r *http.Request) {
	accountKind, _ := r.Context().Value(server.ContextKeyUserType).(string)
	if accountKind == "admin" {
		destination := strings.TrimRight(h.adminBase, "/") + "/"
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.userBase()+"/", http.StatusSeeOther)
}

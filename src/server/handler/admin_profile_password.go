package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminProfilePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	ConfirmPassword string `json:"confirm_password"`
}

func (rt *Router) changeAdminProfilePasswordForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !validAdminProfilePasswordForm(r) {
		rt.renderAdminProfileError(w, r, http.StatusBadRequest, "errors.form_invalid")
		return
	}
	request := adminProfilePasswordRequest{
		CurrentPassword: r.PostForm.Get("current_password"),
		NewPassword:     r.PostForm.Get("new_password"),
		ConfirmPassword: r.PostForm.Get("confirm_password"),
	}
	if request.NewPassword != request.ConfirmPassword {
		rt.renderAdminProfileError(w, r, http.StatusUnprocessableEntity, "errors.form_invalid")
		return
	}
	adminID, _, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	if err := rt.changeAdminProfilePassword(adminID, admin.Username, admin.Email, request, r, "web"); err != nil {
		rt.renderAdminProfilePasswordError(w, r, err)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/"+admin.Username+"/profile?result=saved", http.StatusSeeOther)
}

func (rt *Router) changeAdminProfilePasswordAPI(w http.ResponseWriter, r *http.Request) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	var request adminProfilePasswordRequest
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid password change request")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, "invalid password change request")
		return
	}
	if strings.TrimSpace(request.CurrentPassword) == "" || request.NewPassword == "" || request.ConfirmPassword == "" {
		respondError(w, http.StatusBadRequest, "current_password, new_password, and confirm_password are required")
		return
	}
	if request.NewPassword != request.ConfirmPassword {
		respondError(w, http.StatusUnprocessableEntity, "new password confirmation does not match")
		return
	}
	adminID, _, admin, _, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	if err := rt.changeAdminProfilePassword(adminID, admin.Username, admin.Email, request, r, "api"); err != nil {
		status, message := adminProfilePasswordError(err)
		respondError(w, status, message)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) changeAdminProfilePassword(adminID, username, email string, request adminProfilePasswordRequest, r *http.Request, source string) error {
	if rt.authHandlers == nil || rt.authHandlers.auth == nil {
		return errors.New("password service unavailable")
	}
	keepID := ""
	if cookie, err := r.Cookie("admin_session"); err == nil {
		if session, err := rt.db.GetWebSession(cookie.Value, "admin"); err == nil && session.SubjectID == adminID {
			keepID = session.ID
		}
	}
	// Session creation uses Unix seconds, so the next second boundary makes all pre-existing rows stale.
	changedAt := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	atomicSessionUpdate, err := rt.authHandlers.auth.ChangeAdminPasswordWithSessions(adminID, request.CurrentPassword, request.NewPassword, changedAt, keepID)
	if err != nil {
		return err
	}
	var finalizeErr error
	if !atomicSessionUpdate {
		finalizeErr = rt.db.FinalizeAdminPasswordChange(adminID, keepID, changedAt)
	}
	var csrfErr error
	if rt.rotateCSRFSecret == nil {
		csrfErr = errors.New("CSRF secret rotation is unavailable")
	} else {
		csrfErr = rt.rotateCSRFSecret()
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(adminID, "auth.password_changed", "admin_profile", source, map[string]any{"sessions_revoked": true})
	}
	base := newBaseData(rt, r)
	message := base.T("users.notifications.event.password_changed")
	if err := rt.db.AddAdminNotification(adminID, &store.WebNotification{Type: "warning", Title: message, Message: message, Link: adminPageBase(rt) + "/" + username + "/profile"}); err != nil && rt.logger != nil {
		rt.logger.LogError("admin_profile_password", "could not store password-change notification", err)
	}
	if rt.authHandlers.mailer != nil && rt.authHandlers.mailer.IsEnabled() {
		if err := rt.authHandlers.mailer.SendNotification(email, username, message, "Your Server Admin password was changed. If this was not you, contact another administrator.", "warning", 1); err != nil && rt.logger != nil {
			rt.logger.LogError("admin_profile_password", "could not send password-change email", err)
		}
	}
	return errors.Join(finalizeErr, csrfErr)
}

func (rt *Router) renderAdminProfilePasswordError(w http.ResponseWriter, r *http.Request, err error) {
	status, message := adminProfilePasswordError(err)
	rt.renderAdminProfileError(w, r, status, message)
}

func adminProfilePasswordError(err error) (int, string) {
	switch {
	case errors.Is(err, server.ErrInvalidCredentials):
		return http.StatusUnauthorized, "users.email.invalid_credentials"
	case errors.Is(err, server.ErrWeakPassword):
		return http.StatusUnprocessableEntity, "errors.password_policy"
	case errors.Is(err, server.ErrPasswordRecentlyUsed):
		return http.StatusUnprocessableEntity, server.ErrPasswordRecentlyUsed.Error()
	default:
		return http.StatusInternalServerError, "errors.password_change_failed"
	}
}

func validAdminProfilePasswordForm(r *http.Request) bool {
	allowed := map[string]bool{"csrf_token": true, "current_password": true, "new_password": true, "confirm_password": true}
	for key, values := range r.PostForm {
		if !allowed[key] || len(values) != 1 {
			return false
		}
	}
	return strings.TrimSpace(r.PostForm.Get("current_password")) != "" && r.PostForm.Get("new_password") != "" && r.PostForm.Get("confirm_password") != ""
}

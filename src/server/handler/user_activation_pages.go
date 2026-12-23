package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) serveUserActivationPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	base := newBaseData(rt, r)
	base.MetaTitle = "Activate Account"
	base.Token = token
	if err := rt.db.ValidateUserActivationToken(token, time.Now().UTC()); err != nil {
		base.FlashError = "This activation link is invalid, expired, or already used."
		renderTemplateStatusRequest(w, r, "user_activate", base, http.StatusNotFound)
		return
	}
	renderTemplate(w, "user_activate", base)
}

func (rt *Router) activateUserForm(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 3 || len(r.PostForm["csrf_token"]) != 1 || len(r.PostForm["password"]) != 1 || len(r.PostForm["password_confirm"]) != 1 {
		rt.renderUserActivationError(w, r, token, http.StatusBadRequest, "The activation request is invalid.")
		return
	}
	password := r.PostForm.Get("password")
	if password != r.PostForm.Get("password_confirm") {
		rt.renderUserActivationError(w, r, token, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	if err := rt.authHandlers.auth.ValidatePassword(password); err != nil {
		rt.renderUserActivationError(w, r, token, http.StatusBadRequest, err.Error())
		return
	}
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		rt.renderUserActivationError(w, r, token, http.StatusInternalServerError, "Could not set the account password.")
		return
	}
	if err := rt.db.ActivateUser(token, passwordHash, time.Now().UTC()); err != nil {
		rt.renderUserActivationError(w, r, token, http.StatusBadRequest, "This activation link is invalid, expired, or already used.")
		return
	}
	http.Redirect(w, r, rt.authHandlers.authBase()+"/login?activated=1", http.StatusSeeOther)
}

func (rt *Router) renderUserActivationError(w http.ResponseWriter, r *http.Request, token string, status int, message string) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Activate Account"
	base.Token = token
	base.FlashError = strings.TrimSpace(message)
	renderTemplateStatusRequest(w, r, "user_activate", base, status)
}

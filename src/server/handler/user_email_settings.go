package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userEmailSettingsPageData struct {
	BaseTemplateData
	Settings       *store.UserEmailSettings
	TwoFactor      bool
	ErrorMessage   string
	SuccessMessage string
}

func (rt *Router) serveUserEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := rt.userEmailSettingsData(r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		data.SuccessMessage = rt.userAccountMessage(r, "users.email.saved")
	}
	if r.URL.Query().Get("verification") == "1" {
		data.SuccessMessage = rt.userAccountMessage(r, "users.email.verification_sent")
	}
	renderTemplate(w, "user_email_settings", data)
}

func (rt *Router) changeUserAccountEmail(w http.ResponseWriter, r *http.Request) {
	rt.handleUserEmailChange(w, r, "account")
}

func (rt *Router) changeUserNotificationEmail(w http.ResponseWriter, r *http.Request) {
	rt.handleUserEmailChange(w, r, "notification")
}

func (rt *Router) handleUserEmailChange(w http.ResponseWriter, r *http.Request, purpose string) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := parseUserEmailForm(w, r, purpose); err != nil {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_request", http.StatusBadRequest)
		return
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || !server.VerifyPassword(r.PostForm.Get("current_password"), user.PasswordHash) {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_credentials", http.StatusUnauthorized)
		return
	}
	if purpose == "account" && user.TwoFactorEnabled {
		if rt.authHandlers == nil || rt.authHandlers.auth == nil {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_credentials", http.StatusUnauthorized)
			return
		}
		reauthUser, verifyErr := rt.authHandlers.auth.GetUserByID(userID)
		valid := false
		if verifyErr == nil {
			valid, verifyErr = rt.authHandlers.auth.Verify2FACode(reauthUser, r.PostForm.Get("totp_code"))
		}
		if verifyErr != nil || !valid {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_credentials", http.StatusUnauthorized)
			return
		}
	} else if purpose == "account" && r.PostForm.Get("totp_code") != "" {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_request", http.StatusBadRequest)
		return
	}
	email, err := normalizeUserEmail(r.PostForm.Get("email"))
	if err != nil {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_email", http.StatusUnprocessableEntity)
		return
	}
	if purpose == "account" && strings.EqualFold(email, user.Email) {
		http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
		return
	}
	if purpose == "notification" {
		settings, settingsErr := rt.db.GetUserEmailSettings(userID)
		if settingsErr != nil {
			rt.renderHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if settings.NotificationEmail.Valid && strings.EqualFold(email, settings.NotificationEmail.String) {
			http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
			return
		}
	}
	if purpose == "account" {
		other, lookupErr := rt.db.GetUserByEmail(email)
		if lookupErr == nil && other.ID != userID {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.in_use", http.StatusConflict)
			return
		}
		if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
			rt.renderHTTPError(w, r, http.StatusInternalServerError)
			return
		}
	}
	if rt.authHandlers != nil && rt.authHandlers.auth != nil && rt.authHandlers.auth.EmailVerificationRequired() {
		if err := rt.sendUserEmailVerification(r, userID, email, purpose); err != nil {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.delivery_failed", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/users/settings/email?verification=1", http.StatusSeeOther)
		return
	}
	if err := rt.db.UpdateUserEmailImmediately(userID, email, purpose, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrUserEmailAlreadyInUse) {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.in_use", http.StatusConflict)
			return
		}
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
}

func (rt *Router) removeUserNotificationEmail(w http.ResponseWriter, r *http.Request) {
	rt.updateUserNotificationEmailMode(w, r, true)
}

func (rt *Router) useAccountEmailForNotifications(w http.ResponseWriter, r *http.Request) {
	rt.updateUserNotificationEmailMode(w, r, false)
}

func (rt *Router) updateUserNotificationEmailMode(w http.ResponseWriter, r *http.Request, remove bool) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_request", http.StatusBadRequest)
		return
	}
	for field, values := range r.PostForm {
		if field != "csrf_token" && (remove || field != "use_account_email") || len(values) != 1 {
			rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_request", http.StatusBadRequest)
			return
		}
	}
	if remove && len(r.PostForm) > 1 || !remove && r.PostForm.Get("use_account_email") != "on" && r.PostForm.Get("use_account_email") != "" {
		rt.renderUserEmailSettingsError(w, r, userID, "users.email.invalid_request", http.StatusBadRequest)
		return
	}
	if !remove && r.PostForm.Get("use_account_email") == "" {
		http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
		return
	}
	if err := rt.db.RemoveUserNotificationEmail(userID, time.Now().UTC()); err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users/settings/email?saved=1", http.StatusSeeOther)
}

func (rt *Router) verifyUserEmailChange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.PathValue("code")
	if token == "" {
		rt.authHandlers.VerifyEmail(w, r)
		return
	}
	hash := hashUserEmailToken(token)
	valid, err := rt.db.UserEmailVerificationValid(hash, time.Now().UTC())
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if !valid {
		rt.authHandlers.VerifyEmail(w, r)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "auth.verify_email")
	base.MetaRobots = "noindex, nofollow"
	base.AuthBase = rt.authHandlers.authBase()
	base.Token = token
	base.CSRFToken = server.CSRFTokenFromContext(r)
	renderTemplateStatusRequest(w, r, "verify_email", base, http.StatusOK)
}

func (rt *Router) confirmUserEmailChange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.PathValue("code")
	if token == "" {
		rt.authHandlers.VerifyEmail(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["csrf_token"]) != 1 {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if err := rt.db.ApplyUserEmailVerification(hashUserEmailToken(token), time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrInvalidUserEmailVerification) {
			rt.authHandlers.VerifyEmail(w, r)
			return
		}
		if errors.Is(err, store.ErrUserEmailAlreadyInUse) {
			rt.renderHTTPError(w, r, http.StatusConflict)
			return
		}
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.authHandlers.authBase()+"/login?verified=1", http.StatusSeeOther)
}

func (rt *Router) sendUserEmailVerification(r *http.Request, userID, email, purpose string) error {
	if rt.authHandlers == nil || rt.authHandlers.mailer == nil || !rt.authHandlers.mailer.IsEnabled() {
		return errors.New("email verification is unavailable")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	hash := hashUserEmailToken(token)
	expires := time.Now().UTC().Add(server.EmailVerificationTokenExpiry)
	if err := rt.db.SaveUserEmailVerification(userID, email, purpose, hash, expires); err != nil {
		return err
	}
	path := rt.authHandlers.authBase() + "/verify/" + url.PathEscape(token)
	verificationURL := rt.buildURL(r, path)
	subject := rt.userAccountMessage(r, "users.email.verify_subject")
	body := fmt.Sprintf("%s\n\n%s\n\n%s", rt.userAccountMessage(r, "users.email.verify_body"), verificationURL, rt.userAccountMessage(r, "users.email.verify_expiry"))
	if err := rt.authHandlers.mailer.SendPlain(email, "", subject, body); err != nil {
		_ = rt.db.DeleteUserEmailVerification(hash)
		return err
	}
	return nil
}

func parseUserEmailForm(w http.ResponseWriter, r *http.Request, purpose string) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		return err
	}
	allowed := map[string]bool{"csrf_token": true, "current_password": true, "email": true}
	if purpose == "account" {
		allowed["totp_code"] = true
	}
	for field, values := range r.PostForm {
		if !allowed[field] || len(values) != 1 {
			return errors.New("invalid email settings form")
		}
	}
	if strings.TrimSpace(r.PostForm.Get("current_password")) == "" || len(r.PostForm["email"]) != 1 {
		return errors.New("required email settings fields are missing")
	}
	return nil
}

func normalizeUserEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 320 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("invalid email address")
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || !strings.EqualFold(parsed.Address, value) || strings.ContainsAny(parsed.Address, " \t") {
		return "", errors.New("invalid email address")
	}
	return parsed.Address, nil
}

func hashUserEmailToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func (rt *Router) userEmailSettingsData(r *http.Request, userID string) (userEmailSettingsPageData, error) {
	settings, err := rt.db.GetUserEmailSettings(userID)
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil {
		return userEmailSettingsPageData{}, err
	}
	data := userEmailSettingsPageData{BaseTemplateData: newBaseData(rt, r), Settings: settings, TwoFactor: user.TwoFactorEnabled}
	data.MetaTitle = rt.userAccountMessage(r, "users.email.title")
	return data, nil
}

func (rt *Router) renderUserEmailSettingsError(w http.ResponseWriter, r *http.Request, userID, key string, status int) {
	data, err := rt.userEmailSettingsData(r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, status)
		return
	}
	data.ErrorMessage = rt.userAccountMessage(r, key)
	w.WriteHeader(status)
	renderTemplate(w, "user_email_settings", data)
}

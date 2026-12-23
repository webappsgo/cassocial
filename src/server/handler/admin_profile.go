package handler

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminProfilePageData struct {
	BaseTemplateData
	Admin          *store.ServerAdmin
	Email          *store.AdminEmailSettings
	TwoFactor      bool
	ErrorMessage   string
	SuccessMessage string
	ProfileToken   *store.UserAPIToken
	CreatedToken   string
}

type adminProfilePatch struct {
	Username          *string         `json:"username"`
	Email             *string         `json:"email"`
	NotificationEmail json.RawMessage `json:"notification_email"`
	CurrentPassword   string          `json:"current_password"`
	TOTPCode          string          `json:"totp_code"`
}

type adminProfilePendingEmail struct {
	address string
	purpose string
	token   string
	hash    string
}

func (rt *Router) adminProfileForRequest(w http.ResponseWriter, r *http.Request) (string, string, *store.ServerAdmin, *store.AdminEmailSettings, bool) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	username, usernameOK := server.GetUsernameFromContext(r.Context())
	if !ok || !usernameOK || username != r.PathValue("admin_username") {
		http.NotFound(w, r)
		return "", "", nil, nil, false
	}
	admin, err := rt.db.GetServerAdminByID(adminID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
		} else {
			rt.renderHTTPError(w, r, http.StatusInternalServerError)
		}
		return "", "", nil, nil, false
	}
	email, err := rt.db.GetAdminEmailSettings(adminID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
		} else {
			rt.renderHTTPError(w, r, http.StatusInternalServerError)
		}
		return "", "", nil, nil, false
	}
	return adminID, username, admin, email, true
}

func (rt *Router) serveAdminProfile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	_, _, admin, email, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.profile.title")
	base.ActiveNav = "profile"
	data := adminProfilePageData{BaseTemplateData: base, Admin: admin, Email: email, TwoFactor: admin.TwoFactorEnabled}
	data.ProfileToken, _ = rt.db.GetAdminAPITokenByName(admin.ID, "profile")
	switch r.URL.Query().Get("result") {
	case "saved":
		data.SuccessMessage = rt.userAccountMessage(r, "users.email.saved")
	case "verification":
		data.SuccessMessage = rt.userAccountMessage(r, "users.email.verification_sent")
	}
	renderTemplate(w, "admin_profile", data)
}

func (rt *Router) updateAdminProfileForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !validAdminProfileForm(r.PostForm) {
		rt.renderAdminProfileError(w, r, http.StatusBadRequest, "users.email.invalid_request")
		return
	}
	patch := adminProfilePatch{
		Username:        stringPointer(r.PostForm.Get("username")),
		Email:           stringPointer(r.PostForm.Get("email")),
		CurrentPassword: r.PostForm.Get("current_password"),
		TOTPCode:        r.PostForm.Get("totp_code"),
	}
	if r.PostForm.Get("use_account_email") == "on" {
		patch.NotificationEmail = json.RawMessage("null")
	} else {
		patch.NotificationEmail = json.RawMessage(strconvQuote(r.PostForm.Get("notification_email")))
	}
	pending, status, message := rt.applyAdminProfilePatch(w, r, patch)
	if status != http.StatusOK {
		rt.renderAdminProfileError(w, r, status, message)
		return
	}
	result := "saved"
	if pending {
		result = "verification"
	}
	http.Redirect(w, r, adminPageBase(rt)+"/"+url.PathEscape(*patch.Username)+"/profile?result="+result, http.StatusSeeOther)
}

func (rt *Router) getAdminProfileAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	_, _, admin, email, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"username": admin.Username, "email": email.AccountEmail, "email_verified": email.AccountEmailVerified,
		"notification_email": nullableEmail(email.NotificationEmail), "notification_email_verified": email.NotificationEmailVerified,
		"pending_email": email.PendingAccountEmail, "pending_notification_email": email.PendingNotificationEmail,
	}})
}

func (rt *Router) updateAdminProfileAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		respondError(w, http.StatusBadRequest, "invalid profile")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, "invalid profile")
		return
	}
	patchDecoder := json.NewDecoder(bytes.NewReader(raw))
	patchDecoder.DisallowUnknownFields()
	var patch adminProfilePatch
	if err := patchDecoder.Decode(&patch); err != nil {
		respondError(w, http.StatusBadRequest, "invalid profile")
		return
	}
	pending, status, message := rt.applyAdminProfilePatch(w, r, patch)
	if status != http.StatusOK {
		respondError(w, status, rt.userAccountMessage(r, message))
		return
	}
	if pending {
		respondJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": rt.userAccountMessage(r, "users.email.verification_sent")})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "message": rt.userAccountMessage(r, "users.email.saved")})
}

func (rt *Router) applyAdminProfilePatch(w http.ResponseWriter, r *http.Request, patch adminProfilePatch) (bool, int, string) {
	adminID, oldUsername, admin, emailSettings, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return false, http.StatusNotFound, "errors.not_found"
	}
	newUsername := admin.Username
	if patch.Username != nil {
		var valid bool
		newUsername, valid = validateAdminCreatedUsername(*patch.Username, rt.cfg.Server.Users.UsernameBlocklistExtra)
		if !valid || isAdminSectionUsername(newUsername) {
			return false, http.StatusUnprocessableEntity, "errors.invalid_format"
		}
	}
	if newUsername != admin.Username {
		other, err := rt.db.GetServerAdminByUsername(newUsername)
		if err == nil && other.ID != adminID {
			return false, http.StatusConflict, "users.email.in_use"
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, http.StatusInternalServerError, "users.settings.save_error"
		}
	}
	accountEmail := emailSettings.AccountEmail
	if patch.Email != nil {
		var err error
		accountEmail, err = normalizeUserEmail(*patch.Email)
		if err != nil {
			return false, http.StatusUnprocessableEntity, "users.email.invalid_email"
		}
	}
	notificationEmail := emailSettings.NotificationEmail
	if len(patch.NotificationEmail) > 0 {
		value := strings.TrimSpace(string(patch.NotificationEmail))
		if value == "null" || value == `""` {
			notificationEmail = sql.NullString{}
		} else {
			var address string
			if err := json.Unmarshal(patch.NotificationEmail, &address); err != nil {
				return false, http.StatusBadRequest, "users.email.invalid_request"
			}
			address = strings.TrimSpace(address)
			if address == "" {
				notificationEmail = sql.NullString{}
			} else {
				normalized, err := normalizeUserEmail(address)
				if err != nil {
					return false, http.StatusUnprocessableEntity, "users.email.invalid_email"
				}
				notificationEmail = sql.NullString{String: normalized, Valid: true}
			}
		}
	}
	accountChanged := !strings.EqualFold(accountEmail, emailSettings.AccountEmail)
	notificationChanged := !sameNullableEmail(notificationEmail, emailSettings.NotificationEmail)
	if accountChanged || notificationChanged {
		if strings.TrimSpace(patch.CurrentPassword) == "" || !server.VerifyPassword(patch.CurrentPassword, admin.PasswordHash) {
			return false, http.StatusUnauthorized, "users.email.invalid_credentials"
		}
	}
	previousNotificationVerified := emailSettings.NotificationEmailVerified
	if accountChanged && admin.TwoFactorEnabled {
		if rt.authHandlers == nil || rt.authHandlers.auth == nil {
			return false, http.StatusServiceUnavailable, "users.email.invalid_credentials"
		}
		user := &model.User{ID: admin.ID, Username: admin.Username, Email: admin.Email, TwoFactorEnabled: admin.TwoFactorEnabled, AccountType: "admin"}
		valid, err := rt.authHandlers.auth.Verify2FACode(user, strings.TrimSpace(patch.TOTPCode))
		if err != nil || !valid {
			return false, http.StatusUnauthorized, "users.email.invalid_credentials"
		}
	} else if patch.TOTPCode != "" {
		return false, http.StatusBadRequest, "users.email.invalid_request"
	}
	if accountChanged {
		other, err := rt.db.GetServerAdminByEmail(accountEmail)
		if err == nil && other.ID != adminID {
			return false, http.StatusConflict, "users.email.in_use"
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, http.StatusInternalServerError, "users.settings.save_error"
		}
	}
	verificationRequired := rt.authHandlers != nil && rt.authHandlers.auth != nil && rt.authHandlers.auth.EmailVerificationRequired() && rt.authHandlers.mailer != nil && rt.authHandlers.mailer.IsEnabled()
	pending := make([]adminProfilePendingEmail, 0, 2)
	if verificationRequired && accountChanged {
		entry, err := rt.newAdminProfileVerification(adminID, accountEmail, "account")
		if err != nil {
			return false, http.StatusInternalServerError, "users.email.delivery_failed"
		}
		pending = append(pending, entry)
	}
	if verificationRequired && notificationChanged && notificationEmail.Valid {
		entry, err := rt.newAdminProfileVerification(adminID, notificationEmail.String, "notification")
		if err != nil {
			rt.deleteAdminProfileVerifications(pending)
			return false, http.StatusInternalServerError, "users.email.delivery_failed"
		}
		pending = append(pending, entry)
	}
	accountVerified := emailSettings.AccountEmailVerified
	if accountChanged && !verificationRequired {
		accountVerified = true
	}
	if notificationChanged {
		emailSettings.NotificationEmailVerified = notificationEmail.Valid && !verificationRequired
	}
	if verificationRequired && accountChanged {
		accountEmail = emailSettings.AccountEmail
	}
	if verificationRequired && notificationChanged && notificationEmail.Valid {
		notificationEmail = emailSettings.NotificationEmail
	}
	identityChanged := newUsername != oldUsername || !strings.EqualFold(accountEmail, emailSettings.AccountEmail) || !sameNullableEmail(notificationEmail, emailSettings.NotificationEmail) || accountVerified != emailSettings.AccountEmailVerified || emailSettings.NotificationEmailVerified != previousNotificationVerified
	if identityChanged {
		updated, err := rt.db.UpdateAdminProfileIdentity(adminID, oldUsername, newUsername, accountEmail, accountVerified, notificationEmail, emailSettings.NotificationEmailVerified)
		if err != nil || !updated {
			rt.deleteAdminProfileVerifications(pending)
			if err != nil {
				if errors.Is(err, store.ErrUserEmailAlreadyInUse) {
					return false, http.StatusConflict, "users.email.in_use"
				}
				return false, http.StatusInternalServerError, "users.settings.save_error"
			}
			return false, http.StatusConflict, "users.email.invalid_request"
		}
	}
	for _, entry := range pending {
		if err := rt.sendAdminProfileVerification(r, entry); err != nil {
			rt.deleteAdminProfileVerifications(pending)
			return false, http.StatusServiceUnavailable, "users.email.delivery_failed"
		}
	}
	if identityChanged || len(pending) > 0 {
		rt.notifyAdminProfileUpdated(r, adminID, newUsername)
	}
	return len(pending) > 0, http.StatusOK, ""
}

func (rt *Router) notifyAdminProfileUpdated(r *http.Request, adminID, username string) {
	preferences, err := rt.db.GetAdminPreferences(adminID)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("admin_profile", "could not load profile notification preferences", err)
		}
		return
	}
	base := newBaseData(rt, r)
	for _, event := range adminNotificationPreferences(preferences.Notifications, base.T) {
		if event.Name != "profile_updated" || !event.WebUI {
			continue
		}
		message := base.T("users.notifications.event.profile_updated")
		if err := rt.db.AddAdminNotification(adminID, &store.WebNotification{
			Type: "info", Title: message, Message: message,
			Link: adminPageBase(rt) + "/" + url.PathEscape(username) + "/profile",
		}); err != nil && rt.logger != nil {
			rt.logger.LogError("admin_profile", "could not store profile update notification", err)
		}
		return
	}
}

func (rt *Router) renderAdminProfileError(w http.ResponseWriter, r *http.Request, status int, key string) {
	_, _, admin, email, ok := rt.adminProfileForRequest(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.profile.title")
	base.ActiveNav = "profile"
	w.WriteHeader(status)
	renderTemplate(w, "admin_profile", adminProfilePageData{
		BaseTemplateData: base, Admin: admin, Email: email, TwoFactor: admin.TwoFactorEnabled,
		ErrorMessage: rt.userAccountMessage(r, key),
	})
}

func (rt *Router) verifyAdminEmailChange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	valid, err := rt.db.AdminEmailVerificationValid(hashUserEmailToken(r.PathValue("code")), time.Now().UTC())
	if err != nil || !valid {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.userAccountMessage(r, "auth.verify_email")
	base.MetaRobots = "noindex, nofollow"
	base.AuthBase = rt.authHandlers.authBase()
	base.Token = r.PathValue("code")
	base.CSRFToken = server.CSRFTokenFromContext(r)
	renderTemplateStatusRequest(w, r, "verify_admin_email", base, http.StatusOK)
}

func (rt *Router) confirmAdminEmailChange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["csrf_token"]) != 1 {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if err := rt.db.ApplyAdminEmailVerification(hashUserEmailToken(r.PathValue("code")), time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrInvalidAdminEmailVerification) {
			rt.renderHTTPError(w, r, http.StatusNotFound)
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

func (rt *Router) newAdminProfileVerification(adminID, email, purpose string) (adminProfilePendingEmail, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return adminProfilePendingEmail{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	hash := hashUserEmailToken(token)
	expires := time.Now().UTC().Add(server.EmailVerificationTokenExpiry)
	if err := rt.db.SaveAdminEmailVerification(adminID, email, purpose, hash, expires); err != nil {
		return adminProfilePendingEmail{}, err
	}
	return adminProfilePendingEmail{address: email, purpose: purpose, token: token, hash: hash}, nil
}

func (rt *Router) sendAdminProfileVerification(r *http.Request, entry adminProfilePendingEmail) error {
	if rt.authHandlers == nil || rt.authHandlers.mailer == nil || !rt.authHandlers.mailer.IsEnabled() {
		return errors.New("email verification is unavailable")
	}
	path := rt.authHandlers.authBase() + "/verify-admin/" + url.PathEscape(entry.token)
	verificationURL := rt.buildURL(r, path)
	if verificationURL == "" {
		return errors.New("email verification URL is unavailable")
	}
	subject := rt.userAccountMessage(r, "users.email.verify_subject")
	body := fmt.Sprintf("%s\n\n%s\n\n%s", rt.userAccountMessage(r, "users.email.verify_body"), verificationURL, rt.userAccountMessage(r, "users.email.verify_expiry"))
	return rt.authHandlers.mailer.SendPlain(entry.address, "", subject, body)
}

func (rt *Router) deleteAdminProfileVerifications(entries []adminProfilePendingEmail) {
	for _, entry := range entries {
		_ = rt.db.DeleteAdminEmailVerification(entry.hash)
	}
}

func validAdminProfileForm(values url.Values) bool {
	allowed := map[string]bool{"csrf_token": true, "username": true, "email": true, "notification_email": true, "use_account_email": true, "current_password": true, "totp_code": true}
	for key, items := range values {
		if !allowed[key] || len(items) != 1 {
			return false
		}
	}
	if len(values["use_account_email"]) == 1 && values.Get("use_account_email") != "on" {
		return false
	}
	return len(values["csrf_token"]) == 1 && len(values["username"]) == 1 && len(values["email"]) == 1 && len(values["notification_email"]) == 1
}

func sameNullableEmail(a, b sql.NullString) bool {
	return a.Valid == b.Valid && (!a.Valid || strings.EqualFold(a.String, b.String))
}

func nullableEmail(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

func stringPointer(value string) *string { return &value }

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

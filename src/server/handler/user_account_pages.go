package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

const userTokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var userTimezoneOptions = []string{
	"", "UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "America/Anchorage",
	"Europe/London", "Europe/Paris", "Europe/Berlin", "Asia/Kolkata", "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney", "Pacific/Auckland",
}

type userSettingsPageData struct {
	BaseTemplateData
	Category             string
	Settings             *store.UserSettings
	TorPreferenceAllowed bool
	TorPreferenceValue   string
	Timezones            []string
	NotificationGroups   []userNotificationGroupData
	Error                string
}

type userNotificationGroupData struct {
	LabelKey string
	Events   []userNotificationEventData
}

type userNotificationEventData struct {
	Name     string
	LabelKey string
	WebUI    bool
	Email    bool
	HasEmail bool
	Required bool
}

type userNotificationEventDefinition struct {
	name, group, labelKey      string
	webUIDefault, emailDefault bool
	hasEmail, required         bool
}

var userNotificationEventDefinitions = []userNotificationEventDefinition{
	{name: "profile_updated", group: "account", labelKey: "users.notifications.event.profile_updated", webUIDefault: true},
	{name: "welcome", group: "account", labelKey: "users.notifications.event.welcome", webUIDefault: true, emailDefault: true, hasEmail: true},
	{name: "email_verified", group: "account", labelKey: "users.notifications.event.email_verified", webUIDefault: true},
	{name: "session_expired", group: "sessions", labelKey: "users.notifications.event.session_expired", webUIDefault: true},
	{name: "login_alert", group: "security", labelKey: "users.notifications.event.login_alert", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "security_alert", group: "security", labelKey: "users.notifications.event.security_alert", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "password_changed", group: "security", labelKey: "users.notifications.event.password_changed", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "2fa_enabled", group: "security", labelKey: "users.notifications.event.2fa_enabled", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "2fa_disabled", group: "security", labelKey: "users.notifications.event.2fa_disabled", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "token_regenerated", group: "security", labelKey: "users.notifications.event.token_regenerated", webUIDefault: true, emailDefault: true, hasEmail: true, required: true},
	{name: "api_token_created", group: "security", labelKey: "users.notifications.event.token_created", webUIDefault: true},
	{name: "api_token_revoked", group: "security", labelKey: "users.notifications.event.token_revoked", webUIDefault: true},
	{name: "recovery_key_used", group: "security", labelKey: "users.notifications.event.recovery_key_used", webUIDefault: true, required: true},
	{name: "account_suspended", group: "account", labelKey: "users.notifications.event.account_suspended", webUIDefault: true},
	{name: "password_reset_required", group: "account", labelKey: "users.notifications.event.password_reset_required", webUIDefault: true},
	{name: "recovery_keys_low", group: "security", labelKey: "users.notifications.event.recovery_keys_low", webUIDefault: true},
}

type userTokenPageData struct {
	BaseTemplateData
	Tokens      []store.UserAPIToken
	NewToken    string
	TokenAction string
	Error       string
}

type userTokenReveal struct {
	userID  string
	token   string
	expires time.Time
}

const userTokenRevealCookiePrefix = "user_token_view_"

func (rt *Router) issueUserTokenReveal(w http.ResponseWriter, r *http.Request, userID string, tokenID int64, token string) error {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	key := base64.RawURLEncoding.EncodeToString(nonce[:])
	name := userTokenRevealCookiePrefix + strconv.FormatInt(tokenID, 10)
	now := time.Now().UTC()
	rt.tokenRevealMu.Lock()
	if rt.tokenReveals == nil {
		rt.tokenReveals = make(map[string]userTokenReveal)
	}
	for existing, reveal := range rt.tokenReveals {
		if !reveal.expires.After(now) {
			delete(rt.tokenReveals, existing)
		}
	}
	rt.tokenReveals[key] = userTokenReveal{userID: userID, token: token, expires: now.Add(time.Minute)}
	rt.tokenRevealMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: name, Value: key, Path: "/users/tokens", MaxAge: 60, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (rt *Router) consumeUserTokenReveal(w http.ResponseWriter, r *http.Request, userID string) string {
	var token string
	for _, cookie := range r.Cookies() {
		if !strings.HasPrefix(cookie.Name, userTokenRevealCookiePrefix) {
			continue
		}
		name := cookie.Name
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/users/tokens", MaxAge: -1, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode})
		rt.tokenRevealMu.Lock()
		reveal, ok := rt.tokenReveals[cookie.Value]
		delete(rt.tokenReveals, cookie.Value)
		rt.tokenRevealMu.Unlock()
		if ok && reveal.userID == userID && reveal.expires.After(time.Now().UTC()) {
			token = reveal.token
		}
	}
	return token
}

// getCurrentUserAPI returns only the authenticated caller's account record.
func (rt *Router) getCurrentUserAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}
	settings, err := rt.db.GetUserSettings(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load account settings")
		return
	}
	accountID, err := accountIDJSON(rt.db, "user", user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"id": accountID, "username": user.Username, "email": user.Email, "role": user.Role,
		"verified": user.EmailVerified, "created_at": user.CreatedAt,
		"account": settings.Account, "privacy": settings.Privacy,
	}})
}

// serveUserSettingsPage renders one settings category for the signed-in user.
func (rt *Router) serveUserSettingsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	category := settingsCategory(r.URL.Path)
	settings, err := rt.db.GetUserSettings(userID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "users.settings.load_error"), http.StatusInternalServerError)
		return
	}
	data := rt.newUserSettingsPageData(r, category, settings, "")
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = "1"
	}
	renderTemplate(w, "user_settings", data)
}

// getUserSettingsAPI returns one flat PART 34 settings resource.
func (rt *Router) getUserSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	settings, err := rt.db.GetUserSettings(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load account settings")
		return
	}
	category := settingsCategory(r.URL.Path)
	settings.Notifications = effectiveUserNotificationSettings(settings.Notifications, rt.userEmailNotificationDefaults())
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": userSettingsCategoryData(settings, category)})
}

// saveUserSettings handles no-JavaScript form posts and the settings API PATCH.
func (rt *Router) saveUserSettings(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	settings, err := rt.db.GetUserSettings(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load account settings")
		return
	}
	previousTorPreference := settings.Privacy.UseTorNetwork
	var previousTorValue bool
	previousTorPreferenceSet := previousTorPreference != nil
	if previousTorPreference != nil {
		previousTorValue = *previousTorPreference
	}
	category := settingsCategory(r.URL.Path)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodPatch {
			respondError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if err := mergeUserSettingsPatch(r, category, settings); err != nil {
			respondError(w, userSettingsPatchErrorStatus(err), err.Error())
			return
		}
	} else {
		if r.Method != http.MethodPost {
			http.Error(w, rt.userAccountMessage(r, "error.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if err := mergeUserSettingsForm(r, category, settings); err != nil {
			data := rt.newUserSettingsPageData(r, category, settings, err.Error())
			renderTemplateStatus(w, "user_settings", data, http.StatusBadRequest)
			return
		}
	}
	if !rt.torConfig().AllowUserPreference && !sameBoolPreference(previousTorValue, previousTorPreferenceSet, settings.Privacy.UseTorNetwork) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusUnprocessableEntity, "Tor network preference is disabled by the server")
			return
		}
		data := rt.newUserSettingsPageData(r, category, settings, "Tor network preference is disabled by the server")
		renderTemplateStatus(w, "user_settings", data, http.StatusBadRequest)
		return
	}
	if err := validateUserSettings(settings); err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		data := rt.newUserSettingsPageData(r, category, settings, err.Error())
		renderTemplateStatus(w, "user_settings", data, http.StatusBadRequest)
		return
	}
	if err := rt.db.UpdateUserSettings(userID, settings); err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusInternalServerError, "unable to save account settings")
			return
		}
		http.Error(w, rt.userAccountMessage(r, "users.settings.save_error"), http.StatusInternalServerError)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		settings.Notifications = effectiveUserNotificationSettings(settings.Notifications, rt.userEmailNotificationDefaults())
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": userSettingsCategoryData(settings, category)})
		return
	}
	http.Redirect(w, r, settingsCategoryPath(category)+"?saved=1", http.StatusSeeOther)
}

func userSettingsPatchErrorStatus(err error) int {
	message := err.Error()
	if message == "invalid settings request" {
		return http.StatusBadRequest
	}
	if message == "settings request is too large" {
		return http.StatusRequestEntityTooLarge
	}
	if strings.HasPrefix(message, "unknown ") || strings.Contains(message, "must include a setting") {
		return http.StatusBadRequest
	}
	return http.StatusUnprocessableEntity
}

func sameBoolPreference(previous bool, previousSet bool, current *bool) bool {
	if !previousSet || current == nil {
		return !previousSet && current == nil
	}
	return previous == *current
}

func (rt *Router) userAccountMessage(r *http.Request, key string) string {
	if rt.i18n == nil {
		return key
	}
	return rt.i18n.Translate(key, rt.i18n.DetectLanguage(r))
}

func (rt *Router) userEmailNotificationDefaults() map[string]bool {
	if rt.cfg == nil {
		return nil
	}
	return rt.cfg.Server.Notifications.Email.Events
}

// serveUserTokensPage lists only the signed-in user's API token metadata.
func (rt *Router) serveUserTokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	tokens, err := rt.db.ListUserAPITokens(userID)
	if err != nil {
		http.Error(w, rt.userAccountMessage(r, "error.server"), http.StatusInternalServerError)
		return
	}
	data := userTokenPageData{BaseTemplateData: newBaseData(rt, r), Tokens: tokens, NewToken: rt.consumeUserTokenReveal(w, r, userID), TokenAction: "rotated"}
	data.MetaTitle = data.T("users.tokens.title")
	if r.URL.Query().Get("revoked") == "1" {
		data.FlashSuccess = "1"
	}
	renderTemplate(w, "user_tokens", data)
}

// listUserTokensAPI lists only token metadata for the authenticated user.
func (rt *Router) listUserTokensAPI(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tokens, err := rt.db.ListUserAPITokens(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load API tokens")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tokens})
}

// createUserToken creates a scoped token and returns its plaintext exactly once.
func (rt *Router) createUserToken(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var request struct {
		Name       string `json:"name"`
		Scope      string `json:"scope"`
		Expiration string `json:"expiration"`
		ExpiresOn  string `json:"expires_on"`
	}
	if err := decodeUserTokenRequest(w, r, &request); err != nil {
		rt.writeUserTokenError(w, r, http.StatusBadRequest, "invalid token request")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" {
		request.Name = "default"
	}
	if utf8.RuneCountInString(request.Name) > 100 {
		rt.writeUserTokenError(w, r, http.StatusBadRequest, "token name must be 100 characters or fewer")
		return
	}
	if isReservedLoginAPITokenName(request.Name) {
		rt.writeUserTokenError(w, r, http.StatusBadRequest, "token name is reserved")
		return
	}
	if request.Scope == "" {
		request.Scope = "global"
	}
	if request.Scope != "global" && request.Scope != "read-write" && request.Scope != "read" {
		rt.writeUserTokenError(w, r, http.StatusBadRequest, "scope must be global, read-write, or read")
		return
	}
	expiresAt, err := parseUserTokenExpiry(request.Expiration, request.ExpiresOn)
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	rawToken, err := generateUserAPIToken()
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to generate API token")
		return
	}
	hash := sha256.Sum256([]byte(rawToken))
	token := &store.UserAPIToken{Name: request.Name, TokenPrefix: rawToken[:8], TokenLast4: rawToken[len(rawToken)-4:], Scope: request.Scope, ExpiresAt: expiresAt, CreatedAt: time.Now().UTC()}
	if err := rt.db.CreateUserAPIToken(token, hex.EncodeToString(hash[:]), userID); err != nil {
		if err == store.ErrDuplicateTokenName {
			rt.writeUserTokenError(w, r, http.StatusConflict, err.Error())
		} else {
			rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to save API token")
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
		respondJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": rawToken, "metadata": token}})
		return
	}
	tokens, err := rt.db.ListUserAPITokens(userID)
	if err != nil {
		tokens = []store.UserAPIToken{*token}
	}
	w.Header().Set("Cache-Control", "no-store")
	data := userTokenPageData{BaseTemplateData: newBaseData(rt, r), Tokens: tokens, NewToken: rawToken, TokenAction: "created"}
	data.MetaTitle = data.T("users.tokens.title")
	renderTemplateStatus(w, "user_tokens", data, http.StatusCreated)
}

func decodeUserTokenRequest(w http.ResponseWriter, r *http.Request, target any) error {
	if isJSONRequest(r) {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			return err
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return fmt.Errorf("invalid token request")
		}
		return nil
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	allowed := map[string]bool{"name": true, "scope": true, "expiration": true, "expires_on": true, "csrf_token": true}
	for key := range r.PostForm {
		if !allowed[key] {
			return fmt.Errorf("unknown token field")
		}
	}
	return decodeRequest(r, target)
}

func (rt *Router) writeUserTokenError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondError(w, status, message)
		return
	}
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, rt.userAccountMessage(r, "error.unauthorized"), http.StatusUnauthorized)
		return
	}
	tokens, err := rt.db.ListUserAPITokens(userID)
	if err != nil {
		tokens = nil
	}
	w.Header().Set("Cache-Control", "no-store, private")
	data := userTokenPageData{BaseTemplateData: newBaseData(rt, r), Tokens: tokens, Error: message}
	data.MetaTitle = data.T("users.tokens.title")
	renderTemplateStatus(w, "user_tokens", data, status)
}

// rotateUserToken issues a replacement secret while retaining the token's scope
// and expiration settings.
func (rt *Router) rotateUserToken(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		rt.writeUserTokenError(w, r, http.StatusNotFound, "token not found")
		return
	}
	token, err := rt.db.GetUserAPIToken(userID, id)
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusNotFound, "token not found")
		return
	}
	rawToken, err := generateUserAPIToken()
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to generate API token")
		return
	}
	hash := sha256.Sum256([]byte(rawToken))
	updated, err := rt.db.RotateUserAPIToken(userID, id, hex.EncodeToString(hash[:]), rawToken[:8], rawToken[len(rawToken)-4:])
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to rotate API token")
		return
	}
	if !updated {
		rt.writeUserTokenError(w, r, http.StatusNotFound, "token not found")
		return
	}
	token.TokenPrefix = rawToken[:8]
	token.LastUsedAt = nil
	token.CreatedAt = time.Now().UTC()
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": strconv.FormatInt(token.ID, 10), "token": rawToken}})
		return
	}
	if err := rt.issueUserTokenReveal(w, r, userID, token.ID, rawToken); err != nil {
		rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to prepare one-time token reveal")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

// getUserTokenAPI returns one token's metadata when it belongs to the caller.
func (rt *Router) getUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		rt.writeUserTokenError(w, r, http.StatusNotFound, "token not found")
		return
	}
	token, err := rt.db.GetUserAPIToken(userID, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "token not found")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": token})
}

// revokeUserToken revokes one token after an owner-scoped lookup.
func (rt *Router) revokeUserToken(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		respondError(w, http.StatusNotFound, "token not found")
		return
	}
	deleted, err := rt.db.DeleteUserAPIToken(userID, id)
	if err != nil {
		rt.writeUserTokenError(w, r, http.StatusInternalServerError, "unable to revoke API token")
		return
	}
	if !deleted {
		rt.writeUserTokenError(w, r, http.StatusNotFound, "token not found")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": "token revoked"}})
		return
	}
	http.Redirect(w, r, "/users/tokens?revoked=1", http.StatusSeeOther)
}

func generateUserAPIToken() (string, error) {
	var token strings.Builder
	token.Grow(len("usr_") + 32)
	token.WriteString("usr_")
	var random [64]byte
	for token.Len() < len("usr_")+32 {
		if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
			return "", err
		}
		for _, value := range random {
			if value >= 248 {
				continue
			}
			token.WriteByte(userTokenAlphabet[int(value)%len(userTokenAlphabet)])
			if token.Len() == len("usr_")+32 {
				break
			}
		}
	}
	return token.String(), nil
}

func isReservedLoginAPITokenName(name string) bool {
	return name == "login" || strings.HasPrefix(name, "login-")
}

func parseUserTokenExpiry(option, customDate string) (*time.Time, error) {
	now := time.Now().UTC()
	var expiry time.Time
	switch option {
	case "", "never":
		return nil, nil
	case "7days":
		expiry = now.Add(7 * 24 * time.Hour)
	case "1month":
		expiry = now.Add(30 * 24 * time.Hour)
	case "6months":
		expiry = now.Add(180 * 24 * time.Hour)
	case "1year":
		expiry = now.Add(365 * 24 * time.Hour)
	case "custom":
		parsed, err := time.Parse("2006-01-02", customDate)
		if err != nil {
			return nil, fmt.Errorf("custom expiration date must use YYYY-MM-DD")
		}
		expiry = time.Date(parsed.Year(), parsed.Month(), parsed.Day(), 23, 59, 59, 0, time.UTC)
	default:
		return nil, fmt.Errorf("expiration must be never, 7days, 1month, 6months, 1year, or custom")
	}
	if !expiry.After(now) {
		return nil, fmt.Errorf("expiration date must be in the future")
	}
	return &expiry, nil
}

func settingsCategory(path string) string {
	path = strings.TrimSuffix(path, "/")
	switch {
	case strings.HasSuffix(path, "/users/settings/privacy"):
		return "privacy"
	case strings.HasSuffix(path, "/users/settings/notifications"), strings.HasSuffix(path, "/users/notifications/preferences"):
		return "notifications"
	case strings.HasSuffix(path, "/users/settings/appearance"):
		return "appearance"
	default:
		return "account"
	}
}

func userSettingsCategoryData(settings *store.UserSettings, category string) map[string]any {
	data, _ := json.Marshal(settings)
	var categories map[string]map[string]any
	_ = json.Unmarshal(data, &categories)
	result := make(map[string]any)
	for field := range settingsAllowedFields(category) {
		if value, exists := categories[category][field]; exists {
			result[field] = value
		}
	}
	if category == "account" && settings.Account.Timezone == "" {
		result["timezone"] = nil
	}
	return result
}

func (rt *Router) newUserSettingsPageData(r *http.Request, category string, settings *store.UserSettings, pageError string) userSettingsPageData {
	data := userSettingsPageData{
		BaseTemplateData:     newBaseData(rt, r),
		Category:             category,
		Settings:             settings,
		TorPreferenceAllowed: rt.torConfig().AllowUserPreference,
		Timezones:            userTimezoneOptions,
		Error:                pageError,
	}
	if settings != nil && settings.Privacy.UseTorNetwork != nil {
		data.TorPreferenceValue = strconv.FormatBool(*settings.Privacy.UseTorNetwork)
	}
	if rt.i18n != nil {
		data.MetaTitle = rt.i18n.Translate("users.settings.title."+category, data.Lang)
	}
	if category == "notifications" && settings != nil {
		data.NotificationGroups = userNotificationGroups(settings.Notifications, rt.userEmailNotificationDefaults())
	}
	return data
}

func userNotificationGroups(settings store.UserNotificationSettings, emailDefaults map[string]bool) []userNotificationGroupData {
	settings = canonicalizeLegacyUserNotificationSettings(settings)
	groups := []userNotificationGroupData{}
	groupIndex := map[string]int{}
	for _, definition := range userNotificationEventDefinitions {
		index, exists := groupIndex[definition.group]
		if !exists {
			label := "users.notifications.category." + definition.group
			index = len(groups)
			groupIndex[definition.group] = index
			groups = append(groups, userNotificationGroupData{LabelKey: label})
		}
		webUI, exists := settings.WebUI[definition.name]
		if !exists {
			webUI = definition.webUIDefault
		}
		email, exists := settings.Email[definition.name]
		if !exists {
			email = definition.emailDefault
			if configuredDefault, configured := emailDefaults[definition.name]; configured {
				email = configuredDefault
			}
		}
		if definition.required {
			webUI = true
			email = true
		}
		groups[index].Events = append(groups[index].Events, userNotificationEventData{
			Name: definition.name, LabelKey: definition.labelKey, WebUI: webUI,
			Email: email, HasEmail: definition.hasEmail, Required: definition.required,
		})
	}
	return groups
}

func effectiveUserNotificationSettings(settings store.UserNotificationSettings, emailDefaults map[string]bool) store.UserNotificationSettings {
	settings = canonicalizeLegacyUserNotificationSettings(settings)
	effective := store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}}
	for _, definition := range userNotificationEventDefinitions {
		webUI, exists := settings.WebUI[definition.name]
		if !exists {
			webUI = definition.webUIDefault
		}
		email, exists := settings.Email[definition.name]
		if !exists {
			email = definition.emailDefault
			if configuredDefault, configured := emailDefaults[definition.name]; configured {
				email = configuredDefault
			}
		}
		if definition.required {
			webUI = true
			email = true
		}
		effective.WebUI[definition.name] = webUI
		if definition.hasEmail {
			effective.Email[definition.name] = email
		}
	}
	return effective
}

func canonicalizeLegacyUserNotificationSettings(settings store.UserNotificationSettings) store.UserNotificationSettings {
	settings.WebUI = cloneNotificationPreferences(settings.WebUI)
	settings.Email = cloneNotificationPreferences(settings.Email)
	for legacy, canonical := range map[string]string{"token_created": "api_token_created", "token_revoked": "api_token_revoked"} {
		if _, exists := settings.WebUI[canonical]; !exists {
			if value, exists := settings.WebUI[legacy]; exists {
				settings.WebUI[canonical] = value
			}
		}
		delete(settings.WebUI, legacy)
		if _, exists := settings.Email[canonical]; !exists {
			if value, exists := settings.Email[legacy]; exists {
				settings.Email[canonical] = value
			}
		}
		delete(settings.Email, legacy)
	}
	return settings
}

func cloneNotificationPreferences(source map[string]bool) map[string]bool {
	cloned := make(map[string]bool, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func userNotificationDefinition(name string) (userNotificationEventDefinition, bool) {
	for _, definition := range userNotificationEventDefinitions {
		if definition.name == name {
			return definition, true
		}
	}
	return userNotificationEventDefinition{}, false
}

func settingsCategoryPath(category string) string {
	if category == "account" {
		return "/users/settings"
	}
	return "/users/settings/" + category
}

func mergeUserSettingsForm(r *http.Request, category string, settings *store.UserSettings) error {
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("invalid settings form")
	}
	if category == "notifications" {
		for key := range r.Form {
			if key == "csrf_token" {
				continue
			}
			if !strings.HasPrefix(key, "webui_") && !strings.HasPrefix(key, "email_") {
				return fmt.Errorf("unexpected notification setting")
			}
			channel, name, _ := strings.Cut(key, "_")
			definition, ok := userNotificationDefinition(name)
			if !ok || definition.required || (channel == "email" && !definition.hasEmail) {
				return fmt.Errorf("unknown or required notification setting")
			}
		}
		settings.Notifications = store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}}
		for _, definition := range userNotificationEventDefinitions {
			if definition.required {
				continue
			}
			webUI, err := config.ParseBool(r.Form.Get("webui_"+definition.name), false)
			if err != nil {
				return fmt.Errorf("invalid notification preference")
			}
			settings.Notifications.WebUI[definition.name] = webUI
			if definition.hasEmail {
				email, err := config.ParseBool(r.Form.Get("email_"+definition.name), false)
				if err != nil {
					return fmt.Errorf("invalid notification preference")
				}
				settings.Notifications.Email[definition.name] = email
			}
		}
		return nil
	}
	allowed := settingsAllowedFields(category)
	for key := range r.Form {
		if key == "csrf_token" {
			continue
		}
		if !allowed[key] {
			return fmt.Errorf("unexpected %s setting", key)
		}
	}
	current, err := marshalSettingsCategories(settings)
	if err != nil {
		return fmt.Errorf("unable to read current settings")
	}
	patch := map[string]map[string]any{category: {}}
	for field := range allowed {
		if strings.HasPrefix(field, "csrf") {
			continue
		}
		if field == "use_tor_network" {
			if !r.Form.Has(field) {
				continue
			}
			value := r.Form.Get(field)
			if value == "" {
				patch[category][field] = nil
			} else {
				parsed, err := config.ParseBool(value, false)
				if err != nil {
					return fmt.Errorf("invalid value for %s", field)
				}
				patch[category][field] = parsed
			}
		} else if isUserSettingBoolean(field) {
			value, err := config.ParseBool(r.Form.Get(field), false)
			if err != nil {
				return fmt.Errorf("invalid value for %s", field)
			}
			patch[category][field] = value
		} else {
			patch[category][field] = r.Form.Get(field)
		}
	}
	return mergeSettingsMaps(current, patch, settings)
}

func mergeUserSettingsPatch(r *http.Request, category string, settings *store.UserSettings) error {
	if r.ContentLength > 64*1024 {
		return fmt.Errorf("settings request is too large")
	}
	limited := &io.LimitedReader{R: r.Body, N: 64*1024 + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if err := decoder.Decode(&fields); err != nil {
		return fmt.Errorf("invalid settings request")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("invalid settings request")
	}
	if limited.N == 0 {
		return fmt.Errorf("settings request is too large")
	}
	if len(fields) == 0 {
		return fmt.Errorf("settings request must include a setting")
	}
	current, err := marshalSettingsCategories(settings)
	if err != nil {
		return fmt.Errorf("unable to read current settings")
	}
	allowed := settingsAllowedFields(category)
	converted := map[string]map[string]any{category: {}}
	for field, raw := range fields {
		if category == "account" && field == "email" {
			return fmt.Errorf("email changes require the account email verification flow")
		}
		if !allowed[field] {
			return fmt.Errorf("unknown %s setting", field)
		}
		var value any
		if category == "notifications" {
			var channel map[string]json.RawMessage
			if err := json.Unmarshal(raw, &channel); err != nil || (field != "webui" && field != "email") {
				return fmt.Errorf("invalid notification channel")
			}
			normalized := make(map[string]any, len(channel))
			for name, rawEnabled := range channel {
				definition, known := userNotificationDefinition(name)
				if !known || definition.required || (field == "email" && !definition.hasEmail) {
					return fmt.Errorf("invalid notification preference")
				}
				enabled, err := parseJSONBoolean(rawEnabled, false)
				if err != nil {
					return fmt.Errorf("invalid notification preference")
				}
				normalized[name] = enabled
			}
			value = normalized
		} else if field == "use_tor_network" {
			var preference *bool
			if err := json.Unmarshal(raw, &preference); err != nil {
				return fmt.Errorf("invalid value for %s", field)
			}
			value = preference
		} else if isUserSettingBoolean(field) {
			parsed, err := parseJSONBoolean(raw, false)
			if err != nil {
				return fmt.Errorf("invalid value for %s", field)
			}
			value = parsed
		} else if err := json.Unmarshal(raw, &value); err != nil {
			return fmt.Errorf("invalid value for %s", field)
		}
		if category == "account" && field == "timezone" && value == nil {
			value = ""
		}
		converted[category][field] = value
	}
	return mergeSettingsMaps(current, converted, settings)
}

func marshalSettingsCategories(settings *store.UserSettings) (map[string]map[string]any, error) {
	data, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	var categories map[string]map[string]any
	if err := json.Unmarshal(data, &categories); err != nil {
		return nil, err
	}
	return categories, nil
}

func mergeSettingsMaps(current, patch map[string]map[string]any, settings *store.UserSettings) error {
	for category, fields := range patch {
		if current[category] == nil {
			return fmt.Errorf("unknown settings category")
		}
		for key, value := range fields {
			if category == "notifications" {
				updates, ok := value.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid notification channel")
				}
				existing, _ := current[category][key].(map[string]any)
				if existing == nil {
					existing = map[string]any{}
				}
				for name, enabled := range updates {
					existing[name] = enabled
				}
				current[category][key] = existing
				continue
			}
			current[category][key] = value
		}
	}
	data, err := json.Marshal(current)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, settings)
}

func settingsAllowedFields(category string) map[string]bool {
	fields := map[string][]string{
		"account":       {"display_name", "bio", "location", "website", "timezone"},
		"privacy":       {"visibility", "show_email", "use_tor_network"},
		"notifications": {"webui", "email"},
		"appearance":    {"theme", "font_size", "reduce_motion", "date_format", "time_format"},
	}
	allowed := make(map[string]bool)
	for _, field := range fields[category] {
		allowed[field] = true
	}
	return allowed
}

func isUserSettingBoolean(field string) bool {
	switch field {
	case "show_email", "reduce_motion":
		return true
	default:
		return false
	}
}

func validateUserSettings(settings *store.UserSettings) error {
	settings.Account.DisplayName = strings.TrimSpace(settings.Account.DisplayName)
	settings.Account.Bio = strings.TrimSpace(settings.Account.Bio)
	settings.Account.Location = strings.TrimSpace(settings.Account.Location)
	settings.Account.Website = strings.TrimSpace(settings.Account.Website)
	settings.Account.Timezone = strings.TrimSpace(settings.Account.Timezone)
	for field, value := range map[string]string{"display_name": settings.Account.DisplayName, "bio": settings.Account.Bio, "location": settings.Account.Location} {
		limit := 100
		if field == "bio" {
			limit = 500
		}
		if utf8.RuneCountInString(value) > limit {
			return fmt.Errorf("%s must be %d characters or fewer", strings.ReplaceAll(field, "_", " "), limit)
		}
	}
	if len(settings.Account.Website) > 2048 {
		return fmt.Errorf("website must be 2048 characters or fewer")
	}
	if settings.Account.Website != "" {
		parsed, err := url.ParseRequestURI(settings.Account.Website)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("website must be a valid HTTPS URL")
		}
	}
	if len(settings.Account.Timezone) > 100 {
		return fmt.Errorf("timezone is too long")
	}
	if settings.Account.Timezone != "" {
		if _, err := time.LoadLocation(settings.Account.Timezone); err != nil {
			return fmt.Errorf("timezone must be a valid IANA timezone")
		}
	}
	switch settings.Appearance.DateFormat {
	case "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY":
	default:
		return fmt.Errorf("date format is invalid")
	}
	if settings.Appearance.TimeFormat != "auto" && settings.Appearance.TimeFormat != "12h" && settings.Appearance.TimeFormat != "24h" {
		return fmt.Errorf("time format must be auto, 12h or 24h")
	}
	if settings.Privacy.Visibility != "public" && settings.Privacy.Visibility != "private" {
		return fmt.Errorf("profile visibility must be public or private")
	}
	if settings.Notifications.WebUI == nil {
		settings.Notifications.WebUI = map[string]bool{}
	}
	if settings.Notifications.Email == nil {
		settings.Notifications.Email = map[string]bool{}
	}
	for name := range settings.Notifications.WebUI {
		definition, ok := userNotificationDefinition(name)
		if !ok || definition.required {
			return fmt.Errorf("unknown or required WebUI notification preference")
		}
	}
	for name := range settings.Notifications.Email {
		definition, ok := userNotificationDefinition(name)
		if !ok || definition.required || !definition.hasEmail {
			return fmt.Errorf("unknown or required email notification preference")
		}
	}
	if settings.Appearance.Theme != "dark" && settings.Appearance.Theme != "light" && settings.Appearance.Theme != "auto" {
		return fmt.Errorf("theme must be dark, light, or auto")
	}
	if settings.Appearance.FontSize != "small" && settings.Appearance.FontSize != "medium" && settings.Appearance.FontSize != "large" {
		return fmt.Errorf("font size must be small, medium, or large")
	}
	return nil
}

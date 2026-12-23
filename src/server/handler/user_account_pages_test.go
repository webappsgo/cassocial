package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestGetCurrentUserAPIOnlyReturnsCallerProfile(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "current", "private@example.invalid")
	user, err := db.GetUserByID(userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	rt := &Router{db: db}
	req := httptest.NewRequest("GET", "/api/v1/users", nil)
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, user.ID))
	response := httptest.NewRecorder()
	rt.getCurrentUserAPI(response, req)
	if response.Code != 200 {
		t.Fatalf("getCurrentUserAPI returned %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, ok := body["data"].(map[string]any)
	expectedID, err := accountIDJSON(db, "user", user.ID)
	if err != nil {
		t.Fatalf("resolve expected account ID: %v", err)
	}
	if numericID, ok := expectedID.(int64); ok {
		expectedID = float64(numericID)
	}
	if !ok || data["id"] != expectedID || data["email"] != user.Email {
		t.Fatalf("caller profile missing from response: %#v", body)
	}
	if _, ok := data["password_hash"]; ok {
		t.Fatal("profile response exposed a password hash")
	}
}

func TestGenerateUserAPITokenFormat(t *testing.T) {
	token, err := generateUserAPIToken()
	if err != nil {
		t.Fatalf("generateUserAPIToken: %v", err)
	}
	if !strings.HasPrefix(token, "usr_") || len(token) != 36 {
		t.Fatalf("token = %q; want usr_ plus 32 characters", token)
	}
	for _, char := range token[4:] {
		if !strings.ContainsRune(userTokenAlphabet, char) {
			t.Fatalf("token contains non-base62 character %q", char)
		}
	}
}

func TestCreateUserTokenRejectsReservedLoginNames(t *testing.T) {
	router := newTestRouter(t)
	userID := createTestUser(t, router.db, "reservedtokenuser", "reservedtokenuser@cassocial.invalid")
	for _, name := range []string{"login", "login-1234abcd"} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"`+name+`","scope":"read"}`))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
		response := httptest.NewRecorder()
		router.createUserToken(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("create user token with name %q returned %d, want 400: %s", name, response.Code, response.Body.String())
		}
	}
	tokens, err := router.db.ListUserAPITokens(userID)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("reserved login names created tokens: count=%d err=%v", len(tokens), err)
	}
}

func TestParseUserTokenExpiry(t *testing.T) {
	if expiry, err := parseUserTokenExpiry("never", ""); err != nil || expiry != nil {
		t.Fatalf("never expiry = %v, %v", expiry, err)
	}
	for _, option := range []string{"7days", "1month", "6months", "1year"} {
		expiry, err := parseUserTokenExpiry(option, "")
		if err != nil || expiry == nil || !expiry.After(time.Now()) {
			t.Fatalf("%s expiry = %v, %v", option, expiry, err)
		}
	}
	if _, err := parseUserTokenExpiry("custom", "not-a-date"); err == nil {
		t.Fatal("custom expiration accepted an invalid date")
	}
	if _, err := parseUserTokenExpiry("custom", time.Now().UTC().Add(-24*time.Hour).Format("2006-01-02")); err == nil {
		t.Fatal("custom expiration accepted a past date")
	}
}

func TestMergeUserSettingsPatchIsPartialAndRejectsUnknownFields(t *testing.T) {
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{DisplayName: "Keep me", Timezone: "UTC"},
		Privacy:       store.UserPrivacySettings{Visibility: "public"},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"},
	}
	r := httptest.NewRequest("PATCH", "/api/v1/users/settings/privacy", strings.NewReader(`{"visibility":"private","show_email":true}`))
	if err := mergeUserSettingsPatch(r, "privacy", settings); err != nil {
		t.Fatalf("mergeUserSettingsPatch: %v", err)
	}
	if settings.Account.DisplayName != "Keep me" || settings.Privacy.Visibility != "private" || !settings.Privacy.ShowEmail {
		t.Fatalf("patch did not merge as expected: %+v", settings)
	}
	r = httptest.NewRequest("PATCH", "/api/v1/users/settings/privacy", strings.NewReader(`{"unknown":true}`))
	if err := mergeUserSettingsPatch(r, "privacy", settings); err == nil {
		t.Fatal("patch accepted an unknown setting")
	}
	r = httptest.NewRequest("PATCH", "/api/v1/users/settings", strings.NewReader(`{"language":"fr"}`))
	if err := mergeUserSettingsPatch(r, "account", settings); err == nil {
		t.Fatal("patch accepted an account language; interface language belongs to visitor preferences")
	}
}

func TestMergeUserSettingsPatchParsesNullableTorPreference(t *testing.T) {
	settings := &store.UserSettings{}
	for _, test := range []struct {
		body string
		want *bool
	}{
		{body: `{"use_tor_network":true}`, want: boolPointer(true)},
		{body: `{"use_tor_network":false}`, want: boolPointer(false)},
		{body: `{"use_tor_network":null}`},
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/privacy", strings.NewReader(test.body))
		if err := mergeUserSettingsPatch(request, "privacy", settings); err != nil {
			t.Fatalf("merge %s: %v", test.body, err)
		}
		if (settings.Privacy.UseTorNetwork == nil) != (test.want == nil) || (test.want != nil && *settings.Privacy.UseTorNetwork != *test.want) {
			t.Fatalf("preference after %s = %v, want %v", test.body, settings.Privacy.UseTorNetwork, test.want)
		}
	}
}

func boolPointer(value bool) *bool { return &value }

func TestUsersPatchCompatibilityRouteUpdatesAccountSettings(t *testing.T) {
	router := newTestRouter(t)
	if router.SetupRoutes() == nil {
		t.Fatal("router setup returned nil")
	}
	registered := false
	for _, route := range router.routeRegistry.List() {
		if route.Method == http.MethodPatch && route.Path == "/api/v1/users" {
			registered = true
			break
		}
	}
	if !registered {
		t.Fatal("PATCH /api/v1/users was not registered")
	}
	userID := createTestUser(t, router.db, "users-patch", "users-patch@example.invalid")
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{"display_name":"Updated","timezone":"Europe/Berlin"}`))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	router.saveUserSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH /users returned %d: %s", response.Code, response.Body.String())
	}
	settings, err := router.db.GetUserSettings(userID)
	if err != nil || settings.Account.DisplayName != "Updated" || settings.Account.Timezone != "Europe/Berlin" {
		t.Fatalf("saved account settings = %#v, err=%v", settings, err)
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode full account response: %v", err)
	}
	for _, field := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if _, ok := envelope.Data[field]; !ok {
			t.Errorf("PATCH /users response omitted account field %q: %#v", field, envelope.Data)
		}
	}
	for _, test := range []struct {
		body string
		want int
	}{{body: `{"unknown":true}`, want: http.StatusBadRequest}, {body: `{"email":"new@example.invalid"}`, want: http.StatusUnprocessableEntity}} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(test.body))
		request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
		response := httptest.NewRecorder()
		router.saveUserSettings(response, request)
		if response.Code != test.want {
			t.Errorf("PATCH /users with %s returned %d, want %d", test.body, response.Code, test.want)
		}
	}
}

func TestUserSettingsAPIShapesAreFlatAndCategoryScoped(t *testing.T) {
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{DisplayName: "User", Bio: "Bio", Location: "Earth", Website: "https://example.invalid", Timezone: "UTC"},
		Privacy:       store.UserPrivacySettings{Visibility: "public", ShowEmail: false},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"},
	}
	for _, test := range []struct {
		category string
		want     []string
	}{
		{"account", []string{"bio", "display_name", "location", "timezone", "website"}},
		{"privacy", []string{"show_email", "use_tor_network", "visibility"}},
		{"appearance", []string{"date_format", "font_size", "reduce_motion", "theme", "time_format"}},
		{"notifications", []string{"email", "webui"}},
	} {
		data := userSettingsCategoryData(settings, test.category)
		if len(data) != len(test.want) {
			t.Fatalf("%s settings returned %d fields, want %d: %#v", test.category, len(data), len(test.want), data)
		}
		for _, field := range test.want {
			if _, ok := data[field]; !ok {
				t.Errorf("%s settings omit %q: %#v", test.category, field, data)
			}
		}
	}
	if got := settingsCategory("/api/v7/users/settings/privacy"); got != "privacy" {
		t.Fatalf("privacy API path category = %q", got)
	}
	if got := settingsCategory("/api/v7/users/notifications/preferences"); got != "notifications" {
		t.Fatalf("notification API path category = %q", got)
	}
}

func TestUserSettingsTimezoneAutoDetectUsesNullAndEmptyFormValue(t *testing.T) {
	settings := &store.UserSettings{Account: store.UserAccountSettings{Timezone: ""}}
	data := userSettingsCategoryData(settings, "account")
	if value, exists := data["timezone"]; !exists || value != nil {
		t.Fatalf("auto-detect timezone API value = %#v, exists=%v; want null", value, exists)
	}
	request := httptest.NewRequest("PATCH", "/api/v1/users/settings", strings.NewReader(`{"timezone":null}`))
	if err := mergeUserSettingsPatch(request, "account", settings); err != nil {
		t.Fatalf("clear timezone with null: %v", err)
	}
	if settings.Account.Timezone != "" {
		t.Fatalf("null timezone patch stored %q; want empty internal value", settings.Account.Timezone)
	}
	if len(userTimezoneOptions) == 0 || userTimezoneOptions[0] != "" {
		t.Fatalf("timezone Auto-detect form value = %#v; want empty", userTimezoneOptions)
	}
}

func TestGetUserSettingsAPIReturnsOnlyRequestedCategory(t *testing.T) {
	_, db := newTestProfileHandlers(t)
	userID := createTestUser(t, db, "settings-shape", "settings-shape@example.invalid")
	rt := &Router{db: db}
	for _, test := range []struct {
		path string
		want []string
	}{
		{"/api/v9/users/settings", []string{"bio", "display_name", "location", "timezone", "website"}},
		{"/api/v9/users/settings/privacy", []string{"show_email", "use_tor_network", "visibility"}},
		{"/api/v9/users/settings/appearance", []string{"date_format", "font_size", "reduce_motion", "theme", "time_format"}},
		{"/api/v9/users/notifications/preferences", []string{"email", "webui"}},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest("GET", test.path, nil)
			request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
			response := httptest.NewRecorder()
			rt.getUserSettingsAPI(response, request)
			if response.Code != 200 {
				t.Fatalf("settings API returned %d: %s", response.Code, response.Body.String())
			}
			var envelope struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode settings response: %v", err)
			}
			if len(envelope.Data) != len(test.want) {
				t.Fatalf("settings response fields = %#v; want %v", envelope.Data, test.want)
			}
			for _, field := range test.want {
				if _, exists := envelope.Data[field]; !exists {
					t.Errorf("settings response omitted %q: %#v", field, envelope.Data)
				}
			}
		})
	}
}

func TestNotificationSettingsUseEventChannelPreferences(t *testing.T) {
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{Timezone: "UTC"},
		Privacy:       store.UserPrivacySettings{Visibility: "public"},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"},
	}
	request := httptest.NewRequest("PATCH", "/api/v1/users/notifications/preferences", strings.NewReader(`{"webui":{"profile_updated":"no"},"email":{"welcome":"yes"}}`))
	if err := mergeUserSettingsPatch(request, "notifications", settings); err != nil {
		t.Fatalf("merge event notification preferences: %v", err)
	}
	if settings.Notifications.WebUI["profile_updated"] || !settings.Notifications.Email["welcome"] {
		t.Fatalf("event preferences were not merged: %+v", settings.Notifications)
	}
	request = httptest.NewRequest("PATCH", "/api/v1/users/settings/privacy", strings.NewReader(`{"show_email":"yes"}`))
	if err := mergeUserSettingsPatch(request, "privacy", settings); err != nil {
		t.Fatalf("merge alternate boolean vocabulary: %v", err)
	}
	if !settings.Privacy.ShowEmail {
		t.Fatal("alternate JSON boolean was not parsed as true")
	}
	for _, body := range []string{
		`{"email":{"login_alert":false}}`,
		`{"webui":{"unknown_event":true}}`,
		`{"email":{"profile_updated":true}}`,
	} {
		request := httptest.NewRequest("PATCH", "/api/v1/users/notifications/preferences", strings.NewReader(body))
		if err := mergeUserSettingsPatch(request, "notifications", settings); err == nil {
			t.Fatalf("accepted invalid or required event preference: %s", body)
		}
	}
}

func TestNotificationSettingsFormSupportsNoJavaScriptSubmission(t *testing.T) {
	settings := &store.UserSettings{Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}}}
	request := httptest.NewRequest("POST", "/users/settings/notifications", strings.NewReader("webui_profile_updated=oui&email_welcome=on&webui_api_token_created=on"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := mergeUserSettingsForm(request, "notifications", settings); err != nil {
		t.Fatalf("merge notification form: %v", err)
	}
	if !settings.Notifications.WebUI["profile_updated"] || !settings.Notifications.Email["welcome"] || !settings.Notifications.WebUI["api_token_created"] {
		t.Fatalf("notification form preferences were not applied: %+v", settings.Notifications)
	}
	if _, exists := settings.Notifications.Email["login_alert"]; exists {
		t.Fatal("required security notification was persisted as a preference")
	}
}

func TestNotificationSettingsGroupSessionEventsAndKeepWebUIOnlyEventsOutOfEmail(t *testing.T) {
	groups := userNotificationGroups(store.UserNotificationSettings{}, nil)
	var sessionExpired, tokenCreated, recoveryUsed bool
	for _, group := range groups {
		for _, event := range group.Events {
			switch event.Name {
			case "session_expired":
				sessionExpired = group.LabelKey == "users.notifications.category.sessions" && !event.HasEmail
			case "api_token_created":
				tokenCreated = group.LabelKey == "users.notifications.category.security" && !event.HasEmail
			case "recovery_key_used":
				recoveryUsed = event.Required && !event.HasEmail
			}
		}
	}
	if !sessionExpired || !tokenCreated || !recoveryUsed {
		t.Fatalf("notification catalog missing expected groups/events: session=%t token=%t recovery=%t", sessionExpired, tokenCreated, recoveryUsed)
	}
}

func TestEffectiveNotificationSettingsMigratesLegacyTokenEventKeys(t *testing.T) {
	settings := store.UserNotificationSettings{
		WebUI: map[string]bool{"token_created": false, "token_revoked": true},
	}
	effective := effectiveUserNotificationSettings(settings, nil)
	if effective.WebUI["api_token_created"] || !effective.WebUI["api_token_revoked"] {
		t.Fatalf("canonical token event preferences = %+v", effective.WebUI)
	}
	if _, exists := effective.WebUI["token_created"]; exists {
		t.Fatalf("legacy token event key leaked into effective settings: %+v", effective.WebUI)
	}
	if settings.WebUI["token_created"] != false {
		t.Fatalf("legacy preference normalization mutated its input: %+v", settings.WebUI)
	}
}

func TestEffectiveNotificationSettingsUseServerDefaultsAndLockSecurityEvents(t *testing.T) {
	settings := store.UserNotificationSettings{
		WebUI: map[string]bool{"profile_updated": false, "login_alert": false},
		Email: map[string]bool{"welcome": false, "login_alert": false},
	}
	effective := effectiveUserNotificationSettings(settings, map[string]bool{"welcome": false})
	if effective.WebUI["profile_updated"] || !effective.WebUI["login_alert"] {
		t.Fatalf("effective WebUI preferences = %+v", effective.WebUI)
	}
	if effective.Email["welcome"] || !effective.Email["login_alert"] {
		t.Fatalf("effective email preferences = %+v", effective.Email)
	}
	if _, exists := effective.Email["profile_updated"]; exists {
		t.Fatal("WebUI-only event incorrectly received an email preference")
	}
}

func TestDateAndTimeFormatsAreAppearanceSettings(t *testing.T) {
	allowed := settingsAllowedFields("appearance")
	if !allowed["date_format"] || !allowed["time_format"] {
		t.Fatal("appearance settings do not accept date_format and time_format")
	}
	if settingsAllowedFields("account")["date_format"] || settingsAllowedFields("account")["time_format"] {
		t.Fatal("account settings unexpectedly accept appearance-only date/time formats")
	}
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{Timezone: "UTC"},
		Privacy:       store.UserPrivacySettings{Visibility: "public"},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"},
	}
	if err := validateUserSettings(settings); err != nil {
		t.Fatalf("auto date/time formats rejected: %v", err)
	}
}

func TestValidateUserSettingsRequiresHTTPSWebsite(t *testing.T) {
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{Website: "http://example.invalid"},
		Privacy:       store.UserPrivacySettings{Visibility: "public"},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"},
	}
	if err := validateUserSettings(settings); err == nil {
		t.Fatal("HTTP website URL was accepted")
	}
	settings.Account.Website = "https://example.invalid"
	if err := validateUserSettings(settings); err != nil {
		t.Fatalf("HTTPS website URL was rejected: %v", err)
	}
}

func TestValidateUserSettingsRejectsStoredRequiredNotificationOverrides(t *testing.T) {
	settings := &store.UserSettings{
		Account:       store.UserAccountSettings{Timezone: "UTC"},
		Privacy:       store.UserPrivacySettings{Visibility: "public"},
		Notifications: store.UserNotificationSettings{WebUI: map[string]bool{}, Email: map[string]bool{}},
		Appearance:    store.UserAppearanceSettings{Theme: "dark", FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"},
	}
	if err := validateUserSettings(settings); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	settings.Notifications.Email["login_alert"] = false
	if err := validateUserSettings(settings); err == nil {
		t.Fatal("stored override for a required security event was accepted")
	}
}

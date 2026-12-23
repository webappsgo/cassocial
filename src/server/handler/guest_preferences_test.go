package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestGuestPreferenceCookiesOmitSecureOnI2PRequests(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.i2p/server/preferences", nil)
	request = request.WithContext(server.WithI2PRequest(context.Background()))
	response := httptest.NewRecorder()
	setGuestCookie(response, request, "theme", "dark")
	expireGuestCookie(response, request, "lang")
	for _, cookie := range response.Result().Cookies() {
		if cookie.Secure {
			t.Errorf("I2P cookie %q unexpectedly has Secure", cookie.Name)
		}
	}
}

func TestDecodeGuestPreferenceCodeAcceptsSupportedForms(t *testing.T) {
	query := "theme=light&lang=fr"
	padded := base64.URLEncoding.EncodeToString([]byte(query))
	unpadded := base64.RawURLEncoding.EncodeToString([]byte(query))
	for _, input := range []string{
		query,
		"https://cassocial.example/server/preferences/sync/import?" + query,
		padded,
		unpadded,
	} {
		t.Run(input, func(t *testing.T) {
			values := decodeGuestPreferenceCode(input)
			if values.Get("theme") != "light" || values.Get("lang") != "fr" {
				t.Fatalf("decodeGuestPreferenceCode(%q) = %v", input, values)
			}
		})
	}
}

func TestMergeGuestPreferenceValuesUsesDirectValuesAndBounds(t *testing.T) {
	code := url.Values{"theme": {"light"}, "lang": {"fr"}, "ignored": {"x"}}
	direct := url.Values{"theme": {"dark"}}
	merged := mergeGuestPreferenceValues(direct, base64.RawURLEncoding.EncodeToString([]byte(code.Encode())))
	if merged.Get("theme") != "dark" || merged.Get("lang") != "fr" {
		t.Fatalf("merged preference values = %v, want direct theme and imported language", merged)
	}
	oversized := url.Values{"theme": {strings.Repeat("x", 65)}}
	if value := mergeGuestPreferenceValues(oversized, "").Get("theme"); len(value) != 65 {
		t.Fatalf("merge truncated an oversized input to %d bytes; validation must reject it", len(value))
	}
	if values := decodeGuestPreferenceCode(strings.Repeat("a", 2049)); len(values) != 0 {
		t.Fatalf("oversized code decoded to %v", values)
	}
}

func TestCanonicalGuestPreferenceQueryIsStableAndExcludesNonPreferences(t *testing.T) {
	document := guestPreferenceDocument{Theme: "dark", Lang: "en", Prefs: map[string]string{}}
	query := canonicalGuestPreferenceQuery(document)
	if query != "lang=en&theme=dark" {
		t.Fatalf("canonical query = %q, want sorted language and theme", query)
	}
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	decoded, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || string(decoded) != query {
		t.Fatalf("export code round trip = %q, %v", decoded, err)
	}
}

func TestGuestPreferenceRedirectRejectsUnsafeTargets(t *testing.T) {
	for _, target := range []string{"//evil.example", `/\evil.example`, "https://evil.example/path", "/safe\r\nLocation: https://evil.example"} {
		if got := validGuestRedirect(target); got != "" {
			t.Errorf("validGuestRedirect(%q) = %q, want rejection", target, got)
		}
	}
	for _, target := range []string{"/safe", "/safe?tab=theme"} {
		if got := validGuestRedirect(target); got != target {
			t.Errorf("validGuestRedirect(%q) = %q", target, got)
		}
	}
}

func TestGuestPreferenceConsentCookieRoundTripAndGate(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	response := httptest.NewRecorder()
	setConsentCookie(response, request, true, false)
	var consentCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			consentCookie = cookie
		}
	}
	if consentCookie == nil || consentCookie.HttpOnly || consentCookie.Path != "/" || consentCookie.MaxAge <= 0 || consentCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("consent cookie attributes = %#v", consentCookie)
	}
	request.AddCookie(consentCookie)
	consent := readCookieConsent(request)
	if consent == nil || !consent.Essential || !consent.Preferences || consent.Analytics {
		t.Fatalf("decoded consent = %#v", consent)
	}

	router := &Router{i18n: server.NewI18N("", "en"), cfg: &config.Config{}}
	form := url.Values{"theme": {"light"}}
	result := router.applyGuestPreferenceValues(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", nil), form)
	if !result.ConsentRequired || len(result.Applied) != 0 || len(result.Ignored) != 1 || result.Ignored[0] != "theme" {
		t.Fatalf("ungated preference result = %#v", result)
	}
}

func TestApplyGuestPreferencesIgnoresExcludedCredentialAndConsentFields(t *testing.T) {
	router := &Router{i18n: server.NewI18N("", "en"), cfg: &config.Config{}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import", nil)
	consentResponse := httptest.NewRecorder()
	setConsentCookie(consentResponse, request, true, false)
	for _, cookie := range consentResponse.Result().Cookies() {
		request.AddCookie(cookie)
	}
	values := url.Values{
		"theme":           {"light"},
		"cookie_consent":  {"{\"essential\":true}"},
		"cassocial_build": {"1.2.3-abcd"},
		"owner_token":     {"secret"},
		"user_session":    {"session-secret"},
	}
	response := httptest.NewRecorder()
	result := router.applyGuestPreferenceValues(response, request, values)
	if len(result.Applied) != 1 || result.Applied[0] != "theme" {
		t.Fatalf("applied values = %v, want only theme", result.Applied)
	}
	for _, ignored := range []string{"cassocial_build", "cookie_consent", "owner_token", "user_session"} {
		found := false
		for _, value := range result.Ignored {
			if value == ignored {
				found = true
			}
		}
		if !found {
			t.Errorf("ignored values %v do not include %q", result.Ignored, ignored)
		}
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != "theme" {
			t.Errorf("import wrote forbidden cookie %q", cookie.Name)
		}
	}
}

func TestGuestPreferenceImportReportsInvalidValuesAndPreservesAbsentCookies(t *testing.T) {
	router := &Router{i18n: server.NewI18N("", "en"), cfg: &config.Config{}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	consentResponse := httptest.NewRecorder()
	setConsentCookie(consentResponse, request, true, false)
	for _, cookie := range consentResponse.Result().Cookies() {
		request.AddCookie(cookie)
	}

	response := httptest.NewRecorder()
	result := router.applyGuestPreferenceValues(response, request, url.Values{
		"theme":                  {"purple"},
		"lang":                   {"zz-ZZ"},
		"cassocial_pref_sort":    {"contains spaces"},
		"cassocial_pref_bad key": {"value"},
		"unknown":                {"value"},
	})
	if len(result.Applied) != 0 || len(result.Ignored) != 5 {
		t.Fatalf("invalid import result = %#v; want no applied and five ignored values", result)
	}
	for _, key := range []string{"theme", "lang", "cassocial_pref_sort", "cassocial_pref_bad key", "unknown"} {
		if !containsString(result.Ignored, key) {
			t.Errorf("ignored values %v do not include %q", result.Ignored, key)
		}
	}
	if result.Lang != "de" {
		t.Fatalf("invalid import changed existing language: %q", result.Lang)
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatalf("invalid import wrote or deleted cookies: %v", response.Result().Cookies())
	}

	additiveRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import", nil)
	additiveRequest.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	for _, cookie := range consentResponse.Result().Cookies() {
		additiveRequest.AddCookie(cookie)
	}
	additiveResponse := httptest.NewRecorder()
	additive := router.applyGuestPreferenceValues(additiveResponse, additiveRequest, url.Values{"theme": {"light"}})
	if additive.Lang != "de" {
		t.Fatalf("additive import changed absent language: %q", additive.Lang)
	}
	for _, cookie := range additiveResponse.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatalf("additive import rewrote absent language cookie: %#v", cookie)
		}
	}
}

func TestResetGuestPreferencesPreservesCredentialCookiesAndClearsStorage(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "cassocial_build", "csrf_token", "admin_session", "owner_token", "dismissed_notice"} {
		request.AddCookie(&http.Cookie{Name: name, Value: "test"})
	}
	response := httptest.NewRecorder()
	router := &Router{cfg: &config.Config{}}
	router.resetGuestPreferences(response, request)
	if response.Code != http.StatusSeeOther || response.Body.Len() != 0 {
		t.Fatalf("reset response = %d body %q, want empty 303", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Clear-Site-Data"); got != `"storage"` {
		t.Fatalf("Clear-Site-Data = %q", got)
	}
	cleared := map[string]bool{}
	for _, cookie := range response.Result().Cookies() {
		if cookie.MaxAge <= 0 {
			cleared[cookie.Name] = true
		}
	}
	for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "cassocial_build", "dismissed_notice"} {
		if !cleared[name] {
			t.Errorf("reset did not expire %q", name)
		}
	}
	for _, name := range []string{"csrf_token", "admin_session", "owner_token"} {
		if cleared[name] {
			t.Errorf("reset expired credential cookie %q", name)
		}
	}
}

func TestGuestPreferenceCookieDoesNotSetSecureWithoutHTTPS(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://cassocial.example/server/preferences", nil)
	response := httptest.NewRecorder()
	setGuestCookie(response, request, "theme", "dark")
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Secure || cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].MaxAge <= 0 || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("guest preference cookie attributes = %#v", cookies)
	}
}

func TestGuestPreferenceExportImportRoundTrip(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.example.com/api/v1/server/preferences/sync", nil)
	consentResponse := httptest.NewRecorder()
	setConsentCookie(consentResponse, request, true, false)
	for _, cookie := range consentResponse.Result().Cookies() {
		request.AddCookie(cookie)
	}
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.AddCookie(&http.Cookie{Name: "cassocial_pref_sort", Value: "name"})

	export := httptest.NewRecorder()
	rt.apiGuestPreferenceSync(export, request)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			URL  string `json:"url"`
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(export.Body.Bytes(), &envelope); err != nil || !envelope.OK {
		t.Fatalf("export response = %q, err=%v", export.Body.String(), err)
	}
	parsed, err := url.Parse(envelope.Data.URL)
	if err != nil || parsed.Path != guestImportPath || parsed.Query().Get("theme") != "light" || parsed.Query().Get("cassocial_pref_sort") != "name" {
		t.Fatalf("export URL = %q, err=%v", envelope.Data.URL, err)
	}

	importRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?code="+url.QueryEscape(envelope.Data.Code), nil)
	for _, cookie := range request.Cookies() {
		importRequest.AddCookie(cookie)
	}
	importResponse := httptest.NewRecorder()
	rt.importGuestPreferences(importResponse, importRequest)
	if importResponse.Code != http.StatusOK {
		t.Fatalf("import status = %d body=%s", importResponse.Code, importResponse.Body.String())
	}
	got := map[string]string{}
	for _, cookie := range importResponse.Result().Cookies() {
		got[cookie.Name] = cookie.Value
	}
	for name, want := range map[string]string{"theme": "light", "lang": "fr", "cassocial_pref_sort": "name"} {
		if got[name] != want {
			t.Errorf("import cookie %s = %q, want %q; response cookies=%v", name, got[name], want, got)
		}
	}
}

func TestGuestPreferenceWebSavesRedirectForEmptyAndCodeOnlySubmissions(t *testing.T) {
	rt := newTestRouter(t)
	for _, test := range []struct {
		name string
		form url.Values
	}{
		{name: "empty", form: url.Values{}},
		{name: "invalid code", form: url.Values{"code": {"not-a-code"}}},
		{name: "code is not imported by preferences save", form: url.Values{"theme": {"light"}, "code": {base64.RawURLEncoding.EncodeToString([]byte("lang=fr"))}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, guestPreferencesPath, strings.NewReader(test.form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.name == "code is not imported by preferences save" {
				consentResponse := httptest.NewRecorder()
				setConsentCookie(consentResponse, request, true, false)
				for _, cookie := range consentResponse.Result().Cookies() {
					request.AddCookie(cookie)
				}
			}
			response := httptest.NewRecorder()
			rt.saveGuestPreferences(response, request)
			if response.Code != http.StatusSeeOther || response.Body.Len() != 0 {
				t.Fatalf("save response = %d body=%q", response.Code, response.Body.String())
			}
			if test.name == "code is not imported by preferences save" {
				if response.Result().Cookies()[0].Name != "theme" || response.Result().Cookies()[0].Value != "light" {
					t.Fatalf("valid direct preference was not saved: %v", response.Result().Cookies())
				}
				for _, cookie := range response.Result().Cookies() {
					if cookie.Name == "lang" {
						t.Fatal("POST /server/preferences imported its code field")
					}
				}
			}
		})
	}
}

func TestGuestPreferenceSyncPostImportsCodeAndTLSProxySetsSecureCookie(t *testing.T) {
	rt := newTestRouter(t)
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"127.0.0.1/32"}}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	query := url.Values{"theme": {"light"}, "lang": {"fr"}}.Encode()
	form := url.Values{"code": {base64.RawURLEncoding.EncodeToString([]byte(query))}}
	request := httptest.NewRequest(http.MethodPost, guestSyncPath, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.RemoteAddr = "127.0.0.1:12345"
	consentResponse := httptest.NewRecorder()
	setConsentCookie(consentResponse, request, true, false)
	for _, cookie := range consentResponse.Result().Cookies() {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	rt.saveGuestPreferences(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("sync POST status = %d body=%q", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if (cookie.Name == "theme" || cookie.Name == "lang") && !cookie.Secure {
			t.Errorf("TLS proxy cookie %q is not Secure: %#v", cookie.Name, cookie)
		}
	}
}

func TestGuestPreferencesPageRendersEditableControlsAndNoScriptReset(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, guestPreferencesPath, nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `name="csrf_token"`) || !strings.Contains(body, `name="theme"`) || !strings.Contains(body, `name="lang"`) || !strings.Contains(body, `popovertarget="reset-preferences"`) || !strings.Contains(body, `name="action" value="reset"`) {
		t.Fatalf("preferences page missing editable/CSRF/no-JS reset controls: status=%d body=%s", response.Code, body)
	}
	if !strings.Contains(body, `id="reset-preferences"`) || !strings.Contains(body, `popover`) || !strings.Contains(body, `type="submit"`) {
		t.Fatal("preferences page reset confirmation is not a native no-JavaScript form control")
	}
	headerStart := strings.Index(body, `<header class="site-header"`)
	headerEnd := strings.Index(body, `</header>`)
	if headerStart < 0 || headerEnd < headerStart {
		t.Fatal("preferences page is missing the shared public header")
	}
	if strings.Contains(body[headerStart:headerEnd], `class="theme-toggle-form`) {
		t.Fatal("preferences page duplicated its page-level theme controls in the header")
	}
}

func TestGuestPreferencesPageHidesDisabledAnalyticsCategory(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	rt.cfg.Server.Privacy.Cookies = config.PrivacyCookieConfig{AnalyticsEnabled: false, PreferencesEnabled: false}
	response := httptest.NewRecorder()
	rt.serveGuestPreferences(response, httptest.NewRequest(http.MethodGet, guestPreferencesPath, nil))
	if strings.Contains(response.Body.String(), `name="consent_analytics"`) {
		t.Fatal("preferences page offers an analytics category disabled by configuration")
	}
	if strings.Contains(response.Body.String(), `name="consent_preferences"`) {
		t.Fatal("preferences page offers a preferences category disabled by configuration")
	}
}

func TestGuestPreferenceSyncContentNegotiationAndImportForm(t *testing.T) {
	rt := newTestRouter(t)
	for _, test := range []struct {
		name      string
		accept    string
		userAgent string
		want      []string
	}{
		{name: "html", accept: "text/html", want: []string{`id="preference-export-url"`, `id="preference-export-code"`, `name="code"`, `data-copy=`, `action="/server/preferences/sync"`}},
		{name: "plain text", accept: "text/plain", want: []string{"URL: ", "Code: "}},
		{name: "json", accept: "application/json", want: []string{`"url":`, `"code":`}},
		{name: "exact media type", accept: "application/jsonp", want: []string{`id="preference-export-url"`}},
		{name: "zero quality is absent", accept: "text/plain;q=0", want: []string{`id="preference-export-url"`}},
		{name: "HTTP tool default", userAgent: "curl/8.0", want: []string{"URL: ", "Code: "}},
		{name: "JSON precedes plain text", accept: "text/plain, application/json", want: []string{`"url":`, `"code":`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://cassocial.example/server/preferences/sync", nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			response := httptest.NewRecorder()
			rt.serveGuestPreferenceSync(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("sync response = %d headers=%v", response.Code, response.Header())
			}
			for _, expected := range test.want {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("%s response missing %q: %s", test.name, expected, response.Body.String())
				}
			}
			if strings.Contains(test.want[0], `id="preference-export-url"`) {
				start := strings.Index(response.Body.String(), `<form method="POST" action="/server/preferences/sync"`)
				if start < 0 {
					t.Fatal("sync import form not found")
				}
				end := strings.Index(response.Body.String()[start:], "</form>")
				if end < 0 {
					t.Fatal("sync import form not closed")
				}
				form := response.Body.String()[start : start+end]
				if strings.Count(form, `type="submit"`) != 1 || !strings.Contains(form, `type="submit"`) {
					t.Fatalf("sync import form must have only one submit control: %s", form)
				}
				if strings.Count(response.Body.String(), `data-copy="`) != 2 {
					t.Fatalf("sync page has %d Copy controls, want two", strings.Count(response.Body.String(), `data-copy="`))
				}
			}
		})
	}
}

func TestGuestConsentFormParsesSharedBooleanVocabulary(t *testing.T) {
	rt := newTestRouter(t)
	values := url.Values{"consent_form": {"yes"}, "consent_preferences": {"oui"}, "consent_analytics": {"no"}}
	request := httptest.NewRequest(http.MethodPost, guestPreferencesPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.saveGuestPreferences(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("valid consent form status = %d body=%s", response.Code, response.Body.String())
	}
	consentRequest := httptest.NewRequest(http.MethodGet, guestPreferencesPath, nil)
	for _, cookie := range response.Result().Cookies() {
		consentRequest.AddCookie(cookie)
	}
	consent := readCookieConsent(consentRequest)
	if consent == nil || !consent.Preferences || consent.Analytics {
		t.Fatalf("consent value = %#v, want preferences enabled and analytics disabled", consent)
	}

	invalid := url.Values{"consent_form": {"on"}, "consent_preferences": {"maybe"}}
	request = httptest.NewRequest(http.MethodPost, guestPreferencesPath, strings.NewReader(invalid.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	rt.saveGuestPreferences(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("invalid consent boolean status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	consentRequest = httptest.NewRequest(http.MethodGet, guestPreferencesPath, nil)
	for _, cookie := range response.Result().Cookies() {
		consentRequest.AddCookie(cookie)
	}
	consent = readCookieConsent(consentRequest)
	if consent == nil || consent.Preferences {
		t.Fatalf("invalid consent preference was applied: %#v", consent)
	}

	response = httptest.NewRecorder()
	rt.serveGuestPreferences(response, httptest.NewRequest(http.MethodGet, guestPreferencesPath+"?consent_required=maybe", nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid boolean query status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestPublicConsentChoicesUseCanonicalFields(t *testing.T) {
	rt := newTestRouter(t)
	for _, test := range []struct {
		name       string
		form       url.Values
		wantPrefs  bool
		wantMetric bool
	}{
		{name: "accept", form: url.Values{"choice": {"accept"}}, wantPrefs: true, wantMetric: true},
		{name: "decline", form: url.Values{"choice": {"decline"}}},
		{name: "save", form: url.Values{"choice": {"save"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}}, wantPrefs: true, wantMetric: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(test.form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Referer", "https://example.test/profile")
			response := httptest.NewRecorder()
			rt.saveGuestPreferences(response, request)
			if response.Code != http.StatusSeeOther {
				t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
			}
			consentRequest := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, cookie := range response.Result().Cookies() {
				consentRequest.AddCookie(cookie)
			}
			consent := readCookieConsent(consentRequest)
			if consent == nil || consent.Preferences != test.wantPrefs || consent.Analytics != test.wantMetric {
				t.Fatalf("consent = %#v", consent)
			}
		})
	}
}

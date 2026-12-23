package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	commonhttputil "github.com/webappsgo/cassocial/src/common/httputil"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

const (
	guestPreferencesPath = "/server/preferences"
	guestSyncPath        = "/server/preferences/sync"
	guestImportPath      = "/server/preferences/sync/import"
	guestPreferenceTTL   = 365 * 24 * time.Hour
)

var guestPreferenceKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var guestPreferenceValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

type guestPreferencePageData struct {
	BaseTemplateData
	Theme              string
	Language           string
	DetectedLanguage   string
	Languages          []guestPreferenceLanguage
	PreferencesEnabled bool
	PreferencesAllowed bool
	AnalyticsAllowed   bool
	AnalyticsEnabled   bool
	CCPAAvailable      bool
	CCPAOptOut         bool
	ConsentRequired    bool
	BackURL            string
	ExportURL          string
	ExportCode         string
	MorePreferences    []guestPreferencePageLink
}

type guestPreferencePageLink struct {
	Path        string
	Title       string
	Description string
}

type guestPreferenceLanguage struct {
	Code string
	Name string
}

type guestPreferenceDocument struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url"`
	Code  string            `json:"code"`
}

type guestPreferenceResult struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

type guestPreferenceEnvelope struct {
	OK    bool `json:"ok"`
	Data  any  `json:"data,omitempty"`
	Error any  `json:"error,omitempty"`
}

type cookieConsent struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func (rt *Router) serveGuestPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		base := newBaseData(rt, r)
		base.MetaTitle = base.T("preferences.title")
		data := rt.guestPreferencesData(base, r)
		data.BackURL = rt.safeGuestRedirect(r, "/")
		consentRequired, err := config.ParseBool(r.URL.Query().Get("consent_required"), false)
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		data.ConsentRequired = consentRequired
		renderTemplate(w, "guest_preferences", data)
	case http.MethodPost:
		rt.saveGuestPreferences(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (rt *Router) serveGuestPreferenceSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	consentRequired, err := config.ParseBool(r.URL.Query().Get("consent_required"), false)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	state := rt.readGuestPreferences(r)
	document := guestPreferenceDocument{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs}
	query := canonicalGuestPreferenceQuery(document)
	document.Code = base64.RawURLEncoding.EncodeToString([]byte(query))
	if origin := rt.guestPreferenceOrigin(r); origin != "" {
		document.URL = origin + guestImportPath + "?" + query
	}
	switch commonhttputil.FrontendResponseFormat(r) {
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", document.URL, document.Code)
	case "json":
		writeGuestPreferenceJSON(w, http.StatusOK, guestPreferenceEnvelope{OK: true, Data: document})
	default:
		base := newBaseData(rt, r)
		base.MetaTitle = base.T("preferences.sync.title")
		data := rt.guestPreferencesData(base, r)
		data.PreferencesPage = false
		data.BackURL = guestPreferencesPath
		data.ConsentRequired = consentRequired
		data.ExportURL = document.URL
		data.ExportCode = document.Code
		renderTemplate(w, "guest_preferences_sync", data)
	}
}

func (rt *Router) apiGuestPreferences(w http.ResponseWriter, r *http.Request) {
	state := rt.readGuestPreferences(r)
	data := map[string]any{"theme": state.Theme, "lang": state.Lang, "prefs": state.Prefs}
	writeGuestPreferenceJSON(w, http.StatusOK, guestPreferenceEnvelope{OK: true, Data: data})
}

func (rt *Router) apiGuestPreferenceSync(w http.ResponseWriter, r *http.Request) {
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Set("Accept", "application/json")
	rt.serveGuestPreferenceSync(w, request)
}

func (rt *Router) importGuestPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	values := r.URL.Query()
	result := rt.applyGuestPreferenceValues(w, r, mergeGuestPreferenceValues(values, values.Get("code")))
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeGuestPreferenceJSON(w, http.StatusOK, guestPreferenceEnvelope{OK: true, Data: result})
		return
	}
	redirect := rt.safeGuestRedirect(r, "/")
	if result.ConsentRequired {
		redirect = addGuestQuery(redirect, "consent_required", "1")
	}
	redirectGuest(w, redirect)
}

func (rt *Router) saveGuestPreferences(w http.ResponseWriter, r *http.Request) {
	apiRequest := strings.HasPrefix(r.URL.Path, "/api/")
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	values, err := readGuestPreferenceValues(r, !apiRequest)
	if err != nil {
		if apiRequest {
			writeGuestPreferenceJSON(w, http.StatusBadRequest, guestPreferenceEnvelope{OK: false, Error: map[string]string{"code": "VALIDATION_FAILED", "message": "invalid preference input"}})
			return
		}
		values = url.Values{}
	}
	values = mergeGuestPreferenceValues(values, "")
	if !apiRequest && values.Get("action") == "reset" {
		rt.resetGuestPreferences(w, r)
		return
	}
	if !apiRequest && values.Get("action") == "cancel" {
		redirectGuest(w, rt.safeGuestRedirect(r, "/"))
		return
	}
	if !apiRequest && values.Get("choice") != "" {
		choice := values.Get("choice")
		if choice != "accept" && choice != "decline" && choice != "save" {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		preferences := choice == "accept"
		analytics := preferences
		previousConsent := readCookieConsent(r)
		if choice == "save" {
			preferences = values.Get("consent_preferences") == "on"
			analytics = values.Get("consent_analytics") == "on"
		}
		setConsentCookie(w, r, preferences, analytics)
		rt.logWebConsentUpdate(r, map[string]bool{"preferences": preferences, "analytics": analytics})
		withdrewConsent := choice == "decline" || (choice == "save" && previousConsent != nil && ((previousConsent.Preferences && !preferences) || (previousConsent.Analytics && !analytics)))
		if withdrewConsent {
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		}
		if !preferences {
			clearGuestPreferenceCookies(w, r)
		}
		redirectGuest(w, rt.safeGuestRedirect(r, "/"))
		return
	}
	if !apiRequest && r.URL.Path == guestSyncPath {
		codeValues := mergeGuestPreferenceValues(values, values.Get("code"))
		result := rt.applyGuestPreferenceValues(w, r, codeValues)
		redirect := rt.safeGuestRedirect(r, guestSyncPath)
		if result.ConsentRequired {
			redirect = addGuestQuery(redirect, "consent_required", "1")
		}
		redirectGuest(w, redirect)
		return
	}
	var consentOverride *bool
	consentForm := false
	if !apiRequest {
		consentForm, _ = config.ParseBool(values.Get("consent_form"), false)
	}
	if consentForm {
		current := readCookieConsent(r)
		preferencesAllowed := false
		analyticsAllowed := false
		if current != nil {
			preferencesAllowed = current.Preferences
			analyticsAllowed = current.Analytics
		}
		if values.Has("consent_preferences") {
			if value, parseErr := config.ParseBool(values.Get("consent_preferences"), false); parseErr == nil {
				preferencesAllowed = value
			} else if current == nil {
				preferencesAllowed = false
			}
		} else {
			preferencesAllowed = false
		}
		if values.Has("consent_analytics") {
			if value, parseErr := config.ParseBool(values.Get("consent_analytics"), false); parseErr == nil {
				analyticsAllowed = value
			}
		} else {
			analyticsAllowed = false
		}
		consentOverride = &preferencesAllowed
		analyticsAllowed = analyticsAllowed && analyticsCategoryAvailable(rt.cfg.Server)
		setConsentCookie(w, r, preferencesAllowed, analyticsAllowed)
		rt.logWebConsentUpdate(r, map[string]bool{"preferences": preferencesAllowed, "analytics": analyticsAllowed})
		if current != nil && ((current.Preferences && !preferencesAllowed) || (current.Analytics && !analyticsAllowed)) {
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		}
		if !preferencesAllowed {
			clearGuestPreferenceCookies(w, r)
		}
		if rt.cfg.Server.Privacy.Data.Sold {
			if ccpaOptOut, parseErr := config.ParseBool(values.Get("ccpa_opt_out"), false); parseErr == nil {
				if ccpaOptOut {
					setGuestCookie(w, r, "ccpa_opt_out", "true")
				} else {
					expireGuestCookie(w, r, "ccpa_opt_out")
				}
			}
		}
	}
	result := rt.applyGuestPreferenceValuesWithConsent(w, r, values, consentOverride)
	if apiRequest {
		if len(result.Applied) == 0 && !result.ConsentRequired {
			writeGuestPreferenceJSON(w, http.StatusBadRequest, guestPreferenceEnvelope{OK: false, Error: map[string]string{"code": "VALIDATION_FAILED", "message": "no valid preference values were supplied"}})
			return
		}
		writeGuestPreferenceJSON(w, http.StatusOK, guestPreferenceEnvelope{OK: true, Data: result})
		return
	}
	redirect := rt.safeGuestRedirect(r, "/")
	if result.ConsentRequired {
		redirect = addGuestQuery(redirect, "consent_required", "1")
	}
	redirectGuest(w, redirect)
}

func (rt *Router) saveCCPAOptOut(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Privacy.Data.Sold {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
		return
	}
	optOut, err := config.ParseBool(r.PostForm.Get("ccpa_opt_out"), false)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if optOut {
		setGuestCookie(w, r, "ccpa_opt_out", "true")
	} else {
		expireGuestCookie(w, r, "ccpa_opt_out")
	}
	redirectGuest(w, "/server/privacy#ccpa-opt-out")
}

func (rt *Router) resetGuestPreferences(w http.ResponseWriter, r *http.Request) {
	for _, cookie := range r.Cookies() {
		if isCredentialCookie(cookie.Name) {
			continue
		}
		expireGuestCookie(w, r, cookie.Name)
	}
	w.Header().Set("Clear-Site-Data", `"storage"`)
	redirectGuest(w, rt.safeGuestRedirect(r, "/"))
}

func clearGuestPreferenceCookies(w http.ResponseWriter, r *http.Request) {
	expireGuestCookie(w, r, "theme")
	expireGuestCookie(w, r, "lang")
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, "cassocial_pref_") {
			expireGuestCookie(w, r, cookie.Name)
		}
	}
}

func (rt *Router) readGuestPreferences(r *http.Request) guestPreferenceDocument {
	document := guestPreferenceDocument{Theme: "dark", Lang: rt.i18n.DetectLanguage(r), Prefs: map[string]string{}}
	consent := readCookieConsent(r)
	if consent != nil && consent.Preferences {
		if cookie, err := r.Cookie("theme"); err == nil && validGuestTheme(cookie.Value) {
			document.Theme = cookie.Value
		}
		if cookie, err := r.Cookie("lang"); err == nil {
			if language, ok := rt.validGuestLanguage(cookie.Value); ok {
				document.Lang = language
			}
		}
		for _, cookie := range r.Cookies() {
			if !strings.HasPrefix(cookie.Name, "cassocial_pref_") {
				continue
			}
			key := strings.TrimPrefix(cookie.Name, "cassocial_pref_")
			if guestPreferenceKeyPattern.MatchString(key) && guestPreferenceValuePattern.MatchString(cookie.Value) {
				document.Prefs[key] = cookie.Value
			}
		}
	}
	return document
}

func (rt *Router) guestPreferencesData(base BaseTemplateData, r *http.Request) guestPreferencePageData {
	state := rt.readGuestPreferences(r)
	consent := readCookieConsent(r)
	base.Theme = state.Theme
	base.Lang = state.Lang
	base.PreferencesPage = true
	data := guestPreferencePageData{
		BaseTemplateData: base,
		Theme:            state.Theme, Language: "", DetectedLanguage: state.Lang,
		PreferencesEnabled: privacyCookieCategoryOffered(rt.cfg.Server, "preferences"),
		PreferencesAllowed: consent != nil && consent.Preferences,
		AnalyticsAllowed:   consent != nil && consent.Analytics,
		AnalyticsEnabled:   analyticsCategoryAvailable(rt.cfg.Server),
		CCPAAvailable:      rt.cfg.Server.Privacy.Data.Sold,
		CCPAOptOut:         config.IsTruthy(guestCookieValue(r, "ccpa_opt_out")),
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		if language, ok := rt.validGuestLanguage(cookie.Value); ok {
			data.Language = language
		}
	}
	data.Languages = make([]guestPreferenceLanguage, 0)
	for _, code := range rt.i18n.GetAvailableLanguages() {
		tag, err := language.Parse(code)
		name := code
		if err == nil {
			if native := display.Self.Name(tag); native != "" {
				name = native
			}
		}
		data.Languages = append(data.Languages, guestPreferenceLanguage{Code: code, Name: name})
	}
	for _, page := range rt.registeredHubPages("preferences") {
		data.MorePreferences = append(data.MorePreferences, guestPreferencePageLink{
			Path: page.Path, Title: base.T(page.TitleKey), Description: base.T(page.DescriptionKey),
		})
	}
	return data
}

func (rt *Router) validGuestLanguage(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 35 {
		return "", false
	}
	available := make(map[string]string)
	for _, code := range rt.i18n.GetAvailableLanguages() {
		available[strings.ToLower(code)] = code
	}
	if canonical, ok := available[strings.ToLower(value)]; ok {
		return canonical, true
	}
	if tag, err := language.Parse(value); err == nil {
		base, _ := tag.Base()
		if canonical, ok := available[strings.ToLower(base.String())]; ok {
			return canonical, true
		}
	}
	return "", false
}

func (rt *Router) guestLanguagePinMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
			if language, ok := rt.validGuestLanguage(r.URL.Query().Get("lang")); ok {
				consent := readCookieConsent(r)
				if consent != nil && consent.Preferences {
					setGuestCookie(w, r, "lang", language)
				}
				request := r.Clone(r.Context())
				request.URL = new(url.URL)
				*request.URL = *r.URL
				query := request.URL.Query()
				query.Set("lang", language)
				request.URL.RawQuery = query.Encode()
				r = request
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) applyGuestPreferenceValues(w http.ResponseWriter, r *http.Request, values url.Values) guestPreferenceResult {
	return rt.applyGuestPreferenceValuesWithConsent(w, r, values, nil)
}

func (rt *Router) applyGuestPreferenceValuesWithConsent(w http.ResponseWriter, r *http.Request, values url.Values, consentOverride *bool) guestPreferenceResult {
	valid := map[string]string{}
	ignored := map[string]struct{}{}
	for key, entries := range values {
		if isGuestPreferenceControl(key) {
			continue
		}
		if key != "theme" && key != "lang" && !strings.HasPrefix(key, "cassocial_pref_") {
			ignored[key] = struct{}{}
			continue
		}
		if len(entries) == 0 || len(entries[0]) > 64 {
			ignored[key] = struct{}{}
			continue
		}
		value := entries[0]
		switch key {
		case "theme":
			if !validGuestTheme(value) {
				ignored[key] = struct{}{}
			} else {
				valid[key] = value
			}
		case "lang":
			if value == "" {
				valid[key] = ""
			} else if language, ok := rt.validGuestLanguage(value); ok {
				valid[key] = language
			} else {
				ignored[key] = struct{}{}
			}
		default:
			prefKey := strings.TrimPrefix(key, "cassocial_pref_")
			if guestPreferenceKeyPattern.MatchString(prefKey) && guestPreferenceValuePattern.MatchString(value) {
				valid[key] = value
			} else {
				ignored[key] = struct{}{}
			}
		}
	}
	consent := readCookieConsent(r)
	consentAllowed := consent != nil && consent.Preferences
	if consentOverride != nil {
		consentAllowed = *consentOverride
	}
	applied := []string{}
	consentRequired := false
	keys := make([]string, 0, len(valid))
	for key := range valid {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !consentAllowed {
			ignored[key] = struct{}{}
			consentRequired = true
			continue
		}
		if key == "lang" && valid[key] == "" {
			expireGuestCookie(w, r, "lang")
		} else {
			setGuestCookie(w, r, key, valid[key])
		}
		applied = append(applied, key)
	}
	ignoredNames := make([]string, 0, len(ignored))
	for key := range ignored {
		ignoredNames = append(ignoredNames, key)
	}
	sort.Strings(ignoredNames)
	state := rt.readGuestPreferences(r)
	for key, value := range valid {
		if containsString(applied, key) {
			switch key {
			case "theme":
				state.Theme = value
			case "lang":
				if value == "" {
					state.Lang = rt.i18n.DetectLanguage(r)
				} else {
					state.Lang = value
				}
			default:
				state.Prefs[strings.TrimPrefix(key, "cassocial_pref_")] = value
			}
		}
	}
	return guestPreferenceResult{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs, Applied: applied, Ignored: ignoredNames, ConsentRequired: consentRequired}
}

func (rt *Router) guestPreferenceOrigin(r *http.Request) string {
	return rt.buildURL(r, "")
}

func mergeGuestPreferenceValues(direct url.Values, rawCode string) url.Values {
	codeValues := decodeGuestPreferenceCode(rawCode)
	merged := url.Values{}
	add := func(values url.Values, onlyMissing bool) {
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if onlyMissing && merged.Has(key) {
				continue
			}
			entries := values[key]
			if len(entries) == 0 {
				continue
			}
			merged.Set(key, entries[0])
		}
	}
	add(direct, false)
	add(codeValues, true)
	trimmed := url.Values{}
	count := 0
	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range merged[key] {
			if count == 32 {
				return trimmed
			}
			trimmed.Add(key, value)
			count++
		}
	}
	return trimmed
}

func decodeGuestPreferenceCode(raw string) url.Values {
	if len(raw) > 2048 {
		return url.Values{}
	}
	value := strings.TrimSpace(raw)
	if at := strings.IndexByte(value, '?'); at >= 0 {
		value = value[at+1:]
	}
	withoutPadding := strings.TrimRight(value, "=")
	var query string
	if strings.Contains(withoutPadding, "=") {
		query = value
	} else {
		decoded, err := base64.RawURLEncoding.DecodeString(withoutPadding)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(value)
		}
		if err != nil {
			return url.Values{}
		}
		query = string(decoded)
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return url.Values{}
	}
	return values
}

func canonicalGuestPreferenceQuery(document guestPreferenceDocument) string {
	values := url.Values{}
	values.Set("theme", document.Theme)
	values.Set("lang", document.Lang)
	keys := make([]string, 0, len(document.Prefs))
	for key := range document.Prefs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values.Set("cassocial_pref_"+key, document.Prefs[key])
	}
	return values.Encode()
}

func (rt *Router) safeGuestRedirect(r *http.Request, fallback string) string {
	if candidate := validGuestRedirect(r.FormValue("redirect")); candidate != "" {
		canonicalCandidate := candidate
		if prefix := rt.requestBaseURL(r); prefix != "" && strings.HasPrefix(canonicalCandidate, prefix+"/") {
			canonicalCandidate = strings.TrimPrefix(canonicalCandidate, prefix)
		}
		if !isGuestRedirectAction(canonicalCandidate) {
			return candidate
		}
	}
	if referer := r.Referer(); referer != "" {
		parsed, err := url.Parse(referer)
		origin, originErr := url.Parse(rt.guestPreferenceOrigin(r))
		if err == nil && originErr == nil && parsed.IsAbs() && strings.EqualFold(parsed.Host, origin.Host) && strings.EqualFold(parsed.Scheme, origin.Scheme) {
			candidate := parsed.EscapedPath()
			if parsed.RawQuery != "" {
				candidate += "?" + parsed.RawQuery
			}
			canonicalCandidate := candidate
			if prefix := rt.requestBaseURL(r); prefix != "" && strings.HasPrefix(canonicalCandidate, prefix+"/") {
				canonicalCandidate = strings.TrimPrefix(canonicalCandidate, prefix)
			}
			if valid := validGuestRedirect(candidate); valid != "" && !isGuestRedirectAction(canonicalCandidate) {
				return valid
			}
		}
	}
	if fallback == guestSyncPath {
		return fallback
	}
	return "/"
}

func validGuestRedirect(value string) string {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Opaque != "" || !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	return parsed.RequestURI()
}

func isGuestRedirectAction(value string) bool {
	pathValue := strings.SplitN(value, "?", 2)[0]
	return pathValue == guestImportPath || pathValue == guestPreferencesPath || pathValue == guestSyncPath
}

func addGuestQuery(target, key, value string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := parsed.Query()
	query.Set(key, value)
	parsed.RawQuery = query.Encode()
	return parsed.RequestURI()
}

func redirectGuest(w http.ResponseWriter, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func readGuestPreferenceValues(r *http.Request, includeControls bool) (url.Values, error) {
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	var values url.Values
	if contentType == "application/json" {
		var input map[string]json.RawMessage
		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024+1))
		if err != nil || len(body) > 16*1024 {
			return nil, fmt.Errorf("request body exceeds the preference size limit")
		}
		if err := json.Unmarshal(body, &input); err != nil {
			return nil, err
		}
		values = make(url.Values, len(input))
		for key, raw := range input {
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				value = string(raw)
			}
			values.Set(key, value)
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		values = r.PostForm
	}
	if !includeControls {
		for key := range values {
			if isGuestPreferenceControl(key) {
				delete(values, key)
			}
		}
	}
	return values, nil
}

func isGuestPreferenceControl(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "choice", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func readCookieConsent(r *http.Request) *cookieConsent {
	value := guestCookieValue(r, "cookie_consent")
	if value == "" {
		return nil
	}
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return nil
	}
	var compact bytes.Buffer
	if json.Compact(&compact, []byte(decoded)) != nil || compact.String() != decoded {
		return nil
	}
	var imported importedCookieConsent
	if err := decodeStrictConsentJSON([]byte(decoded), &imported); err != nil || imported.Essential == nil || imported.Preferences == nil || imported.Analytics == nil || imported.Timestamp == nil || !*imported.Essential || *imported.Timestamp <= 0 {
		return nil
	}
	return &cookieConsent{Essential: *imported.Essential, Preferences: *imported.Preferences, Analytics: *imported.Analytics, Timestamp: *imported.Timestamp}
}

func setConsentCookie(w http.ResponseWriter, r *http.Request, preferences, analytics bool) {
	consent := cookieConsent{Essential: true, Preferences: preferences, Analytics: analytics, Timestamp: time.Now().Unix()}
	encoded, _ := json.Marshal(consent)
	setGuestCookie(w, r, "cookie_consent", url.PathEscape(string(encoded)))
}

func guestCookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func setGuestCookie(w http.ResponseWriter, r *http.Request, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(guestPreferenceTTL.Seconds()), Secure: guestCookieSecure(r), SameSite: http.SameSiteLaxMode})
}

func expireGuestCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: guestCookieSecure(r), SameSite: http.SameSiteLaxMode})
}

func guestCookieSecure(r *http.Request) bool {
	return server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context())
}

func isCredentialCookie(name string) bool {
	lower := strings.ToLower(name)
	if lower == "csrf_token" || lower == "_csrf" || lower == "admin_session" || lower == "user_session" || lower == "setup_session" || lower == "owner_token" {
		return true
	}
	return strings.Contains(lower, "session") || strings.Contains(lower, "token") || strings.Contains(lower, "csrf") || strings.Contains(lower, "auth")
}

func validGuestTheme(value string) bool {
	return value == "dark" || value == "light" || value == "auto"
}

func nextGuestTheme(value string) string {
	switch value {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func writeGuestPreferenceJSON(w http.ResponseWriter, status int, body guestPreferenceEnvelope) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

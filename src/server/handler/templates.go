package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	backupservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

// templateCache holds parsed templates keyed by page name.
// Populated once by initTemplates() inside NewRouter.
var templateCache = map[string]*template.Template{}

type profileLinkTemplateData struct {
	Link          *store.Link
	ShowUsernames bool
}

// initTemplates parses all page templates together with shared layouts and partials.
func initTemplates() error {
	pages := []string{
		"home", "login", "register", "invite_accept", "admin_invite_accept", "verify_email", "verify_admin_email", "user_activate", "setup", "graphql_docs", "swagger_docs", "error", "components", "oidc_username", "oidc_complete",
		"dashboard", "admin", "profile", "information", "public_information", "contact_page", "contact_review", "contact_success", "security_status", "security_thanks", "security_reports_admin", "security_report_admin", "admin_compliance", "admin_compliance_breaches", "forgot_password", "forgot_username", "reset_password", "password_change_required", "guest_preferences", "guest_preferences_sync", "help_mcp", "health_status", "admin_maintenance_dashboard",
		"profile_form", "profile_links", "user_public_profile", "user_sessions", "user_settings", "user_email_settings", "user_consents", "user_tokens", "user_passkeys", "user_data_status", "user_data_requests", "user_domains", "user_domain_add", "user_domain", "user_domain_delete", "notification_center", "admin_notification_center", "admin_moderation_users", "admin_moderation_user", "admin_user_invites", "admin_invites", "admin_roles", "admin_profile", "admin_passkeys", "admin_settings", "admin_url", "admin_nodes", "admin_cluster_nodes", "admin_cluster_node", "admin_cluster_add_node", "admin_custom_domains", "admin_custom_domain", "admin_announcements", "admin_footer", "admin_mcp_help", "admin_pages", "admin_page_content", "admin_contact_settings", "admin_smtp", "admin_email_templates", "admin_ssl", "admin_encryption", "admin_keypair", "admin_security_policy", "admin_geoip", "admin_i2p", "admin_tor", "admin_allowlist", "admin_blocklists", "admin_preferences", "admin_notifications", "admin_info", "admin_logs", "admin_scheduler", "admin_rate_limit", "admin_security_settings", "admin_tokens", "admin_backup", "admin_tracking", "admin_privacy", "admin_auth_providers", "admin_ip_blocks", "admin_locked_accounts",
	}

	shared := []string{
		"template/layout/base.html",
		"template/layout/admin.html",
		"template/layout/gallery_frame.html",
		"template/partial/header.html",
		"template/partial/footer.html",
		"template/partial/link_card.html",
		"template/partial/notification_list.html",
	}

	for _, page := range pages {
		pagePath := fmt.Sprintf("template/page/%s.html", page)
		files := append(shared, pagePath)

		tmpl, err := template.New("base").Funcs(template.FuncMap{
			"t":          localizedTemplateTranslator(func(key string) string { return key }),
			"buildStamp": assetStamp,
			"asset": func(name string) string {
				return "/static/" + filepath.ToSlash(name) + "?v=" + assetStamp()
			},
			"announcementTime": func(value string) string {
				parsed, err := time.Parse(time.RFC3339, value)
				if err != nil {
					return value
				}
				return parsed.UTC().Format("2006-01-02T15:04")
			},
			"formatAdminDate": func(value time.Time, format string) string {
				return formatLocalizedDate(value, format, "en", time.UTC, func(key string) string { return englishDateTimeFormat(key) })
			},
			"formatAdminTime": func(value time.Time, format string) string {
				return formatLocalizedTime(value, format, "en", time.UTC, func(key string) string { return englishDateTimeFormat(key) })
			},
			"formatDateTime": func(value time.Time, dateFormat, timeFormat string) string {
				return formatLocalizedDateTime(value, dateFormat, timeFormat, "en", time.UTC, func(key string) string { return englishDateTimeFormat(key) })
			},
			"formatTime": func(value any) string {
				return formatTemplateTime(value, "auto", "auto", "en", time.UTC, func(key string) string { return englishDateTimeFormat(key) })
			},
			"profileLink": func(link *store.Link, showUsernames bool) profileLinkTemplateData {
				return profileLinkTemplateData{Link: link, ShowUsernames: showUsernames}
			},
			"nextTheme":       nextGuestTheme,
			"markdown":        markdownTemplate,
			"markdownSection": markdownSectionTemplate,
		}).ParseFS(server.TemplateFS, files...)
		if err != nil {
			return fmt.Errorf("parse template %s: %w", page, err)
		}
		templateCache[page] = tmpl
	}

	return nil
}

// renderTemplate executes a named page template and writes the HTML response.
func renderTemplate(w http.ResponseWriter, page string, data interface{}) {
	renderTemplateStatus(w, page, data, http.StatusOK)
}

func renderTemplateStatus(w http.ResponseWriter, page string, data interface{}, status int) {
	renderTemplateStatusRequest(w, requestFromTemplateData(data), page, data, status)
}

func renderTemplateStatusRequest(w http.ResponseWriter, r *http.Request, page string, data interface{}, status int) {
	tmpl, ok := templateCache[page]
	if !ok {
		renderFallbackError(w, r, http.StatusInternalServerError)
		return
	}
	if translate := translationFuncFromTemplateData(data); translate != nil {
		tmpl = tmpl.Funcs(template.FuncMap{
			"t": localizedTemplateTranslator(translate),
			"formatAdminDate": func(value time.Time, format string) string {
				return formatLocalizedDate(value, format, templateLanguage(data), templateZone(data), translate)
			},
			"formatAdminTime": func(value time.Time, format string) string {
				return formatLocalizedTime(value, format, templateLanguage(data), templateZone(data), translate)
			},
			"formatDateTime": func(value time.Time, dateFormat, timeFormat string) string {
				return formatLocalizedDateTime(value, dateFormat, timeFormat, templateLanguage(data), templateZone(data), translate)
			},
			"formatTime": func(value any) string {
				base := findBaseTemplateData(reflect.ValueOf(data))
				dateFormat, timeFormat := "auto", "auto"
				if base != nil {
					if base.IsAdmin {
						dateFormat, timeFormat = base.AdminDateFormat, base.AdminTimeFormat
					} else {
						dateFormat, timeFormat = base.UserDateFormat, base.UserTimeFormat
					}
				}
				return formatTemplateTime(value, dateFormat, timeFormat, templateLanguage(data), templateZone(data), translate)
			},
		})
	}
	layout := "base"
	if strings.HasPrefix(page, "admin") || strings.HasSuffix(page, "_admin") {
		layout = "admin"
	}
	var output strings.Builder
	if err := tmpl.ExecuteTemplate(&output, layout, data); err != nil {
		renderFallbackError(w, r, http.StatusInternalServerError)
		return
	}
	loadingText := "Submitting..."
	if translate := translationFuncFromTemplateData(data); translate != nil {
		translated := translate("action.submitting")
		if translated != "" && translated != "action.submitting" {
			loadingText = translated
		}
	}
	body := insertFormSubmissionFields(output.String(), csrfTokenFromTemplateData(data), loadingText)
	if variant, ok := offlineCacheVariant(r, page, status, data); ok {
		body = insertOfflineMetadata(body, variant, data)
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", variant)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func localizedTemplateTranslator(translate func(string) string) func(...string) string {
	return func(args ...string) string {
		if len(args) == 1 {
			return translate(args[0])
		}
		if len(args) == 2 {
			return translate(args[1])
		}
		return ""
	}
}

func englishDateTimeFormat(key string) string {
	formats := map[string]string{
		"format.date":     "01/02/2006",
		"format.time":     "3:04 PM",
		"format.datetime": "January 02, 2006 at 15:04:05 MST",
		"format.am":       "AM",
		"format.pm":       "PM",
		"format.digits":   "0123456789",
	}
	return formats[key]
}

func localizedDateTimeValue(translate func(string) string, key string) string {
	if translate == nil {
		return englishDateTimeFormat(key)
	}
	value := translate(key)
	if value == "" || value == key {
		return englishDateTimeFormat(key)
	}
	return value
}

func formatLocalizedDate(value time.Time, format, lang string, zone *time.Location, translate func(string) string) string {
	layout := localizedDateTimeValue(translate, "format.date")
	if explicit, ok := map[string]string{"YYYY-MM-DD": "2006-01-02", "MM/DD/YYYY": "01/02/2006", "DD/MM/YYYY": "02/01/2006"}[format]; ok {
		layout = explicit
	}
	return formatLocalizedLayout(value, layout, lang, zone, translate)
}

func formatLocalizedTime(value time.Time, format, lang string, zone *time.Location, translate func(string) string) string {
	layout := localizedDateTimeValue(translate, "format.time")
	switch format {
	case "12h":
		layout = "3:04 PM"
	case "24h":
		layout = "15:04"
	}
	return formatLocalizedLayout(value, layout, lang, zone, translate)
}

func formatLocalizedDateTime(value time.Time, dateFormat, timeFormat, lang string, zone *time.Location, translate func(string) string) string {
	dateLayout := localizedDateTimeValue(translate, "format.date")
	timeLayout := localizedDateTimeValue(translate, "format.time")
	layout := localizedDateTimeValue(translate, "format.datetime")
	if dateFormat == "auto" && timeFormat == "auto" {
		return formatLocalizedLayout(value, layout, lang, zone, translate)
	}
	if explicit, ok := map[string]string{"YYYY-MM-DD": "2006-01-02", "MM/DD/YYYY": "01/02/2006", "DD/MM/YYYY": "02/01/2006"}[dateFormat]; ok {
		dateLayout = explicit
	}
	switch timeFormat {
	case "12h":
		timeLayout = "3:04:05 PM"
	case "24h":
		timeLayout = "15:04:05"
	}
	layout = dateLayout + " " + timeLayout + " MST"
	return formatLocalizedLayout(value, layout, lang, zone, translate)
}

func formatLocalizedLayout(value time.Time, layout, lang string, zone *time.Location, translate func(string) string) string {
	return commonI18n.FormatLayoutInZone(value, layout, lang, zone, translate)
}

func formatTemplateTime(value any, dateFormat, timeFormat, lang string, zone *time.Location, translate func(string) string) string {
	switch typed := value.(type) {
	case time.Time:
		return formatLocalizedDateTime(typed, dateFormat, timeFormat, lang, zone, translate)
	case *time.Time:
		if typed != nil {
			return formatLocalizedDateTime(*typed, dateFormat, timeFormat, lang, zone, translate)
		}
	case string:
		if parsed, err := time.Parse(time.RFC3339Nano, typed); err == nil {
			return formatLocalizedDateTime(parsed, dateFormat, timeFormat, lang, zone, translate)
		}
	}
	return ""
}

func resolveDateTimeZone(rt *Router, r *http.Request) string {
	if requestUsesTorHostname(r) {
		return "UTC"
	}
	if userID, authenticated := server.GetUserIDFromContext(r.Context()); authenticated {
		role, _ := r.Context().Value(server.ContextKeyRole).(string)
		if role != "admin" {
			if settings, err := rt.db.GetUserSettings(userID); err == nil {
				name := settings.Account.Timezone
				if name != "" && name != "auto" {
					if _, err := time.LoadLocation(name); err == nil {
						return name
					}
				}
			}
		}
	}
	return serverTimezoneName()
}

func serverTimezoneName() string {
	if name := os.Getenv("TZ"); name != "" {
		if _, err := time.LoadLocation(name); err == nil {
			return name
		}
	}
	return "America/New_York"
}

func requestUsesTorHostname(r *http.Request) bool {
	if r == nil {
		return false
	}
	if isTorHostname(r.Host) {
		return true
	}
	if !server.IsTrustedProxyRequest(r) {
		return false
	}
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		if isTorHostname(strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])) {
			return true
		}
	}
	return false
}

func isTorHostname(value string) bool {
	host := strings.ToLower(strings.TrimSpace(value))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.HasSuffix(strings.TrimSuffix(host, "."), ".onion")
}

func templateLanguage(data interface{}) string {
	if base := findBaseTemplateData(reflect.ValueOf(data)); base != nil && base.Lang != "" {
		return base.Lang
	}
	return "en"
}

func templateZone(data interface{}) *time.Location {
	name := serverTimezoneName()
	if base := findBaseTemplateData(reflect.ValueOf(data)); base != nil && base.DateTimeZone != "" {
		name = base.DateTimeZone
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return zone
}

func offlineCacheVariant(r *http.Request, page string, status int, data interface{}) (string, bool) {
	if r == nil || r.Method != http.MethodGet || r.URL.Path != "/" || r.URL.RawQuery != "" || page != "home" || status != http.StatusOK {
		return "", false
	}
	value := reflect.ValueOf(data)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return "", false
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return "", false
	}
	base := findBaseTemplateData(value)
	if base == nil || base.IsAuthenticated || len(base.ActiveAnnouncements) != 0 || base.SetupAPIToken != "" || base.SetupGeneratedPassword != "" || base.Token != "" {
		return "", false
	}
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if name == "dismissed_announcements" {
			return "", false
		}
		if name == "csrf_token" || name == "_csrf" {
			continue
		}
		if strings.Contains(name, "session") || strings.Contains(name, "token") || strings.Contains(name, "auth") || strings.Contains(name, "owner") {
			return "", false
		}
	}
	consent := "e0p0a0"
	if current := readCookieConsent(r); current != nil {
		consent = "e1p"
		if current.Preferences {
			consent += "1"
		} else {
			consent += "0"
		}
		consent += "a"
		if current.Analytics {
			consent += "1"
		} else {
			consent += "0"
		}
	}
	theme := base.Theme
	if !validGuestTheme(theme) {
		theme = "dark"
	}
	lang := base.Lang
	if lang == "" {
		lang = "en"
	}
	return theme + "." + lang + "." + consent, true
}

func findBaseTemplateData(value reflect.Value) *BaseTemplateData {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	if value.Type() == reflect.TypeOf(BaseTemplateData{}) && value.CanInterface() {
		base := value.Interface().(BaseTemplateData)
		return &base
	}
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		if (field.Kind() == reflect.Struct || field.Kind() == reflect.Pointer) && field.CanInterface() {
			if base := findBaseTemplateData(field); base != nil {
				return base
			}
		}
	}
	return nil
}

func insertOfflineMetadata(document, variant string, data interface{}) string {
	base := findBaseTemplateData(reflect.ValueOf(data))
	if base == nil {
		return document
	}
	translate := base.T
	if translate == nil {
		translate = func(key string) string { return key }
	}
	meta := `<meta name="offline-variant" content="` + template.HTMLEscapeString(variant) + `">` +
		`<meta name="offline-title" content="` + template.HTMLEscapeString(translate("offline.title")) + `">` +
		`<meta name="offline-heading" content="` + template.HTMLEscapeString(translate("offline.heading")) + `">` +
		`<meta name="offline-message" content="` + template.HTMLEscapeString(translate("offline.message")) + `">` +
		`<meta name="offline-unavailable-title" content="` + template.HTMLEscapeString(translate("offline.unavailable_title")) + `">` +
		`<meta name="offline-unavailable-heading" content="` + template.HTMLEscapeString(translate("offline.unavailable_heading")) + `">` +
		`<meta name="offline-unavailable-message" content="` + template.HTMLEscapeString(translate("offline.unavailable_message")) + `">` +
		`<meta name="offline-reload" content="` + template.HTMLEscapeString(translate("offline.reload")) + `">`
	return strings.Replace(document, "<head>", "<head>"+meta, 1)
}

func translationFuncFromTemplateData(data interface{}) func(string) string {
	value := reflect.ValueOf(data)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	if field := value.FieldByName("T"); field.IsValid() && field.Kind() == reflect.Func && field.CanInterface() {
		if translate, ok := field.Interface().(func(string) string); ok {
			return translate
		}
	}
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		if field.CanInterface() && (field.Kind() == reflect.Struct || field.Kind() == reflect.Pointer || field.Kind() == reflect.Interface) {
			if translate := translationFuncFromTemplateData(field.Interface()); translate != nil {
				return translate
			}
		}
	}
	return nil
}

var (
	serverFormPattern      = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
	csrfFieldPattern       = regexp.MustCompile(`(?is)<input\b[^>]*(?:^|\s)name\s*=\s*["']csrf_token["'][^>]*>`)
	submitControlPattern   = regexp.MustCompile(`(?is)<button\b[^>]*>.*?</button\s*>|<input\b[^>]*>`)
	formMarkupPattern      = regexp.MustCompile(`(?is)</?form\b[^>]*>`)
	submitTypePattern      = regexp.MustCompile(`(?is)(?:^|\s)type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	formIDPattern          = regexp.MustCompile(`(?is)(?:^|\s)id\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	formAttributePattern   = regexp.MustCompile(`(?is)(?:^|\s)form\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	actionAttributePattern = regexp.MustCompile(`(?is)(?:^|\s)action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	methodAttributePattern = regexp.MustCompile(`(?is)(?:^|\s)method\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	loadingTextPattern     = regexp.MustCompile(`(?is)\bdata-loading-text\s*=`)
	postMethodPattern      = regexp.MustCompile(`(?is)(?:^|\s)method\s*=\s*(?:"post"|'post'|post)(?:\s|>)`)
	inputMarkupPattern     = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	inputNamePattern       = regexp.MustCompile(`(?is)(?:^|\s)name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	inputValuePattern      = regexp.MustCompile(`(?is)(?:^|\s)value\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func insertFormSubmissionFields(document, csrfToken, loadingText string) string {
	if !strings.Contains(strings.ToLower(document), "<form") {
		return document
	}
	result := serverFormPattern.ReplaceAllStringFunc(document, func(form string) string {
		openingEnd := strings.IndexByte(form, '>')
		if openingEnd < 0 || !postMethodPattern.MatchString(form[:openingEnd+1]) {
			return form
		}
		if isInitialSetupTokenForm(form[:openingEnd+1]) {
			return form
		}
		if nonStateChangingContactStep(form) {
			if csrfToken == "" || csrfFieldPattern.MatchString(form) {
				return form
			}
			return form[:openingEnd+1] + `<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfToken) + `">` + form[openingEnd+1:]
		}
		fields := ""
		if csrfToken != "" && !csrfFieldPattern.MatchString(form) {
			fields += `<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfToken) + `">`
		}
		if fields == "" {
			return form
		}
		return form[:openingEnd+1] + fields + form[openingEnd+1:]
	})
	if loadingText != "" {
		result = addSubmitLoadingText(result, loadingText)
	}
	return result
}

func isInitialSetupTokenForm(opening string) bool {
	action := actionAttributePattern.FindStringSubmatch(opening)
	if len(action) == 0 {
		return false
	}
	path := firstNonEmpty(action[1], action[2], action[3])
	return strings.HasPrefix(path, "/server/") && strings.HasSuffix(path, "/setup")
}

func nonStateChangingContactStep(form string) bool {
	for _, input := range inputMarkupPattern.FindAllString(form, -1) {
		name := inputNamePattern.FindStringSubmatch(input)
		if len(name) == 0 || firstNonEmpty(name[1], name[2], name[3]) != "step" {
			continue
		}
		value := inputValuePattern.FindStringSubmatch(input)
		step := firstNonEmpty(value[1], value[2], value[3])
		return step == "submit" || step == "edit"
	}
	return false
}

type formMarkupRange struct {
	start  int
	end    int
	method string
	ID     string
}

func addSubmitLoadingText(document, loadingText string) string {
	forms := make([]formMarkupRange, 0)
	methodsByID := make(map[string]string)
	var current *formMarkupRange
	for _, bounds := range formMarkupPattern.FindAllStringIndex(document, -1) {
		markup := document[bounds[0]:bounds[1]]
		if strings.HasPrefix(strings.ToLower(markup), "</") {
			if current != nil {
				current.end = bounds[1]
				forms = append(forms, *current)
				current = nil
			}
			continue
		}
		methodMatch := methodAttributePattern.FindStringSubmatch(markup)
		method := "get"
		if len(methodMatch) > 0 {
			method = strings.ToLower(firstNonEmpty(methodMatch[1], methodMatch[2], methodMatch[3]))
		}
		idMatch := formIDPattern.FindStringSubmatch(markup)
		formID := ""
		if len(idMatch) > 0 {
			formID = firstNonEmpty(idMatch[1], idMatch[2], idMatch[3])
		}
		current = &formMarkupRange{start: bounds[0], method: method, ID: formID}
		if formID != "" {
			methodsByID[formID] = method
		}
	}
	if current != nil {
		current.end = len(document)
		forms = append(forms, *current)
	}

	matches := submitControlPattern.FindAllStringIndex(document, -1)
	if len(matches) == 0 {
		return document
	}
	var output strings.Builder
	last := 0
	for _, bounds := range matches {
		control := document[bounds[0]:bounds[1]]
		if !isSubmitControl(control) || hasLoadingTextAttribute(control) || !controlHasNonDialogForm(control, bounds[0], forms, methodsByID) {
			continue
		}
		openingEnd := strings.IndexByte(control, '>')
		insertAt := openingEnd
		if insertAt > 0 && control[insertAt-1] == '/' {
			insertAt--
		}
		output.WriteString(document[last:bounds[0]])
		output.WriteString(control[:insertAt])
		output.WriteString(` data-loading-text="`)
		output.WriteString(template.HTMLEscapeString(loadingText))
		output.WriteByte('"')
		output.WriteString(control[insertAt:])
		last = bounds[1]
	}
	if last == 0 {
		return document
	}
	output.WriteString(document[last:])
	return output.String()
}

func isSubmitControl(control string) bool {
	openingEnd := strings.IndexByte(control, '>')
	if openingEnd < 0 {
		return false
	}
	opening := control[:openingEnd+1]
	isButton := strings.HasPrefix(strings.ToLower(strings.TrimSpace(opening[1:])), "button")
	typeMatch := submitTypePattern.FindStringSubmatch(opening)
	if isButton {
		return len(typeMatch) == 0 || strings.EqualFold(firstNonEmpty(typeMatch[1], typeMatch[2], typeMatch[3]), "submit")
	}
	return len(typeMatch) > 0 && strings.EqualFold(firstNonEmpty(typeMatch[1], typeMatch[2], typeMatch[3]), "submit")
}

func hasLoadingTextAttribute(control string) bool {
	openingEnd := strings.IndexByte(control, '>')
	return openingEnd < 0 || loadingTextPattern.MatchString(control[:openingEnd+1])
}

func controlHasNonDialogForm(control string, position int, forms []formMarkupRange, methodsByID map[string]string) bool {
	openingEnd := strings.IndexByte(control, '>')
	if openingEnd < 0 {
		return false
	}
	opening := control[:openingEnd+1]
	if association := formAttributePattern.FindStringSubmatch(opening); len(association) > 0 {
		formID := firstNonEmpty(association[1], association[2], association[3])
		method, exists := methodsByID[formID]
		return exists && method != "dialog"
	}
	for _, form := range forms {
		if form.start < position && position < form.end {
			return form.method != "dialog"
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func insertCSRFFields(document, token string) string {
	if token == "" || !strings.Contains(strings.ToLower(document), "<form") {
		return document
	}
	field := `<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(token) + `">`
	return serverFormPattern.ReplaceAllStringFunc(document, func(form string) string {
		if csrfFieldPattern.MatchString(form) {
			return form
		}
		openingEnd := strings.IndexByte(form, '>')
		if openingEnd < 0 || !postMethodPattern.MatchString(form[:openingEnd+1]) || isInitialSetupTokenForm(form[:openingEnd+1]) {
			return form
		}
		return form[:openingEnd+1] + field + form[openingEnd+1:]
	})
}

func csrfTokenFromTemplateData(data interface{}) string {
	value := reflect.ValueOf(data)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return ""
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return ""
	}
	if field := value.FieldByName("CSRFToken"); field.IsValid() && field.Kind() == reflect.String {
		return field.String()
	}
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		if field.CanInterface() && (field.Kind() == reflect.Struct || field.Kind() == reflect.Pointer || field.Kind() == reflect.Interface) {
			if token := csrfTokenFromTemplateData(field.Interface()); token != "" {
				return token
			}
		}
	}
	return ""
}

func requestFromTemplateData(data interface{}) *http.Request {
	value := reflect.ValueOf(data)
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	if field := value.FieldByName("Request"); field.IsValid() && field.Type() == reflect.TypeOf((*http.Request)(nil)) && !field.IsNil() {
		return field.Interface().(*http.Request)
	}
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		if !field.CanInterface() || field.Type() == reflect.TypeOf((*http.Request)(nil)) {
			continue
		}
		if field.Kind() == reflect.Struct || field.Kind() == reflect.Pointer || field.Kind() == reflect.Interface {
			if request := requestFromTemplateData(field.Interface()); request != nil {
				return request
			}
		}
	}
	return nil
}

// BaseTemplateData carries fields common to every page template.
type BaseTemplateData struct {
	ClusterReady              bool
	ShowClusterLeave          bool
	RuntimeNote               string
	Report                    *backupservice.ClusterLeaveReport
	HomePage                  bool
	SiteName                  string
	SiteDescription           string
	Lang                      string
	DateTimeZone              string
	UserDateFormat            string
	UserTimeFormat            string
	LanguageName              string
	Direction                 string
	Theme                     string
	NextTheme                 string
	PreferencesPage           bool
	RegisteredHubs            []registeredHubPage
	ShowConsentBanner         bool
	ConsentReturnURL          string
	ConsentMessage            string
	ConsentPolicyText         string
	ConsentPolicyURL          string
	ConsentDeclineLabel       string
	ConsentAcceptLabel        string
	ConsentPreferencesText    string
	ShowConsentPreferences    bool
	ConsentPreferencesOffered bool
	ConsentPreferencesAllowed bool
	ConsentAnalyticsOffered   bool
	ConsentAnalyticsAllowed   bool
	ActiveAnnouncements       []config.AnnouncementMessage
	ConsentRequiredNotice     bool
	FQDN                      string
	Mode                      string
	AppVersion                string
	RuntimeCSSURL             string
	ToastDuration             int
	ToastWarningDuration      int
	ToastDismissLabel         string
	ExtraStyles               []string
	ExtraScripts              []string
	CurrentYear               int
	MetaTitle                 string
	MetaDescription           string
	MetaRobots                string
	OgImageURL                string
	IsAuthenticated           bool
	IsAdmin                   bool
	Username                  string
	OnlineAdminUsernames      []string
	MultiUserEnabled          bool
	NotificationItems         []store.WebNotification
	UpdateNotice              *store.WebNotification
	UpdateNoticeDismissURL    string
	UnreadNotifications       int
	NotificationCenterURL     string
	NotificationReadAllURL    string
	RegistrationEnabled       bool
	APIBase                   string
	AdminPath                 string
	AdminBase                 string
	AdminUsername             string
	AdminTheme                string
	AdminFontSize             string
	AdminReduceMotion         bool
	AdminDateFormat           string
	AdminTimeFormat           string
	AuthBase                  string
	UserBase                  string
	LogoutURL                 string
	Stats                     map[string]int
	Profiles                  []*store.Profile
	Settings                  map[string]string
	RecentUsers               []*AdminUserSummary
	MaintenanceMode           bool
	SessionlessMaintenance    bool
	MaintenanceReason         string
	MaintenanceMessage        string
	MaintenanceSince          string
	MaintenanceAttempts       int
	MaintenanceRetrying       bool
	MaintenanceExhausted      bool
	MaintenanceContactMissing bool
	LastBackup                string
	ServerStatus              string
	RestartPending            bool
	RestartReasons            []string
	ActiveNav                 string
	CSRFToken                 string
	Request                   *http.Request
	HeaderHTML                template.HTML
	Footer                    footerTemplateData
	Step                      int
	TotalSteps                int
	StepTitle                 string
	SetupVerified             bool
	SetupToken                string
	SetupAPIToken             string
	SetupGeneratedPassword    string
	SetupTOTPSecret           string
	SetupTOTPQRCode           string
	SetupRecoveryCodes        []string
	SetupAcknowledgementID    string
	SetupRecoveryMode         bool
	SetupRecoveryComplete     bool
	SetupRecoveryToken        string
	T                         func(string) string
	Token                     string
	FlashError                string
	FlashSuccess              string
	FormUsername              string
	FormEmail                 string
	TwoFactorRequired         bool
	TwoFactorPartialToken     string
	OIDCCandidate             string
	OIDCProviders             []OIDCProviderLink
	LDAPProviders             []LDAPProviderLink
	SAMLProviders             []OIDCProviderLink
	AuthProviderFamily        string
	AuthFamilyEnabled         bool
	AuthProviderName          string
	AuthProviderYAML          string
	AuthProviderNew           bool
	AuthProviderExists        bool
	AuthProviderRows          []authProviderRow
	AuthSAMLSPFingerprint     string
	AuthSAMLSPExpiry          string
	AuthProviderAdminGroups   string
	AuthProviderRoleAdmin     string
	AuthProviderRoleModerator string
	AuthProviderRoleUser      string
	AuthOIDCEnabled           bool
	AuthLDAPEnabled           bool
	AuthSAMLEnabled           bool
	AdminMFAEnabled           bool
	AdminMFATOTPEnabled       bool
	AdminMFAPasskeyEnabled    bool
	UserMFARequired           bool
	UserMFAAllowed            bool
	Body                      string
	TrackingScript            template.HTML
	TrackingNoscript          template.HTML
}

func consentBannerMessage(privacy config.PrivacyConfig, translate func(string) string) string {
	message := privacy.Consent.Message
	if privacy.Data.Sold && privacy.Consent.MessageIfSold != "" {
		message = privacy.Consent.MessageIfSold
	}
	if strings.TrimSpace(message) == "" {
		return translate("privacy.consent.message")
	}
	return message
}

func consentConfigText(value, key string, translate func(string) string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return translate(key)
}

type OIDCProviderLink struct {
	Name        string
	DisplayName string
}

type LDAPProviderLink struct {
	Name        string
	DisplayName string
}

type AdminUserSummary struct {
	ID        string
	Username  string
	Email     string
	Role      string
	Status    string
	CreatedAt time.Time
}

// newBaseData populates BaseTemplateData using DB settings and the current request context.
func newBaseData(rt *Router, r *http.Request) BaseTemplateData {
	lang := rt.i18n.DetectLanguage(r)
	siteDescription := rt.brandingText(rt.cfg.Server.Branding.Description, lang)
	if strings.TrimSpace(siteDescription) == "" {
		siteDescription = rt.cfg.Cassocial.SiteDescription
	}
	consent := readCookieConsent(r)
	trackingScript, trackingNoscript := trackingMarkup(rt.cfg.Server.Tracking, analyticsConsentAllowed(rt.cfg.Server, consent), trackingOverlayRequest(r))
	theme := "dark"
	if consent != nil && consent.Preferences {
		if cookie, err := r.Cookie("theme"); err == nil && validGuestTheme(cookie.Value) {
			theme = cookie.Value
		}
	}
	direction := rt.i18n.GetDirection(lang)
	languageName := lang
	if metadata, registered := commonI18n.LanguageFor(lang); registered {
		languageName = metadata.NativeName
	}
	siteName := "Cassocial"
	if v, err := rt.db.GetSetting("site_name"); err == nil && v != "" {
		siteName = v
	}
	dismissed := map[string]bool{}
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, id := range strings.Split(cookie.Value, ",") {
			dismissed[id] = true
		}
	}
	activeAnnouncements := make([]config.AnnouncementMessage, 0)
	if rt.cfg.Web.Announcements.Enabled {
		now := time.Now().UTC()
		for _, item := range rt.cfg.Web.Announcements.Messages {
			if !config.ValidAnnouncementID(item.ID) {
				continue
			}
			start, startErr := time.Parse(time.RFC3339, item.Start)
			end, endErr := time.Parse(time.RFC3339, item.End)
			if startErr == nil && endErr == nil && !now.Before(start) && now.Before(end) && !dismissed[item.ID] {
				activeAnnouncements = append(activeAnnouncements, item)
			}
		}
	}

	regEnabled := rt.cfg.Server.Users.Enabled && rt.cfg.Server.Users.Registration.Mode == "open"
	dateTimeZone := resolveDateTimeZone(rt, r)

	isAuth := false
	isAdmin := false
	username := ""
	adminUsername := ""
	var onlineAdminUsernames []string
	adminTheme := "dark"
	adminFontSize := "medium"
	adminReduceMotion := false
	adminDateFormat := "auto"
	adminTimeFormat := "auto"
	serverStatus := ""
	restartPending := false
	var restartReasons []string
	logoutURL := "/server/auth/logout"
	var notificationItems []store.WebNotification
	var updateNotice *store.WebNotification
	updateNoticeDismissURL := ""
	unreadNotifications := 0
	notificationCenterURL := ""
	notificationReadAllURL := ""
	if userID, ok := server.GetUserIDFromContext(r.Context()); ok {
		isAuth = true
		username, _ = server.GetUsernameFromContext(r.Context())
		if role, ok := r.Context().Value(server.ContextKeyRole).(string); ok && role == "admin" {
			isAdmin = true
			if rt.restartStatusProvider != nil {
				restartPending, restartReasons = rt.restartStatusProvider()
			}
			onlineAdminUsernames, _ = rt.db.ListActiveAdminSessionUsernames(time.Now())
			serverStatus, _, _ = rt.healthDocument()
			if preferences, err := rt.db.GetAdminPreferences(userID); err == nil {
				adminTheme = preferences.Theme
				adminFontSize = preferences.FontSize
				adminReduceMotion = preferences.ReduceMotion
				adminDateFormat = preferences.DateFormat
				adminTimeFormat = preferences.TimeFormat
			}
			if username, ok := server.GetUsernameFromContext(r.Context()); ok {
				adminUsername = username
				adminRoot := "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration") + "/" + url.PathEscape(username) + "/notifications"
				if items, err := rt.db.ListAdminNotifications(userID, false, 10); err == nil {
					notificationItems = items
				}
				if state, stateErr := rt.db.GetUpdateCheckState(); stateErr == nil && state.Available {
					if items, err := rt.db.ListAdminNotifications(userID, true, 100); err == nil {
						for i := range items {
							updateIDPrefix := "update-" + state.LatestVersion + "-"
							if len(items[i].ID) >= len(updateIDPrefix) && items[i].ID[:len(updateIDPrefix)] == updateIDPrefix {
								updateNotice = &items[i]
								updateNoticeDismissURL = "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration") + "/" + url.PathEscape(username) + "/notifications/" + url.PathEscape(items[i].ID) + "/read"
								break
							}
						}
					}
				}
				unreadNotifications, _ = rt.db.CountUnreadAdminNotifications(userID)
				notificationCenterURL = adminRoot
				notificationReadAllURL = adminRoot + "/read-all"
			}
		} else {
			if items, err := rt.db.ListUserNotifications(userID, false, 10); err == nil {
				notificationItems = items
			}
			unreadNotifications, _ = rt.db.CountUnreadUserNotifications(userID)
			notificationCenterURL = "/users/notifications"
			notificationReadAllURL = "/users/notifications/read-all"
		}
	}

	userDateFormat := "auto"
	userTimeFormat := "auto"
	if isAuth && !isAdmin {
		if userID, ok := server.GetUserIDFromContext(r.Context()); ok {
			if preferences, err := rt.db.GetUserSettings(userID); err == nil {
				userDateFormat = preferences.Appearance.DateFormat
				userTimeFormat = preferences.Appearance.TimeFormat
			}
		}
	}
	return BaseTemplateData{
		Request:                   r,
		HeaderHTML:                rt.operatorHTML(r, "header"),
		SiteName:                  siteName,
		SiteDescription:           siteDescription,
		MetaDescription:           siteDescription,
		Lang:                      lang,
		DateTimeZone:              dateTimeZone,
		UserDateFormat:            userDateFormat,
		UserTimeFormat:            userTimeFormat,
		LanguageName:              languageName,
		Direction:                 direction,
		Theme:                     theme,
		NextTheme:                 nextGuestTheme(theme),
		ShowConsentBanner:         rt.cfg.Server.Privacy.Consent.ShowUntilAcknowledged && readCookieConsent(r) == nil,
		ConsentReturnURL:          r.URL.RequestURI(),
		ConsentMessage:            consentBannerMessage(rt.cfg.Server.Privacy, func(key string) string { return rt.i18n.Translate(key, lang) }),
		ConsentPolicyText:         consentConfigText(rt.cfg.Server.Privacy.Consent.Policy.Text, "privacy.consent.policy_label", func(key string) string { return rt.i18n.Translate(key, lang) }),
		ConsentPolicyURL:          consentConfigText(rt.cfg.Server.Privacy.Consent.Policy.URL, "privacy.consent.policy_url", func(string) string { return "/server/privacy" }),
		ConsentDeclineLabel:       consentConfigText(rt.cfg.Server.Privacy.Consent.Buttons.Decline, "privacy.consent.decline", func(key string) string { return rt.i18n.Translate(key, lang) }),
		ConsentAcceptLabel:        consentConfigText(rt.cfg.Server.Privacy.Consent.Buttons.Accept, "privacy.consent.accept", func(key string) string { return rt.i18n.Translate(key, lang) }),
		ConsentPreferencesText:    consentConfigText(rt.cfg.Server.Privacy.Consent.PreferencesText, "privacy.consent.preferences", func(key string) string { return rt.i18n.Translate(key, lang) }),
		ShowConsentPreferences:    rt.cfg.Server.Privacy.Consent.ShowPreferences,
		ConsentPreferencesOffered: privacyCookieCategoryOffered(rt.cfg.Server, "preferences"),
		ConsentAnalyticsOffered:   privacyCookieCategoryOffered(rt.cfg.Server, "analytics"),
		ConsentPreferencesAllowed: consent != nil && consent.Preferences,
		ConsentAnalyticsAllowed:   consent != nil && consent.Analytics,
		ActiveAnnouncements:       activeAnnouncements,
		RegisteredHubs:            rt.registeredHubs(),
		ConsentRequiredNotice:     r.URL.Query().Get("consent_required") == "1",
		FQDN:                      rt.cfg.Server.FQDN,
		Mode:                      rt.cfg.Server.Mode,
		AppVersion:                appVersionString,
		RuntimeCSSURL:             runtimeStylesheetURL(rt.cfg.Server.Notifications.WebUI, rt.cfg.Web.UI.Accent),
		ToastDuration:             rt.cfg.Server.Notifications.WebUI.Duration,
		ToastWarningDuration:      rt.cfg.Server.Notifications.WebUI.WarningDuration,
		ToastDismissLabel:         rt.i18n.Translate("action.dismiss", lang),
		CurrentYear:               time.Now().Year(),
		IsAuthenticated:           isAuth,
		IsAdmin:                   isAdmin,
		Username:                  username,
		OnlineAdminUsernames:      onlineAdminUsernames,
		NotificationItems:         notificationItems,
		UpdateNotice:              updateNotice,
		UpdateNoticeDismissURL:    updateNoticeDismissURL,
		UnreadNotifications:       unreadNotifications,
		NotificationCenterURL:     notificationCenterURL,
		NotificationReadAllURL:    notificationReadAllURL,
		RegistrationEnabled:       regEnabled,
		MultiUserEnabled:          rt.cfg.Server.Users.Enabled,
		APIBase:                   "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1"),
		AdminPath:                 routeSegment(rt.cfg.Server.AdminPath, "administration"),
		AdminBase:                 "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration"),
		AdminUsername:             adminUsername,
		AdminTheme:                adminTheme,
		AdminFontSize:             adminFontSize,
		AdminReduceMotion:         adminReduceMotion,
		AdminDateFormat:           adminDateFormat,
		AdminTimeFormat:           adminTimeFormat,
		ServerStatus:              serverStatus,
		RestartPending:            restartPending,
		RestartReasons:            restartReasons,
		AuthBase:                  "/server/auth",
		UserBase:                  "/users",
		LogoutURL:                 logoutURL,
		CSRFToken:                 server.CSRFTokenFromContext(r),
		Stats:                     map[string]int{"TotalUsers": 0, "TotalProfiles": 0, "TotalLinks": 0, "TotalRequests": 0, "TotalViews": 0, "TotalClicks": 0},
		Settings:                  map[string]string{},
		T:                         func(key string) string { return rt.i18n.Translate(key, lang) },
		TrackingScript:            trackingScript,
		TrackingNoscript:          trackingNoscript,
		Footer:                    rt.footerTemplateData(r),
	}
}

// decodeRequest accepts JSON for API callers and standard form encoding for
// progressive HTML forms. Form keys map to the target's JSON field names.
func decodeRequest(r *http.Request, target any) error {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return json.NewDecoder(r.Body).Decode(target)
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	value := reflect.ValueOf(target)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("form target must be a pointer to a struct")
	}
	value = value.Elem()
	typeOf := value.Type()
	for i := 0; i < value.NumField(); i++ {
		field := typeOf.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			name = strings.ToLower(field.Name)
		}
		text := r.Form.Get(name)
		fieldValue := value.Field(i)
		if !fieldValue.CanSet() {
			continue
		}
		if text == "" && fieldValue.Kind() != reflect.Bool {
			continue
		}
		switch fieldValue.Kind() {
		case reflect.String:
			fieldValue.SetString(text)
		case reflect.Bool:
			parsed, err := config.ParseBool(text, fieldValue.Bool())
			if err != nil {
				return err
			}
			fieldValue.SetBool(parsed)
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			parsed, err := strconv.ParseInt(text, 10, fieldValue.Type().Bits())
			if err != nil {
				return err
			}
			fieldValue.SetInt(parsed)
		}
	}
	return nil
}

// appVersionString is populated by SetAppVersion from main.
var appVersionString = "dev"

func assetStamp() string {
	commit := server.BuildCommitID
	if commit == "" || commit == "unknown" {
		commit = "dev"
	}
	return appVersionString + "-" + commit
}

// SetAppVersion lets main.go propagate the build-time version string into templates.
func SetAppVersion(v string) {
	appVersionString = v
}

// staticHandler returns an http.Handler that serves embedded static assets.
// Routes to this handler should be prefixed with /static/.
func staticHandler() http.Handler {
	sub, err := fs.Sub(server.StaticFS, "static")
	if err != nil {
		panic("failed to sub static FS: " + err.Error())
	}
	files := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		if name == "" {
			http.NotFound(w, r)
			return
		}
		info, err := fs.Stat(sub, name)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		contentType := "application/octet-stream"
		switch path.Ext(name) {
		case ".css":
			contentType = "text/css; charset=utf-8"
		case ".js":
			contentType = "application/javascript; charset=utf-8"
		case ".svg":
			contentType = "image/svg+xml"
		default:
			if detected := mime.TypeByExtension(path.Ext(name)); detected != "" {
				contentType = detected
			}
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		stamp := assetStamp()
		etag := `"` + stamp + ":" + name + `"`
		w.Header().Set("ETag", etag)
		if r.URL.Query().Get("v") == stamp {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		files.ServeHTTP(w, r)
	})
}

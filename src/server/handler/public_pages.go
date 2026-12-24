package handler

import (
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type PublicPageData struct {
	BaseTemplateData
	Tagline             string
	Sections            []PublicPageSection
	OperatorPrivacyHTML template.HTML
	Links               []PublicPageLink
	HubPages            []registeredHubPage
	ShowInstallSection  bool
	CCPAAvailable       bool
	CCPAOptOut          bool
	ShowConsentControls bool
	PreferencesOffered  bool
	PreferencesAllowed  bool
	AnalyticsOffered    bool
	AnalyticsAllowed    bool
}

type PublicPageSection struct {
	Title, Body string
	Markdown    bool
	HTML        template.HTML
}
type PublicPageLink struct{ Label, URL string }

func aboutSections(description string) []PublicPageSection {
	return []PublicPageSection{
		{Title: "About Cassocial", Body: description},
		{Title: "Profiles and links", Body: "People can create public profile pages with ordered links and profile details, and choose whether a profile is public or private."},
		{Title: "Self-hosted", Body: "Each Cassocial instance is operated independently by its administrator."},
	}
}

func (rt *Router) renderPublicPage(w http.ResponseWriter, r *http.Request, title, description string, sections []PublicPageSection, links []PublicPageLink) {
	base := newBaseData(rt, r)
	base.MetaTitle, base.MetaDescription = title, description
	data := PublicPageData{BaseTemplateData: base, Tagline: rt.brandingTextForRequest(rt.cfg.Server.Branding.Tagline, r), Sections: sections, Links: links}
	renderTemplate(w, "public_information", data)
}

func (rt *Router) serveAboutPage(w http.ResponseWriter, r *http.Request) {
	description := rt.brandingTextForRequest(rt.cfg.Server.Branding.Description, r)
	if description == "" {
		description = rt.cfg.Cassocial.SiteDescription
	}
	if description == "" {
		description = "A self-hosted platform for public social profiles and links."
	}
	features := aboutSections(description)
	if content := rt.operatorHTML(r, "about"); content != "" {
		features = append(features, PublicPageSection{Title: "About", HTML: content})
	}
	rt.renderPublicPage(w, r, "About", description, features, []PublicPageLink{
		{Label: "Project source", URL: "https://github.com/webappsgo/cassocial"},
		{Label: "IP Geolocation by DB-IP", URL: "https://db-ip.com/"},
	})
}

func (rt *Router) serveHelpPage(w http.ResponseWriter, r *http.Request) {
	sections := helpSections(rt, r)
	if content := strings.TrimSpace(rt.cfg.Server.Pages.Help.Content); content != "" {
		sections = append([]PublicPageSection{{Title: "Help guide", Body: content}}, sections...)
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Help"
	base.MetaDescription = "How to use Cassocial profiles, accounts, and API routes."
	renderTemplate(w, "public_information", PublicPageData{
		BaseTemplateData:   base,
		Tagline:            rt.brandingTextForRequest(rt.cfg.Server.Branding.Tagline, r),
		Sections:           sections,
		Links:              []PublicPageLink{{Label: "API documentation", URL: "/server/docs/swagger"}},
		HubPages:           rt.registeredHubPages("help"),
		ShowInstallSection: true,
	})
}

func (rt *Router) servePrivacyPage(w http.ResponseWriter, r *http.Request) {
	privacy := rt.effectivePrivacyConfig()
	sections := []PublicPageSection{
		{Title: "Data collection", Body: "We collect the account identifiers needed to provide the service, including email address and username; password hashes, never plaintext passwords; profile content and links; session data; and technical request information for security and abuse prevention. We do not collect payment information, precise location data, or data from other websites or apps."},
		{Title: "How information is used", Body: privacyDataUsage(privacy.Data.Sold)},
		{Title: "Data security", Body: privacyDataSecurity(r)},
		{Title: "Storage and sharing", Body: privacyStorageText(privacy)},
		{Title: "Retention and your choices", Body: privacyRetentionText(privacy)},
		{Title: "Cookies", Body: privacyCookiesText(rt, r, privacy)},
		{Title: "Third-party services", Body: privacyThirdPartyText(privacy)},
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Privacy"
	base.MetaDescription = "Privacy information for this Cassocial deployment."
	data := PublicPageData{
		BaseTemplateData:    base,
		Tagline:             rt.brandingTextForRequest(rt.cfg.Server.Branding.Tagline, r),
		Sections:            sections,
		OperatorPrivacyHTML: rt.operatorHTML(r, "privacy"),
		Links:               []PublicPageLink{{Label: "Privacy requests and reporting channels", URL: "/server/security"}},
		CCPAAvailable:       privacy.Data.Sold,
		CCPAOptOut:          config.IsTruthy(guestCookieValue(r, "ccpa_opt_out")),
		ShowConsentControls: privacy.Consent.ShowUntilAcknowledged,
		PreferencesOffered:  privacyCookieCategoryOffered(rt.cfg.Server, "preferences"),
		AnalyticsOffered:    privacyCookieCategoryOffered(rt.cfg.Server, "analytics"),
	}
	if consent := readCookieConsent(r); consent != nil {
		data.PreferencesAllowed = consent.Preferences
		data.AnalyticsAllowed = consent.Analytics
	}
	renderTemplate(w, "public_information", data)
}

func (rt *Router) effectivePrivacyConfig() config.PrivacyConfig {
	return withAutomaticPrivacyServices(rt.cfg.Server.Privacy, rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled)
}

func withAutomaticPrivacyServices(privacy config.PrivacyConfig, trivyEnabled, acmeEnabled bool) config.PrivacyConfig {
	generated := enabledAutomaticPrivacyServices(trivyEnabled, acmeEnabled)
	services := make([]config.PrivacyServiceConfig, 0, len(privacy.ThirdParty.Services)+len(generated))
	for _, service := range privacy.ThirdParty.Services {
		if !isAutomaticPrivacyService(service.Name) {
			services = append(services, service)
		}
	}
	privacy.ThirdParty.Services = append(services, generated...)
	return privacy
}

func withoutAutomaticPrivacyServices(privacy config.PrivacyConfig) config.PrivacyConfig {
	services := privacy.ThirdParty.Services[:0]
	for _, service := range privacy.ThirdParty.Services {
		if !isAutomaticPrivacyService(service.Name) {
			services = append(services, service)
		}
	}
	privacy.ThirdParty.Services = services
	return privacy
}

func isAutomaticPrivacyService(name string) bool {
	for _, service := range automaticPrivacyServices {
		if service.Name == name {
			return true
		}
	}
	return name == trivyPrivacyService.Name || name == acmePrivacyService.Name
}

func enabledAutomaticPrivacyServices(trivyEnabled, acmeEnabled bool) []config.PrivacyServiceConfig {
	services := append([]config.PrivacyServiceConfig(nil), automaticPrivacyServices...)
	if trivyEnabled {
		services = append(services, trivyPrivacyService)
	}
	if acmeEnabled {
		services = append(services, acmePrivacyService)
	}
	return services
}

var automaticPrivacyServices = []config.PrivacyServiceConfig{{
	Name:      "National Vulnerability Database (NVD)",
	Purpose:   "Provide CVE data for security checks; feed failures keep the last-good database in use and only degrade CVE health.",
	DataSent:  "The server's egress IP address and requested feed names; no user or visitor data.",
	PolicyURL: "https://www.nist.gov/privacy",
}, {
	Name:      "GeoIP database downloads (GitHub Releases)",
	Purpose:   "Provide IP risk signals and profile analytics using locally processed datasets; unavailable datasets leave GeoIP degraded and country filtering fails open.",
	DataSent:  "The server's egress IP address and requested database asset names; visitor addresses are processed locally and are not sent to GitHub.",
	PolicyURL: "https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement",
}, {
	Name:      "FireHOL Level 1 IP blocklist (GitHub)",
	Purpose:   "Protect public requests against known abusive IP addresses using the built-in network blocklist; failures retain the last-good list and leave enforcement fail-open and degraded.",
	DataSent:  "The server's egress IP address and requested feed URL; visitor addresses are checked locally and are not sent to GitHub.",
	PolicyURL: "https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement",
}, {
	Name:      "GitHub Releases API",
	Purpose:   "Check for Cassocial server releases and notify Server Admins about eligible updates; failures retain the last successful update-check result.",
	DataSent:  "The server's egress IP address and running Cassocial version in the request User-Agent; no user or visitor data.",
	PolicyURL: "https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement",
}}

var trivyPrivacyService = config.PrivacyServiceConfig{
	Name:      "Aqua Trivy vulnerability database (GitHub Container Registry)",
	Purpose:   "Enrich security checks with container vulnerability data; failures retain the last-good database and only degrade Trivy health.",
	DataSent:  "The server's egress IP address and requested OCI registry manifest and layer; no user or visitor data.",
	PolicyURL: "https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement",
}

var acmePrivacyService = config.PrivacyServiceConfig{
	Name:      "Let's Encrypt ACME",
	Purpose:   "Issue and renew certificates for operator-controlled domains; failures retain an existing valid certificate and do not block other service features.",
	DataSent:  "Requested domain names, ACME account contact email, challenge proofs, and the server's network address as required for validation.",
	PolicyURL: "https://letsencrypt.org/privacy/",
}

func (rt *Router) serveTermsPage(w http.ResponseWriter, r *http.Request) {
	if content := rt.operatorHTML(r, "terms"); content != "" {
		rt.renderPublicPage(w, r, "Terms", "Terms for using this Cassocial deployment.", []PublicPageSection{{Title: "Terms of Service", HTML: content}}, []PublicPageLink{{Label: "Report a concern", URL: "/server/security"}})
		return
	}
	content := defaultTermsMarkdown(rt.cfg.Server.Branding.Title)
	sections := termsSections(content)
	rt.renderPublicPage(w, r, "Terms", "Default terms for using this Cassocial deployment.", sections, []PublicPageLink{{Label: "Report a concern", URL: "/server/security"}})
}

func termsSections(content string) []PublicPageSection {
	sections := []PublicPageSection{}
	current := PublicPageSection{Title: "Terms of Service"}
	var body []string
	flush := func() {
		if len(body) > 0 {
			current.Body = strings.TrimSpace(strings.Join(body, "\n"))
			sections = append(sections, current)
			body = nil
		}
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "## ") {
			flush()
			current = PublicPageSection{Title: strings.TrimSpace(strings.TrimPrefix(line, "## "))}
			continue
		}
		if strings.HasPrefix(line, "# ") {
			if current.Title == "Terms of Service" && len(body) == 0 {
				continue
			}
		}
		if strings.TrimSpace(line) != "" {
			body = append(body, line)
		}
	}
	flush()
	if len(sections) == 0 {
		sections = append(sections, PublicPageSection{Title: "Terms of Service", Body: content})
	}
	return sections
}

func (rt *Router) serveContactPage(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	_ = rt.renderContactPage(w, r, nil, http.StatusOK, "")
}
func (rt *Router) serveSecurityPage(w http.ResponseWriter, r *http.Request) {
	securityID := rt.publicContact.securityID(time.Now().UTC().Unix() / 172800)
	sections := []PublicPageSection{
		{Title: "Report a vulnerability", Body: "For source-code vulnerabilities, use GitHub private vulnerability reporting. For a vulnerability in this deployed instance, use its coordinated disclosure form. Do not include secrets or other users' private data."},
		{Title: "Other reports", Body: "For abuse, DMCA, or privacy reports, choose the matching report type. The report form is for those reports and security issues only; it is not for support or general questions."},
	}
	links := []PublicPageLink{
		{Label: "Report a vulnerability in project source", URL: "https://github.com/webappsgo/cassocial/security"},
		{Label: "Disclosure policy", URL: "/server/security/policy"},
		{Label: "Security acknowledgments", URL: "/server/security/thanks"},
		{Label: "Machine-readable security.txt", URL: "/.well-known/security.txt"},
	}
	if !rt.cfg.Server.Pages.Contact.Enabled {
		sections[1].Body = "This instance has no configured report form for abuse, DMCA, or privacy requests. For source-code vulnerabilities, use the project's private vulnerability reporting channel."
	}
	if rt.cfg.Server.Pages.Contact.Enabled {
		links = append(links[:1], append([]PublicPageLink{{Label: "Report a deployment vulnerability", URL: "/server/contact?security_id=" + securityID}, {Label: "Report abuse, DMCA, or privacy concerns", URL: "/server/contact"}}, links[1:]...)...)
	}
	if email := rt.publicContact.securityEmail(); email != "" {
		links = append(links, PublicPageLink{Label: "Email the security contact", URL: "mailto:" + email})
	}
	rt.renderPublicPage(w, r, "Security and reporting", "Security reporting channels for this Cassocial deployment.", sections, links)
}

type ContactChoice struct{ Label, URL string }
type ContactFieldView struct {
	Name, Label, Type, Value, Help string
	Required                       bool
	MaxLength                      int
	Options                        []string
}
type ContactHiddenField struct{ Name, Value string }
type ContactTemplateData struct {
	BaseTemplateData
	Chooser    bool
	Choices    []ContactChoice
	Fields     []ContactFieldView
	Hidden     []ContactHiddenField
	Captcha    captchaDescriptor
	Error      string
	Notice     string
	Security   bool
	Type       string
	AbuseEmail string
}

func (rt *Router) renderContactPage(w http.ResponseWriter, r *http.Request, values contactFields, status int, message string) error {
	if values == nil {
		values = contactFields{}
	}
	securityID := r.URL.Query().Get("security_id")
	securityWindow, security := rt.publicContact.validSecurityID(securityID, time.Now())
	if securityID != "" && !security {
		rt.publicContact.logInvalidSecurityID(r, securityID)
	}
	if value := values["security_id"]; value != "" {
		securityID = value
		securityWindow, security = rt.publicContact.validSecurityID(value, time.Now())
	}
	kind := r.URL.Query().Get("type")
	if values["type"] != "" {
		kind = values["type"]
	}
	if security {
		kind = "security"
	}
	validKind := kind == "abuse" || kind == "dmca" || kind == "privacy" || kind == "security" && security
	base := newBaseData(rt, r)
	base.MetaTitle = "Contact and reports"
	base.MetaRobots = "noindex,nofollow"
	data := ContactTemplateData{BaseTemplateData: base, Chooser: !validKind, Security: security, Type: kind, Error: message, AbuseEmail: rt.cfg.Server.Contact.Abuse.Email}
	if data.AbuseEmail == "" {
		data.AbuseEmail = rt.cfg.Server.Contact.General.Email
	}
	if !validKind {
		data.Choices = []ContactChoice{{"Report abuse", "/server/contact?type=abuse"}, {"Send a DMCA notice", "/server/contact?type=dmca"}, {"Make a privacy request", "/server/contact?type=privacy"}}
	} else {
		challenge, err := rt.publicContact.issueCaptcha(time.Now())
		if err != nil {
			return err
		}
		data.Captcha = challenge
		formToken, err := rt.publicContact.formToken(time.Now())
		if err != nil {
			return err
		}
		data.Hidden = append(data.Hidden, ContactHiddenField{"form_token", formToken}, ContactHiddenField{"captcha_id", challenge.ID})
		if security {
			data.Hidden = append(data.Hidden, ContactHiddenField{"security_id", securityID})
		} else {
			data.Hidden = append(data.Hidden, ContactHiddenField{"type", kind})
		}
		for _, descriptor := range contactFieldsFor(kind, security) {
			value := values[descriptor.Name]
			field := ContactFieldView{Name: descriptor.Name, Label: contactLabel(descriptor.Name), Type: descriptor.Type, Value: value, Required: descriptor.Required}
			if descriptor.MaxLength != nil {
				field.MaxLength = *descriptor.MaxLength
			}
			field.Options = contactOptions(descriptor.Name)
			if descriptor.Name == "reported_url" {
				if siteURL := rt.buildURL(r, ""); siteURL != "" {
					field.Help = "A page on this site, for example " + siteURL + "/..."
				} else {
					field.Help = "A public HTTP or HTTPS page on this site"
				}
			}
			data.Fields = append(data.Fields, field)
		}
		if security {
			data.Notice = "This form is only for reporting a security vulnerability in this deployed instance."
		} else {
			data.Notice = "This form is only for security reports, terms violations at a URL on this site, DMCA notices and privacy requests. It cannot be used for support, bug reports, feature requests or general questions."
		}
		_ = securityWindow
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	renderTemplateStatus(w, "contact_page", data, status)
	return nil
}

func contactLabel(name string) string {
	labels := map[string]string{"name": "Name", "email": "Email", "reported_url": "Reported URL", "reason": "Reason", "subject": "Subject", "message": "Message", "copyrighted_work": "Copyrighted work", "good_faith": "Good-faith statement", "accuracy": "Accuracy statement", "signature": "Signature", "request_kind": "Request kind", "researcher_gpg": "Researcher GPG", "affected_component": "Affected component", "affected_component_other": "Other affected component", "affected_endpoint": "Affected endpoint / URL", "severity": "Severity (your assessment)", "summary": "Vulnerability summary", "steps_to_reproduce": "Steps to reproduce", "impact": "Impact", "suggested_fix": "Suggested fix", "cve_requested": "CVE requested?", "disclosure_days": "Disclosure timeline preference (days)", "credit_preference": "Credit preference", "credit_handle": "Credit handle", "coordinated_disclosure": "Coordinated disclosure agreement"}
	return labels[name]
}
func contactOptions(name string) []string {
	switch name {
	case "reason":
		return []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}
	case "request_kind":
		return []string{"access", "export", "deletion", "correction", "opt_out", "other"}
	case "severity":
		return []string{"critical", "high", "medium", "low", "informational"}
	case "credit_preference":
		return []string{"name", "handle", "no", "anonymous"}
	case "affected_component":
		return []string{"authentication", "api", "frontend", "administration", "profiles", "links", "analytics", "shortlinks", "other"}
	default:
		return nil
	}
}

func privacyStorageText(config config.PrivacyConfig) string {
	location := "Service data is not stored on this server's configured database."
	if config.Data.StoredOnServer {
		location = "Service data is stored on the server's configured database."
	}
	if len(config.Data.Sharing) == 0 {
		return location + " No additional data-sharing conditions are configured on this deployment."
	}
	parts := []string{location}
	for _, share := range config.Data.Sharing {
		parts = append(parts, strings.TrimSpace(strings.Join([]string{share.Condition, share.When, share.Data}, ": ")))
	}
	if config.Data.Sold {
		parts = append(parts, "The operator has configured this deployment as selling data.")
	} else {
		parts = append(parts, "This deployment is configured not to sell data.")
	}
	return strings.Join(parts, " ")
}
func privacyDataUsage(sold bool) string {
	if sold {
		return "Your data is used to provide the service, improve reliability, protect accounts, and communicate service updates. The operator has configured this deployment as allowing data sales or sharing with third parties for analytics, advertising, or other purposes described in its sharing and third-party disclosures. You may opt out through account privacy settings where available and may request deletion."
	}
	return "Your data is used to provide account management and service functionality, improve reliability, protect accounts and prevent abuse, and communicate service or security information. It is not sold to third parties, used for targeted advertising, or shared without your explicit consent except as required by law."
}
func privacyDataSecurity(r *http.Request) string {
	tls := "This site is currently served without TLS."
	if server.IsSecureRequest(r) {
		tls = "Connections to this site are encrypted with HTTPS/TLS."
	}
	return "The application stores service information in the configured database, hashes passwords with Argon2id, and uses access controls and audit logging for administrative actions. " + tls
}
func privacyRetentionText(config config.PrivacyConfig) string {
	period := strings.TrimSpace(config.Retention.Period)
	if period == "" {
		period = "The operator has not specified a retention period."
	}
	return period + " Data export is " + enabledDisabled(config.Retention.ExportEnabled) + ". Account deletion is " + enabledDisabled(config.Retention.DeletionEnabled) + "."
}
func enabledDisabled(value bool) string {
	if value {
		return "available"
	}
	return "unavailable"
}
func privacyCookiesText(rt *Router, r *http.Request, privacy config.PrivacyConfig) string {
	language := rt.i18n.DetectLanguage(r)
	offered := rt.i18n.Translate("privacy.cookies.offered", language)
	notOffered := rt.i18n.Translate("privacy.cookies.not_offered", language)
	preferencesState := notOffered
	if privacy.Cookies.PreferencesEnabled {
		preferencesState = offered
	}
	analyticsState := notOffered
	if privacy.Cookies.AnalyticsEnabled {
		analyticsState = offered
	}
	analyticsDescription := rt.i18n.Translate("privacy.cookies.analytics", language)
	suffix := "privacy.cookies.analytics_suffix_not_sold"
	if privacy.Data.Sold {
		suffix = "privacy.cookies.analytics_suffix_sold"
	}
	return rt.i18n.Translate("privacy.cookies.essential", language) + " " + rt.i18n.Translate("privacy.cookies.preferences", language) + ": " + preferencesState + ". " + analyticsDescription + ": " + analyticsState + ". " + rt.i18n.Translate(suffix, language)
}

func privacyThirdPartyText(config config.PrivacyConfig) string {
	if len(config.ThirdParty.Services) == 0 {
		return "No third-party services are listed in this deployment's privacy configuration."
	}
	parts := []string{}
	for _, service := range config.ThirdParty.Services {
		item := service.Name + ": " + service.Purpose
		if service.DataSent != "" {
			item += " Data sent: " + service.DataSent + "."
		}
		if service.PolicyURL != "" {
			item += " Policy: " + service.PolicyURL
		}
		parts = append(parts, item)
	}
	return strings.Join(parts, " ")
}

func (rt *Router) renderContactReview(w http.ResponseWriter, r *http.Request, fields contactFields, security bool, message string) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Review report"
	base.MetaRobots = "noindex,nofollow"
	keys := make([]string, 0, len(fields))
	for key := range fields {
		if key != "review_token" && key != "captcha_answer" && key != "captcha_response" && key != "step" && key != "confirmed" && key != "csrf_token" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	hidden := make([]ContactHiddenField, 0, len(keys)+2)
	for _, key := range keys {
		hidden = append(hidden, ContactHiddenField{key, fields[key]})
	}
	hidden = append(hidden, ContactHiddenField{"step", "confirm"}, ContactHiddenField{"review_token", fields["review_token"]})
	data := ContactTemplateData{BaseTemplateData: base, Security: security, Type: fields["type"], Hidden: hidden, Error: message, Notice: fields["email"], Fields: []ContactFieldView{{Name: "subject", Label: "Subject", Value: contactSubject(fields, security)}}}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	renderTemplateStatus(w, "contact_review", data, http.StatusOK)
}

func (rt *Router) renderContactSuccess(w http.ResponseWriter, r *http.Request, message string) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Report received"
	base.MetaRobots = "noindex,nofollow"
	base.FlashSuccess = message
	renderTemplate(w, "contact_success", base)
}

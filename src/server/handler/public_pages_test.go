package handler

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestBuildCommitHashUsesEmbeddedBuildInfo(t *testing.T) {
	previous := server.BuildCommitID
	server.BuildCommitID = "abc1234"
	t.Cleanup(func() { server.BuildCommitID = previous })
	if got := buildCommitHash(); got != "abc1234" {
		t.Fatalf("buildCommitHash() = %q, want embedded commit ID", got)
	}
}

func TestPublicInformationPagesRenderProductContent(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Branding.Tagline = config.LocalizedText{Scalar: "Profiles owned by you"}
	rt.cfg.Server.Branding.Description = config.LocalizedText{Scalar: "Self-hosted social profiles and links"}
	rt.cfg.Server.Pages.Contact.Enabled = true
	pages := []struct {
		name    string
		path    string
		handler func(http.ResponseWriter, *http.Request)
		want    []string
	}{
		{"about", "/server/about", rt.serveAboutPage, []string{"Self-hosted social profiles and links", "Profiles and links", "Project source", `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`}},
		{"help", "/server/help", rt.serveHelpPage, []string{"/server/auth/register", "/users/", "/api/v1/profiles/{slug}"}},
		{"privacy", "/server/privacy", rt.servePrivacyPage, []string{"account identifiers", "retention", "/server/security"}},
		{"terms", "/server/terms", rt.serveTermsPage, []string{"Using this service", "Links and content"}},
		{"contact", "/server/contact", rt.serveContactPage, []string{"Report abuse", "Security Issues"}},
		{"security", "/server/security", rt.serveSecurityPage, []string{"GitHub private vulnerability reporting", "/.well-known/security.txt"}},
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest("GET", page.path, nil)
			page.handler(recorder, request)
			if recorder.Code != 200 {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			body := recorder.Body.String()
			for _, text := range page.want {
				if !strings.Contains(body, text) {
					t.Errorf("page body does not contain %q", text)
				}
			}
		})
	}
}

func TestHelpAPIExamplesAvoidMalformedURLWhenFQDNIsUnresolved(t *testing.T) {
	router := newTestRouter(t)
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://example.invalid/server/help", nil)
	request.Host = "invalid host"
	for _, section := range helpSections(router, request) {
		if section.Title == "Public API examples" {
			if strings.Contains(section.Body, "https://") || !strings.Contains(section.Body, "/api/v1/profiles/{slug}") {
				t.Fatalf("unresolved FQDN help example = %q", section.Body)
			}
			return
		}
	}
	t.Fatal("help page has no public API example section")
}

func TestCookiePreferencesModalUsesConsentPostAndKeepsPrivacyFallback(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.Consent.ShowPreferences = true
	rt.cfg.Server.Privacy.Consent.ShowUntilAcknowledged = true

	response := httptest.NewRecorder()
	rt.serveAboutPage(response, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("about page status = %d, want 200", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{
		`href="/server/privacy#cookie-preferences" data-js-cookie-preferences`,
		`<dialog id="cookie-preferences-modal"`,
		`<form method="post" action="/server/consent">`,
		`name="csrf_token"`,
		`name="choice" value="save"`,
		`name="consent_preferences" value="on"`,
		`name="consent_analytics" value="on"`,
		`method="dialog"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("about page missing cookie preferences markup %q", expected)
		}
	}

	privacy := httptest.NewRecorder()
	rt.servePrivacyPage(privacy, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	privacyBody := privacy.Body.String()
	if !strings.Contains(privacyBody, `id="cookie-preferences"`) || !strings.Contains(privacyBody, `name="choice" value="save"`) {
		t.Fatal("privacy page no longer provides the inline no-JavaScript consent form")
	}
}

func TestPrivacyCookiePageTextUsesLocalizedCatalog(t *testing.T) {
	rt := newTestRouter(t)
	privacy := rt.cfg.Server.Privacy
	privacy.Cookies.PreferencesEnabled = false
	privacy.Cookies.AnalyticsEnabled = false
	privacy.Data.Sold = true
	request := httptest.NewRequest(http.MethodGet, "/server/privacy?lang=fr", nil)
	body := privacyCookiesText(rt, request, privacy)
	for _, key := range []string{"privacy.cookies.essential", "privacy.cookies.preferences", "privacy.cookies.analytics", "privacy.cookies.not_offered", "privacy.cookies.analytics_suffix_sold"} {
		if !strings.Contains(body, rt.i18n.Translate(key, "fr")) {
			t.Errorf("localized privacy cookie text missing %s translation", key)
		}
	}
	if strings.Contains(body, "not offered") || strings.Contains(body, "cookies are offered") {
		t.Fatalf("privacy cookie text contains untranslated category state: %q", body)
	}
}

func TestPrivacyAPIUsesLocalizedCookieDescriptionsAndOfferFlags(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.Data.Sold = true
	rt.cfg.Server.Privacy.Cookies.PreferencesEnabled = false
	rt.cfg.Server.Privacy.Cookies.AnalyticsEnabled = false
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy?lang=fr", nil)
	response := httptest.NewRecorder()
	rt.privacyAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("privacy API status = %d, body = %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data struct {
			Cookies map[string]struct {
				Enabled     bool   `json:"enabled"`
				Description string `json:"description"`
			} `json:"cookies"`
			ThirdParty struct {
				Services []struct {
					Name      string `json:"name"`
					Purpose   string `json:"purpose"`
					DataSent  string `json:"data_sent"`
					PolicyURL string `json:"policy_url"`
				} `json:"services"`
			} `json:"third_party"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode privacy API response: %v", err)
	}
	cookies := envelope.Data.Cookies
	if !cookies["essential"].Enabled || cookies["preferences"].Enabled || cookies["analytics"].Enabled {
		t.Fatalf("cookie category offers = %#v", cookies)
	}
	if cookies["essential"].Description != rt.i18n.Translate("privacy.cookies.essential", "fr") {
		t.Fatalf("essential description = %q", cookies["essential"].Description)
	}
	if cookies["analytics"].Description != rt.i18n.Translate("privacy.cookies.analytics", "fr")+" "+rt.i18n.Translate("privacy.cookies.analytics_suffix_sold", "fr") {
		t.Fatalf("sold analytics description = %q", cookies["analytics"].Description)
	}
	generated := enabledAutomaticPrivacyServices(rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled)
	if len(envelope.Data.ThirdParty.Services) != len(generated) {
		t.Fatalf("privacy API third-party services = %#v, want generated disclosures", envelope.Data.ThirdParty.Services)
	}
	for index, expected := range generated {
		service := envelope.Data.ThirdParty.Services[index]
		if service.Name != expected.Name || service.Purpose != expected.Purpose || service.DataSent != expected.DataSent || service.PolicyURL != expected.PolicyURL {
			t.Errorf("privacy API disclosure[%d] = %#v, want %#v", index, service, expected)
		}
	}
}

func TestPrivacyPageDisplaysAutomaticallyDisclosedServices(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.ThirdParty.Services = nil
	response := httptest.NewRecorder()
	rt.servePrivacyPage(response, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("privacy page status = %d body=%s", response.Code, response.Body.String())
	}
	for _, service := range enabledAutomaticPrivacyServices(rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled) {
		if !strings.Contains(response.Body.String(), service.Name) || !strings.Contains(response.Body.String(), service.PolicyURL) {
			t.Errorf("privacy page does not disclose %q: body=%s", service.Name, response.Body.String())
		}
	}
}

func TestPrivacyDisclosureIncludesACMEOnlyWhenEnabled(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.ThirdParty.Services = nil
	if rt.cfg.Server.SSL.LetsEncrypt.Enabled {
		t.Fatal("Let's Encrypt must be disabled by default")
	}
	response := httptest.NewRecorder()
	rt.privacyAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if strings.Contains(response.Body.String(), acmePrivacyService.Name) {
		t.Fatalf("disabled Let's Encrypt was disclosed: %s", response.Body.String())
	}
	rt.cfg.Server.SSL.LetsEncrypt.Enabled = true
	response = httptest.NewRecorder()
	rt.privacyAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if response.Code != http.StatusOK || strings.Count(response.Body.String(), acmePrivacyService.Name) != 1 || !strings.Contains(response.Body.String(), acmePrivacyService.PolicyURL) {
		t.Fatalf("enabled Let's Encrypt disclosure = %d %s", response.Code, response.Body.String())
	}
	page := httptest.NewRecorder()
	rt.servePrivacyPage(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if page.Code != http.StatusOK || !strings.Contains(html.UnescapeString(page.Body.String()), acmePrivacyService.Name) {
		t.Fatalf("privacy page omitted enabled Let's Encrypt: %d %s", page.Code, page.Body.String())
	}
}

func TestPrivacyDisclosureIncludesTrivyOnlyWhenEnabled(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.ThirdParty.Services = nil
	if rt.cfg.Data.Trivy.Enabled {
		t.Fatal("Trivy database must be disabled by default")
	}
	response := httptest.NewRecorder()
	rt.privacyAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if strings.Contains(response.Body.String(), trivyPrivacyService.Name) {
		t.Fatalf("disabled Trivy database was disclosed: %s", response.Body.String())
	}
	rt.cfg.Data.Trivy.Enabled = true
	response = httptest.NewRecorder()
	rt.privacyAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if response.Code != http.StatusOK || strings.Count(response.Body.String(), trivyPrivacyService.Name) != 1 || !strings.Contains(response.Body.String(), trivyPrivacyService.PolicyURL) {
		t.Fatalf("enabled Trivy database disclosure = %d %s", response.Code, response.Body.String())
	}
	page := httptest.NewRecorder()
	rt.servePrivacyPage(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), trivyPrivacyService.Name) {
		t.Fatalf("privacy page omitted enabled Trivy database: %d %s", page.Code, page.Body.String())
	}
}

func TestContactAPIDescriptorsPublishConditionalFields(t *testing.T) {
	fields := contactAPIDescriptors(contactFieldsFor("abuse", false))
	for _, field := range fields {
		if field["name"] == "reported_url" {
			if field["required"] != false {
				t.Fatal("reported_url must be conditionally required in the API")
			}
			condition, ok := field["required_when"].(map[string]any)
			if !ok || condition["field"] != "type" {
				t.Fatalf("reported_url required_when = %#v", field["required_when"])
			}
			return
		}
	}
	t.Fatal("reported_url descriptor missing")
}

func TestContactReportedURLRequiresResolvedOrConfiguredHost(t *testing.T) {
	t.Setenv("DOMAIN", "owned.example")
	rt := newTestRouter(t)
	rt.cfg.Server.FQDN = "identity-only.invalid"
	rt.publicContact.requestHosts = rt.contactRequestHosts
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.Host = "attacker.invalid"

	if rt.publicContact.formURLAllowed("https://attacker.invalid/profile", request) {
		t.Fatal("untrusted request Host was accepted as a reported URL")
	}
	if rt.publicContact.formURLAllowed("https://identity-only.invalid/profile", request) {
		t.Fatal("server.fqdn was accepted as a public reported URL host")
	}
	if !rt.publicContact.formURLAllowed("https://owned.example/profile", request) {
		t.Fatal("configured DOMAIN host was rejected as a reported URL")
	}

	request.Host = "owned.example"
	if !rt.publicContact.formURLAllowed("https://owned.example/profile", request) {
		t.Fatal("resolved own request host was rejected as a reported URL")
	}
}

func TestContactAPIValidSubmissionReturnsReviewBeforeDelivery(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	rt := newTestRouter(t)
	_ = rt.Handler()
	rt.cfg.Server.Pages.Contact.Enabled = true
	rt.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	rt.cfg.Server.Pages.Contact.Antispam.MaxAgeSeconds = 60
	get := httptest.NewRecorder()
	rt.getContactAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?type=abuse", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("contact API status = %d, want 200: %s", get.Code, get.Body.String())
	}
	var issued struct {
		Data struct {
			FormToken string            `json:"form_token"`
			Captcha   captchaDescriptor `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode contact API response: %v", err)
	}
	var left, right int
	var operator string
	if _, err := fmt.Sscanf(issued.Data.Captcha.Question, "%d %s %d = ?", &left, &operator, &right); err != nil {
		t.Fatalf("parse CAPTCHA question %q: %v", issued.Data.Captcha.Question, err)
	}
	answer := left + right
	if operator == "-" {
		answer = left - right
	}
	contact := contactFields{
		"type": "abuse", "name": "Reporter", "email": "reporter@example.invalid",
		"reported_url": "http://example.com/server/about", "reason": "other",
		"subject": "Abuse report", "message": "Please review this reported page.",
	}
	if err := validateContactContent(contact, httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil), rt.publicContact, rt); err != nil {
		t.Fatalf("valid report content was rejected: %v", err)
	}
	payload, err := json.Marshal(map[string]string{
		"type": "abuse", "name": "Reporter", "email": "reporter@example.invalid",
		"reported_url": "http://example.com/server/about", "reason": "other",
		"subject": "Abuse report", "message": "Please review this reported page.",
		"form_token": issued.Data.FormToken, "captcha_id": issued.Data.Captcha.ID,
		"captcha_answer": fmt.Sprint(answer),
	})
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	rt.postContactAPI(post, request)
	if post.Code != http.StatusOK {
		t.Fatalf("contact review status = %d, want 200: %s", post.Code, post.Body.String())
	}
	var review struct {
		Data struct {
			ReviewToken string `json:"review_token"`
			Review      struct {
				Type string `json:"type"`
			} `json:"review"`
		} `json:"data"`
	}
	if err := json.Unmarshal(post.Body.Bytes(), &review); err != nil {
		t.Fatalf("decode contact review response: %v", err)
	}
	if review.Data.ReviewToken == "" || review.Data.Review.Type != "abuse" {
		t.Fatalf("contact review response = %#v", review.Data)
	}
}

func TestContactHoneypotIsOffscreenAndOutsideTabOrder(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Pages.Contact.Enabled = true
	request := httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil)
	recorder := httptest.NewRecorder()
	rt.serveContactPage(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("contact page status = %d, want 200", recorder.Code)
	}
	body := recorder.Body.String()
	for _, expected := range []string{
		`class="contact-honeypot" aria-hidden="true"`,
		`<label for="website">Leave this field empty</label>`,
		`id="website" name="website" tabindex="-1" autocomplete="off"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("contact honeypot markup does not contain %q", expected)
		}
	}
	if count := strings.Count(body, `name="website"`); count != 1 {
		t.Errorf("contact page rendered %d honeypot fields, want exactly one", count)
	}
}

func TestSecurityReportStatusTransitionsOnlyMoveForward(t *testing.T) {
	for _, transition := range [][2]string{{"received", "triaged"}, {"triaged", "confirmed"}, {"confirmed", "patching"}, {"patching", "disclosed"}, {"received", "wont_fix"}} {
		if !validSecurityTransition(transition[0], transition[1]) {
			t.Errorf("transition %s -> %s should be allowed", transition[0], transition[1])
		}
	}
	for _, transition := range [][2]string{{"confirmed", "triaged"}, {"disclosed", "patching"}, {"wont_fix", "received"}} {
		if validSecurityTransition(transition[0], transition[1]) {
			t.Errorf("transition %s -> %s should be rejected", transition[0], transition[1])
		}
	}
}

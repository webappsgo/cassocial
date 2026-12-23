package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestTrackingMarkupRequiresAnalyticsConsentAndSkipsOverlays(t *testing.T) {
	cfg := config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	for _, test := range []struct {
		name    string
		consent bool
		overlay bool
		want    string
	}{
		{name: "without consent", want: ""},
		{name: "with consent", consent: true, want: "googletagmanager.com"},
		{name: "overlay", consent: true, overlay: true, want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			script, noscript := trackingMarkup(cfg, test.consent, test.overlay)
			if !strings.Contains(string(script), test.want) {
				t.Fatalf("tracking markup = %q, want %q", script, test.want)
			}
			if noscript != "" {
				t.Fatalf("unexpected noscript markup = %q", noscript)
			}
		})
	}
	if body := trackerForTestBody(cfg); !strings.Contains(body, `gtag('config',"G-ABC123")`) {
		t.Fatalf("Google tracking body does not safely encode the configured ID: %q", body)
	}
}

func TestTrackingScriptEndpointRequiresConsentAndRejectsOverlay(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	withoutConsent := httptest.NewRecorder()
	rt.serveTrackingJavaScript(withoutConsent, httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil))
	if withoutConsent.Code != http.StatusNotFound || withoutConsent.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("without consent: status=%d headers=%v", withoutConsent.Code, withoutConsent.Header())
	}

	consentResponse := httptest.NewRecorder()
	consentRequest := httptest.NewRequest(http.MethodGet, "https://cassocial.example/server/tracking.js", nil)
	setConsentCookie(consentResponse, consentRequest, true, true)
	consentRequest.AddCookie(consentResponse.Result().Cookies()[0])
	allowed := httptest.NewRecorder()
	rt.serveTrackingJavaScript(allowed, consentRequest)
	if allowed.Code != http.StatusOK || allowed.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || !strings.Contains(allowed.Body.String(), "gtag('config'") {
		t.Fatalf("consented response: status=%d headers=%v body=%q", allowed.Code, allowed.Header(), allowed.Body.String())
	}

	overlayRequest := consentRequest.Clone(consentRequest.Context())
	overlayRequest.Host = strings.Repeat("a", 56) + ".onion"
	overlay := httptest.NewRecorder()
	rt.serveTrackingJavaScript(overlay, overlayRequest)
	if overlay.Code != http.StatusNotFound {
		t.Fatalf("overlay status=%d, want 404", overlay.Code)
	}
}

func TestTrackingCSPAddsProviderHostsOnlyAfterConsent(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	withoutConsent := rt.contentSecurityPolicy(httptest.NewRequest(http.MethodGet, "https://cassocial.example", nil))
	if strings.Contains(withoutConsent, "googletagmanager.com") || strings.Contains(strings.Split(withoutConsent, ";")[1], "'unsafe-inline'") {
		t.Fatalf("tracking host or inline script permission present without consent: %s", withoutConsent)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.example", nil)
	setConsentCookie(response, request, true, true)
	request.AddCookie(response.Result().Cookies()[0])
	withConsent := rt.contentSecurityPolicy(request)
	for _, host := range []string{"https://www.googletagmanager.com", "https://www.google-analytics.com"} {
		if !strings.Contains(withConsent, host) {
			t.Errorf("consented CSP %q does not include provider %q", withConsent, host)
		}
	}
	if strings.Contains(strings.Split(withConsent, ";")[1], "'unsafe-inline'") {
		t.Fatalf("CSP permits inline scripts: %s", withConsent)
	}
}

func TestDisabledAnalyticsCookieCategorySuppressesTrackingEverywhere(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	rt.cfg.Server.Privacy.Cookies = config.PrivacyCookieConfig{AnalyticsEnabled: false}
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.example/server/tracking.js", nil)
	consentResponse := httptest.NewRecorder()
	setConsentCookie(consentResponse, request, true, true)
	request.AddCookie(consentResponse.Result().Cookies()[0])

	if analyticsCategoryAvailable(rt.cfg.Server) || analyticsConsentAllowed(rt.cfg.Server, readCookieConsent(request)) {
		t.Fatal("disabled analytics category is reported available or consented")
	}
	markup, _ := trackingMarkup(rt.cfg.Server.Tracking, analyticsConsentAllowed(rt.cfg.Server, readCookieConsent(request)), false)
	if markup != "" {
		t.Fatalf("tracking markup emitted while analytics category is disabled: %s", markup)
	}
	endpoint := httptest.NewRecorder()
	rt.serveTrackingJavaScript(endpoint, request)
	if endpoint.Code != http.StatusNotFound {
		t.Fatalf("tracking endpoint status = %d, want 404", endpoint.Code)
	}
	if policy := rt.contentSecurityPolicy(request); strings.Contains(policy, "googletagmanager.com") {
		t.Fatalf("CSP allows disabled analytics provider: %s", policy)
	}
}

func TestTrackingCSPIgnoresURLsForProvidersThatDoNotUseThem(t *testing.T) {
	for _, provider := range []string{"google", "simple", "cloudflare"} {
		t.Run(provider, func(t *testing.T) {
			scripts, connects := trackingCSPHosts(config.TrackingConfig{Type: provider, ID: "G-ABC123", URL: "https://unused.example.test"})
			for _, host := range append(scripts, connects...) {
				if host == "https://unused.example.test" {
					t.Fatalf("unused URL added to provider CSP: scripts=%v connects=%v", scripts, connects)
				}
			}
		})
	}
}

func trackerForTestBody(cfg config.TrackingConfig) string {
	tracker, _ := trackerFor(cfg)
	return tracker.body
}

package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

// newTestPublicHandler creates a PublicHandler with an in-memory DB and default config.
func newTestPublicHandler(t *testing.T) *PublicHandler {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	cfg := &config.Config{}
	cfg.Cassocial.SiteName = "TestSite"
	cfg.Cassocial.SiteDescription = "A test site"
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "open"

	return NewPublicHandler(cfg, db)
}

func TestNewPublicHandler_NotNil(t *testing.T) {
	h := newTestPublicHandler(t)
	if h == nil {
		t.Fatal("NewPublicHandler returned nil")
	}
}

// HandleHomepage for path "/" must return 200 with site_name in body.
func TestPublicHandler_HandleHomepage_Root(t *testing.T) {
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	h.HandleHomepage(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleHomepage / returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["site_name"] != "TestSite" {
		t.Errorf("site_name = %v, want \"TestSite\"", body["site_name"])
	}
}

// HandleHomepage for a non-root path delegates to HandleProfilePage.
func TestPublicHandler_HandleHomepage_NonRoot_DelegatesToProfile(t *testing.T) {
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/someuser", nil)
	rr := httptest.NewRecorder()
	h.HandleHomepage(rr, req)

	// Profile page always returns 200 with a "slug" field.
	if rr.Code != http.StatusOK {
		t.Errorf("HandleHomepage /someuser returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["slug"] != "someuser" {
		t.Errorf("slug = %v, want \"someuser\"", body["slug"])
	}
}

// HandleProfilePage for reserved slugs must return 404.
func TestPublicHandler_HandleProfilePage_ReservedSlugs(t *testing.T) {
	h := newTestPublicHandler(t)

	reserved := []string{"api", "admin", "healthz", ""}
	for _, slug := range reserved {
		path := "/" + slug
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		h.HandleProfilePage(rr, req)

		if rr.Code != http.StatusNotFound {
			t.Errorf("HandleProfilePage %q returned %d, want %d", path, rr.Code, http.StatusNotFound)
		}
	}
}

// HandleProfilePage for a valid slug must return 200 with slug in body.
func TestPublicHandler_HandleProfilePage_ValidSlug(t *testing.T) {
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/myprofile", nil)
	rr := httptest.NewRecorder()
	h.HandleProfilePage(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleProfilePage /myprofile returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["slug"] != "myprofile" {
		t.Errorf("slug = %v, want \"myprofile\"", body["slug"])
	}
}

// HandleSitemap must return 200 with XML content-type and valid urlset.
func TestPublicHandler_HandleSitemap(t *testing.T) {
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	rr := httptest.NewRecorder()
	h.HandleSitemap(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleSitemap returned %d, want %d", rr.Code, http.StatusOK)
	}

	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "xml") {
		t.Errorf("HandleSitemap Content-Type = %q, want xml", ct)
	}

	body := rr.Body.String()
	if !strings.Contains(body, "urlset") {
		t.Errorf("HandleSitemap body missing urlset: %s", body)
	}
}

// HandleRobotsTxt must return 200 with plain text and standard directives.
func TestPublicHandler_HandleRobotsTxt(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	req.Host = "cassocial.example.com"
	rr := httptest.NewRecorder()
	h.HandleRobotsTxt(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleRobotsTxt returned %d, want %d", rr.Code, http.StatusOK)
	}

	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/plain") {
		t.Errorf("HandleRobotsTxt Content-Type = %q, want text/plain", ct)
	}

	body := rr.Body.String()
	if !strings.Contains(body, "User-agent") {
		t.Errorf("HandleRobotsTxt body missing User-agent: %s", body)
	}
	if !strings.Contains(body, "Sitemap") {
		t.Errorf("HandleRobotsTxt body missing Sitemap: %s", body)
	}
}

// HandleSecurityTxt must return 200 with Contact field.
func TestPublicHandler_HandleSecurityTxt(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	req.Host = "cassocial.example.com"
	rr := httptest.NewRecorder()
	h.HandleSecurityTxt(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleSecurityTxt returned %d, want %d", rr.Code, http.StatusOK)
	}

	body := rr.Body.String()
	if !strings.Contains(body, "Contact:") {
		t.Errorf("HandleSecurityTxt body missing Contact field: %s", body)
	}
	if !strings.Contains(body, "Canonical:") {
		t.Errorf("HandleSecurityTxt body missing Canonical field: %s", body)
	}
}

// HandleProfilePreview must return 200 with a status field.
func TestPublicHandler_HandleProfilePreview(t *testing.T) {
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/preview", nil)
	rr := httptest.NewRecorder()
	h.HandleProfilePreview(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("HandleProfilePreview returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode HandleProfilePreview response: %v", err)
	}
	if body["status"] != "preview" {
		t.Errorf("HandleProfilePreview body status = %v, want \"preview\"", body["status"])
	}
}

// HandleRobotsTxt must include the request host in the Sitemap URL.
func TestPublicHandler_HandleRobotsTxt_IncludesHost(t *testing.T) {
	t.Setenv("DOMAIN", "mysite.cassocial.example.com")
	h := newTestPublicHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	req.Host = "mysite.cassocial.example.com"
	rr := httptest.NewRecorder()
	h.HandleRobotsTxt(rr, req)

	body := rr.Body.String()
	if !strings.Contains(body, "mysite.cassocial.example.com") {
		t.Errorf("HandleRobotsTxt body does not contain host %q: %s", "mysite.cassocial.example.com", body)
	}
}

func TestPublicHandler_PublicMetadataOmitsInvalidRequestHost(t *testing.T) {
	h := newTestPublicHandler(t)
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	request.Host = "attacker.invalid/evil"
	sitemap := httptest.NewRecorder()
	h.HandleSitemap(sitemap, request)
	if strings.Contains(sitemap.Body.String(), "attacker.invalid") || strings.Contains(sitemap.Body.String(), "<loc>") {
		t.Fatalf("sitemap emitted a URL for an invalid host: %s", sitemap.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	request.Host = "attacker.invalid/evil"
	robots := httptest.NewRecorder()
	h.HandleRobotsTxt(robots, request)
	if strings.Contains(robots.Body.String(), "attacker.invalid") || strings.Contains(robots.Body.String(), "Sitemap:") {
		t.Fatalf("robots.txt reflected an invalid host: %s", robots.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	request.Host = "attacker.invalid/evil"
	security := httptest.NewRecorder()
	h.HandleSecurityTxt(security, request)
	if strings.Contains(security.Body.String(), "attacker.invalid") || strings.Contains(security.Body.String(), "Canonical:") {
		t.Fatalf("security.txt reflected an invalid host: %s", security.Body.String())
	}
}

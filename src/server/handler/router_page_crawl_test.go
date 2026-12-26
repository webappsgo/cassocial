package handler

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestRegisteredServerPagesDoNotReturnServerErrors(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{
		ID: "page-crawl-admin-id", Username: "pagecrawladmin",
		Email: "page-crawl@cassocial.invalid", PasswordHash: "test-hash", IsPrimary: true,
	}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	sessions, err := server.NewPersistentSessionManager(0, rt.db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	rt.middleware.SetSessionManager(sessions)
	rt.authHandlers.sessions = sessions
	session, err := sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "page-crawl")
	if err != nil {
		t.Fatal(err)
	}
	handler := rt.Handler()
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	adminRoot := "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
	pageCount := 0
	adminPageCount := 0
	for _, pattern := range rt.routes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || method != http.MethodGet || !strings.HasPrefix(path, "/server/") || strings.Contains(path, "/setup/") {
			continue
		}
		path = parameter.ReplaceAllString(path, "not-found")
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.RemoteAddr = "127.0.0.1:1234"
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		pageCount++
		if response.Code >= http.StatusInternalServerError {
			t.Errorf("GET %s returned %d: %s", path, response.Code, strings.TrimSpace(response.Body.String()))
			continue
		}
		contentType := response.Header().Get("Content-Type")
		if response.Code == http.StatusOK && strings.HasPrefix(path, adminRoot) && path != adminRoot+"/setup" && strings.HasPrefix(contentType, "text/html") {
			document := conformanceDocument(t, response.Body.String())
			assertPageConformance(t, rt, document, path, "", false)
			adminPageCount++
		}
	}
	if pageCount < 20 {
		t.Fatalf("server page crawl visited only %d pages", pageCount)
	}
	if adminPageCount == 0 {
		t.Fatal("server page crawl did not render any authenticated admin pages")
	}

	localizedRequest := httptest.NewRequest(http.MethodGet, adminRoot+"/security/auth?lang=es", nil)
	localizedRequest.RemoteAddr = "127.0.0.1:1234"
	localizedRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
	localizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(localizedResponse, localizedRequest)
	if localizedResponse.Code != http.StatusOK {
		t.Fatalf("GET localized authentication providers returned %d: %s", localizedResponse.Code, strings.TrimSpace(localizedResponse.Body.String()))
	}
	localizedBody := localizedResponse.Body.String()
	if !strings.Contains(localizedBody, "<h1 class=\"page-title\">Proveedores de autenticación</h1>") || strings.Contains(localizedBody, "<h1 class=\"page-title\">Authentication providers</h1>") {
		t.Error("authentication provider page did not render its Spanish heading")
	}
	if !strings.Contains(localizedBody, "<title>Proveedores de autenticación |") {
		t.Error("authentication provider page title metadata was not translated")
	}

	allowlistRequest := httptest.NewRequest(http.MethodGet, adminRoot+"/security/allowlist?lang=es", nil)
	allowlistRequest.RemoteAddr = "127.0.0.1:1234"
	allowlistRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
	allowlistResponse := httptest.NewRecorder()
	handler.ServeHTTP(allowlistResponse, allowlistRequest)
	if allowlistResponse.Code != http.StatusOK || !strings.Contains(allowlistResponse.Body.String(), "<title>Lista de IP permitidas |") {
		t.Error("IP allowlist page title metadata was not translated")
	}

	localizedAdminPages := []struct {
		path  string
		title string
	}{
		{adminRoot + "/network/i2p", "Sitio eepsite de I2P"},
		{adminRoot + "/network/tor", "Servicio oculto de Tor"},
		{adminRoot + "/url", "Detección de URL"},
		{adminRoot + "/info", "Información del servidor"},
		{adminRoot + "/network/geoip", "GeoIP"},
		{adminRoot + "/logs", "Registros del servidor"},
		{adminRoot + "/scheduler", "Tareas programadas"},
		{adminRoot + "/announcements", "Anuncios"},
		{adminRoot + "/ssl", "SSL y certificados"},
		{adminRoot + "/pagecrawladmin/preferences", "Preferencias de apariencia"},
	}
	for _, page := range localizedAdminPages {
		request := httptest.NewRequest(http.MethodGet, page.path+"?lang=es", nil)
		request.RemoteAddr = "127.0.0.1:1234"
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<title>"+page.title+" |") {
			t.Errorf("GET %s did not render localized page title %q (status=%d)", page.path, page.title, response.Code)
		}
	}
	for _, page := range []struct{ path, title string }{
		{"/server/preferences", "Preferencias"},
		{"/server/preferences/sync", "Sincronizar preferencias"},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, page.path+"?lang=es", nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<title>"+page.title+" |") {
			t.Errorf("GET %s did not render localized page title %q (status=%d)", page.path, page.title, response.Code)
		}
	}
}

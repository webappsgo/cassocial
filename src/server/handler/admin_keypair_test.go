package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminKeypairPageExposesKeyManagementControls(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/keypair", nil)
	response := httptest.NewRecorder()
	rt.serveAdminKeypair(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("keypair page returned %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		"Security keypair",
		rt.adminBase() + "/security/keypair/generate",
		rt.adminBase() + "/security/keypair/import",
		rt.adminBase() + "/security/keypair/installation-secret/rotate",
		"name=\"current_password\"",
		"name=\"csrf_token\"",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("keypair page is missing %q", expected)
		}
	}
}

func TestWellKnownPGPKeyGetAndHead(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Cassocial.SiteName = "Cassocial"
	rt.cfg.Server.Contact.Security.Email = "security@cassocial.invalid"
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroPGPBytes(secret)
	if _, err := service.GeneratePGPKeypair(rt.cfg.ConfigDir, rt.cfg.Cassocial.SiteName, rt.cfg.Server.Contact.Security.Email, secret, rt.db, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil)
	response := httptest.NewRecorder()
	rt.exportWellKnownPGPKey(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("well-known key GET returned %d with body %q", response.Code, response.Body.String())
	}
	headRequest := httptest.NewRequest(http.MethodHead, "/.well-known/pgp-key.asc", nil)
	headResponse := httptest.NewRecorder()
	rt.exportWellKnownPGPKey(headResponse, headRequest)
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 {
		t.Fatalf("well-known key HEAD returned %d with %d body bytes", headResponse.Code, headResponse.Body.Len())
	}
	pageResponse := httptest.NewRecorder()
	rt.serveAdminKeypair(pageResponse, httptest.NewRequest(http.MethodGet, "/server/admin/security/keypair", nil))
	for _, expected := range []string{rt.adminBase() + "/security/keypair/republish", "REPUBLISH PGP KEY"} {
		if !strings.Contains(pageResponse.Body.String(), expected) {
			t.Errorf("keypair page is missing republish control %q", expected)
		}
	}
}

func TestAdminInstallationSecretRotationRejectsInvalidReauthentication(t *testing.T) {
	rt := newTestRouter(t)
	hash, err := server.HashPassword("Keypair test password 123!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "installation-secret-admin", Username: "secretadmin", Email: "secretadmin@cassocial.invalid", PasswordHash: hash, IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"current_password": {"wrong"},
		"confirm":          {"ROTATE"},
		"reason":           {"Routine installation secret rotation"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/keypair/installation-secret/rotate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
	response := httptest.NewRecorder()
	rt.rotateAdminInstallationSecret(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("rotation with wrong password returned %d, want %d: %s", response.Code, http.StatusUnauthorized, response.Body.String())
	}
}

func TestAdminKeypairSensitiveActionsRejectInvalidReauthentication(t *testing.T) {
	rt := newTestRouter(t)
	password := "Keypair test password 123!"
	hash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "pgp-keypair-admin", Username: "keyadmin", Email: "keyadmin@cassocial.invalid", PasswordHash: hash, IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"password":         {"wrong"},
		"confirm":          {"ROTATE PGP KEY"},
		"reason":           {"Routine keypair rotation reason"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/keypair/rotate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
	response := httptest.NewRecorder()
	rt.rotateAdminKeypair(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("rotation with wrong password returned %d, want %d: %s", response.Code, http.StatusUnauthorized, response.Body.String())
	}
	republishForm := url.Values{
		"password": {"wrong"},
		"confirm":  {"REPUBLISH PGP KEY"},
		"reason":   {"Retrying pending public key submissions"},
	}
	republishRequest := httptest.NewRequest(http.MethodPost, "/server/admin/security/keypair/republish", strings.NewReader(republishForm.Encode()))
	republishRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	republishRequest = republishRequest.WithContext(context.WithValue(republishRequest.Context(), server.ContextKeyUserID, admin.ID))
	republishResponse := httptest.NewRecorder()
	rt.republishAdminKeypair(republishResponse, republishRequest)
	if republishResponse.Code != http.StatusUnauthorized {
		t.Fatalf("republish with wrong password returned %d, want %d: %s", republishResponse.Code, http.StatusUnauthorized, republishResponse.Body.String())
	}
}

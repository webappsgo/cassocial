package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServeAdminNodeSettingsPageRendersIdentityAndCSRFField(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	router.cfg.Cluster.PublicURL = "https://node-a.example.com"
	request := httptest.NewRequest(http.MethodGet, router.adminBasePath()+"/nodes/settings", nil)
	response := httptest.NewRecorder()
	router.serveAdminNodeSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("node settings page status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, want := range []string{
		"Node identity settings", `name="csrf_token"`, `name="node_id"`, `value="node-a"`,
		`name="display_name"`, `value="Node A"`, `name="public_url"`, `https://node-a.example.com`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("node settings page missing %q", want)
		}
	}
}

func TestServeAdminNodeSettingsPageLocksJoinedNodeID(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	router.cfg.Cluster.PublicURL = "https://node-a.example.com"
	if _, err := router.db.Exec(`CREATE TABLE nodes (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("create registry fixture: %v", err)
	}
	if _, err := router.db.Exec(`INSERT INTO nodes (id) VALUES (?)`, "node-a"); err != nil {
		t.Fatalf("insert registry fixture: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, router.adminBasePath()+"/nodes/settings", nil)
	response := httptest.NewRecorder()
	router.serveAdminNodeSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("joined node page status = %d, want %d", response.Code, http.StatusOK)
	}
	if !strings.Contains(response.Body.String(), `id="node_id_readonly"`) || strings.Contains(response.Body.String(), `name="node_id"`) {
		t.Fatalf("joined node ID was editable: %s", response.Body.String())
	}
}

func TestSaveAdminNodeSettingsFormUsesValidatedIdentityHandler(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	request := httptest.NewRequest(http.MethodPost, router.adminBasePath()+"/nodes/settings", strings.NewReader("node_id=node-b&display_name=Node+B&public_url="))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminNodeSettingsForm(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != router.adminBasePath()+"/nodes/settings?saved=1" {
		t.Fatalf("save form response = %d %q", response.Code, response.Header().Get("Location"))
	}
	if router.cfg.Cluster.NodeID != "node-b" || router.cfg.Cluster.DisplayName != "Node B" {
		t.Fatalf("saved node identity = %#v", router.cfg.Cluster)
	}
}

func TestSaveAdminNodeSettingsFormRedirectsValidationErrors(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	router.clusterNodeURLValidator = func(_ context.Context, _ string) (string, error) {
		return "", errors.New("invalid public URL")
	}
	request := httptest.NewRequest(http.MethodPost, router.adminBasePath()+"/nodes/settings", strings.NewReader("display_name=Node+B&public_url=http%3A%2F%2Fnode.example.com"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminNodeSettingsForm(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != router.adminBasePath()+"/nodes/settings?error=invalid" {
		t.Fatalf("invalid form response = %d %q", response.Code, response.Header().Get("Location"))
	}
	if router.cfg.Cluster.DisplayName != "Node A" {
		t.Fatalf("invalid form changed node identity: %#v", router.cfg.Cluster)
	}
}

func TestNodeIdentityRoutesRequireAdminSession(t *testing.T) {
	router := newTestRouter(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := httptest.NewRequest(method, router.adminBasePath()+"/nodes/settings", strings.NewReader("display_name=Node+A"))
		response := httptest.NewRecorder()
		router.Handler().ServeHTTP(response, request)
		if method == http.MethodPost {
			if response.Code != http.StatusForbidden {
				t.Errorf("unauthenticated POST node settings response = %d %q", response.Code, response.Header().Get("Location"))
			}
			continue
		}
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
			t.Errorf("unauthenticated %s node settings response = %d %q", method, response.Code, response.Header().Get("Location"))
		}
	}
}

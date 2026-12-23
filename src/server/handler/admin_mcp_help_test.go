package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAdminMCPHelpPageRendersAndRequiresAdminSession(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Pages.Help.MCP = "# Cassocial guide\n\nUse getPublicProfile.\n"
	page := httptest.NewRecorder()
	rt.serveAdminMCPHelp(page, httptest.NewRequest(http.MethodGet, "/server/administration/pages/help/mcp", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("page status = %d: %s", page.Code, page.Body.String())
	}
	for _, expected := range []string{"Help pages", "MCP project guide (Markdown)", "getPublicProfile", "csrf_token", "/server/administration/pages/help/mcp", "Configuration source: server.yml"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("admin MCP help page is missing %q", expected)
		}
	}
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/pages/help/mcp", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated page response = %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestSaveAdminMCPHelpPersistsOwningConfig(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	guide := "# Cassocial guide\n\nUse getPublicProfile to read a public profile.\n"
	form := url.Values{"mcp_guide": {guide}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/pages/help/mcp", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.saveAdminMCPHelp(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/pages/help/mcp?saved=1" {
		t.Fatalf("save response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if rt.cfg.Server.Pages.Help.MCP != strings.TrimSpace(guide) {
		t.Fatalf("active guide = %q", rt.cfg.Server.Pages.Help.MCP)
	}
	path := filepath.Join(rt.cfg.ConfigDir, "server.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded struct {
		Server struct {
			Pages struct {
				Help struct {
					MCP string `yaml:"mcp"`
				} `yaml:"help"`
			} `yaml:"pages"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &reloaded); err != nil {
		t.Fatal(err)
	}
	if reloaded.Server.Pages.Help.MCP != strings.TrimSpace(guide) {
		t.Fatalf("persisted guide = %q", reloaded.Server.Pages.Help.MCP)
	}
}

func TestSaveAdminMCPHelpRejectsEmptyGuide(t *testing.T) {
	rt := newTestRouter(t)
	previous := rt.cfg.Server.Pages.Help.MCP
	form := url.Values{"mcp_guide": {" \n "}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/pages/help/mcp", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.saveAdminMCPHelp(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "cannot be empty") {
		t.Fatalf("empty guide response = %d %s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Pages.Help.MCP != previous {
		t.Fatal("empty submission changed the active guide")
	}
}

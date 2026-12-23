package handler

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDebugRoutesRequireOperatorTokenAndRenderProtectedPages(t *testing.T) {
	router := newTestRouter(t)
	operatorToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	router.cfg.Server.Debug = true
	router.cfg.Server.OperatorToken = operatorToken
	router.operatorTokenHash = sha256.Sum256([]byte(operatorToken))
	handler := router.SetupRoutes()

	request := func(path, authorization string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}

	for _, test := range []struct {
		name          string
		path          string
		authorization string
		wantStatus    int
	}{
		{name: "missing token", path: "/debug/memory", wantStatus: http.StatusUnauthorized},
		{name: "wrong token", path: "/debug/memory", authorization: "Bearer adm_wrong", wantStatus: http.StatusUnauthorized},
		{name: "owner token", path: "/debug/memory", authorization: "Bearer own_linked", wantStatus: http.StatusForbidden},
		{name: "query token", path: "/debug/memory?token=" + operatorToken, wantStatus: http.StatusUnauthorized},
		{name: "unknown path is protected", path: "/debug/missing", wantStatus: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := request(test.path, test.authorization)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
	for _, route := range router.routeRegistry.List() {
		if route.Method != http.MethodGet || !strings.HasPrefix(route.Path, "/debug/") {
			continue
		}
		t.Run("all debug endpoints require operator token/"+route.Path, func(t *testing.T) {
			response := request(route.Path, "")
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("%s returned %d without a token, want %d", route.Path, response.Code, http.StatusUnauthorized)
			}
		})
	}
	originalArgs := os.Args
	os.Args = []string{"/opt/cassocial", "--token", "secret-argument-must-not-leak"}
	t.Cleanup(func() { os.Args = originalArgs })
	cmdline := request("/debug/pprof/cmdline", "Bearer "+operatorToken)
	if cmdline.Code != http.StatusOK || cmdline.Body.String() != "cassocial\n" {
		t.Fatalf("pprof cmdline = (%d, %q), want only the binary name", cmdline.Code, cmdline.Body.String())
	}
	if strings.Contains(cmdline.Body.String(), "secret-argument-must-not-leak") {
		t.Fatal("pprof cmdline exposed a process argument")
	}
	variables := request("/debug/vars", "Bearer "+operatorToken)
	var debugVariables map[string]string
	if err := json.Unmarshal(variables.Body.Bytes(), &debugVariables); err != nil {
		t.Fatalf("decode debug variables: %v", err)
	}
	if cmdline, ok := debugVariables["cmdline"]; ok && cmdline != "cassocial" {
		t.Fatalf("expvar cmdline = %q, want only the binary name", cmdline)
	}

	for _, test := range []struct {
		path       string
		wantStatus int
		wantBody   string
	}{
		{path: "/debug/components", wantStatus: http.StatusOK, wantBody: "Component gallery"},
		{path: "/debug/error500", wantStatus: http.StatusInternalServerError, wantBody: "Something went wrong"},
		{path: "/debug/missing", wantStatus: http.StatusNotFound, wantBody: "Page not found"},
	} {
		response := request(test.path, "Bearer "+operatorToken)
		if response.Code != test.wantStatus {
			t.Errorf("%s status = %d, want %d; body=%q", test.path, response.Code, test.wantStatus, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), test.wantBody) {
			t.Errorf("%s body does not contain %q: %s", test.path, test.wantBody, response.Body.String())
		}
	}

	gallery := request("/debug/components?embedded=1", "Bearer "+operatorToken)
	for _, component := range []string{
		"button-group", "code-block-pre", "admin-container", "admin-footer-content",
		"notification-dropdown", "profile-dropdown", "contact-honeypot", "table-responsive",
		"profile-header-image", "profile-avatar-placeholder", "qr-style-square", "qr-style-dots", "qr-style-rounded",
		"search-form", "filter-bar", "result-list", "empty-state", "pagination",
		"aria-current=\"page\"", "aria-disabled=\"true\"", "stats-grid", "tag--removable", "progress-sm", "progress-lg",
	} {
		if !strings.Contains(gallery.Body.String(), component) {
			t.Errorf("component gallery is missing %q", component)
		}
	}
	markup := gallery.Body.String()
	if got := strings.Count(markup, `<nav class="pagination"`); got != 3 {
		t.Errorf("component gallery renders %d pagination states, want first, middle, and last", got)
	}
	if got := strings.Count(markup, `class="pagination-link" href="#gallery-search-results" aria-current="page"`); got != 2 {
		t.Errorf("component gallery has %d active pagination links, want first and middle states", got)
	}
	for _, specimen := range []string{
		`data-component-matrix`,
		`role="dialog" aria-label="Open dialog preview" data-matrix-component="modal" data-matrix-state="open"`,
		`role="note" data-matrix-component="popover" data-matrix-state="open"`,
		`data-matrix-component="status" data-matrix-size="md" data-matrix-state="neutral"`,
		`data-matrix-component="button" data-matrix-state="loading" aria-busy="true"`,
		`data-matrix-component="search-results" data-matrix-state="no-results"`,
		`data-matrix-component="pagination" data-matrix-state="one-page-not-shown"`,
	} {
		if !strings.Contains(markup, specimen) {
			t.Errorf("server-rendered component matrix is missing %q", specimen)
		}
	}
}

func TestDebugEndpointsAreAbsentWhenDisabled(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.SetupRoutes().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/memory", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled debug status = %d, want %d", response.Code, http.StatusNotFound)
	}
}

package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestHealthInvalidOperatorTokenReasonAppearsInEveryFormat(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.OperatorTokenInvalid = true

	response := httptest.NewRecorder()
	router.healthzJSON(response, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("degraded JSON status = %d, want %d", response.Code, http.StatusOK)
	}
	var payload struct {
		Status          string   `json:"status"`
		DegradedReasons []string `json:"degraded_reasons"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if payload.Status != "degraded" || len(payload.DegradedReasons) != 1 || payload.DegradedReasons[0] != "server_token_invalid" {
		t.Fatalf("health JSON status/reasons = %q/%v", payload.Status, payload.DegradedReasons)
	}

	textResponse := httptest.NewRecorder()
	textRequest := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	textRequest.Header.Set("Accept", "text/plain")
	router.healthzJSON(textResponse, textRequest)
	textBody := textResponse.Body.String()
	statusPosition := strings.Index(textBody, "status: degraded\n")
	reasonsPosition := strings.Index(textBody, `degraded_reasons: ["server_token_invalid"]`)
	versionPosition := strings.Index(textBody, "version: ")
	if statusPosition < 0 || reasonsPosition < 0 || versionPosition < 0 {
		t.Fatalf("plain health output omitted a JSON-matching field: %q", textBody)
	}

	htmlResponse := httptest.NewRecorder()
	router.healthzHTML(htmlResponse, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if !strings.Contains(htmlResponse.Body.String(), "Additional reasons") || !strings.Contains(htmlResponse.Body.String(), "The configured operator token is invalid.") {
		t.Fatalf("HTML health page omitted the translated degraded reason: %q", htmlResponse.Body.String())
	}

	router.cfg.Server.OperatorTokenInvalid = false
	router.cfg.SecretsUnreadable = true
	healthJSON := httptest.NewRecorder()
	router.healthzJSON(healthJSON, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	var secretsPayload struct {
		Status          string   `json:"status"`
		DegradedReasons []string `json:"degraded_reasons"`
	}
	if err := json.Unmarshal(healthJSON.Body.Bytes(), &secretsPayload); err != nil {
		t.Fatalf("decode secrets health JSON: %v", err)
	}
	if secretsPayload.Status != "degraded" || len(secretsPayload.DegradedReasons) != 1 || secretsPayload.DegradedReasons[0] != "secrets_unreadable" {
		t.Fatalf("secrets health status/reasons = %q/%v", secretsPayload.Status, secretsPayload.DegradedReasons)
	}
	if !strings.Contains(healthJSON.Body.String(), `"degraded_reasons":["secrets_unreadable"]`) {
		t.Fatalf("JSON health output omitted unreadable secrets reason: %s", healthJSON.Body.String())
	}
	textResponse = httptest.NewRecorder()
	textRequest = httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	textRequest.Header.Set("Accept", "text/plain")
	router.healthzJSON(textResponse, textRequest)
	if !strings.Contains(textResponse.Body.String(), `degraded_reasons: ["secrets_unreadable"]`) {
		t.Fatalf("plain health output omitted unreadable secrets reason: %s", textResponse.Body.String())
	}
	secretsHTML := httptest.NewRecorder()
	router.healthzHTML(secretsHTML, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if !strings.Contains(secretsHTML.Body.String(), "The secrets file could not be parsed; its secrets are unavailable.") {
		t.Fatalf("HTML health page omitted unreadable secrets reason: %q", secretsHTML.Body.String())
	}
	router.cfg.SecretsUnreadable = false
	healthJSON = httptest.NewRecorder()
	router.healthzJSON(healthJSON, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	if strings.Contains(healthJSON.Body.String(), `"degraded_reasons"`) {
		t.Fatalf("healthy health response unexpectedly contains degraded_reasons: %s", healthJSON.Body.String())
	}
}

func TestHealthRequestReadsCachedCoreChecksWhenDatabaseIsUnavailable(t *testing.T) {
	router := newTestRouter(t)
	probe := server.NewHealthProbe(router.db, router.cfg.DataDir, nil)
	probe.Refresh(t.Context())
	router.SetHealthProbe(probe)
	if err := router.db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}

	response := httptest.NewRecorder()
	router.healthzJSON(response, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"database":"ok"`) {
		t.Fatalf("health request did not use cached database status: %d %s", response.Code, response.Body.String())
	}
}

func TestInvalidOperatorTokenCannotAccessDebugRoutes(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.OperatorToken = "malformed-operator-token"
	router.cfg.Server.OperatorTokenInvalid = true
	called := false
	protected := router.requireOperatorToken(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodGet, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer malformed-operator-token")
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || called {
		t.Fatalf("invalid token response = %d, handler called = %t; want unauthorized and no handler call", response.Code, called)
	}
}

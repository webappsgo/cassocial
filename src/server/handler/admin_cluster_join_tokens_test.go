package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestCreateClusterJoinTokenAPIRouteRequiresOperator(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", strings.NewReader(`{"hostname":"node2.example.com"}`)))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated token creation status = %d", response.Code)
	}
}

func TestCreateClusterJoinTokenAPIRequiresClusterReadiness(t *testing.T) {
	router := newTestRouter(t)
	request := clusterJoinTokenRequest("node2.example.com", nil)
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "admin-1"))
	response := httptest.NewRecorder()
	router.createClusterJoinTokenAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"CLUSTER_NOT_READY"`) {
		t.Fatalf("standalone token creation response = %d %s", response.Code, response.Body.String())
	}
}

func TestCreateClusterJoinTokenAPIValidatesHostnameAndLabel(t *testing.T) {
	for _, test := range []struct {
		name     string
		hostname string
		label    *string
	}{
		{name: "missing hostname"},
		{name: "hostname with port", hostname: "node2.example.com:443"},
		{name: "hostname with scheme", hostname: "https://node2.example.com"},
		{name: "provided blank label", hostname: "node2.example.com", label: joinTokenStringPointer("  ")},
		{name: "long label", hostname: "node2.example.com", label: joinTokenStringPointer(strings.Repeat("界", 81))},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := newTestRouter(t)
			request := clusterJoinTokenRequest(test.hostname, test.label)
			request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "admin-1"))
			response := httptest.NewRecorder()
			router.createClusterJoinTokenAPI(response, request)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("invalid token request response = %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestCreateClusterJoinTokenAPIStoresOnlyHashAndReturnsOneUseToken(t *testing.T) {
	router := newTestRouter(t)
	router.db.Driver = "postgres"
	router.cfg.Cluster.NodeID = "primary"
	router.cfg.Server.Cache.Type = "valkey"
	router.SetCacheBackend(&rateLimitCacheFake{})
	if _, err := router.db.Exec(`CREATE TABLE cluster_join_tokens (
		id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL,
		label TEXT NOT NULL, created_by TEXT NOT NULL, created_on TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP,
		used_by TEXT, lockout_until TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	request := clusterJoinTokenRequest(" NODE2.Example.com ", joinTokenStringPointer(" Node 2 "))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "admin-1"))
	response := httptest.NewRecorder()
	router.createClusterJoinTokenAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("token creation response = %d %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool                     `json:"ok"`
		Data clusterJoinTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || !strings.HasPrefix(envelope.Data.Token, "node_") || envelope.Data.Hostname != "node2.example.com" || envelope.Data.Label != "Node 2" {
		t.Fatalf("token response = %#v", envelope)
	}
	expiresAt, err := time.Parse(time.RFC3339, envelope.Data.ExpiresAt)
	if err != nil || expiresAt.Location() != time.UTC {
		t.Fatalf("expires_at = %q, parse error = %v", envelope.Data.ExpiresAt, err)
	}
	var storedHash string
	if err := router.db.QueryRowR(`SELECT token_hash FROM cluster_join_tokens WHERE hostname = ?`, "node2.example.com").Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == envelope.Data.Token || storedHash != store.HashClusterJoinToken(envelope.Data.Token) {
		t.Fatal("plaintext token was stored instead of its SHA-256 hash")
	}
}

func clusterJoinTokenRequest(hostname string, label *string) *http.Request {
	body, err := json.Marshal(createClusterJoinTokenRequest{Hostname: hostname, Label: label})
	if err != nil {
		panic(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/tokens", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func joinTokenStringPointer(value string) *string { return &value }

package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClusterNodeIdentitySettingsAPIRequiresAdmin(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/settings", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated settings status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestClusterNodeIdentitySettingsAPIGet(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	router.cfg.Cluster.PublicURL = "https://node-a.example.com"
	response := httptest.NewRecorder()
	router.getClusterNodeIdentity(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/settings", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("settings GET status = %d, want %d", response.Code, http.StatusOK)
	}
	var envelope struct {
		OK   bool                        `json:"ok"`
		Data clusterNodeIdentityResponse `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data != (clusterNodeIdentityResponse{ID: "node-a", DisplayName: "Node A", PublicURL: "https://node-a.example.com"}) {
		t.Fatalf("settings GET envelope = %#v", envelope)
	}
}

func TestClusterNodeIdentitySettingsAPIPatchValidation(t *testing.T) {
	for _, body := range []string{
		`{"display_name":""}`,
		`{"display_name":"` + strings.Repeat("x", 81) + `"}`,
		`{"id":"Node A"}`,
		`{"unknown":"field"}`,
		`{"display_name":"Node A"} {"display_name":"Node B"}`,
	} {
		t.Run(body, func(t *testing.T) {
			router := newTestRouter(t)
			router.cfg.Cluster.NodeID = "node-a"
			router.cfg.Cluster.DisplayName = "Node A"
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(body))
			response := httptest.NewRecorder()
			router.patchClusterNodeIdentity(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invalid identity patch status = %d, want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
			}
		})
	}
}

func TestClusterNodeIdentitySettingsAPIPatchPersistsValidatedIdentity(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Cluster.NodeID = "node-a"
	router.cfg.Cluster.DisplayName = "Node A"
	router.clusterNodeURLValidator = func(_ context.Context, value string) (string, error) {
		if value != "https://node-a.example.com" {
			t.Fatalf("URL validator received %q", value)
		}
		return value, nil
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(`{"display_name":"New Node A","public_url":"https://node-a.example.com"}`))
	response := httptest.NewRecorder()
	router.patchClusterNodeIdentity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("identity patch status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if router.cfg.Cluster.DisplayName != "New Node A" || router.cfg.Cluster.PublicURL != "https://node-a.example.com" {
		t.Fatalf("persisted identity = %#v", router.cfg.Cluster)
	}
}

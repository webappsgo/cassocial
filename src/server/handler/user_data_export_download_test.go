package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestDownloadUserDataExportIsOwnerScopedAndRequiresReadyState(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	userID := createTestUser(t, db, "privacy-download", "privacy-download@example.invalid")
	otherID := createTestUser(t, db, "privacy-download-other", "privacy-download-other@example.invalid")
	_, binding := saveUserDataRequestProof(t, db, userID)
	creation, err := db.RequestUserDataExportBound(context.Background(), userID, binding, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimPrivacyRequests(context.Background(), "download-test", time.Now().UTC(), 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimPrivacyRequests: claimed=%d err=%v", len(claimed), err)
	}
	dataDir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	payload := []byte(`{"format":1,"account":{"username":"privacy-download"}}`)
	path, size, err := service.WriteEncryptedUserPrivacyExport(dataDir, key, creation.Request.ID, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.MarkUserExportReady(context.Background(), creation.Request.ID, "download-test", path, size, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rt := &Router{db: db, cfg: &config.Config{DataDir: dataDir, Server: config.ServerConfig{Security: config.SecurityConfig{EncryptionKey: key}}}}
	request := httptest.NewRequest(http.MethodGet, "/users/data/export/"+creation.Request.ID, nil)
	request = withExportRouteID(request, creation.Request.ID)
	request = withUserID(request, userID)
	response := httptest.NewRecorder()
	rt.downloadUserDataExport(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(payload) {
		t.Fatalf("owner download status=%d body=%q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store, private" || !strings.Contains(response.Header().Get("Content-Disposition"), creation.Request.ID) {
		t.Fatalf("download headers=%v", response.Header())
	}
	foreign := httptest.NewRequest(http.MethodGet, "/users/data/export/"+creation.Request.ID, nil)
	foreign = withExportRouteID(foreign, creation.Request.ID)
	foreign = withUserID(foreign, otherID)
	foreignResponse := httptest.NewRecorder()
	rt.downloadUserDataExport(foreignResponse, foreign)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign download status=%d body=%s", foreignResponse.Code, foreignResponse.Body.String())
	}
	proof, binding := saveUserDataRequestProof(t, db, userID)
	queued, err := db.RequestUserDataExport(context.Background(), userID, proof, binding, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	notReady := httptest.NewRequest(http.MethodGet, "/users/data/export/"+queued.Request.ID, nil)
	notReady = withExportRouteID(notReady, queued.Request.ID)
	notReady = withUserID(notReady, userID)
	notReadyResponse := httptest.NewRecorder()
	rt.downloadUserDataExport(notReadyResponse, notReady)
	if notReadyResponse.Code != http.StatusGone {
		t.Fatalf("queued download status=%d body=%s", notReadyResponse.Code, notReadyResponse.Body.String())
	}
}

func withExportRouteID(request *http.Request, requestID string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", requestID)
	routeContext.URLParams.Add("export_id", requestID)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

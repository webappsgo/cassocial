package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestDownloadUserDataExportIsOwnerScopedAndRequiresReadyState(t *testing.T) {
	rt := newTestRouter(t)
	db := rt.db
	userID := createTestUser(t, db, "privacy-download", "privacy-download@example.invalid")
	otherID := createTestUser(t, db, "privacy-download-other", "privacy-download-other@example.invalid")
	admin := &store.ServerAdmin{ID: "file-access-admin", Username: "fileaccessadmin", Email: "file-access-admin@example.invalid"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	_, binding := saveUserDataRequestProof(t, db, userID)
	creation, err := db.RequestUserDataExportBound(context.Background(), userID, binding, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimPrivacyRequests(context.Background(), "download-test", time.Now().UTC(), 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimPrivacyRequests: claimed=%d err=%v", len(claimed), err)
	}
	dataDir := rt.cfg.DataDir
	key := rt.cfg.Server.Security.EncryptionKey
	payload := []byte(`{"format":1,"account":{"username":"privacy-download"}}`)
	path, size, err := service.WriteEncryptedUserPrivacyExport(dataDir, key, creation.Request.ID, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.MarkUserExportReady(context.Background(), creation.Request.ID, "download-test", path, size, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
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
	breaches, err := db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 || breaches[0].Type != "file_access_anomaly" || breaches[0].Severity != store.SeverityCritical {
		t.Fatalf("foreign export request breaches = %#v, %v", breaches, err)
	}
	alerts, err := db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(alerts) != 1 || !strings.Contains(alerts[0].Message, "file_access_anomaly") {
		t.Fatalf("file-access admin alerts = %#v, %v", alerts, err)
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
	breaches, err = db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("valid but not-ready export request created another breach: %#v, %v", breaches, err)
	}
}

func withExportRouteID(request *http.Request, requestID string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", requestID)
	routeContext.URLParams.Add("export_id", requestID)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

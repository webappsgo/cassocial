package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestCreateUserDataRequestRequiresAndConsumesBoundProof(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	userID := createTestUser(t, db, "privacy-export", "privacy-export@example.invalid")
	rt := &Router{db: db, cfg: &config.Config{Server: config.ServerConfig{APIVersion: "v1"}}}
	_, _ = saveUserDataRequestProof(t, db, userID)
	request := userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/export", `{}`)
	response := httptest.NewRecorder()
	rt.createUserDataExportAPI(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("export request status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var payload struct {
		Data struct {
			RequestID string `json:"request_id"`
			StatusURL string `json:"status_url"`
			Status    string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode export response: %v", err)
	}
	if payload.Data.RequestID == "" || payload.Data.Status != store.UserDataRequestQueued || payload.Data.StatusURL != "/api/v1/users/data/requests/"+payload.Data.RequestID {
		t.Fatalf("export response data=%+v", payload.Data)
	}
	replay := httptest.NewRecorder()
	rt.createUserDataExportAPI(replay, userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/export", `{}`))
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed proof status=%d body=%s", replay.Code, replay.Body.String())
	}
	otherID := createTestUser(t, db, "privacy-export-other", "privacy-export-other@example.invalid")
	get := httptest.NewRequest(http.MethodGet, payload.Data.StatusURL, nil)
	get = withUserID(get, otherID)
	get.SetPathValue("request_id", payload.Data.RequestID)
	getResponse := httptest.NewRecorder()
	rt.getUserDataRequestAPI(getResponse, get)
	if getResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign request status=%d body=%s, want 404", getResponse.Code, getResponse.Body.String())
	}
}

func TestEleventhUserExportRequestCreatesMassExportBreach(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "mass-export-user", "mass-export@example.invalid")
	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("mass-export-seed-%02d", i)
		if _, err := rt.db.ExecR(`INSERT INTO privacy_requests (id, user_id, subject_ref, kind, status, active_key, run_after, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, userID, "mass-export-subject", store.UserDataRequestExport, store.UserDataRequestCompleted, "mass-export-active-"+id, now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix()); err != nil {
			t.Fatalf("seed export request %d: %v", i, err)
		}
	}
	_, _ = saveUserDataRequestProof(t, rt.db, userID)
	response := httptest.NewRecorder()
	rt.createUserDataExportAPI(response, userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/export", `{}`))
	if response.Code != http.StatusAccepted {
		t.Fatalf("eleventh export status=%d body=%s", response.Code, response.Body.String())
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("mass-export breaches=%+v err=%v", breaches, err)
	}
	if breaches[0].Severity != store.SeverityHigh || breaches[0].Type != "Mass Data Export" {
		t.Fatalf("mass-export breach=%+v", breaches[0])
	}
	rt.detectMassUserDataExport(userDataRequestRequest(userID, http.MethodPost, "/users/data/export", ""), store.UserDataRequest{UserID: userID, CreatedAt: now})
	breaches, err = rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("repeated detector pass created duplicate breaches: breaches=%+v err=%v", breaches, err)
	}
}

func TestUserDataDeletionRequiresConfirmationAndReturnsCapabilityOnce(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	userID := createTestUser(t, db, "privacy-delete", "privacy-delete@example.invalid")
	rt := &Router{db: db, cfg: &config.Config{Server: config.ServerConfig{APIVersion: "v1"}}}
	_, _ = saveUserDataRequestProofValue(t, db, userID, "privacy-delete-unconfirmed-proof")
	request := userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/delete", `{}`)
	response := httptest.NewRecorder()
	rt.createUserDataDeletionAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("deletion without confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	_, _ = saveUserDataRequestProof(t, db, userID)
	request = userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/delete", `{"confirm":true}`)
	response = httptest.NewRecorder()
	rt.createUserDataDeletionAPI(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("deletion request status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			RequestID        string `json:"request_id"`
			StatusCapability string `json:"status_capability"`
			CoolingOffUntil  string `json:"cooling_off_until"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode deletion response: %v", err)
	}
	if payload.Data.RequestID == "" || payload.Data.StatusCapability == "" || payload.Data.CoolingOffUntil == "" || strings.Contains(request.URL.String(), payload.Data.StatusCapability) {
		t.Fatalf("deletion response omitted required data or exposed capability in URL: %+v", payload.Data)
	}
	replay := httptest.NewRecorder()
	rt.createUserDataDeletionAPI(replay, userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/delete", `{"confirm":true}`))
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("deletion proof replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestUserDataDeletionRejectsOrganizationOwner(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	userID := createTestUser(t, db, "privacy-org-owner", "privacy-org-owner@example.invalid")
	tx, err := db.BeginUsers()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`CREATE TABLE organizations (id TEXT PRIMARY KEY, owner_user_id TEXT)`); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO organizations (id, owner_user_id) VALUES ('org-1', ?)`, userID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rt := &Router{db: db, cfg: &config.Config{Server: config.ServerConfig{APIVersion: "v1"}}}
	request := userDataRequestRequest(userID, http.MethodPost, "/api/v1/users/data/delete", `{"confirm":true}`)
	response := httptest.NewRecorder()
	rt.createUserDataDeletionAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "ORG_OWNERSHIP_TRANSFER_REQUIRED") {
		t.Fatalf("organization owner deletion status=%d body=%s", response.Code, response.Body.String())
	}
}

func saveUserDataRequestProof(t *testing.T, db *store.DB, userID string) (string, string) {
	t.Helper()
	return saveUserDataRequestProofValue(t, db, userID, "privacy-proof-"+generateUUID())
}

func saveUserDataRequestProofValue(t *testing.T, db *store.DB, userID, proofID string) (string, string) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "privacy-test-session"})
	binding, err := passkeyRequestBinding(request)
	if err != nil {
		t.Fatalf("passkeyRequestBinding: %v", err)
	}
	if err := db.SaveUserReauthenticationProof(proofID, userID, binding, time.Now().UTC().Add(15*time.Minute)); err != nil {
		t.Fatalf("SaveUserReauthenticationProof: %v", err)
	}
	return proofID, binding
}

func userDataRequestRequest(userID, method, target, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "privacy-test-session"})
	return request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
}

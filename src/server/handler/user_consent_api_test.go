package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func consentAPIRequest(rt *Router, userID, method, body string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "/api/v1/users/consents", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func TestUserConsentAPIAppendsAuthenticatedAccountValues(t *testing.T) {
	rt := newTestRouter(t)
	user := &store.User{Username: "consentapiowner", Email: "consent-api-owner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := rt.db.CreateUser(user); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userID := user.ID
	response := consentAPIRequest(rt, userID, http.MethodPatch, `{"consents":{"preferences":true,"analytics":false}}`, rt.updateUserConsentsAPI("policy-4"))
	if response.Code != http.StatusOK {
		t.Fatalf("update status = %d, body=%s", response.Code, response.Body.String())
	}
	snapshot, err := rt.db.GetUserConsents(userID)
	if err != nil {
		t.Fatalf("read consent rows: %v", err)
	}
	if len(snapshot.History) != 2 || snapshot.Latest["preferences"].Source != "account_update" || snapshot.Latest["preferences"].PolicyVersion != "policy-4" {
		t.Fatalf("unexpected consent rows: %+v", snapshot)
	}
}

func TestUserConsentAPIRejectsCallerIdentityAndInvalidCategories(t *testing.T) {
	rt := newTestRouter(t)
	for _, body := range []string{
		`{"user_id":"another-user","consents":{"preferences":true}}`,
		`{"consents":{"essential":false}}`,
		`{"consents":{"analytics":"false"}}`,
		`{"consents":{"unknown":true}}`,
		`{"consents":{"preferences":true},"source":"user_import"}`,
	} {
		response := consentAPIRequest(rt, "consent-api-owner", http.MethodPatch, body, rt.updateUserConsentsAPI("policy-1"))
		if response.Code != http.StatusBadRequest {
			t.Errorf("body %s status = %d, want 400", body, response.Code)
		}
	}
}

func TestUserConsentImportValidatesEncodedCookieSnapshot(t *testing.T) {
	rt := newTestRouter(t)
	user := &store.User{Username: "consentimportowner", Email: "consent-import-owner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := rt.db.CreateUser(user); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userID := user.ID
	compact := `{"essential":true,"preferences":true,"analytics":false,"timestamp":1790000000}`
	encoded := url.PathEscape(compact)
	response := consentAPIRequest(rt, userID, http.MethodPost, `{"cookie_consent":"`+encoded+`"}`, rt.importUserConsentsAPI("policy-5"))
	if response.Code != http.StatusOK {
		t.Fatalf("import status = %d, body=%s", response.Code, response.Body.String())
	}
	snapshot, err := rt.db.GetUserConsents(userID)
	if err != nil {
		t.Fatalf("read imported consent rows: %v", err)
	}
	if len(snapshot.History) != 3 || snapshot.Latest["essential"].Source != "user_import" || snapshot.Latest["preferences"].PolicyVersion != "policy-5" {
		t.Fatalf("unexpected imported consent rows: %+v", snapshot)
	}
}

func TestUserConsentImportRejectsMalformedCookieSnapshot(t *testing.T) {
	rt := newTestRouter(t)
	for _, cookie := range []string{
		`%7Bnot-json`,
		url.PathEscape(`{"essential":false,"preferences":true,"analytics":false,"timestamp":1790000000}`),
		url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1790000000,"extra":true}`),
		url.PathEscape(`{ "essential": true, "preferences": true, "analytics": false, "timestamp": 1790000000 }`),
		`{"essential":true,"preferences":true,"analytics":false,"timestamp":1790000000}`,
	} {
		body := `{"cookie_consent":"` + cookie + `"}`
		response := consentAPIRequest(rt, "consent-import-owner", http.MethodPost, body, rt.importUserConsentsAPI("policy-1"))
		if response.Code != http.StatusBadRequest {
			t.Errorf("cookie %s status = %d, want 400", cookie, response.Code)
		}
	}
}

func TestGetUserConsentsAPIRequiresAuthenticatedAccount(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/consents", nil)
	rt.getUserConsentsAPI(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
}

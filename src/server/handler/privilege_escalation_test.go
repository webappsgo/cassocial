package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestRequireAdminRevokesUserTokenAndRecordsPrivilegeEscalation(t *testing.T) {
	rt := newTestRouter(t)
	user, err := rt.authHandlers.auth.Register("privilege-escalation-user", "privilege-escalation@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	raw := "usr_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(raw))
	metadata := &store.UserAPIToken{Name: "admin-route-test", TokenPrefix: raw[:8], Scope: "global"}
	if err := rt.db.CreateUserAPIToken(metadata, hex.EncodeToString(digest[:]), user.ID); err != nil {
		t.Fatalf("create user API token: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/settings", nil)
	request.Header.Set("Authorization", "Bearer "+raw)
	response := httptest.NewRecorder()
	rt.middleware.RequireAdmin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("regular user token reached admin handler")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("admin route response = %d, want 403; body=%s", response.Code, response.Body.String())
	}
	if _, err := rt.db.GetUserAPIToken(user.ID, metadata.ID); err == nil {
		t.Fatal("regular user API token remained active after privilege escalation attempt")
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("breach records = %#v, %v; want one breach", breaches, err)
	}
	breach, err := rt.db.GetBreach(breaches[0].ID)
	if err != nil {
		t.Fatalf("get privilege-escalation breach: %v", err)
	}
	if breach.Severity != store.SeverityCritical || breach.DetectionMethod != "automated" || len(breach.Timeline) != 1 || breach.Timeline[0].Details["trigger"] != "privilege_escalation" {
		t.Fatalf("privilege-escalation breach = %#v", breach)
	}
	if strings.Contains(breach.Description, raw) || strings.Contains(breach.Summary, user.ID) {
		t.Fatal("breach record exposed a credential or user identifier")
	}

	invalid := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/settings", nil)
	invalid.Header.Set("Authorization", "Bearer usr_0123456789ABCDEFGHIJKLMNOPQRSTUU")
	invalidResponse := httptest.NewRecorder()
	rt.middleware.RequireAdmin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid user token response = %d, want 401", invalidResponse.Code)
	}
	breaches, err = rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("forged token created a breach: records=%#v err=%v", breaches, err)
	}
}

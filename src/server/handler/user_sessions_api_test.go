package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestUserSessionsAPIListsOwnSessionsWithStandardPagination(t *testing.T) {
	rt := newTestRouter(t)
	user := &store.User{Username: "sessionapiowner", Email: "session-api-owner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := rt.db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for index, source := range []string{"local", "oidc:provider", "ldap:directory"} {
		session := &store.WebSession{
			ID: "session-row-" + string(rune('a'+index)), Token: "session-cookie-" + string(rune('a'+index)),
			SubjectID: user.ID, SubjectType: "user", Source: source, Username: user.Username, Role: user.Role,
			CreatedAt: now.Add(time.Duration(index) * time.Second), LastActivity: now.Add(time.Duration(index) * time.Second),
			ExpiresAt: now.Add(time.Hour), IPAddress: "192.0.2.10", UserAgent: "test-agent",
		}
		if err := rt.db.CreateWebSession(session); err != nil {
			t.Fatalf("create session %d: %v", index, err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions?page=1&limit=2", nil)
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, user.ID))
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-cookie-a"})
	response := httptest.NewRecorder()
	rt.listUserSessionsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", response.Code, response.Body.String())
	}
	var body userSessionAPIList
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("decode session list: %v", err)
	}
	if !body.OK || body.Pagination != (userSessionAPIPagination{Page: 1, Limit: 2, Total: 3, Pages: 2}) || len(body.Data) != 2 {
		t.Fatalf("session list envelope = %#v", body)
	}
	if body.Data[0].SessionID != "session-row-c" || body.Data[0].Source != "ldap:directory" || body.Data[0].LastSeenAt != now.Add(2*time.Second) {
		t.Fatalf("newest session = %#v", body.Data[0])
	}
	if body.Data[1].Current || body.Data[0].Current {
		t.Fatal("current session outside the first page was incorrectly marked current")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions?page=2&limit=2", nil)
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, user.ID))
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-cookie-a"})
	response = httptest.NewRecorder()
	rt.listUserSessionsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("second page status = %d, body=%s", response.Code, response.Body.String())
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("decode second page: %v", err)
	}
	if len(body.Data) != 1 || !body.Data[0].Current || body.Data[0].SessionID != "session-row-a" {
		t.Fatalf("second page sessions = %#v", body.Data)
	}
}

func TestUserSessionsAPIRejectsInvalidPageAndRevokesOnlyOwnedOpaqueID(t *testing.T) {
	rt := newTestRouter(t)
	owner := &store.User{Username: "sessionapione", Email: "session-api-one@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	other := &store.User{Username: "sessionapitwo", Email: "session-api-two@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	for _, user := range []*store.User{owner, other} {
		if err := rt.db.CreateUser(user); err != nil {
			t.Fatalf("create %s: %v", user.Username, err)
		}
	}
	now := time.Now().UTC()
	for _, session := range []*store.WebSession{
		{ID: "owned-session-row", Token: "owned-session-cookie", SubjectID: owner.ID, SubjectType: "user", Username: owner.Username, Role: owner.Role, CreatedAt: now, LastActivity: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "other-session-row", Token: "other-session-cookie", SubjectID: other.ID, SubjectType: "user", Username: other.Username, Role: other.Role, CreatedAt: now, LastActivity: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := rt.db.CreateWebSession(session); err != nil {
			t.Fatalf("create session %s: %v", session.ID, err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/security/sessions?page=0", nil)
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, owner.ID))
	response := httptest.NewRecorder()
	rt.listUserSessionsAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid page status = %d, want 422", response.Code)
	}

	request = httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/sessions/other-session-row", nil)
	request.SetPathValue("session_id", "other-session-row")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, owner.ID))
	response = httptest.NewRecorder()
	rt.revokeUserSessionAPI(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("other user's session delete status = %d, want 404", response.Code)
	}
	if _, err := rt.db.GetWebSessionByID("other-session-row", "user"); err != nil {
		t.Fatalf("other user's session was changed: %v", err)
	}

	request = httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/sessions/owned-session-row", nil)
	request.SetPathValue("session_id", "owned-session-row")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, owner.ID))
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "owned-session-cookie"})
	response = httptest.NewRecorder()
	rt.revokeUserSessionAPI(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Set-Cookie") == "" {
		t.Fatalf("current session delete = (%d, %q), want 204 and cleared cookie", response.Code, response.Header().Get("Set-Cookie"))
	}
	if _, err := rt.db.GetWebSessionByID("owned-session-row", "user"); err == nil {
		t.Fatal("owned session row remains after deletion")
	}
}

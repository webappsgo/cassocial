package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestRegisteredUserPagesDoNotReturnServerErrors(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Users.Enabled = true
	userID := createTestUser(t, rt.db, "pagecrawluser", "page-crawl-user@cassocial.invalid")
	profileID := createTestProfile(t, rt.profileHandlers, userID, "pagecrawluser-profile")
	sessions, err := server.NewPersistentSessionManager(0, rt.db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	rt.middleware.SetSessionManager(sessions)
	session, err := sessions.CreateSession(userID, "pagecrawluser", "user", "127.0.0.1", "page-crawl")
	if err != nil {
		t.Fatal(err)
	}
	handler := rt.Handler()
	pageCount := 0
	for _, pattern := range rt.routes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || method != http.MethodGet || path != "/users" && !strings.HasPrefix(path, "/users/") {
			continue
		}
		path = strings.ReplaceAll(path, "{username}", "pagecrawluser")
		path = strings.ReplaceAll(path, "{id}", profileID)
		path = strings.ReplaceAll(path, "{token_id}", "not-found")
		path = strings.ReplaceAll(path, "{passkey_id}", "not-found")
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken, Path: "/"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		pageCount++
		if response.Code >= http.StatusInternalServerError {
			t.Errorf("GET %s returned %d: %s", path, response.Code, strings.TrimSpace(response.Body.String()))
		}
	}
	if pageCount < 10 {
		t.Fatalf("user page crawl visited only %d pages", pageCount)
	}
}

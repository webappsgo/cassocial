package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestUserConsentPageRendersAndAppendsChoices(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.Consent.Policy.Version = "policy-current"
	userID := createTestUser(t, rt.db, "consentpageuser", "consent-page-user@cassocial.invalid")

	getRequest := httptest.NewRequest(http.MethodGet, "/users/consents", nil)
	getRequest = getRequest.WithContext(context.WithValue(getRequest.Context(), server.ContextKeyUserID, userID))
	getResponse := httptest.NewRecorder()
	rt.serveUserConsentsPage(getResponse, getRequest)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%s", getResponse.Code, getResponse.Body.String())
	}
	if getResponse.Header().Get("Cache-Control") != "no-store, private" || !strings.Contains(getResponse.Body.String(), `action="/users/consents"`) || !strings.Contains(getResponse.Body.String(), `name="consent_preferences"`) {
		t.Fatalf("consent page lacks private cache policy or no-JS form: %s", getResponse.Body.String())
	}

	form := url.Values{"consent_preferences": {"true"}}
	postRequest := httptest.NewRequest(http.MethodPost, "/users/consents", strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest = postRequest.WithContext(context.WithValue(postRequest.Context(), server.ContextKeyUserID, userID))
	postResponse := httptest.NewRecorder()
	rt.saveUserConsentsPage(postResponse, postRequest)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/users/consents?saved=1" {
		t.Fatalf("POST status=%d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	snapshot, err := rt.db.GetUserConsents(userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.History) != 2 || !snapshot.Latest["preferences"].Granted || snapshot.Latest["analytics"].Granted || snapshot.Latest["preferences"].PolicyVersion != "policy-current" {
		t.Fatalf("unexpected saved consent history: %+v", snapshot)
	}
}

package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestUserDataDeletionStatusCapabilityPageIsPrivateAndSingleUse(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "privacy-status-user", "privacy-status@cassocial.invalid")
	proofID, binding := saveUserDataRequestProof(t, rt.db, userID)
	created, err := rt.db.RequestUserDataDeletion(httptest.NewRequest(http.MethodPost, "/", nil).Context(), userID, proofID, binding, time.Now().UTC())
	if err != nil || created.Capability == "" {
		t.Fatalf("create deletion request: creation=%+v err=%v", created, err)
	}
	cancelProof, cancelBinding := saveUserDataRequestProof(t, rt.db, userID)
	if cancelled, err := rt.db.CancelUserDataDeletion(httptest.NewRequest(http.MethodPost, "/", nil).Context(), created.Request.ID, userID, cancelProof, cancelBinding, time.Now().UTC()); err != nil || !cancelled {
		t.Fatalf("cancel deletion request: cancelled=%v err=%v", cancelled, err)
	}

	get := httptest.NewRequest(http.MethodGet, "/users/data/requests/"+created.Request.ID+"/status", nil)
	get.SetPathValue("request_id", created.Request.ID)
	getResponse := httptest.NewRecorder()
	rt.serveUserDataDeletionStatusPage(getResponse, get)
	if getResponse.Code != http.StatusOK || getResponse.Header().Get("Cache-Control") != "no-store" || getResponse.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("GET status=%d headers=%v body=%s", getResponse.Code, getResponse.Header(), getResponse.Body.String())
	}
	if !strings.Contains(getResponse.Body.String(), `name="capability"`) || strings.Contains(getResponse.Body.String(), "cancelled") {
		t.Fatalf("GET disclosed state or omitted capability form: %s", getResponse.Body.String())
	}

	form := url.Values{"csrf_token": {"csrf-test"}, "capability": {created.Capability}}
	post := httptest.NewRequest(http.MethodPost, get.URL.Path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.SetPathValue("request_id", created.Request.ID)
	postResponse := httptest.NewRecorder()
	rt.consumeUserDataDeletionStatusPage(postResponse, post)
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), store.UserDataRequestCancelled) {
		t.Fatalf("POST status=%d body=%s", postResponse.Code, postResponse.Body.String())
	}
	if strings.Contains(postResponse.Body.String(), created.Capability) {
		t.Fatal("status response echoed the consumed capability")
	}

	replay := httptest.NewRequest(http.MethodPost, get.URL.Path, strings.NewReader(form.Encode()))
	replay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replay.SetPathValue("request_id", created.Request.ID)
	replayResponse := httptest.NewRecorder()
	rt.consumeUserDataDeletionStatusPage(replayResponse, replay)
	if replayResponse.Code != http.StatusNotFound {
		t.Fatalf("capability replay status=%d body=%s, want 404", replayResponse.Code, replayResponse.Body.String())
	}
}

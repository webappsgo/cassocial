package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

func TestTorAdminActionsReturnConflictWithoutBinary(t *testing.T) {
	router := newTestRouter(t)
	for _, handler := range []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
	}{
		{"update", router.updateTorConfig},
		{"validate", router.validateTorConfig},
		{"restart", router.restartTor},
	} {
		t.Run(handler.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/", strings.NewReader(`{"enabled":false}`))
			response := httptest.NewRecorder()
			handler.h(response, request)
			if response.Code != 409 {
				t.Fatalf("status = %d, want 409; body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestTorVanityAPIValidationConflictAndCancel(t *testing.T) {
	router := newTestRouter(t)
	service := server.NewTorService(t.TempDir())
	router.SetTorService(service)
	invalid := httptest.NewRecorder()
	router.startTorVanity(invalid, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"prefix":"BAD"}`)))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid prefix status = %d, want 422", invalid.Code)
	}
	extraJSON := httptest.NewRecorder()
	router.startTorVanity(extraJSON, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"prefix":"a"}{}`)))
	if extraJSON.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status = %d, want 400", extraJSON.Code)
	}
	started := httptest.NewRecorder()
	router.startTorVanity(started, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"prefix":"zzzzzz","workers":1}`)))
	if started.Code != http.StatusAccepted {
		t.Fatalf("start status = %d, want 202: %s", started.Code, started.Body.String())
	}
	conflict := httptest.NewRecorder()
	router.startTorVanity(conflict, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"prefix":"a","workers":1}`)))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("second search status = %d, want 409", conflict.Code)
	}
	cancelled := httptest.NewRecorder()
	router.cancelTorVanity(cancelled, httptest.NewRequest(http.MethodDelete, "/", nil))
	if cancelled.Code != http.StatusAccepted {
		t.Fatalf("cancel status = %d, want 202", cancelled.Code)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && service.VanitySearchStatus().State != "idle" {
		time.Sleep(5 * time.Millisecond)
	}
	if service.VanitySearchStatus().State != "idle" {
		t.Fatal("cancelled vanity search did not stop")
	}
}

func TestTorAdminPatchRejectsUnknownFields(t *testing.T) {
	var patch torSettingsPatch
	request := httptest.NewRequest("PATCH", "/", strings.NewReader(`{"binary":"/tmp/tor"}`))
	response := httptest.NewRecorder()
	if err := decodeTorSettings(response, request, &patch); err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestTorAdminPatchRequiresBooleanObject(t *testing.T) {
	for _, body := range []string{`null`, `{"enabled":"true"}`, `[]`} {
		request := httptest.NewRequest("PATCH", "/", strings.NewReader(body))
		response := httptest.NewRecorder()
		if err := decodeTorSettings(response, request, &torSettingsPatch{}); err == nil {
			t.Errorf("accepted invalid settings body %s", body)
		}
	}
}

func TestTorStatusReportsMissingProvider(t *testing.T) {
	router := newTestRouter(t)
	status := router.torStatus()
	if available, _ := status["available"].(bool); available {
		t.Fatal("missing Tor service reported as available")
	}
	if state, _ := status["state"].(string); state != "no_provider" {
		t.Fatalf("state = %q, want no_provider", state)
	}
}

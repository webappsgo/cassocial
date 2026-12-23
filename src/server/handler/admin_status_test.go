package handler

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestServeAdminStatusReportsPendingRestartReasons(t *testing.T) {
	router := &Router{
		restartStatusProvider: func() (bool, []string) {
			return true, []string{"server.mode", "server.port"}
		},
	}
	response := httptest.NewRecorder()
	router.serveAdminStatus(response, httptest.NewRequest("GET", "/server/administration/status", nil))
	var payload struct {
		Running        bool     `json:"running"`
		PendingRestart bool     `json:"pending_restart"`
		RestartReason  []string `json:"restart_reason"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if response.Code != 200 || !payload.Running || !payload.PendingRestart || !reflect.DeepEqual(payload.RestartReason, []string{"server.mode", "server.port"}) {
		t.Fatalf("status response = %d %+v", response.Code, payload)
	}
}

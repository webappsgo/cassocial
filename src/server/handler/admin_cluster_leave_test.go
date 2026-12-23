package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	backupservice "github.com/webappsgo/cassocial/src/server/service"
)

func TestAdminClusterLeavePageShowsTypedCSRFForm(t *testing.T) {
	router := newTestRouter(t)
	router.db.Driver = "postgres"
	router.cfg.Cluster.NodeID = "node-a"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/remove", nil)
	router.serveAdminClusterLeavePage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("leave page status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, expected := range []string{
		"Remove This Node from the Cluster",
		"name=\"csrf_token\"",
		"name=\"confirm\"",
		"pattern=\"LEAVE\"",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("leave page does not contain %q", expected)
		}
	}
}

func TestRemoveClusterNodeAPIRequiresTypedConfirmation(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/leave", strings.NewReader(`{"confirm":"NO"}`))
	request.Header.Set("Content-Type", "application/json")
	router.removeClusterNodeAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("leave API status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
}

func TestClusterLeaveReportIsOneUse(t *testing.T) {
	want := backupservice.ClusterLeaveReport{
		Rows: map[string]int64{"users": 2},
	}
	token, err := saveClusterLeaveReport(want)
	if err != nil {
		t.Fatal(err)
	}
	got := takeClusterLeaveReport(token)
	if got == nil || got.Rows["users"] != 2 {
		t.Fatalf("first report read = %#v, want row count 2", got)
	}
	if got := takeClusterLeaveReport(token); got != nil {
		t.Fatalf("second report read = %#v, want nil", got)
	}
}

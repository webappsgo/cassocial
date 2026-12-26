package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestBackupDownloadWithoutAuthorizationIsBlockedAndAlertsAdmins(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "file-access-backup-admin", Username: "fileaccessbackup", Email: "file-access-backup@example.invalid"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/"+adminPath+"/backup/missing/download", nil)
	request.RemoteAddr = "192.0.2.40:4010"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated backup download status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 || breaches[0].Type != "file_access_anomaly" || breaches[0].Severity != store.SeverityCritical {
		t.Fatalf("backup access breaches = %#v, %v", breaches, err)
	}
	alerts, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("backup access admin alerts = %#v, %v", alerts, err)
	}
}

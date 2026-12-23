package handler

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestServerRoleAPIProtectsBuiltinPermissionsAndReassignsOnDelete(t *testing.T) {
	router := newTestRouter(t)
	create := httptest.NewRequest(http.MethodPost, "/api/v1/server/manage/roles", strings.NewReader(`{"name":"readonly","permissions":["read"]}`))
	created := httptest.NewRecorder()
	router.createServerRoleAPI(created, create)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"name":"readonly"`) {
		t.Fatalf("create response = %d %s", created.Code, created.Body.String())
	}
	var roleID int64
	if err := router.db.QueryRowR(`SELECT id FROM server_roles WHERE name = ?`, "readonly").Scan(&roleID); err != nil {
		t.Fatalf("find created role: %v", err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/manage/users/roles", nil)
	pageResponse := httptest.NewRecorder()
	router.serveAdminRolesPage(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "<table class=\"data-table\"") || !strings.Contains(pageResponse.Body.String(), "fieldset disabled") || !strings.Contains(pageResponse.Body.String(), "replacement_role_id") || !strings.Contains(pageResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("role page response = %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	updateBuiltin := httptest.NewRequest(http.MethodPatch, "/api/v1/server/manage/roles/1", strings.NewReader(`{"name":"admin","permissions":["read"]}`))
	updateBuiltin.SetPathValue("id", "1")
	builtinResponse := httptest.NewRecorder()
	router.updateServerRoleAPI(builtinResponse, updateBuiltin)
	if builtinResponse.Code != http.StatusForbidden {
		t.Fatalf("built-in update status = %d body=%s", builtinResponse.Code, builtinResponse.Body.String())
	}
	roleUser := &store.User{Username: "roleapiuser", Email: "role-api-user@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := router.db.CreateUser(roleUser); err != nil {
		t.Fatalf("insert role user: %v", err)
	}
	if _, err := router.db.ExecR(`UPDATE users SET role = 'readonly', role_id = ? WHERE id = ?`, roleID, roleUser.ID); err != nil {
		t.Fatalf("assign custom role: %v", err)
	}
	stringReplacement := httptest.NewRequest(http.MethodDelete, "/api/v1/server/manage/roles/"+strconv.FormatInt(roleID, 10), strings.NewReader(`{"replacement_role_id":"3"}`))
	stringReplacement.SetPathValue("id", strconv.FormatInt(roleID, 10))
	stringReplacementResponse := httptest.NewRecorder()
	router.deleteServerRoleAPI(stringReplacementResponse, stringReplacement)
	if stringReplacementResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("string replacement ID status = %d body=%s, want 422", stringReplacementResponse.Code, stringReplacementResponse.Body.String())
	}
	var roleCount int
	if err := router.db.QueryRowR(`SELECT COUNT(*) FROM server_roles WHERE id = ?`, roleID).Scan(&roleCount); err != nil || roleCount != 1 {
		t.Fatalf("invalid string ID changed the role: count=%d err=%v", roleCount, err)
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/manage/roles/"+strconv.FormatInt(roleID, 10), strings.NewReader(`{"replacement_role_id":3}`))
	deleteRequest.SetPathValue("id", strconv.FormatInt(roleID, 10))
	deleteResponse := httptest.NewRecorder()
	router.deleteServerRoleAPI(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("delete response = %d %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	var roleName string
	var reassignedID int64
	if err := router.db.QueryRowR(`SELECT role, role_id FROM users WHERE id = ?`, roleUser.ID).Scan(&roleName, &reassignedID); err != nil {
		t.Fatalf("read reassigned user: %v", err)
	}
	if roleName != "user" || reassignedID != 3 {
		t.Fatalf("user role after delete=(%q,%d)", roleName, reassignedID)
	}
}

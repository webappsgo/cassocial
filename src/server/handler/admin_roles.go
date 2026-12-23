package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminRoleView struct {
	Role                          store.ServerRole
	Read, Write, Delete, Moderate bool
}

type adminRolesPageData struct {
	BaseTemplateData
	Roles     []adminRoleView
	CanManage bool
}

var serverRoleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var serverRolePermissionSet = map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}

type serverRoleRequest struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

func (rt *Router) listServerRolesAPI(w http.ResponseWriter, r *http.Request) {
	roles, err := rt.db.ListServerRoles()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not load roles")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"items": roles})
}

func (rt *Router) serveAdminRolesPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.roles.title")
	base.ActiveNav = "user-roles"
	roles, err := rt.db.ListServerRoles()
	if err != nil {
		base.FlashError = base.T("admin.roles.load_failed")
		renderTemplateStatus(w, "admin_roles", adminRolesPageData{BaseTemplateData: base}, http.StatusInternalServerError)
		return
	}
	data := adminRolesPageData{BaseTemplateData: base, CanManage: true}
	for _, role := range roles {
		view := adminRoleView{Role: role}
		for _, permission := range role.Permissions {
			switch permission {
			case "read":
				view.Read = true
			case "write":
				view.Write = true
			case "delete":
				view.Delete = true
			case "moderate":
				view.Moderate = true
			}
		}
		data.Roles = append(data.Roles, view)
	}
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.roles.saved")
	} else if errorKey := roleFormErrorTranslationKey(r.URL.Query().Get("error")); errorKey != "" {
		data.FlashError = data.T(errorKey)
	}
	renderTemplate(w, "admin_roles", data)
}

func (rt *Router) createServerRoleForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		rt.redirectRoleError(w, r, "invalid")
		return
	}
	request := serverRoleRequest{Name: r.FormValue("name"), Permissions: r.Form["permissions"]}
	name, permissions, ok := validateServerRoleRequest(request)
	if !ok {
		rt.redirectRoleError(w, r, "invalid")
		return
	}
	if _, err := rt.db.CreateServerRole(name, permissions); err != nil {
		if rt.serverRoleNameExists(name) {
			rt.redirectRoleError(w, r, "duplicate")
		} else {
			rt.redirectRoleError(w, r, "failed")
		}
		return
	}
	rt.logRoleChange(r, "user.role_created", map[string]any{"role": name})
	http.Redirect(w, r, rt.adminBasePath()+"/users/roles?saved=1", http.StatusSeeOther)
}

func (rt *Router) updateServerRoleForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err != nil || id < 1 || r.ParseForm() != nil {
		rt.redirectRoleError(w, r, "invalid")
		return
	}
	request := serverRoleRequest{Name: r.FormValue("name"), Permissions: r.Form["permissions"]}
	name, permissions, ok := validateServerRoleRequest(request)
	if !ok {
		rt.redirectRoleError(w, r, "invalid")
		return
	}
	if _, err := rt.db.UpdateServerRole(id, name, permissions); err != nil {
		switch {
		case errors.Is(err, store.ErrBuiltinRole):
			rt.redirectRoleError(w, r, "immutable")
		case errors.Is(err, store.ErrRoleNotFound):
			rt.redirectRoleError(w, r, "not_found")
		case rt.serverRoleNameExists(name):
			rt.redirectRoleError(w, r, "duplicate")
		default:
			rt.redirectRoleError(w, r, "failed")
		}
		return
	}
	rt.logRoleChange(r, "user.role_updated", map[string]any{"role_id": id, "role": name})
	http.Redirect(w, r, rt.adminBasePath()+"/users/roles?saved=1", http.StatusSeeOther)
}

func (rt *Router) deleteServerRoleForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err != nil || id < 1 || r.ParseForm() != nil {
		rt.redirectRoleError(w, r, "invalid")
		return
	}
	role, err := rt.db.GetServerRole(id)
	replacementID, replacementErr := strconv.ParseInt(r.FormValue("replacement_role_id"), 10, 64)
	if errors.Is(err, store.ErrRoleNotFound) {
		rt.redirectRoleError(w, r, "not_found")
		return
	}
	if err != nil {
		rt.redirectRoleError(w, r, "failed")
		return
	}
	if replacementErr != nil {
		rt.redirectRoleError(w, r, "replacement")
		return
	}
	if r.FormValue("confirm") != role.Name {
		rt.redirectRoleError(w, r, "confirm")
		return
	}
	if err := rt.db.DeleteServerRole(id, replacementID); err != nil {
		switch {
		case errors.Is(err, store.ErrBuiltinRole):
			rt.redirectRoleError(w, r, "immutable")
		case errors.Is(err, store.ErrRoleNotFound):
			rt.redirectRoleError(w, r, "not_found")
		case errors.Is(err, store.ErrRoleInUse):
			rt.redirectRoleError(w, r, "replacement")
		default:
			rt.redirectRoleError(w, r, "failed")
		}
		return
	}
	rt.logRoleChange(r, "user.role_deleted", map[string]any{"role_id": id, "replacement_role_id": replacementID})
	http.Redirect(w, r, rt.adminBasePath()+"/users/roles?saved=1", http.StatusSeeOther)
}

func (rt *Router) redirectRoleError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, rt.adminBasePath()+"/users/roles?error="+code, http.StatusSeeOther)
}

func roleFormErrorTranslationKey(code string) string {
	switch code {
	case "invalid":
		return "admin.roles.error.invalid"
	case "duplicate":
		return "admin.roles.error.duplicate"
	case "immutable":
		return "admin.roles.error.immutable"
	case "confirm":
		return "admin.roles.error.confirm"
	case "replacement":
		return "admin.roles.error.replacement"
	case "not_found":
		return "admin.roles.error.not_found"
	case "failed":
		return "admin.roles.error.failed"
	default:
		return ""
	}
}

func (rt *Router) logRoleChange(r *http.Request, event string, details map[string]any) {
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, event, "server.users.roles", "web", details)
	}
}

func (rt *Router) getServerRoleAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerRoleID(w, r)
	if !ok {
		return
	}
	role, err := rt.db.GetServerRole(id)
	if errors.Is(err, store.ErrRoleNotFound) {
		respondAPIError(w, http.StatusUnprocessableEntity, "ROLE_NOT_FOUND", "role does not exist")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not load role")
		return
	}
	respondJSON(w, http.StatusOK, role)
}

func (rt *Router) createServerRoleAPI(w http.ResponseWriter, r *http.Request) {
	request, ok := decodeServerRoleRequest(w, r)
	if !ok {
		return
	}
	name, permissions, ok := validateServerRoleRequest(request)
	if !ok {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "role name or permissions are invalid")
		return
	}
	role, err := rt.db.CreateServerRole(name, permissions)
	if err != nil {
		if rt.serverRoleNameExists(name) {
			respondAPIError(w, http.StatusConflict, "ROLE_EXISTS", "role name already exists")
		} else {
			respondError(w, http.StatusInternalServerError, "could not create role")
		}
		return
	}
	respondJSON(w, http.StatusCreated, role)
}

func (rt *Router) updateServerRoleAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerRoleID(w, r)
	if !ok {
		return
	}
	request, ok := decodeServerRoleRequest(w, r)
	if !ok {
		return
	}
	name, permissions, ok := validateServerRoleRequest(request)
	if !ok {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "role name or permissions are invalid")
		return
	}
	role, err := rt.db.UpdateServerRole(id, name, permissions)
	if errors.Is(err, store.ErrBuiltinRole) {
		respondAPIError(w, http.StatusForbidden, "BUILTIN_ROLE_IMMUTABLE", "built-in roles cannot be changed")
		return
	}
	if errors.Is(err, store.ErrRoleNotFound) {
		respondAPIError(w, http.StatusUnprocessableEntity, "ROLE_NOT_FOUND", "role does not exist")
		return
	}
	if err != nil {
		if rt.serverRoleNameExists(name) {
			respondAPIError(w, http.StatusConflict, "ROLE_EXISTS", "role name already exists")
		} else {
			respondError(w, http.StatusInternalServerError, "could not update role")
		}
		return
	}
	respondJSON(w, http.StatusOK, role)
}

func (rt *Router) deleteServerRoleAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerRoleID(w, r)
	if !ok {
		return
	}
	var request struct {
		ReplacementRoleID json.RawMessage `json:"replacement_role_id"`
	}
	if !decodeStrictJSON(w, r, &request, 4096) {
		return
	}
	var replacementRoleID int64
	if err := json.Unmarshal(request.ReplacementRoleID, &replacementRoleID); err != nil || replacementRoleID < 1 {
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_REPLACEMENT_ROLE", "replacement role must be a different existing role")
		return
	}
	err := rt.db.DeleteServerRole(id, replacementRoleID)
	if errors.Is(err, store.ErrBuiltinRole) {
		respondAPIError(w, http.StatusForbidden, "BUILTIN_ROLE_IMMUTABLE", "built-in roles cannot be deleted")
		return
	}
	if errors.Is(err, store.ErrRoleNotFound) {
		respondAPIError(w, http.StatusUnprocessableEntity, "ROLE_NOT_FOUND", "role does not exist")
		return
	}
	if errors.Is(err, store.ErrRoleInUse) {
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_REPLACEMENT_ROLE", "replacement role must be a different existing role")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not delete role")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseServerRoleID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE_ID", "role id is invalid")
		return 0, false
	}
	return id, true
}

func decodeServerRoleRequest(w http.ResponseWriter, r *http.Request) (serverRoleRequest, bool) {
	var request serverRoleRequest
	if !decodeStrictJSON(w, r, &request, 8192) {
		return serverRoleRequest{}, false
	}
	return request, true
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, target any, limit int64) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_JSON", "request body is invalid")
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		respondAPIError(w, http.StatusBadRequest, "INVALID_JSON", "request must contain one JSON object")
		return false
	}
	return true
}

func validateServerRoleRequest(request serverRoleRequest) (string, []string, bool) {
	name := strings.ToLower(strings.TrimSpace(request.Name))
	if !serverRoleNamePattern.MatchString(name) || len(request.Permissions) > len(serverRolePermissionSet) {
		return "", nil, false
	}
	seen := make(map[string]bool, len(request.Permissions))
	permissions := append([]string(nil), request.Permissions...)
	for _, permission := range permissions {
		if !serverRolePermissionSet[permission] || seen[permission] {
			return "", nil, false
		}
		seen[permission] = true
	}
	return name, permissions, true
}

func (rt *Router) serverRoleNameExists(name string) bool {
	exists, err := rt.db.ServerRoleNameExists(name)
	return err == nil && exists
}

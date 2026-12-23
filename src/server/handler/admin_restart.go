package handler

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/webappsgo/cassocial/src/server"
)

const restartConfirmation = "RESTART"

func (rt *Router) restartServerAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Confirm string `json:"confirm"`
	}
	if err := decoder.Decode(&request); err != nil || request.Confirm != restartConfirmation || decoder.Decode(new(any)) != io.EOF {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "confirm must be RESTART")
		return
	}
	if !rt.restartSupported || rt.requestRestart == nil {
		respondAPIError(w, http.StatusConflict, "NO_SUPERVISOR", "no supervising service manager is available")
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	rt.logger.LogAuditSource(adminID, "server.restart_requested", "server", "api", map[string]any{"ip": server.ClientIP(r)})
	respondJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"restarting": true}})
	_ = http.NewResponseController(w).Flush()
	if err := rt.requestRestart(); err != nil {
		rt.logger.LogError("server", "restart request could not be queued", err)
	}
}

func (rt *Router) restartServerPage(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.FormValue("confirm") != restartConfirmation {
		http.Redirect(w, r, rt.adminBasePath()+"/settings?restart=invalid", http.StatusSeeOther)
		return
	}
	if !rt.restartSupported || rt.requestRestart == nil {
		http.Redirect(w, r, rt.adminBasePath()+"/settings?restart=unavailable", http.StatusSeeOther)
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	rt.logger.LogAuditSource(adminID, "server.restart_requested", "server", "web", map[string]any{"ip": server.ClientIP(r)})
	http.Redirect(w, r, rt.adminBasePath()+"/settings?restart=queued", http.StatusSeeOther)
	_ = http.NewResponseController(w).Flush()
	if err := rt.requestRestart(); err != nil {
		rt.logger.LogError("server", "restart request could not be queued", err)
	}
}

func (rt *Router) adminBasePath() string {
	return "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
}

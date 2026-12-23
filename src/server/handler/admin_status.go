package handler

import (
	"encoding/json"
	"net/http"
)

func (rt *Router) serveAdminStatus(w http.ResponseWriter, _ *http.Request) {
	pending := false
	var reasons []string
	if rt.restartStatusProvider != nil {
		pending, reasons = rt.restartStatusProvider()
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"running":         true,
		"pending_restart": pending,
		"restart_reason":  reasons,
	}); err != nil {
		return
	}
}

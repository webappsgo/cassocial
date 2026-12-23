package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/server"
)

type createClusterJoinTokenRequest struct {
	Hostname string  `json:"hostname"`
	Label    *string `json:"label"`
}

type clusterJoinTokenResponse struct {
	Token     string `json:"token"`
	Hostname  string `json:"hostname"`
	Label     string `json:"label"`
	ExpiresAt string `json:"expires_at"`
}

func (rt *Router) createClusterJoinTokenAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var request createClusterJoinTokenRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid cluster join token request")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid cluster join token request")
		return
	}
	hostname := strings.ToLower(strings.TrimSpace(request.Hostname))
	if !validClusterJoinHostnameInput(hostname) {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "hostname must be a valid RFC 1123 host name")
		return
	}
	label := ""
	if request.Label != nil {
		label = strings.TrimSpace(*request.Label)
		if !utf8.ValidString(label) || utf8.RuneCountInString(label) < 1 || utf8.RuneCountInString(label) > 80 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "label must contain 1 to 80 characters when provided")
			return
		}
	}
	if !rt.clusterJoinPrerequisitesReady(r.Context()) {
		respondAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "cluster database and shared Valkey or Redis cache are not ready")
		return
	}
	adminID, _ := r.Context().Value(server.ContextKeyUserID).(string)
	if strings.TrimSpace(adminID) == "" || !clusterNodeIDPattern.MatchString(rt.cfg.Cluster.NodeID) {
		respondAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "cluster node identity is not ready")
		return
	}
	now := time.Now().UTC()
	token, record, err := rt.db.GenerateClusterJoinToken(r.Context(), hostname, label, adminID, rt.cfg.Cluster.NodeID, now)
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not create cluster join token")
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource(adminID, "cluster.join_token_created", hostname, "api", nil)
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"ok": true,
		"data": clusterJoinTokenResponse{
			Token: token, Hostname: record.Hostname, Label: record.Label,
			ExpiresAt: record.ExpiresAt.UTC().Format(time.RFC3339),
		},
	})
}

func (rt *Router) clusterJoinPrerequisitesReady(ctx context.Context) bool {
	driver := strings.ToLower(strings.TrimSpace(rt.db.Driver))
	if driver != "postgres" && driver != "mysql" && driver != "mssql" {
		return false
	}
	cacheType := strings.ToLower(strings.TrimSpace(rt.cfg.Server.Cache.Type))
	if cacheType != "valkey" && cacheType != "redis" {
		return false
	}
	rt.cacheMu.RLock()
	cache := rt.cache
	rt.cacheMu.RUnlock()
	return cache != nil && cache.External() && !cache.Fallback() && cache.Health(ctx) == nil
}

func validClusterJoinHostnameInput(hostname string) bool {
	if hostname == "" || len(hostname) > 253 || strings.HasSuffix(hostname, ".") {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	backupservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type clusterNodeIdentityResponse struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	PublicURL   string `json:"public_url"`
}

type updateClusterNodeIdentityRequest struct {
	ID          *string `json:"id"`
	DisplayName *string `json:"display_name"`
	PublicURL   *string `json:"public_url"`
}

func (rt *Router) getClusterNodeIdentity(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": clusterNodeIdentityResponse{
			ID: rt.cfg.Cluster.NodeID, DisplayName: rt.cfg.Cluster.DisplayName, PublicURL: rt.cfg.Cluster.PublicURL,
		},
	})
}

func (rt *Router) patchClusterNodeIdentity(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var update updateClusterNodeIdentityRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&update); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid node identity")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid node identity")
		return
	}

	old := rt.cfg.Cluster
	candidate := old
	if update.ID != nil {
		candidate.NodeID = strings.TrimSpace(*update.ID)
	}
	if update.DisplayName != nil {
		candidate.DisplayName = strings.TrimSpace(*update.DisplayName)
	}
	if update.PublicURL != nil {
		candidate.PublicURL = strings.TrimSpace(*update.PublicURL)
	}
	if !clusterNodeIDPattern.MatchString(candidate.NodeID) {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "node ID must be a lowercase ASCII slug of 1 to 63 characters")
		return
	}
	if !utf8.ValidString(candidate.DisplayName) || utf8.RuneCountInString(candidate.DisplayName) < 1 || utf8.RuneCountInString(candidate.DisplayName) > 80 {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "display name must contain 1 to 80 characters")
		return
	}

	var err error
	if update.PublicURL != nil {
		validator := rt.clusterNodeURLValidator
		if validator == nil {
			validator = backupservice.ValidateClusterPublicURL
		}
		candidate.PublicURL, err = validator(r.Context(), candidate.PublicURL)
		if err != nil {
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "public URL failed validation")
			return
		}
	}
	if candidate == old {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": clusterNodeIdentityResponse{ID: old.NodeID, DisplayName: old.DisplayName, PublicURL: old.PublicURL}})
		return
	}

	joined, err := rt.db.ApplyClusterNodeIdentity(r.Context(), old.NodeID, candidate.NodeID, candidate.DisplayName, candidate.PublicURL)
	if errors.Is(err, store.ErrClusterNodeIDImmutable) {
		respondAPIError(w, http.StatusConflict, "CONFLICT", "node ID is immutable after joining a cluster")
		return
	}
	if errors.Is(err, store.ErrClusterNodeIdentityIDConflict) {
		respondAPIError(w, http.StatusConflict, "CONFLICT", "node ID is already in use")
		return
	}
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not update cluster node identity")
		return
	}

	rt.cfg.Cluster = candidate
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Cluster = old
		if joined {
			if _, rollbackErr := rt.db.ApplyClusterNodeIdentity(r.Context(), old.NodeID, old.NodeID, old.DisplayName, old.PublicURL); rollbackErr != nil && rt.logger != nil {
				rt.logger.LogError("cluster", "failed to roll back node registry identity after configuration write failure", rollbackErr)
			}
		}
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not persist node identity")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": clusterNodeIdentityResponse{
			ID: candidate.NodeID, DisplayName: candidate.DisplayName, PublicURL: candidate.PublicURL,
		},
	})
}

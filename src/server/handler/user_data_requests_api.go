package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

const userDataRequestBodyLimit = 4096

type userDataRequestCreateInput struct {
	Confirm *bool `json:"confirm,omitempty"`
}

func (rt *Router) createUserDataExportAPI(w http.ResponseWriter, r *http.Request) {
	rt.createUserDataRequestAPI(w, r, store.UserDataRequestExport)
}

func (rt *Router) createUserDataDeletionAPI(w http.ResponseWriter, r *http.Request) {
	rt.createUserDataRequestAPI(w, r, store.UserDataRequestDeletion)
}

func (rt *Router) createUserDataRequestAPI(w http.ResponseWriter, r *http.Request, kind string) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var input userDataRequestCreateInput
	if err := decodeUserDataRequestBody(w, r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid data request")
		return
	}
	if kind == store.UserDataRequestDeletion && (input.Confirm == nil || !*input.Confirm) {
		respondError(w, http.StatusBadRequest, "explicit confirmation is required")
		return
	}
	if kind == store.UserDataRequestDeletion {
		ownsOrganization, err := rt.db.UserOwnsOrganization(userID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "unable to validate deletion request")
			return
		}
		if ownsOrganization {
			respondAPIError(w, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "transfer organization ownership before deleting this account")
			return
		}
	}
	if kind == store.UserDataRequestExport && input.Confirm != nil {
		respondError(w, http.StatusBadRequest, "invalid data request")
		return
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	now := time.Now().UTC()
	var creation store.UserDataRequestCreation
	if kind == store.UserDataRequestDeletion {
		creation, err = rt.db.RequestUserDataDeletionBound(r.Context(), userID, binding, now)
	} else {
		creation, err = rt.db.RequestUserDataExportBound(r.Context(), userID, binding, now)
	}
	if err != nil {
		if errors.Is(err, store.ErrUserDataRequestProof) {
			respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
			return
		}
		respondError(w, http.StatusInternalServerError, "unable to create data request")
		return
	}
	if kind == store.UserDataRequestExport && !creation.Reused {
		rt.detectMassUserDataExport(r, creation.Request)
	}
	if rt.logger != nil {
		event := "compliance.export_requested"
		if kind == store.UserDataRequestDeletion {
			event = "compliance.deletion_requested"
		}
		rt.logger.LogAuditSource(creation.Request.SubjectID, event, "user_data_request", "api", map[string]interface{}{
			"request_id": creation.Request.ID,
			"subject_id": creation.Request.SubjectID,
			"status":     creation.Request.Status,
			"created_at": creation.Request.CreatedAt,
		})
	}
	apiBase := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	data := map[string]any{
		"request_id": creation.Request.ID,
		"status":     creation.Request.Status,
		"status_url": apiBase + "/users/data/requests/" + creation.Request.ID,
		"reused":     creation.Reused,
	}
	if creation.Request.CoolingOffUntil != nil {
		data["cooling_off_until"] = creation.Request.CoolingOffUntil.Format(time.RFC3339)
	}
	if creation.Capability != "" {
		data["status_capability"] = creation.Capability
	}
	respondJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": data})
}

func (rt *Router) getUserDataRequestAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	request, err := rt.db.GetUserDataRequest(chi.URLParam(r, "request_id"), userID)
	if err != nil || request == nil {
		respondError(w, http.StatusNotFound, "data request not found")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": request})
}

func (rt *Router) cancelUserDataDeletionAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var input struct{}
	if err := decodeUserDataRequestBody(w, r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid data request")
		return
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	cancelled, err := rt.db.CancelUserDataDeletionBound(r.Context(), chi.URLParam(r, "request_id"), userID, binding, time.Now().UTC())
	if errors.Is(err, store.ErrUserDataRequestProof) {
		respondAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to cancel data request")
		return
	}
	if !cancelled {
		respondError(w, http.StatusConflict, "deletion request is no longer queued")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"cancelled": true}})
}

func decodeUserDataRequestBody(w http.ResponseWriter, r *http.Request, target any) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, userDataRequestBodyLimit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

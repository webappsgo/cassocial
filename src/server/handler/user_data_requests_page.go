package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type userDataRequestsPageData struct {
	BaseTemplateData
	Requests         []store.UserDataRequest
	StatusCapability string
	StatusURL        string
	FlashSuccess     bool
	Error            string
}

func (rt *Router) serveUserDataRequestsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := rt.userDataRequestsPageData(r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.FlashSuccess = r.URL.Query().Get("requested") == "1"
	renderTemplate(w, "user_data_requests", data)
}

func (rt *Router) requestUserDataExportPage(w http.ResponseWriter, r *http.Request) {
	rt.handleUserDataRequestPage(w, r, store.UserDataRequestExport)
}

func (rt *Router) requestUserDataDeletionPage(w http.ResponseWriter, r *http.Request) {
	rt.handleUserDataRequestPage(w, r, store.UserDataRequestDeletion)
}

func (rt *Router) handleUserDataRequestPage(w http.ResponseWriter, r *http.Request, kind string) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := parseUserDataRequestForm(w, r, kind == store.UserDataRequestDeletion); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if kind == store.UserDataRequestDeletion {
		ownsOrganization, err := rt.db.UserOwnsOrganization(userID)
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		if ownsOrganization {
			renderFallbackError(w, r, http.StatusConflict)
			return
		}
	}
	binding, err := rt.userDataRequestProof(w, r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusUnauthorized)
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
			rt.renderHTTPError(w, r, http.StatusUnauthorized)
			return
		}
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if kind == store.UserDataRequestExport && !creation.Reused {
		rt.detectMassUserDataExport(r, creation.Request)
	}
	rt.logUserDataRequest(creation.Request, kind, "web")
	if kind != store.UserDataRequestDeletion || creation.Capability == "" {
		http.Redirect(w, r, "/users/data/export?requested=1", http.StatusSeeOther)
		return
	}
	data, err := rt.userDataRequestsPageData(r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	data.StatusCapability = creation.Capability
	data.StatusURL = "/users/data/requests/" + creation.Request.ID + "/status"
	renderTemplate(w, "user_data_requests", data)
}

func (rt *Router) cancelUserDataDeletionPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := parseUserDataRequestForm(w, r, false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	binding, err := rt.userDataRequestProof(w, r, userID)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	request, err := rt.db.GetUserDataRequest(r.PathValue("request_id"), userID)
	if err != nil || request == nil || request.Kind != store.UserDataRequestDeletion {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	cancelled, err := rt.db.CancelUserDataDeletionBound(r.Context(), request.ID, userID, binding, time.Now().UTC())
	if errors.Is(err, store.ErrUserDataRequestProof) {
		rt.renderHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if !cancelled {
		rt.renderHTTPError(w, r, http.StatusConflict)
		return
	}
	rt.logUserDataRequest(*request, store.UserDataRequestDeletion, "web_cancelled")
	http.Redirect(w, r, "/users/data/export?requested=1", http.StatusSeeOther)
}

func (rt *Router) userDataRequestsPageData(r *http.Request, userID string) (userDataRequestsPageData, error) {
	requests, err := rt.db.ListUserDataRequests(userID)
	if err != nil {
		return userDataRequestsPageData{}, err
	}
	data := userDataRequestsPageData{BaseTemplateData: newBaseData(rt, r), Requests: requests}
	data.MetaTitle = data.T("privacy.request.title")
	return data, nil
}

func parseUserDataRequestForm(w http.ResponseWriter, r *http.Request, deletion bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		return err
	}
	for field, values := range r.PostForm {
		if field != "csrf_token" && field != "current_password" && field != "totp_code" && field != "recovery_key" && field != "confirm" {
			return errors.New("unexpected form field")
		}
		if len(values) != 1 {
			return errors.New("repeated form field")
		}
	}
	if len(r.PostForm["current_password"]) != 1 || strings.TrimSpace(r.PostForm.Get("current_password")) == "" {
		return errors.New("current password is required")
	}
	if len(r.PostForm["totp_code"]) > 1 || len(r.PostForm["recovery_key"]) > 1 {
		return errors.New("only one second factor may be supplied")
	}
	if r.PostForm.Get("totp_code") != "" && r.PostForm.Get("recovery_key") != "" {
		return errors.New("only one second factor may be supplied")
	}
	if deletion && r.PostForm.Get("confirm") != "true" {
		return errors.New("explicit confirmation is required")
	}
	if !deletion && r.PostForm.Get("confirm") != "" {
		return errors.New("unexpected confirmation field")
	}
	return nil
}

func (rt *Router) userDataRequestProof(w http.ResponseWriter, r *http.Request, userID string) (string, error) {
	input := struct {
		Password     string `json:"password"`
		SecondFactor any    `json:"second_factor,omitempty"`
	}{Password: r.PostForm.Get("current_password")}
	if proof := r.PostForm.Get("totp_code"); proof != "" {
		input.SecondFactor = map[string]string{"type": "totp", "proof": proof}
	}
	if proof := r.PostForm.Get("recovery_key"); proof != "" {
		input.SecondFactor = map[string]string{"type": "recovery_key", "proof": proof}
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	reauth := r.Clone(r.Context())
	reauth.Method = http.MethodPost
	reauth.URL.Path = "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + "/users/reauthenticate"
	reauth.Body = io.NopCloser(bytes.NewReader(encoded))
	reauth.ContentLength = int64(len(encoded))
	reauth.Header.Set("Content-Type", "application/json")
	reauth = reauth.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	rt.verifyUserReauthentication(response, reauth)
	if response.Code != http.StatusOK {
		return "", errors.New("reauthentication failed")
	}
	var result struct {
		Data struct {
			Verified  bool   `json:"verified"`
			ExpiresAt string `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.Data.Verified || result.Data.ExpiresAt == "" {
		return "", errors.New("reauthentication proof was not confirmed")
	}
	binding, err := passkeyRequestBinding(r)
	if err != nil {
		return "", err
	}
	return binding, nil
}

func (rt *Router) logUserDataRequest(request store.UserDataRequest, kind, source string) {
	if rt.logger == nil {
		return
	}
	event := "compliance.export_requested"
	if kind == store.UserDataRequestDeletion {
		event = "compliance.deletion_requested"
	}
	if source == "web_cancelled" {
		event = "compliance.deletion_cancelled"
	}
	rt.logger.LogAuditSource(request.SubjectID, event, "user_data_request", source, map[string]interface{}{
		"request_id": request.ID,
		"subject_id": request.SubjectID,
		"status":     request.Status,
		"created_at": request.CreatedAt,
	})
}

// AuditPrivacyRequest records scheduler completion without including user content.
func (rt *Router) AuditPrivacyRequest(request store.UserDataRequest, event string) error {
	if rt.logger == nil {
		return nil
	}
	details := map[string]interface{}{
		"request_id": request.ID,
		"subject_id": request.SubjectID,
		"status":     request.Status,
		"updated_at": request.UpdatedAt,
	}
	switch request.Kind {
	case store.UserDataRequestExport:
		details["file_size"] = request.FileSize
	case store.UserDataRequestDeletion:
		details["deleted_count"] = request.DeletedCount
		details["anonymized_count"] = request.AnonymizedCount
	}
	return rt.logger.LogAuditSourceOnce(request.SubjectID, event, "user_data_request", "scheduler", request.ID, details)
}

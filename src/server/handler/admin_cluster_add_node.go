package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
)

type adminClusterAddNodePageData struct {
	BaseTemplateData
	RegistryUnavailable bool
	Hostname            string
	Label               string
	JoinToken           *clusterJoinTokenResponse
	TokenExpiresAt      time.Time
	FormError           string
}

func (rt *Router) serveAdminClusterAddNodePage(w http.ResponseWriter, r *http.Request) {
	data := rt.newAdminClusterAddNodePageData(r)
	data.RegistryUnavailable = !rt.clusterJoinPrerequisitesReady(r.Context())
	pagePath := rt.adminBasePath() + "/nodes/add"
	delivery, found, err := rt.consumeDeliveryViewCookie(w, r, pagePath)
	if err != nil {
		data.FormError = data.T("admin.nodes.add.failed")
		w.Header().Set("Cache-Control", "no-store")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
		return
	}
	if found {
		var token clusterJoinTokenResponse
		if err := json.Unmarshal([]byte(delivery), &token); err != nil || token.Token == "" {
			data.FormError = data.T("admin.nodes.add.failed")
			w.Header().Set("Cache-Control", "no-store")
			renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
			return
		}
		expiresAt, err := time.Parse(time.RFC3339, token.ExpiresAt)
		if err != nil {
			data.FormError = data.T("admin.nodes.add.failed")
			w.Header().Set("Cache-Control", "no-store")
			renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
			return
		}
		data.JoinToken = &token
		data.TokenExpiresAt = expiresAt
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusOK)
}

func (rt *Router) createAdminClusterAddNodeToken(w http.ResponseWriter, r *http.Request) {
	data := rt.newAdminClusterAddNodePageData(r)
	if err := r.ParseForm(); err != nil {
		data.FormError = data.T("admin.nodes.add.invalid")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusBadRequest)
		return
	}
	data.Hostname = strings.TrimSpace(r.FormValue("hostname"))
	data.Label = strings.TrimSpace(r.FormValue("label"))
	requestBody, err := json.Marshal(createClusterJoinTokenRequest{Hostname: data.Hostname, Label: optionalClusterJoinLabel(data.Label)})
	if err != nil {
		data.FormError = data.T("admin.nodes.add.failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Body = io.NopCloser(bytes.NewReader(requestBody))
	apiResponse := httptest.NewRecorder()
	rt.createClusterJoinTokenAPI(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusCreated {
		switch apiResponse.Code {
		case http.StatusConflict:
			data.RegistryUnavailable = true
			data.FormError = data.T("admin.nodes.add.unavailable")
		case http.StatusUnprocessableEntity, http.StatusBadRequest:
			data.FormError = data.T("admin.nodes.add.invalid")
		default:
			data.FormError = data.T("admin.nodes.add.failed")
		}
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusOK)
		return
	}
	var envelope struct {
		Data clusterJoinTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &envelope); err != nil || envelope.Data.Token == "" {
		data.FormError = data.T("admin.nodes.add.failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
		return
	}
	delivery, err := json.Marshal(envelope.Data)
	if err != nil {
		data.FormError = data.T("admin.nodes.add.failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
		return
	}
	pagePath := rt.adminBasePath() + "/nodes/add"
	if err := rt.createDeliveryViewCookie(w, r, pagePath, string(delivery)); err != nil {
		data.FormError = data.T("admin.nodes.add.failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_add_node", data, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (rt *Router) newAdminClusterAddNodePageData(r *http.Request) adminClusterAddNodePageData {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.nodes.add.title")
	base.ActiveNav = "nodes"
	return adminClusterAddNodePageData{BaseTemplateData: base}
}

func optionalClusterJoinLabel(label string) *string {
	if label == "" {
		return nil
	}
	return &label
}

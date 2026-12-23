package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type clusterNodeIdentityFormWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newClusterNodeIdentityFormWriter() *clusterNodeIdentityFormWriter {
	return &clusterNodeIdentityFormWriter{header: make(http.Header)}
}

func (writer *clusterNodeIdentityFormWriter) Header() http.Header { return writer.header }

func (writer *clusterNodeIdentityFormWriter) WriteHeader(status int) {
	if writer.status == 0 {
		writer.status = status
	}
}

func (writer *clusterNodeIdentityFormWriter) Write(body []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.body.Write(body)
}

func (rt *Router) serveAdminNodeSettings(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.nodes.title")
	base.ActiveNav = "nodes"
	base.Settings["node_id"] = rt.cfg.Cluster.NodeID
	base.Settings["display_name"] = rt.cfg.Cluster.DisplayName
	base.Settings["public_url"] = rt.cfg.Cluster.PublicURL
	joined, err := rt.db.IsClusterNodeJoined(r.Context(), rt.cfg.Cluster.NodeID)
	if err != nil {
		base.FlashError = base.T("admin.nodes.error.load_failed")
		renderTemplateStatusRequest(w, r, "admin_nodes", base, http.StatusInternalServerError)
		return
	}
	base.Settings["node_id_locked"] = "false"
	if joined {
		base.Settings["node_id_locked"] = "true"
	}
	switch r.URL.Query().Get("saved") {
	case "1":
		base.FlashSuccess = base.T("admin.nodes.saved")
	}
	if errorKey := clusterNodeSettingsErrorTranslationKey(r.URL.Query().Get("error")); errorKey != "" {
		base.FlashError = base.T(errorKey)
	}
	renderTemplateStatusRequest(w, r, "admin_nodes", base, http.StatusOK)
}

func (rt *Router) saveAdminNodeSettingsForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		rt.redirectAdminNodeSettingsError(w, r, "invalid")
		return
	}
	update := updateClusterNodeIdentityRequest{}
	displayName := strings.TrimSpace(r.FormValue("display_name"))
	update.DisplayName = &displayName
	if id := strings.TrimSpace(r.FormValue("node_id")); id != "" {
		update.ID = &id
	}
	if publicURL := strings.TrimSpace(r.FormValue("public_url")); publicURL != "" {
		update.PublicURL = &publicURL
	}
	payload, err := json.Marshal(update)
	if err != nil {
		rt.redirectAdminNodeSettingsError(w, r, "failed")
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Method = http.MethodPatch
	apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
	apiRequest.Header = r.Header.Clone()
	apiRequest.Header.Set("Content-Type", "application/json")
	response := newClusterNodeIdentityFormWriter()
	rt.patchClusterNodeIdentity(response, apiRequest)
	if response.status == http.StatusOK {
		http.Redirect(w, r, rt.adminBasePath()+"/nodes/settings?saved=1", http.StatusSeeOther)
		return
	}
	code := "failed"
	switch response.status {
	case http.StatusBadRequest:
		code = "invalid"
	case http.StatusConflict:
		code = "conflict"
	}
	rt.redirectAdminNodeSettingsError(w, r, code)
}

func (rt *Router) redirectAdminNodeSettingsError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, rt.adminBasePath()+"/nodes/settings?error="+url.QueryEscape(code), http.StatusSeeOther)
}

func clusterNodeSettingsErrorTranslationKey(code string) string {
	switch code {
	case "invalid":
		return "admin.nodes.error.invalid"
	case "conflict":
		return "admin.nodes.error.conflict"
	case "failed":
		return "admin.nodes.error.failed"
	default:
		return ""
	}
}

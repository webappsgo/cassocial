package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
)

type adminClusterNodePageData struct {
	BaseTemplateData
	Node                clusterNodeDetailResponse
	RegistryUnavailable bool
	CPU                 string
	Memory              string
	Disk                string
	Latency             string
}

func (rt *Router) serveAdminClusterNodePage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.nodes.detail.title")
	base.ActiveNav = "nodes"
	data := adminClusterNodePageData{BaseTemplateData: base}
	if strings.EqualFold(rt.db.Driver, "sqlite") || strings.EqualFold(rt.db.Driver, "libsql") {
		data.RegistryUnavailable = true
		renderTemplateStatusRequest(w, r, "admin_cluster_node", data, http.StatusOK)
		return
	}

	apiRequest := r.Clone(r.Context())
	apiRequest.SetPathValue("node", r.PathValue("node"))
	apiResponse := httptest.NewRecorder()
	rt.getClusterNodeAPI(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK {
		if apiResponse.Code == http.StatusNotFound {
			rt.renderHTTPError(w, r, http.StatusNotFound)
			return
		}
		data.FlashError = base.T("admin.nodes.error.load_failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_node", data, apiResponse.Code)
		return
	}
	var result struct {
		Data clusterNodeDetailResponse `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &result); err != nil {
		data.FlashError = base.T("admin.nodes.error.load_failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_node", data, http.StatusInternalServerError)
		return
	}
	data.Node = result.Data
	if data.Node.System.CPUPercent != nil {
		data.CPU = fmt.Sprintf("%.1f%%", *data.Node.System.CPUPercent)
	}
	if data.Node.System.MemoryUsedBytes != nil && data.Node.System.MemoryTotalBytes != nil {
		data.Memory = fmt.Sprintf("%d / %d", *data.Node.System.MemoryUsedBytes, *data.Node.System.MemoryTotalBytes)
	}
	if data.Node.System.DiskUsedBytes != nil && data.Node.System.DiskTotalBytes != nil {
		data.Disk = fmt.Sprintf("%d / %d", *data.Node.System.DiskUsedBytes, *data.Node.System.DiskTotalBytes)
	}
	if data.Node.Database.LatencyMS != nil {
		data.Latency = fmt.Sprintf("%.1f ms", *data.Node.Database.LatencyMS)
	}
	renderTemplateStatusRequest(w, r, "admin_cluster_node", data, http.StatusOK)
}

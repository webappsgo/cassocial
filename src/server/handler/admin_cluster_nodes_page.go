package handler

import (
	"net/http"
	"strings"
)

type adminClusterNodesPageData struct {
	BaseTemplateData
	Nodes               []clusterNodeListItem
	RegistryUnavailable bool
}

func (rt *Router) serveAdminClusterNodesPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.nodes.nav")
	base.ActiveNav = "nodes"
	data := adminClusterNodesPageData{BaseTemplateData: base}
	if strings.EqualFold(rt.db.Driver, "sqlite") || strings.EqualFold(rt.db.Driver, "libsql") {
		data.RegistryUnavailable = true
		renderTemplateStatusRequest(w, r, "admin_cluster_nodes", data, http.StatusOK)
		return
	}
	records, err := rt.db.ListClusterNodeRecords()
	if err != nil {
		data.FlashError = base.T("admin.nodes.error.load_failed")
		renderTemplateStatusRequest(w, r, "admin_cluster_nodes", data, http.StatusInternalServerError)
		return
	}
	data.Nodes = make([]clusterNodeListItem, 0, len(records))
	for _, node := range records {
		data.Nodes = append(data.Nodes, clusterNodeListItem{
			ID: node.ID, DisplayName: node.DisplayName, PublicURL: node.PublicURL,
			Hostname: node.Hostname, Version: node.Version, CommitHash: node.CommitHash,
			Status: clusterNodeStatus(node.Status, node.LastHeartbeat), LastHeartbeat: node.LastHeartbeat.UTC(),
			JoinedAt: node.JoinedAt.UTC(), UptimeSeconds: node.UptimeSeconds,
		})
	}
	renderTemplateStatusRequest(w, r, "admin_cluster_nodes", data, http.StatusOK)
}

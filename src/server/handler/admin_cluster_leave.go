package handler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	backupservice "github.com/webappsgo/cassocial/src/server/service"
)

const clusterLeaveConfirmation = "LEAVE"

type clusterLeavePageData struct {
	BaseTemplateData
	ClusterReady bool
	RuntimeNote  string
	Report       *backupservice.ClusterLeaveReport
}

type clusterLeaveAPIRequest struct {
	Confirm string `json:"confirm"`
}

type clusterLeaveReportRecord struct {
	report  backupservice.ClusterLeaveReport
	expires time.Time
}

func (rt *Router) registerClusterLeaveRoutes() {
	adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
	webPath := "/server/" + adminPath + "/nodes/remove"
	apiPath := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + "/server/" + adminPath + "/nodes/leave"
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindPage, Path: webPath,
		OperationID: "serveAdminClusterLeave", Summary: "View cluster self-removal confirmation",
		Auth: "operator", Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminClusterLeavePage)),
	})
	rt.registerRoute(Route{
		Method: http.MethodPost, Kind: routeKindPage, Path: webPath,
		OperationID: "removeAdminClusterNode", Summary: "Remove this node from the cluster",
		Auth: "operator", Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.removeClusterNodePage)),
	})
	rt.registerRoute(Route{
		Method: http.MethodPost, Kind: routeKindAPI, Path: apiPath,
		OperationID: "leaveServerCluster", Summary: "Remove this node from the cluster",
		Auth: "operator", Request: clusterLeaveAPIRequest{}, Response: map[string]any{}, Primary: "data",
		Message: "Cluster self-removal completed",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.removeClusterNodeAPI)),
	})
}

var clusterLeaveReports = struct {
	sync.Mutex
	records map[string]clusterLeaveReportRecord
}{records: make(map[string]clusterLeaveReportRecord)}

func (rt *Router) serveAdminClusterLeavePage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.nodes.nav")
	base.ActiveNav = "nodes"
	data := clusterLeavePageData{
		BaseTemplateData: base,
		ClusterReady:     rt.clusterLeaveReady(),
		RuntimeNote:      base.T("admin.nodes.leave.runtime_note"),
	}
	data.ShowClusterLeave = true
	switch r.URL.Query().Get("status") {
	case "complete":
		data.FlashSuccess = base.T("admin.nodes.leave.success")
		data.ClusterReady = false
	}
	switch r.URL.Query().Get("error") {
	case "confirm":
		data.FlashError = base.T("admin.nodes.leave.error.confirm")
	case "leave":
		data.FlashError = base.T("admin.nodes.leave.error.failed")
	}
	if token := r.URL.Query().Get("report"); token != "" {
		data.Report = takeClusterLeaveReport(token)
		if data.Report != nil {
			data.FlashSuccess = base.T("admin.nodes.leave.success")
			data.ClusterReady = false
		}
	}
	renderTemplateStatusRequest(w, r, "admin_nodes", data, http.StatusOK)
}

func (rt *Router) removeClusterNodePage(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.FormValue("confirm") != clusterLeaveConfirmation {
		http.Redirect(w, r, rt.adminBasePath()+"/nodes/remove?error=confirm", http.StatusSeeOther)
		return
	}
	report, err := rt.performClusterLeave(r.Context())
	if err != nil {
		http.Redirect(w, r, rt.adminBasePath()+"/nodes/remove?error=leave", http.StatusSeeOther)
		return
	}
	token, err := saveClusterLeaveReport(report)
	if err != nil {
		http.Redirect(w, r, rt.adminBasePath()+"/nodes/remove?status=complete", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, rt.adminBasePath()+"/nodes/remove?report="+token, http.StatusSeeOther)
}

func (rt *Router) removeClusterNodeAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request clusterLeaveAPIRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || request.Confirm != clusterLeaveConfirmation {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", rt.i18n.Translate("admin.nodes.leave.error.confirm", rt.i18n.DetectLanguage(r)))
		return
	}
	if !rt.clusterLeaveReady() {
		respondAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", rt.i18n.Translate("admin.nodes.leave.unavailable", rt.i18n.DetectLanguage(r)))
		return
	}
	report, err := rt.performClusterLeave(r.Context())
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", rt.i18n.Translate("admin.nodes.leave.error.failed", rt.i18n.DetectLanguage(r)))
		return
	}
	rows := make(map[string]int64, len(report.Rows))
	for name, count := range report.Rows {
		rows[name] = count
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"status":       "standalone_configured",
			"rows":         rows,
			"exclusions":   report.Exclusions,
			"runtime_note": rt.i18n.Translate("admin.nodes.leave.runtime_note", rt.i18n.DetectLanguage(r)),
		},
	})
}

func (rt *Router) performClusterLeave(ctx context.Context) (backupservice.ClusterLeaveReport, error) {
	var empty backupservice.ClusterLeaveReport
	if !rt.clusterLeaveReady() {
		return empty, errors.New("cluster self-removal requires a shared database")
	}
	report, err := backupservice.PrepareStandaloneClusterExport(ctx, rt.db, rt.cfg.ConfigDir, rt.cfg.DataDir, rt.cfg.Cluster.NodeID, rt.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return empty, err
	}
	if err := rt.db.RemoveClusterNodeSelf(ctx, rt.cfg.Cluster.NodeID); err != nil {
		return empty, err
	}
	if err := backupservice.CompleteStandaloneClusterLeave(rt.cfg.ConfigDir, rt.cfg.DataDir, rt.cfg.LogDir, rt.cfg.Cluster.NodeID, report.Shared); err != nil {
		return empty, err
	}
	return report, nil
}

func (rt *Router) clusterLeaveReady() bool {
	if rt == nil || rt.db == nil || rt.cfg == nil || strings.TrimSpace(rt.cfg.Cluster.NodeID) == "" || len(rt.cfg.Server.Security.EncryptionKey) != 32 {
		return false
	}
	switch strings.ToLower(rt.db.Driver) {
	case "postgres", "pgx", "mysql", "mariadb":
		return true
	default:
		return false
	}
}

func saveClusterLeaveReport(report backupservice.ClusterLeaveReport) (string, error) {
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(tokenBytes[:])
	clusterLeaveReports.Lock()
	defer clusterLeaveReports.Unlock()
	now := time.Now()
	for key, record := range clusterLeaveReports.records {
		if !record.expires.After(now) {
			delete(clusterLeaveReports.records, key)
		}
	}
	if len(clusterLeaveReports.records) >= 100 {
		return "", errors.New("too many pending cluster leave reports")
	}
	clusterLeaveReports.records[token] = clusterLeaveReportRecord{report: report, expires: now.Add(5 * time.Minute)}
	return token, nil
}

func takeClusterLeaveReport(token string) *backupservice.ClusterLeaveReport {
	clusterLeaveReports.Lock()
	defer clusterLeaveReports.Unlock()
	record, exists := clusterLeaveReports.records[token]
	delete(clusterLeaveReports.records, token)
	if !exists || !record.expires.After(time.Now()) {
		return nil
	}
	return &record.report
}

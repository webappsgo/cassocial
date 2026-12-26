package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type complianceDashboardData struct {
	BaseTemplateData
	Standards      []complianceDashboardStandard
	Scores         map[string]complianceScore
	Findings       []complianceReportFinding
	Reports        []store.ComplianceReportRecord
	Breaches       []store.Breach
	ActiveRequests int
	Upcoming       []complianceDashboardUpcoming
	ReportQueued   bool
}

type complianceDashboardStandard struct {
	ID      string
	Enabled bool
	Score   string
}

type complianceDashboardUpcoming struct {
	Name    string
	NextRun time.Time
}

func (rt *Router) serveAdminComplianceDashboard(w http.ResponseWriter, r *http.Request) {
	data, err := rt.complianceDashboardData(r)
	if err != nil {
		http.Error(w, "Could not load compliance dashboard", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.compliance.saved")
	} else if r.URL.Query().Get("error") == "standard" {
		data.FlashError = data.T("admin.compliance.invalid_standard")
	} else if r.URL.Query().Get("error") == "save" {
		data.FlashError = data.T("admin.compliance.save_failed")
	}
	data.ReportQueued = r.URL.Query().Get("report") != ""
	if data.ReportQueued {
		data.FlashSuccess = data.T("admin.compliance.report_queued")
	}
	renderTemplate(w, "admin_compliance", data)
}

func (rt *Router) complianceDashboardData(r *http.Request) (complianceDashboardData, error) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.compliance.title")
	base.ActiveNav = "compliance"
	data := complianceDashboardData{BaseTemplateData: base, Scores: make(map[string]complianceScore)}
	standardStates := enabledComplianceStandardMap(rt.cfg.Server.Compliance)
	for _, standard := range complianceStandardOrder {
		data.Standards = append(data.Standards, complianceDashboardStandard{ID: standard, Enabled: standardStates[standard], Score: base.T("admin.compliance.not_scored")})
	}
	snapshot := rt.evaluateComplianceReport("", "", time.Now().UTC())
	data.Scores = snapshot.Scores
	data.Findings = snapshot.Findings
	for index := range data.Standards {
		standard := &data.Standards[index]
		if score := snapshot.Scores[standard.ID].Score; score != nil {
			standard.Score = fmt.Sprintf("%d%%", *score)
		}
	}
	reports, err := rt.db.RecentComplianceReports(context.Background(), 20)
	if err != nil {
		return data, err
	}
	data.Reports = reports
	requests, err := rt.db.CountActivePrivacyRequests()
	if err != nil {
		return data, err
	}
	data.ActiveRequests = requests
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 20})
	if err != nil {
		return data, err
	}
	data.Breaches = breaches
	if rt.taskScheduler != nil {
		for _, task := range rt.taskScheduler.ListTasks() {
			if task.Enabled && (task.Name == "compliance_report_worker" || task.Name == "ssl_renewal" || task.Name == "custom_domain_ssl_renewal") && !task.NextRun.IsZero() {
				data.Upcoming = append(data.Upcoming, complianceDashboardUpcoming{Name: task.Name, NextRun: task.NextRun})
			}
		}
		sort.Slice(data.Upcoming, func(i, j int) bool { return data.Upcoming[i].NextRun.Before(data.Upcoming[j].NextRun) })
	}
	return data, nil
}

func (rt *Router) updateAdminComplianceStandardForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		rt.renderComplianceFormError(w, r, http.StatusBadRequest, "admin.compliance.save_failed")
		return
	}
	standard := r.FormValue("standard")
	enabledText := r.FormValue("enabled")
	if len(r.Form["standard"]) != 1 || len(r.Form["enabled"]) != 1 || !store.ValidComplianceReportStandard(standard) || enabledText != "true" && enabledText != "false" {
		http.Redirect(w, r, adminPageBase(rt)+"/compliance?error=standard", http.StatusSeeOther)
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	if err := rt.updateComplianceStandard(standard, enabledText == "true", actor, "web"); err != nil {
		http.Redirect(w, r, adminPageBase(rt)+"/compliance?error=save", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/compliance?saved=1", http.StatusSeeOther)
}

func (rt *Router) renderComplianceFormError(w http.ResponseWriter, r *http.Request, status int, messageKey string) {
	data, err := rt.complianceDashboardData(r)
	if err != nil {
		http.Error(w, "Could not load compliance dashboard", http.StatusInternalServerError)
		return
	}
	data.FlashError = data.T(messageKey)
	renderTemplateStatus(w, "admin_compliance", data, status)
}

func (rt *Router) createAdminComplianceReportForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		rt.renderComplianceFormError(w, r, http.StatusBadRequest, "admin.compliance.save_failed")
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	standard := strings.TrimSpace(r.FormValue("standard"))
	if standard != "" && !store.ValidComplianceReportStandard(standard) {
		rt.renderComplianceFormError(w, r, http.StatusUnprocessableEntity, "admin.compliance.invalid_standard")
		return
	}
	report, err := rt.db.CreateComplianceReport(r.Context(), standard, actor, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrComplianceReportConflict) {
			rt.renderComplianceFormError(w, r, http.StatusConflict, "admin.compliance.report_conflict")
			return
		}
		rt.renderComplianceFormError(w, r, http.StatusInternalServerError, "admin.compliance.save_failed")
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/compliance?report="+report.ID, http.StatusSeeOther)
}

func (rt *Router) downloadAdminComplianceReport(w http.ResponseWriter, r *http.Request) {
	report, err := rt.db.GetComplianceReport(r.Context(), r.PathValue("report_id"))
	if errors.Is(err, store.ErrComplianceReportNotFound) || errors.Is(err, store.ErrInvalidComplianceReport) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not load compliance report", http.StatusInternalServerError)
		return
	}
	switch report.State {
	case store.ComplianceReportQueued, store.ComplianceReportProcessing:
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusAccepted)
	case store.ComplianceReportFailed:
		http.Error(w, "Compliance report generation failed", http.StatusInternalServerError)
	case store.ComplianceReportReady:
		if len(report.Snapshot) == 0 {
			http.Error(w, "Compliance report snapshot is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="compliance-report-%s.json"`, report.ID))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(report.Snapshot)
	default:
		http.Error(w, "Compliance report generation failed", http.StatusInternalServerError)
	}
}

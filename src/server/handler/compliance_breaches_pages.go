package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type breachPageData struct {
	BaseTemplateData
	Breaches           []store.Breach
	ActiveBreaches     []store.Breach
	HistoryBreaches    []store.Breach
	Breach             store.Breach
	Affected           store.BreachAffectedSummary
	EligibleRecipients int
	Detail             bool
}

func (rt *Router) serveAdminBreaches(w http.ResponseWriter, r *http.Request) {
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 500})
	if err != nil {
		http.Error(w, "Could not load breach records", http.StatusInternalServerError)
		return
	}
	data := breachPageData{BaseTemplateData: newBaseData(rt, r), Breaches: breaches}
	for _, breach := range breaches {
		if breach.Status == store.BreachResolved {
			data.HistoryBreaches = append(data.HistoryBreaches, breach)
		} else {
			data.ActiveBreaches = append(data.ActiveBreaches, breach)
		}
	}
	data.MetaTitle = data.T("admin.breaches.title")
	data.ActiveNav = "compliance"
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.breaches.update_success")
	}
	renderTemplate(w, "admin_compliance_breaches", data)
}

func (rt *Router) serveAdminBreach(w http.ResponseWriter, r *http.Request) {
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if errors.Is(err, store.ErrBreachNotFound) || errors.Is(err, store.ErrInvalidBreach) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not load breach record", http.StatusInternalServerError)
		return
	}
	affected, err := rt.db.GetBreachAffectedSummary(breach.ID)
	if err != nil {
		http.Error(w, "Could not load affected summary", http.StatusInternalServerError)
		return
	}
	eligible, err := rt.db.CountEligibleBreachNotificationRecipients(breach.ID)
	if err != nil {
		http.Error(w, "Could not load notification preview", http.StatusInternalServerError)
		return
	}
	data := breachPageData{BaseTemplateData: newBaseData(rt, r), Breach: *breach, Affected: *affected, EligibleRecipients: eligible, Detail: true}
	data.MetaTitle = data.T("admin.breaches.detail") + " " + breach.ID
	data.ActiveNav = "compliance"
	renderTemplate(w, "admin_compliance_breaches", data)
}

func (rt *Router) createAdminBreachForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusBadRequest, "")
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	zone := requestBreachZone(rt, r)
	occurred, err := parseBreachDateTime(r.FormValue("occurred_at"), zone)
	if err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	discovered, err := parseBreachDateTime(r.FormValue("discovered_at"), zone)
	if err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	severity := store.Severity(r.FormValue("severity"))
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(discovered, severity, standards)
	if err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	affectedCount := 0
	if raw := strings.TrimSpace(r.FormValue("affected_count")); raw != "" {
		affectedCount, err = strconv.Atoi(raw)
	}
	if err != nil || affectedCount < 0 {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	method := r.FormValue("detection_method")
	trigger := strings.TrimSpace(r.FormValue("trigger"))
	if method != "automated" && method != "manual" && method != "external" {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	if method == "automated" && !validBreachDetectionTrigger(trigger) {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	detectedBy := actor
	if method == "automated" {
		detectedBy = "system"
	} else {
		trigger = method
	}
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		Severity: severity, Type: r.FormValue("type"), Summary: r.FormValue("summary"), Description: r.FormValue("description"),
		OccurredAt: occurred, DiscoveredAt: discovered, DetectedBy: detectedBy, DetectionMethod: method,
		AffectedData: r.Form["affected_data"], AffectedCount: affectedCount, Containment: r.FormValue("containment"),
		Compliance: standards, NotifyDeadline: deadline, Actor: actor, Trigger: trigger, At: time.Now().UTC(),
	})
	if err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusUnprocessableEntity, "")
		return
	}
	rt.queueBreachAdminAlerts(r, breach, trigger)
	if method == "automated" && rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": trigger, "severity": breach.Severity})
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_created", "server.compliance.breaches", "web", map[string]any{"breach_id": breach.ID, "severity": breach.Severity, "detection_method": breach.DetectionMethod})
	http.Redirect(w, r, adminPageBase(rt)+"/compliance/breaches/"+breach.ID, http.StatusSeeOther)
}

func (rt *Router) renderAdminBreachFailure(w http.ResponseWriter, r *http.Request, status int, breachID string) {
	base := newBaseData(rt, r)
	base.FlashError = base.T("admin.breaches.submit_failed")
	data := breachPageData{BaseTemplateData: base}
	if breachID != "" {
		if breach, err := rt.db.GetBreach(breachID); err == nil {
			data.Breach, data.Detail = *breach, true
			if affected, err := rt.db.GetBreachAffectedSummary(breachID); err == nil {
				data.Affected = *affected
			}
		}
	}
	if !data.Detail {
		if breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 500}); err == nil {
			data.Breaches = breaches
			for _, breach := range breaches {
				if breach.Status == store.BreachResolved {
					data.HistoryBreaches = append(data.HistoryBreaches, breach)
				} else {
					data.ActiveBreaches = append(data.ActiveBreaches, breach)
				}
			}
		}
	}
	data.MetaTitle = base.T("admin.breaches.title")
	data.ActiveNav = "compliance"
	renderTemplateStatus(w, "admin_compliance_breaches", data, status)
}

func (rt *Router) updateAdminBreachForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminBreachFailure(w, r, http.StatusBadRequest, r.PathValue("breach_id"))
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var status *store.BreachStatus
	if raw := strings.TrimSpace(r.FormValue("status")); raw != "" {
		value := store.BreachStatus(raw)
		status = &value
	}
	containment, rootCause, remediation := r.FormValue("containment"), r.FormValue("root_cause"), r.FormValue("remediation")
	update := store.BreachUpdate{Status: status, Containment: &containment, RootCause: &rootCause, Remediation: &remediation}
	if err := rt.db.UpdateBreach(r.Context(), breach.ID, breach.Status, update, actor, time.Now().UTC()); err != nil {
		statusCode := http.StatusUnprocessableEntity
		if errors.Is(err, store.ErrBreachConflict) {
			statusCode = http.StatusConflict
		}
		rt.renderAdminBreachFailure(w, r, statusCode, breach.ID)
		return
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_updated", "server.compliance.breaches", "web", map[string]any{"breach_id": breach.ID})
	http.Redirect(w, r, adminPageBase(rt)+"/compliance/breaches/"+breach.ID+"?saved=1", http.StatusSeeOther)
}

func (rt *Router) transitionAdminBreachForm(w http.ResponseWriter, r *http.Request) {
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	action := r.PathValue("action")
	target := map[string]store.BreachStatus{"investigate": store.BreachInvestigating, "contain": store.BreachContained, "notify": store.BreachNotifying, "resolve": store.BreachResolved}[action]
	if target == "" {
		http.NotFound(w, r)
		return
	}
	update := store.BreachUpdate{Status: &target}
	if target == store.BreachResolved {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			rt.renderAdminBreachFailure(w, r, http.StatusBadRequest, breach.ID)
			return
		}
		containment, rootCause, remediation := r.FormValue("containment"), r.FormValue("root_cause"), r.FormValue("remediation")
		update.Containment, update.RootCause, update.Remediation = &containment, &rootCause, &remediation
	}
	if err := rt.db.UpdateBreach(r.Context(), breach.ID, breach.Status, update, actor, time.Now().UTC()); err != nil {
		statusCode := http.StatusUnprocessableEntity
		if errors.Is(err, store.ErrBreachConflict) {
			statusCode = http.StatusConflict
		}
		rt.renderAdminBreachFailure(w, r, statusCode, breach.ID)
		return
	}
	if target == store.BreachNotifying {
		queued, err := rt.db.SnapshotBreachNotifications(r.Context(), breach.ID, time.Now().UTC())
		if err != nil {
			http.Error(w, "Could not queue breach notifications", http.StatusInternalServerError)
			return
		}
		rt.logger.LogAuditSource(actor, "compliance.breach_notifications_queued", "server.compliance.breaches", "web", map[string]any{"breach_id": breach.ID, "queued": queued})
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_status_changed", "server.compliance.breaches", "web", map[string]any{"breach_id": breach.ID, "status": target})
	http.Redirect(w, r, adminPageBase(rt)+"/compliance/breaches/"+breach.ID, http.StatusSeeOther)
}

func requestBreachZone(rt *Router, r *http.Request) *time.Location {
	zone := resolveDateTimeZone(rt, r)
	if strings.TrimSpace(zone) != "" {
		if location, err := time.LoadLocation(zone); err == nil {
			return location
		}
	}
	return time.UTC
}

func parseBreachDateTime(value string, zone *time.Location) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" || zone == nil {
		return time.Time{}, store.ErrInvalidBreach
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if parsed, err := time.ParseInLocation(layout, value, zone); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, store.ErrInvalidBreach
}

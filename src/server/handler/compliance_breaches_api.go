package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type createBreachRequest struct {
	Severity        store.Severity `json:"severity"`
	Type            string         `json:"type"`
	Summary         string         `json:"summary"`
	Description     string         `json:"description"`
	OccurredAt      time.Time      `json:"occurred_at"`
	DiscoveredAt    time.Time      `json:"discovered_at"`
	DetectionMethod string         `json:"detection_method"`
	Trigger         string         `json:"trigger,omitempty"`
	AffectedData    []string       `json:"affected_data"`
	AffectedCount   int            `json:"affected_count"`
	Containment     string         `json:"containment,omitempty"`
}

type updateBreachRequest struct {
	Status      *store.BreachStatus `json:"status"`
	Containment *string             `json:"containment"`
	RootCause   *string             `json:"root_cause"`
	Remediation *string             `json:"remediation"`
}

type breachAPIResponse struct {
	Data store.Breach `json:"data"`
}

type breachListAPIResponse struct {
	Data []store.Breach `json:"data"`
}

type breachAffectedAPIResponse struct {
	Data store.BreachAffectedSummary `json:"data"`
}

type breachTimelineAPIResponse struct {
	Data []store.BreachEvent `json:"data"`
}

func (rt *Router) registerBreachAPIRoutes(prefix string) {
	register := func(method, path, operation, summary, message string, request, response any, handler http.Handler) {
		rt.registerRoute(Route{Method: method, Kind: routeKindAPI, Path: path, OperationID: operation, Summary: summary,
			Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: request, Response: response,
			Primary: "data", Message: message, Handler: handler})
	}
	admin := func(handler http.HandlerFunc) http.Handler { return rt.middleware.RequireAdmin(handler) }
	register(http.MethodGet, prefix, "listComplianceBreaches", "List compliance breaches", "Compliance breaches retrieved", nil, breachListAPIResponse{}, admin(rt.listBreachesAPI))
	register(http.MethodPost, prefix, "createComplianceBreach", "Report a compliance breach", "Compliance breach created", createBreachRequest{}, breachAPIResponse{}, admin(rt.createBreachAPI))
	register(http.MethodGet, prefix+"/{breach_id}", "getComplianceBreach", "Get a compliance breach", "Compliance breach retrieved", nil, breachAPIResponse{}, admin(rt.getBreachAPI))
	register(http.MethodPatch, prefix+"/{breach_id}", "updateComplianceBreach", "Update a compliance breach", "Compliance breach updated", updateBreachRequest{}, breachAPIResponse{}, admin(rt.updateBreachAPI))
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		action := action
		register(http.MethodPost, prefix+"/{breach_id}/"+action, action+"ComplianceBreach", strings.ToUpper(action[:1])+action[1:]+" a compliance breach", "Compliance breach updated", nil, breachAPIResponse{}, admin(func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("action", action)
			rt.transitionBreachAPI(w, r)
		}))
	}
	register(http.MethodGet, prefix+"/{breach_id}/affected", "getComplianceBreachAffectedSummary", "Get aggregate breach impact", "Affected summary retrieved", nil, breachAffectedAPIResponse{}, admin(rt.breachAffectedAPI))
	register(http.MethodGet, prefix+"/{breach_id}/timeline", "getComplianceBreachTimeline", "Get breach timeline", "Breach timeline retrieved", nil, breachTimelineAPIResponse{}, admin(rt.breachTimelineAPI))
	register(http.MethodGet, prefix+"/{breach_id}/report", "getComplianceBreachAuthorityReport", "Download an authority report draft", "Authority report generated", nil, map[string]any{}, admin(rt.breachAuthorityReportAPI))
}

func (rt *Router) listBreachesAPI(w http.ResponseWriter, r *http.Request) {
	filter := store.BreachListFilter{Status: store.BreachStatus(r.URL.Query().Get("status")), Limit: 100}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			respondError(w, http.StatusBadRequest, "invalid breach limit")
			return
		}
		filter.Limit = value
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			respondError(w, http.StatusBadRequest, "invalid breach offset")
			return
		}
		filter.Offset = value
	}
	breaches, err := rt.db.ListBreaches(filter)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": breaches})
}

func (rt *Router) createBreachAPI(w http.ResponseWriter, r *http.Request) {
	var request createBreachRequest
	if err := decodeBreachJSON(w, r, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid breach request")
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if request.DetectionMethod == "" {
		request.DetectionMethod = "manual"
	}
	trigger := request.DetectionMethod
	if request.DetectionMethod == "automated" {
		if !validBreachDetectionTrigger(request.Trigger) {
			respondError(w, http.StatusUnprocessableEntity, "automated breach trigger is invalid")
			return
		}
		trigger = request.Trigger
	}
	detectedBy := actor
	if request.DetectionMethod == "automated" {
		detectedBy = "system"
	}
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(request.DiscoveredAt, request.Severity, standards)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		Severity: request.Severity, Type: request.Type, Summary: request.Summary, Description: request.Description,
		OccurredAt: request.OccurredAt, DiscoveredAt: request.DiscoveredAt, DetectedBy: detectedBy,
		DetectionMethod: request.DetectionMethod, AffectedData: request.AffectedData, AffectedCount: request.AffectedCount,
		Containment: request.Containment, Compliance: standards, NotifyDeadline: deadline, Actor: actor, Trigger: trigger, At: time.Now().UTC(),
	})
	if err != nil {
		respondBreachError(w, err)
		return
	}
	rt.queueBreachAdminAlerts(r, breach, trigger)
	if request.DetectionMethod == "automated" && rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": trigger, "severity": breach.Severity})
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_created", "server.compliance.breaches", "api", map[string]any{"breach_id": breach.ID, "severity": breach.Severity, "detection_method": breach.DetectionMethod})
	respondJSON(w, http.StatusCreated, map[string]any{"data": breach})
}

func validBreachDetectionTrigger(trigger string) bool {
	switch trigger {
	case "brute_force", "credential_stuffing", "unusual_access", "mass_export", "privilege_escalation", "api_abuse", "session_anomaly", "database_anomaly", "file_access_anomaly":
		return true
	default:
		return false
	}
}

func (rt *Router) queueBreachAdminAlerts(r *http.Request, breach *store.Breach, trigger string) {
	if breach == nil {
		return
	}
	admins, err := rt.db.ListServerAdmins()
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "load server administrators for breach alert", err)
		}
		return
	}
	mailEnabled := rt.cfg.Server.Notifications.Email.Events["breach_admin_alert"]
	mailerAvailable := rt.authHandlers != nil && rt.authHandlers.mailer != nil && rt.authHandlers.mailer.IsEnabled()
	appURL := strings.TrimRight(rt.buildURL(r, ""), "/")
	language := rt.i18n.DetectLanguage(r)
	title := fmt.Sprintf(rt.i18n.Translate("admin.breaches.alert_title", language), strings.ToUpper(string(breach.Severity)))
	message := fmt.Sprintf(rt.i18n.Translate("admin.breaches.alert_message", language), trigger, breach.Summary)
	for _, admin := range admins {
		id := "breach-alert-" + breach.ID + "-" + admin.ID
		found, err := rt.db.HasAdminNotification(admin.ID, id)
		if err != nil {
			if rt.logger != nil {
				rt.logger.LogError("security", "check breach alert history", err)
			}
			continue
		}
		if found {
			continue
		}
		if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{ID: id, Type: "security", Title: title, Message: message, Link: adminPageBase(rt) + "/compliance/breaches/" + breach.ID}); err != nil && rt.logger != nil {
			rt.logger.LogError("security", "write breach alert", err)
		}
		if !mailEnabled || !mailerAvailable {
			continue
		}
		if strings.TrimSpace(admin.Email) == "" || appURL == "" {
			if rt.logger != nil {
				rt.logger.LogError("security", "send breach admin alert email", errors.New("admin email or public application URL is unavailable"))
			}
			continue
		}
		subject, body := breachAdminAlertContent(language, rt.cfg.Cassocial.SiteName, appURL, adminPageBase(rt), breach, trigger, time.Now().UTC())
		if err := rt.authHandlers.mailer.SendPlainText([]string{admin.Email}, subject, body); err != nil && rt.logger != nil {
			rt.logger.LogError("security", "send breach admin alert email", err)
		}
	}
}

func breachAdminAlertContent(language, siteName, appURL, adminPath string, breach *store.Breach, trigger string, now time.Time) (string, string) {
	if language == "" {
		language = "en"
	}
	severity := strings.ToUpper(string(breach.Severity))
	standards := breach.Compliance
	if len(standards) == 0 {
		standards = []string{"none configured"}
	}
	base := strings.TrimRight(appURL, "/")
	adminURL := base + adminPath + "/compliance/breaches/" + breach.ID
	subject := fmt.Sprintf(commonI18n.Translate(language, "email.breach_admin_alert.subject"), severity, siteName)
	body := fmt.Sprintf(commonI18n.Translate(language, "email.breach_admin_alert.body"),
		siteName, base, now.UTC().Format(time.RFC3339), breach.ID, severity, breach.Type, breach.DetectionMethod,
		breach.Summary, trigger, "Not recorded", "Not recorded", breach.AffectedCount,
		strings.Join(breach.AffectedData, ", "), "No automated action details recorded.", strings.Join(standards, ", "),
		breach.NotifyDeadline.UTC().Format(time.RFC3339), adminURL, adminURL+"/investigate", base)
	return subject, body
}

func (rt *Router) getBreachAPI(w http.ResponseWriter, r *http.Request) {
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": breach})
}

func (rt *Router) updateBreachAPI(w http.ResponseWriter, r *http.Request) {
	var request updateBreachRequest
	if err := decodeBreachJSON(w, r, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid breach update")
		return
	}
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if err != nil {
		respondBreachError(w, err)
		return
	}
	if err := rt.db.UpdateBreach(r.Context(), breach.ID, breach.Status, store.BreachUpdate{Status: request.Status, Containment: request.Containment, RootCause: request.RootCause, Remediation: request.Remediation}, actor, time.Now().UTC()); err != nil {
		respondBreachError(w, err)
		return
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_updated", "server.compliance.breaches", "api", map[string]any{"breach_id": breach.ID})
	updated, err := rt.db.GetBreach(breach.ID)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (rt *Router) transitionBreachAPI(w http.ResponseWriter, r *http.Request) {
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id := r.PathValue("breach_id")
	breach, err := rt.db.GetBreach(id)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	target := map[string]store.BreachStatus{"investigate": store.BreachInvestigating, "contain": store.BreachContained, "notify": store.BreachNotifying, "resolve": store.BreachResolved}[r.PathValue("action")]
	if target == "" {
		respondError(w, http.StatusNotFound, "unknown breach action")
		return
	}
	update := store.BreachUpdate{Status: &target}
	if target == store.BreachResolved && r.Body != nil && r.ContentLength != 0 {
		var notes updateBreachRequest
		if err := decodeBreachJSON(w, r, &notes); err != nil || notes.Status != nil {
			respondError(w, http.StatusBadRequest, "invalid breach resolution")
			return
		}
		update.Containment, update.RootCause, update.Remediation = notes.Containment, notes.RootCause, notes.Remediation
	}
	if err := rt.db.UpdateBreach(r.Context(), id, breach.Status, update, actor, time.Now().UTC()); err != nil {
		respondBreachError(w, err)
		return
	}
	if target == store.BreachNotifying {
		queued, err := rt.db.SnapshotBreachNotifications(r.Context(), id, time.Now().UTC())
		if err != nil {
			respondBreachError(w, err)
			return
		}
		rt.logger.LogAuditSource(actor, "compliance.breach_notifications_queued", "server.compliance.breaches", "api", map[string]any{"breach_id": id, "queued": queued})
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_status_changed", "server.compliance.breaches", "api", map[string]any{"breach_id": id, "status": target})
	updated, err := rt.db.GetBreach(id)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (rt *Router) breachAffectedAPI(w http.ResponseWriter, r *http.Request) {
	summary, err := rt.db.GetBreachAffectedSummary(r.PathValue("breach_id"))
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": summary})
}

func (rt *Router) breachTimelineAPI(w http.ResponseWriter, r *http.Request) {
	events, err := rt.db.ListBreachEvents(r.PathValue("breach_id"))
	if err != nil {
		respondBreachError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": events})
}

func (rt *Router) breachAuthorityReportAPI(w http.ResponseWriter, r *http.Request) {
	authority := r.URL.Query().Get("authority")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "md" {
		respondError(w, http.StatusBadRequest, "unsupported report format")
		return
	}
	enabled := false
	for _, standard := range enabledComplianceStandards(rt.cfg.Server.Compliance) {
		if authority == standard {
			enabled = true
			break
		}
	}
	if !enabled {
		respondAPIError(w, http.StatusUnprocessableEntity, "AUTHORITY_NOT_ENABLED", "authority is not enabled")
		return
	}
	breach, err := rt.db.GetBreach(r.PathValue("breach_id"))
	if err != nil {
		respondBreachError(w, err)
		return
	}
	summary, err := rt.db.GetBreachAffectedSummary(breach.ID)
	if err != nil {
		respondBreachError(w, err)
		return
	}
	actor, _ := server.GetUserIDFromContext(r.Context())
	generatedAt := time.Now().UTC()
	report := map[string]any{
		"breach_id": breach.ID, "standard": authority, "generated_at": generatedAt,
		"severity": breach.Severity, "type": breach.Type, "summary": breach.Summary,
		"description": breach.Description, "occurred_at": breach.OccurredAt, "discovered_at": breach.DiscoveredAt,
		"notify_deadline": breach.NotifyDeadline, "affected_count": summary.AffectedCount, "affected_data": summary.AffectedData,
		"containment": breach.Containment, "root_cause": breach.RootCause, "remediation": breach.Remediation,
		"notifications": summary.Notifications, "timeline": breach.Timeline,
	}
	source := "api"
	if strings.HasPrefix(r.URL.Path, "/server/") {
		source = "web"
	}
	rt.logger.LogAuditSource(actor, "compliance.breach_report_generated", "server.compliance.breaches", source, map[string]any{"breach_id": breach.ID, "standard": authority, "format": format, "actor": actor})
	w.Header().Set("Cache-Control", "no-store, private")
	if format == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"breach-%s-%s.md\"", breach.ID, authority))
		_, _ = fmt.Fprintf(w, "# Breach report for %s\n\n- Standard: %s\n- Generated: %s\n- Severity: %s\n- Type: %s\n- Occurred: %s\n- Discovered: %s\n- Notification deadline: %s\n- Estimated affected users: %d\n- Affected data: %s\n- Notifications queued/sent/failed: %d/%d/%d\n\n## Summary\n\n%s\n\n## Description\n\n%s\n\n## Containment\n\n%s\n\n## Root cause\n\n%s\n\n## Remediation\n\n%s\n\n## Timeline\n", breach.ID, authority, generatedAt.Format(time.RFC3339), breach.Severity, breach.Type, breach.OccurredAt.Format(time.RFC3339), breach.DiscoveredAt.Format(time.RFC3339), breach.NotifyDeadline.Format(time.RFC3339), summary.AffectedCount, strings.Join(summary.AffectedData, ", "), summary.Notifications.Queued, summary.Notifications.Sent, summary.Notifications.Failed, breach.Summary, breach.Description, breach.Containment, breach.RootCause, breach.Remediation)
		for _, event := range breach.Timeline {
			_, _ = fmt.Fprintf(w, "\n- %s — %s (%s)\n", event.At.Format(time.RFC3339), event.Event, event.Actor)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"breach-%s-%s.json\"", breach.ID, authority))
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(report)
}

func enabledComplianceStandards(value config.ComplianceConfig) []string {
	standards := make([]string, 0, 11)
	for _, item := range []struct {
		name    string
		enabled bool
	}{
		{"gdpr", value.GDPR}, {"ccpa", value.CCPA}, {"hipaa", value.HIPAA}, {"soc2", value.SOC2},
		{"pci_dss", value.PCIDSS}, {"iso27001", value.ISO27001}, {"fedramp", value.FedRAMP}, {"lgpd", value.LGPD},
		{"pipeda", value.PIPEDA}, {"appi", value.APPI}, {"pdpa", value.PDPA},
	} {
		if item.enabled {
			standards = append(standards, item.name)
		}
	}
	return standards
}

func decodeBreachJSON(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func respondBreachError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrBreachNotFound):
		respondError(w, http.StatusNotFound, "breach not found")
	case errors.Is(err, store.ErrBreachConflict):
		respondError(w, http.StatusConflict, "breach changed concurrently")
	case errors.Is(err, store.ErrInvalidBreach):
		respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_TRANSITION", "invalid breach or lifecycle transition")
	default:
		respondError(w, http.StatusInternalServerError, "unable to process breach request")
	}
}

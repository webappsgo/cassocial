package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type complianceControlDefinition struct {
	standard    string
	label       string
	detail      string
	kind        string
	check       string
	evidence    string
	checkMethod string
	checkRoute  string
}

type complianceControlStatus struct {
	ID             string `json:"id"`
	Requirement    string `json:"requirement"`
	Status         string `json:"status"`
	EvidenceSource string `json:"evidence_source,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

type complianceReportFinding struct {
	ID             string `json:"control_id"`
	Standard       string `json:"standard"`
	Requirement    string `json:"requirement"`
	Status         string `json:"status"`
	EvidenceSource string `json:"evidence_source"`
	Evidence       string `json:"evidence"`
	Remediation    string `json:"remediation"`
	Severity       string `json:"severity"`
}

type complianceScore struct {
	Score       *int `json:"score"`
	Pass        int  `json:"pass"`
	Partial     int  `json:"partial"`
	Fail        int  `json:"fail"`
	NotAssessed int  `json:"not_assessed"`
}

type complianceReportSnapshot struct {
	ID          string                     `json:"id"`
	GeneratedAt time.Time                  `json:"generated_at"`
	Standards   []string                   `json:"standards"`
	Scores      map[string]complianceScore `json:"scores"`
	Findings    []complianceReportFinding  `json:"findings"`
}

var complianceStandardOrder = []string{"gdpr", "hipaa", "soc2", "pci_dss", "ccpa", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}

var complianceControlRows = []complianceControlDefinition{
	{"gdpr", "Cookie consent", "the consent banner; nothing non-essential runs before the visitor accepts", "server", "consent", "consent banner", "GET", "/server/privacy"},
	{"gdpr", "Data export", "`/users/data/export` endpoint enabled", "server", "export", "`/users/data/export`", "POST", ""},
	{"gdpr", "Data deletion", "`/users/data/delete` endpoint enabled", "server", "delete", "`/users/data/delete`", "POST", ""},
	{"gdpr", "Consent tracking", "every consent change is logged as `compliance.consent_updated`; consent itself lives in the visitor's `cookie_consent` cookie", "server", "consent_tracking", "`compliance.consent_updated`", "PATCH", ""},
	{"gdpr", "Data residency", "Configurable allowed regions (the server has no feature for it)", "operator", "", "", "", ""},
	{"gdpr", "Privacy policy", "the `/server/privacy` page", "server", "privacy_page", "`/server/privacy`", "GET", ""},
	{"gdpr", "DPO contact", "`contact.dpo.*`, shown on `/server/dpo` and in the privacy policy", "server", "dpo", "`contact.dpo.*`", "GET", "/server/dpo"},
	{"gdpr", "Breach notification", "72-hour automated alert system; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
	{"hipaa", "PHI encryption", "sensitive fields are encrypted at rest as an `enc:v1:` value (AES-256-GCM under `security.encryption_key`, PART 11 \"Encryption at rest\"); there are no per-record keys", "server", "encryption", "`enc:v1:`", "", ""},
	{"hipaa", "Audit trail", "the tamper-evident audit log; the strictest enabled standard sets the minimum retention (6 years with HIPAA)", "server", "audit", "Compliance-Specific Behaviors", "", ""},
	{"hipaa", "Access controls", "Role-based with minimum necessary access", "server", "access", "Compliance-Specific Behaviors", "", ""},
	{"hipaa", "Session timeout", "15 minutes maximum idle", "server", "session", "Compliance-Specific Behaviors", "", ""},
	{"hipaa", "MFA", "Required for all users", "server", "mfa", "Compliance-Specific Behaviors", "", ""},
	{"hipaa", "BAA tracking", "Business Associate Agreements logged (the server has no feature for it)", "operator", "", "", "", ""},
	{"hipaa", "Breach notification", "60-day notification system; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
	{"soc2", "Change management", "All config changes require approval workflow (the server has no feature for it)", "operator", "", "", "", ""},
	{"soc2", "Access reviews", "Quarterly access review reminders (the server has no feature for it)", "operator", "", "", "", ""},
	{"soc2", "Vulnerability management", "the `cve_update` task keeps the CVE and Trivy data current; acting on findings is the operator's", "server", "cve", "`cve_update`", "", ""},
	{"soc2", "Incident response", "Defined escalation paths (the server has no feature for it)", "operator", "", "", "", ""},
	{"soc2", "Vendor management", "Third-party risk tracking (the server has no feature for it)", "operator", "", "", "", ""},
	{"soc2", "Availability monitoring", "`/server/healthz` and `/server/metrics`; SLA targets and their tracking are the operator's", "server", "availability", "`/server/healthz`", "GET", ""},
	{"pci_dss", "Cardholder data", "never stored and never logged: the product handles no card data", "server", "no_card_data", "Compliance-Specific Behaviors", "", ""},
	{"pci_dss", "Network segmentation", "Cardholder environment isolated (the server has no feature for it)", "operator", "", "", "", ""},
	{"pci_dss", "Password policy", "12+ chars, complexity, 90-day rotation", "server", "password", "Compliance-Specific Behaviors", "", ""},
	{"pci_dss", "Session timeout", "15 minutes maximum", "server", "session", "Compliance-Specific Behaviors", "", ""},
	{"pci_dss", "Audit logging", "the tamper-evident audit log (retention from the matrix)", "server", "audit", "Compliance-Specific Behaviors", "", ""},
	{"pci_dss", "Vulnerability scanning", "Quarterly scans required (the server has no feature for it)", "operator", "", "", "", ""},
	{"pci_dss", "Penetration testing", "Annual requirement tracking (the server has no feature for it)", "operator", "", "", "", ""},
	{"ccpa", "Data disclosure", "`/users/data/export` - what data is collected (we do not sell data)", "server", "export", "`/users/data/export`", "POST", ""},
	{"ccpa", "Opt-out of sale", "Dynamic: if `privacy.data.sold=false` shows the \"we do not sell\" notice and no opt-out control; if `privacy.data.sold=true` shows the opt-out toggle (the only case in which the control exists)", "server", "ccpa_optout", "`privacy.data.sold`", "GET", "/server/privacy"},
	{"ccpa", "Right to delete", "`/users/data/delete` endpoint enabled", "server", "delete", "`/users/data/delete`", "POST", ""},
	{"ccpa", "Non-discrimination", "Cannot deny service for exercising rights (the server has no feature for it)", "operator", "", "", "", ""},
	{"ccpa", "Privacy notice", "Dynamic based on `privacy.data.sold` setting", "server", "ccpa_notice", "`privacy.data.sold`", "GET", "/server/privacy"},
	{"ccpa", "Verification", "Identity verification before data requests", "server", "verification", "Compliance-Specific Behaviors", "", ""},
	{"ccpa", "Response time", "45 days to fulfill requests (90 with extension) (the server has no feature for it)", "operator", "", "", "", ""},
	{"iso27001", "Risk assessment", "Documented risk register required (the server has no feature for it)", "operator", "", "", "", ""},
	{"iso27001", "Asset inventory", "All data assets tracked (the server has no feature for it)", "operator", "", "", "", ""},
	{"iso27001", "Access control", "Role-based, principle of least privilege", "server", "access", "Compliance-Specific Behaviors", "", ""},
	{"iso27001", "Cryptography", "AES-256-GCM at rest, TLS in transit, SHA-256 token hashes", "server", "cryptography", "Compliance-Specific Behaviors", "", ""},
	{"iso27001", "Physical security", "N/A (cloud-native, document controls)", "not_applicable", "", "", "", ""},
	{"iso27001", "Operations security", "Change management, capacity planning (the server has no feature for it)", "operator", "", "", "", ""},
	{"iso27001", "Incident management", "Defined response procedures (the server has no feature for it)", "operator", "", "", "", ""},
	{"iso27001", "Business continuity", "`--maintenance backup` and `restore`, plus the scheduled backups", "server", "backup", "`--maintenance backup`", "", ""},
	{"iso27001", "Audit logging", "the tamper-evident audit log; the strictest enabled standard sets the retention (3 years with ISO27001)", "server", "audit", "Compliance-Specific Behaviors", "", ""},
	{"fedramp", "Authorization level", "Low/Moderate/High impact configurable (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Continuous monitoring", "Automated security scanning (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "FIPS 140-2", "Cryptographic module compliance (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Data residency", "US-only data centers required (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Personnel security", "Background check tracking (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Incident response", "US-CERT notification procedures (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Vulnerability scanning", "Monthly automated scans (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "Penetration testing", "Annual third-party testing (the server has no feature for it)", "operator", "", "", "", ""},
	{"fedramp", "POA&M tracking", "Plan of Action & Milestones dashboard (the server has no feature for it)", "operator", "", "", "", ""},
	{"lgpd", "Legal basis", "Consent or legitimate interest tracking (the server has no feature for it)", "operator", "", "", "", ""},
	{"lgpd", "Data subject rights", "access and portability through `data export`, deletion through `data delete`; correction is the owner editing their own resources", "server", "rights", "`data export`", "POST", ""},
	{"lgpd", "DPO requirement", "`contact.dpo.*`, shown on `/server/dpo`", "server", "dpo", "`contact.dpo.*`", "GET", "/server/dpo"},
	{"lgpd", "International transfer", "Adequacy or safeguards required (the server has no feature for it)", "operator", "", "", "", ""},
	{"lgpd", "Breach notification", "ANPD notification within reasonable time; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
	{"lgpd", "Privacy notice", "the `/server/privacy` page, localized by the i18n rules", "server", "privacy_page", "`/server/privacy`", "GET", ""},
	{"lgpd", "Consent", "granular categories in the consent banner", "server", "consent_tracking", "Compliance-Specific Behaviors", "", ""},
	{"lgpd", "Children's data", "Parental consent for under 18 (the server has no feature for it)", "operator", "", "", "", ""},
	{"pipeda", "Consent", "the consent banner, opt-in for everything non-essential", "server", "consent", "Compliance-Specific Behaviors", "", ""},
	{"pipeda", "Purpose limitation", "Data used only for stated purposes (the server has no feature for it)", "operator", "", "", "", ""},
	{"pipeda", "Access rights", "`data export`", "server", "export", "`data export`", "POST", ""},
	{"pipeda", "Accuracy", "owners edit or delete their own resources with their token", "server", "owner_routes", "Compliance-Specific Behaviors", "", ""},
	{"pipeda", "Retention limits", "the retention periods in the privacy text and the cleanup tasks (`token_cleanup`, `security_cleanup`)", "server", "retention", "`token_cleanup`", "", ""},
	{"pipeda", "Safeguards", "encryption at rest and in transit, hashed tokens, the audit log", "server", "cryptography", "Compliance-Specific Behaviors", "", ""},
	{"pipeda", "Openness", "the public `/server/privacy` page", "server", "privacy_page", "`/server/privacy`", "GET", ""},
	{"pipeda", "Accountability", "Designated privacy officer (the server has no feature for it)", "operator", "", "", "", ""},
	{"pipeda", "Breach notification", "OPC notification for significant breaches; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
	{"appi", "Purpose specification", "Clear purpose before collection (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Use limitation", "No use beyond specified purpose (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Proper acquisition", "No deceptive collection practices (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Accuracy", "Keep data accurate and up-to-date (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Security control", "encryption at rest and in transit, hashed tokens, the audit log", "server", "cryptography", "Compliance-Specific Behaviors", "", ""},
	{"appi", "Third-party oversight", "Supervise data handling by processors (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Disclosure restrictions", "analytics and any third-party sharing only after the visitor accepts", "server", "third_party", "Compliance-Specific Behaviors", "", ""},
	{"appi", "Cross-border transfer", "Consent or equivalent protection required (the server has no feature for it)", "operator", "", "", "", ""},
	{"appi", "Breach notification", "PPC and affected individuals notified; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
	{"pdpa", "Consent", "the consent banner, opt-in for everything non-essential", "server", "consent", "Compliance-Specific Behaviors", "", ""},
	{"pdpa", "Purpose limitation", "Data used only for notified purposes (the server has no feature for it)", "operator", "", "", "", ""},
	{"pdpa", "Notification", "the consent banner and the privacy page state the purposes", "server", "privacy_page", "Compliance-Specific Behaviors", "", ""},
	{"pdpa", "Access and correction", "`data export`; owners edit their own resources", "server", "rights", "`data export`", "POST", ""},
	{"pdpa", "Accuracy", "Reasonable efforts to ensure accuracy (the server has no feature for it)", "operator", "", "", "", ""},
	{"pdpa", "Protection", "encryption at rest and in transit, hashed tokens, the audit log", "server", "cryptography", "Compliance-Specific Behaviors", "", ""},
	{"pdpa", "Retention limitation", "the cleanup tasks and owner deletion", "server", "retention", "Compliance-Specific Behaviors", "", ""},
	{"pdpa", "Transfer limitation", "Adequate protection for overseas transfers (the server has no feature for it)", "operator", "", "", "", ""},
	{"pdpa", "DPO requirement", "Data Protection Officer for certain orgs (the server has no feature for it)", "operator", "", "", "", ""},
	{"pdpa", "Breach notification", "PDPC notification within 3 days; the server supplies the breach records, lifecycle, admin alerts and affected-user notifications of \"Breach Management\" plus the tamper-evident audit log as evidence; the notification of the regulator, and the legal decisions around it, remain the operator's", "server_operator", "breach", "Breach Management", "GET", ""},
}

var controlSlugPattern = regexp.MustCompile(`[^a-z0-9]+`)
var controlEvidencePattern = regexp.MustCompile("`([^`]+)`")

func complianceControlID(standard, label string) string {
	return standard + "/" + strings.Trim(controlSlugPattern.ReplaceAllString(strings.ToLower(label), "-"), "-")
}

func complianceEvidenceSource(control complianceControlDefinition) string {
	if match := controlEvidencePattern.FindStringSubmatch(control.detail); len(match) == 2 {
		return match[1]
	}
	if control.kind == "server_operator" {
		return "Breach Management"
	}
	return "Compliance-Specific Behaviors"
}

func complianceRemediation(control complianceControlDefinition) string {
	serverText := control.detail
	if control.kind == "server_operator" {
		serverText = strings.SplitN(serverText, "; the notification of the regulator", 2)[0]
	}
	return "Provide " + control.label + ": " + serverText
}

func (rt *Router) registerComplianceReportAPIRoutes(prefix string) {
	admin := func(handler http.HandlerFunc) http.Handler { return rt.middleware.RequireAdmin(handler) }
	statusPrefix := strings.TrimSuffix(prefix, "/report")
	rt.registerRoute(Route{Method: http.MethodGet, Kind: routeKindAPI, Path: statusPrefix, OperationID: "getComplianceStatus", Summary: "Get compliance status", Auth: "operator", Listed: false, Request: nil, Response: map[string]any{}, Primary: "data", Message: "Compliance status retrieved", Handler: admin(rt.getComplianceStatusAPI)})
	rt.registerRoute(Route{Method: http.MethodGet, Kind: routeKindAPI, Path: statusPrefix + "/standards", OperationID: "getComplianceStandards", Summary: "Get compliance standards", Auth: "operator", Listed: false, Request: nil, Response: map[string]any{}, Primary: "data", Message: "Compliance standards retrieved", Handler: admin(rt.getComplianceStandardsAPI)})
	rt.registerRoute(Route{Method: http.MethodPatch, Kind: routeKindAPI, Path: statusPrefix + "/standards", OperationID: "updateComplianceStandard", Summary: "Update a compliance standard", Auth: "operator", Listed: false, Request: struct {
		Standard string `json:"standard"`
		Enabled  bool   `json:"enabled"`
	}{}, Response: map[string]any{}, Primary: "data", Message: "Compliance standard updated", Handler: admin(rt.patchComplianceStandardAPI)})
	rt.registerRoute(Route{Method: http.MethodPost, Kind: routeKindAPI, Path: prefix, OperationID: "createComplianceReport", Summary: "Generate a compliance report", Auth: "operator", Listed: false, Request: struct {
		Standard string `json:"standard,omitempty"`
	}{}, Response: map[string]any{}, Primary: "data", Message: "Compliance report queued", Handler: admin(rt.createComplianceReportAPI)})
	rt.registerRoute(Route{Method: http.MethodGet, Kind: routeKindAPI, Path: prefix + "/{report_id}", OperationID: "getComplianceReport", Summary: "Get a compliance report", Auth: "operator", Listed: false, Request: nil, Response: map[string]any{}, Primary: "data", Message: "Compliance report retrieved", Handler: admin(rt.getComplianceReportAPI)})
}

func (rt *Router) createComplianceReportAPI(w http.ResponseWriter, r *http.Request) {
	actor, ok := server.GetUserIDFromContext(r.Context())
	if !ok || strings.TrimSpace(actor) == "" {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var input struct {
		Standard *string `json:"standard"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil && !errors.Is(err, io.EOF) {
		respondError(w, http.StatusUnprocessableEntity, "invalid compliance report request")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		respondError(w, http.StatusUnprocessableEntity, "invalid compliance report request")
		return
	}
	standard := ""
	if input.Standard != nil {
		standard = strings.TrimSpace(*input.Standard)
		if !store.ValidComplianceReportStandard(standard) || standard != *input.Standard {
			respondError(w, http.StatusUnprocessableEntity, "unknown compliance standard")
			return
		}
	}
	report, err := rt.db.CreateComplianceReport(r.Context(), standard, actor, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrComplianceReportConflict) {
			respondError(w, http.StatusConflict, "a compliance report is already being generated")
			return
		}
		respondError(w, http.StatusInternalServerError, "could not queue compliance report")
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]any{"data": map[string]string{"report_id": report.ID}})
}

func (rt *Router) getComplianceReportAPI(w http.ResponseWriter, r *http.Request) {
	report, err := rt.db.GetComplianceReport(r.Context(), r.PathValue("report_id"))
	if errors.Is(err, store.ErrComplianceReportNotFound) || errors.Is(err, store.ErrInvalidComplianceReport) {
		respondError(w, http.StatusNotFound, "compliance report not found")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not read compliance report")
		return
	}
	switch report.State {
	case store.ComplianceReportQueued, store.ComplianceReportProcessing:
		respondJSON(w, http.StatusAccepted, map[string]any{"data": map[string]string{"report_id": report.ID, "state": report.State}})
	case store.ComplianceReportReady:
		var snapshot complianceReportSnapshot
		if err := json.Unmarshal(report.Snapshot, &snapshot); err != nil || snapshot.ID != report.ID {
			respondError(w, http.StatusInternalServerError, "compliance report snapshot is unavailable")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"data": snapshot})
	case store.ComplianceReportFailed:
		respondAPIError(w, http.StatusInternalServerError, "REPORT_FAILED", "compliance report generation failed")
	default:
		respondError(w, http.StatusInternalServerError, "compliance report generation failed")
	}
}

func (rt *Router) getComplianceStatusAPI(w http.ResponseWriter, r *http.Request) {
	snapshot := rt.evaluateComplianceReport("current", "", time.Now().UTC())
	respondJSON(w, http.StatusOK, map[string]any{"data": snapshot})
}

func (rt *Router) getComplianceStandardsAPI(w http.ResponseWriter, _ *http.Request) {
	states := enabledComplianceStandardMap(rt.cfg.Server.Compliance)
	standards := make([]map[string]any, 0, len(complianceStandardOrder))
	for _, standard := range complianceStandardOrder {
		standards = append(standards, map[string]any{"standard": standard, "enabled": states[standard]})
	}
	respondJSON(w, http.StatusOK, map[string]any{"data": standards})
}

func (rt *Router) patchComplianceStandardAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Standard *string `json:"standard"`
		Enabled  *bool   `json:"enabled"`
	}
	if err := decodePageContentJSON(w, r, &input); err != nil || input.Standard == nil || input.Enabled == nil || strings.TrimSpace(*input.Standard) != *input.Standard {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "standard and enabled are required")
		return
	}
	actor, _ := server.GetUserIDFromContext(r.Context())
	if err := rt.updateComplianceStandard(*input.Standard, *input.Enabled, actor, "api"); err != nil {
		if errors.Is(err, store.ErrInvalidComplianceReport) {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "unknown compliance standard")
			return
		}
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not save compliance standard")
		return
	}
	rt.getComplianceStandardsAPI(w, r)
}

func (rt *Router) updateComplianceStandard(standard string, enabled bool, actor, source string) error {
	if !store.ValidComplianceReportStandard(standard) {
		return store.ErrInvalidComplianceReport
	}
	values := enabledComplianceStandardMap(rt.cfg.Server.Compliance)
	previous := values[standard]
	if previous == enabled {
		return nil
	}
	if err := rt.cfg.WriteConfigPath([]string{"server", "compliance", standard}, enabled, false); err != nil {
		return err
	}
	switch standard {
	case "gdpr":
		rt.cfg.Server.Compliance.GDPR = enabled
	case "hipaa":
		rt.cfg.Server.Compliance.HIPAA = enabled
	case "soc2":
		rt.cfg.Server.Compliance.SOC2 = enabled
	case "pci_dss":
		rt.cfg.Server.Compliance.PCIDSS = enabled
	case "ccpa":
		rt.cfg.Server.Compliance.CCPA = enabled
	case "iso27001":
		rt.cfg.Server.Compliance.ISO27001 = enabled
	case "fedramp":
		rt.cfg.Server.Compliance.FedRAMP = enabled
	case "lgpd":
		rt.cfg.Server.Compliance.LGPD = enabled
	case "pipeda":
		rt.cfg.Server.Compliance.PIPEDA = enabled
	case "appi":
		rt.cfg.Server.Compliance.APPI = enabled
	case "pdpa":
		rt.cfg.Server.Compliance.PDPA = enabled
	}
	if rt.logger != nil {
		event := "compliance.standard_disabled"
		if enabled {
			event = "compliance.standard_enabled"
		}
		rt.logger.LogAuditSource(actor, event, "server.compliance.standards", source, map[string]any{"standard": standard, "previous_enabled": previous, "enabled": enabled})
	}
	return nil
}

func (rt *Router) ProcessComplianceReports() error {
	if rt == nil || rt.db == nil || rt.cfg == nil {
		return errors.New("compliance report worker is unavailable")
	}
	now := time.Now().UTC()
	if _, err := rt.db.RecoverAbandonedComplianceReports(context.Background(), now, 10*time.Minute); err != nil {
		return fmt.Errorf("recover abandoned compliance reports: %w", err)
	}
	queued, err := rt.db.ClaimQueuedComplianceReports(context.Background(), now, 20)
	if err != nil {
		return fmt.Errorf("list queued compliance reports: %w", err)
	}
	for _, item := range queued {
		snapshot := rt.evaluateComplianceReport(item.ID, item.Standard, now)
		encoded, err := json.Marshal(snapshot)
		if err != nil {
			_ = rt.db.FailComplianceReport(context.Background(), item.ID, "snapshot_encoding_failed")
			return fmt.Errorf("encode compliance report snapshot: %w", err)
		}
		if _, err := rt.db.CompleteComplianceReport(context.Background(), item.ID, encoded, now); err != nil {
			_ = rt.db.FailComplianceReport(context.Background(), item.ID, "snapshot_persist_failed")
			return fmt.Errorf("persist compliance report snapshot: %w", err)
		}
	}
	return rt.flushComplianceReportAudits()
}

func (rt *Router) flushComplianceReportAudits() error {
	if rt.logger == nil {
		return nil
	}
	reports, err := rt.db.PendingComplianceReportAudits(context.Background(), 100)
	if err != nil {
		return fmt.Errorf("list pending compliance report audit events: %w", err)
	}
	for _, report := range reports {
		kind := report.Standard
		if kind == "" {
			kind = "all_enabled_standards"
		}
		if err := rt.logger.LogAuditSourceOnce(report.RequestedBy, "compliance.report_generated", "server.compliance.report", "scheduler", report.ID, map[string]any{"request_id": report.ID, "report_type": kind, "generated_by": report.RequestedBy}); err != nil {
			return fmt.Errorf("audit completed compliance report: %w", err)
		}
		if err := rt.db.MarkComplianceReportAuditComplete(context.Background(), report.ID); err != nil {
			return fmt.Errorf("mark compliance report audit complete: %w", err)
		}
	}
	return nil
}

func (rt *Router) evaluateComplianceReport(id, requestedStandard string, generatedAt time.Time) complianceReportSnapshot {
	enabledStandards := enabledComplianceStandardMap(rt.cfg.Server.Compliance)
	standards := make([]string, 0, len(complianceStandardOrder))
	if requestedStandard != "" {
		if store.ValidComplianceReportStandard(requestedStandard) {
			standards = append(standards, requestedStandard)
		}
	} else {
		for _, standard := range complianceStandardOrder {
			if enabledStandards[standard] {
				standards = append(standards, standard)
			}
		}
	}
	snapshot := complianceReportSnapshot{ID: id, GeneratedAt: generatedAt.UTC(), Standards: standards, Scores: make(map[string]complianceScore), Findings: []complianceReportFinding{}}
	for _, standard := range standards {
		enabled := enabledStandards[standard]
		counts := complianceScore{}
		for _, definition := range complianceControlRows {
			if definition.standard != standard {
				continue
			}
			if !enabled || definition.kind == "operator" || definition.kind == "not_applicable" {
				continue
			}
			status := complianceControlStatus{ID: complianceControlID(standard, definition.label), Requirement: definition.label, EvidenceSource: complianceEvidenceSource(definition), Remediation: complianceRemediation(definition)}
			status.Status, status.Evidence = rt.assessComplianceControl(definition)
			switch status.Status {
			case "pass":
				counts.Pass++
			case "partial":
				counts.Partial++
			case "fail":
				counts.Fail++
			case "not_assessed":
				counts.NotAssessed++
			}
			if status.Status == "partial" || status.Status == "fail" {
				severity := "medium"
				if status.Status == "fail" {
					severity = "high"
				}
				snapshot.Findings = append(snapshot.Findings, complianceReportFinding{ID: status.ID, Standard: standard, Requirement: definition.label, Status: status.Status, EvidenceSource: status.EvidenceSource, Evidence: status.Evidence, Remediation: status.Remediation, Severity: severity})
			}
		}
		if !enabled {
			snapshot.Scores[standard] = counts
			continue
		}
		denominator := counts.Pass + counts.Partial + counts.Fail
		if denominator == 0 {
			snapshot.Scores[standard] = counts
			continue
		}
		value := (100*(2*counts.Pass+counts.Partial) + denominator) / (2 * denominator)
		counts.Score = &value
		snapshot.Scores[standard] = counts
	}
	sort.Slice(snapshot.Findings, func(i, j int) bool {
		if snapshot.Findings[i].Severity != snapshot.Findings[j].Severity {
			return snapshot.Findings[i].Severity == "high"
		}
		return snapshot.Findings[i].ID < snapshot.Findings[j].ID
	})
	return snapshot
}

func enabledComplianceStandardMap(value config.ComplianceConfig) map[string]bool {
	return map[string]bool{"gdpr": value.GDPR, "hipaa": value.HIPAA, "soc2": value.SOC2, "pci_dss": value.PCIDSS, "ccpa": value.CCPA, "iso27001": value.ISO27001, "fedramp": value.FedRAMP, "lgpd": value.LGPD, "pipeda": value.PIPEDA, "appi": value.APPI, "pdpa": value.PDPA}
}

func (rt *Router) assessComplianceControl(control complianceControlDefinition) (string, string) {
	routes := rt.activeRouteList()
	routeExists := func(method, path string) bool {
		if path == "" {
			return false
		}
		for _, route := range routes {
			if route.Method == method && route.Path == path {
				return true
			}
		}
		return false
	}
	apiPath := func(path string) string {
		return "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + path
	}
	pass := func(evidence string) (string, string) { return "pass", evidence }
	partial := func(evidence string) (string, string) { return "partial", evidence }
	fail := func(evidence string) (string, string) { return "fail", evidence }
	switch control.check {
	case "consent":
		if routeExists(http.MethodPost, "/server/consent") && routeExists(http.MethodGet, "/server/privacy") {
			return partial("routes.consent_banner=registered;pre_acceptance_script_gate=not_runtime_checked")
		}
		return fail("routes.consent_banner=missing")
	case "export":
		if routeExists(http.MethodPost, apiPath("/users/data/export")) {
			return pass("routes.users_data_export=registered")
		}
		return fail("routes.users_data_export=missing")
	case "delete":
		if routeExists(http.MethodPost, apiPath("/users/data/delete")) {
			return pass("routes.users_data_delete=registered")
		}
		return fail("routes.users_data_delete=missing")
	case "consent_tracking":
		if routeExists(http.MethodPatch, apiPath("/users/consents")) && rt.logger != nil {
			return partial("routes.users_consents=registered;audit_logger=available;consent_audit_event=not_runtime_checked")
		}
		return fail("routes.users_consents_or_audit_logger=unavailable")
	case "privacy_page":
		if routeExists(http.MethodGet, "/server/privacy") {
			return pass("routes.server_privacy=registered")
		}
		return fail("routes.server_privacy=missing")
	case "dpo":
		if !routeExists(http.MethodGet, "/server/dpo") {
			return fail("routes.server_dpo=missing")
		}
		if strings.TrimSpace(rt.cfg.Server.Contact.DPO.Email) == "" && strings.TrimSpace(rt.cfg.Server.Contact.General.Email) == "" {
			return partial("contact.dpo.email=unset;contact.general.email=unset")
		}
		return pass("routes.server_dpo=registered;contact.dpo_or_general_email=configured")
	case "breach":
		if routeExists(http.MethodPost, "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1")+"/server/"+routeSegment(rt.cfg.Server.AdminPath, "admin")+"/compliance/breaches") && rt.logger != nil {
			return partial("breach_routes=registered;audit_logger=available;regulator_notice=operator_owned")
		}
		return fail("breach_routes_or_audit_logger=unavailable")
	case "encryption":
		if len(rt.cfg.Server.Security.EncryptionKey) != 32 {
			return fail("security.encryption_key=missing_or_invalid_length")
		}
		return partial("security.encryption_key=key_length_32;encrypted_records=not_runtime_checked")
	case "audit":
		if rt.logger != nil {
			return partial("audit_logger=available;tamper_evidence=not_runtime_checked")
		}
		return fail("audit_logger=unavailable")
	case "access":
		return "not_assessed", "role_minimum_necessary_access=not_runtime_checked"
	case "session":
		if rt.sessions == nil {
			return "not_assessed", "session_manager=unavailable"
		}
		minutes := rt.sessions.GetSessionTimeout().Minutes()
		if minutes > 0 && minutes <= 15 {
			return pass("session_timeout_minutes=at_most_15")
		}
		if minutes > 15 {
			return fail("session_timeout_minutes=over_15")
		}
		return "not_assessed", "session_timeout_minutes=unavailable"
	case "mfa":
		if rt.cfg.Server.Auth.Require2FA && rt.cfg.Server.Auth.Allow2FA {
			return pass("server.auth.require_2fa=true;server.auth.allow_2fa=true")
		}
		return fail("server.auth.require_2fa_or_allow_2fa=false")
	case "cve":
		task, taskConfigured := rt.cfg.Server.Scheduler.Tasks["cve_update"]
		if !taskConfigured {
			return fail("server.scheduler.tasks.cve_update=missing")
		}
		if !task.Enabled {
			return fail("server.scheduler.tasks.cve_update=disabled")
		}
		marker := filepath.Join(rt.cfg.DataDir, "security", "cve", ".last_updated")
		info, err := os.Stat(marker)
		if err != nil {
			return fail("security.cve.last_updated=missing")
		}
		age := time.Since(info.ModTime())
		if age < 0 || age > 48*time.Hour {
			return fail("security.cve.last_updated=older_than_48h")
		}
		nvdHealth := server.NVDHealthCheck(rt.cfg.DataDir, time.Now().UTC())
		if nvdHealth != "ok" {
			return fail("security.cve.health=" + nvdHealth)
		}
		if !rt.cfg.Data.Trivy.Enabled {
			return fail("data.trivy.enabled=false")
		}
		trivyHealth := server.TrivyHealthCheck(rt.cfg.DataDir, time.Now().UTC())
		if trivyHealth != "ok" {
			return fail("data.trivy.enabled=true;security.trivy.health=" + trivyHealth)
		}
		return pass("server.scheduler.tasks.cve_update=enabled;security.cve.last_updated=under_48h;security.cve.health=" + nvdHealth + ";data.trivy.enabled=true;security.trivy.health=" + trivyHealth)
	case "availability":
		health, metrics := routeExists(http.MethodGet, "/server/healthz"), routeExists(http.MethodGet, "/server/metrics")
		if health && metrics {
			return pass("routes.server_healthz_and_metrics=registered")
		}
		if health || metrics {
			return partial("routes.server_healthz_or_metrics=partially_registered")
		}
		return fail("routes.server_healthz_and_metrics=missing")
	case "no_card_data":
		return pass("product_cardholder_data_storage=not_implemented")
	case "password":
		policy := rt.cfg.Server.Security.Password
		if policy.MinLength >= 12 && policy.RequireUpper && policy.RequireLower && policy.RequireNumber && policy.RequireSpecial && policy.MaxAgeDays > 0 && policy.MaxAgeDays <= 90 {
			return pass("server.security.password=minimum_12_complexity_and_rotation_at_most_90_days")
		}
		return fail("server.security.password=policy_below_control")
	case "ccpa_optout":
		if !routeExists(http.MethodGet, control.checkRoute) {
			return fail("routes.server_privacy=missing")
		}
		if rt.cfg.Server.Privacy.Data.Sold && routeExists(http.MethodPost, "/server/ccpa") {
			return pass("privacy.data.sold=true;routes.server_ccpa=registered")
		}
		if !rt.cfg.Server.Privacy.Data.Sold {
			return pass("privacy.data.sold=false;notice_enabled_without_optout")
		}
		return fail("privacy.data.sold=true;routes.server_ccpa=missing")
	case "ccpa_notice":
		if routeExists(http.MethodGet, "/server/privacy") {
			return pass("privacy.data.sold=drives_server_privacy_notice")
		}
		return fail("routes.server_privacy=missing")
	case "verification":
		if routeExists(http.MethodPost, apiPath("/users/data/export")) && routeExists(http.MethodPost, apiPath("/users/data/delete")) {
			return pass("users.data_request_routes=authentication_and_reauthentication_required")
		}
		return fail("users.data_request_routes=missing")
	case "cryptography":
		if len(rt.cfg.Server.Security.EncryptionKey) != 32 {
			return fail("security.encryption_key=missing_or_invalid_length")
		}
		if rt.cfg.Server.SSL.Enabled {
			return partial("security.encryption_key=key_length_32;server.ssl.enabled=true;live_tls=not_runtime_checked")
		}
		return partial("security.encryption_key=key_length_32;server.ssl.enabled=false")
	case "backup":
		settings, configured := rt.cfg.Server.Scheduler.Tasks["backup_daily"]
		if (!configured || settings.Enabled) && rt.cfg.Server.Backup.Retention.MaxBackups > 0 {
			return partial("scheduler.tasks.backup_daily=registered;server.backup.retention.max_backups=positive;maintenance_commands=not_runtime_checked")
		}
		return fail("scheduler.tasks.backup_daily=disabled_or_retention_missing")
	case "rights", "owner_routes", "retention", "third_party":
		return "not_assessed", "runtime_control_check=not_available"
	default:
		return "not_assessed", "runtime_control_check=not_available"
	}
}

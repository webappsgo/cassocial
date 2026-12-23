package handler

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

var securityCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-N[0-9]{4,}$`)

type securityReportAdminData struct {
	BaseTemplateData
	Reports         []store.AdminSecurityReport
	Report          store.AdminSecurityReport
	ReportBody      string
	ResearcherEmail string
	Error           string
	Notice          string
}

func (rt *Router) serveAdminSecurityReports(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !oneOf(status, "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix") {
		http.Error(w, "Invalid status filter", 400)
		return
	}
	reports, err := rt.db.ListAdminSecurityReports(status)
	if err != nil {
		http.Error(w, "Could not load security reports", 500)
		return
	}
	username, _ := server.GetUsernameFromContext(r.Context())
	base := newBaseData(rt, r)
	for i := range reports {
		reports[i].ReceivedAt = formatAdminSecurityReportReceivedAt(base, reports[i].CreatedAt)
		detail, err := rt.db.GetAdminSecurityReport(reports[i].TrackingID)
		if err != nil {
			continue
		}
		body, err := rt.decryptSecurityReportBody(detail)
		if err != nil {
			continue
		}
		var summary struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(body, &summary) == nil {
			reports[i].Summary = summary.Summary
			rt.publicContact.securityEvent(`{"event":"security.report_viewed","tracking_id":%q,"admin":%q}`, reports[i].TrackingID, username)
			rt.auditSecurityReportViewed(r, reports[i].TrackingID, username)
		}
		zeroSecurityReportBytes(body)
	}
	base.MetaTitle = base.T("security.reports.title")
	renderTemplate(w, "security_reports_admin", securityReportAdminData{BaseTemplateData: base, Reports: reports})
}

func formatAdminSecurityReportReceivedAt(base BaseTemplateData, createdAt int64) string {
	return formatLocalizedDateTime(time.Unix(createdAt, 0), base.AdminDateFormat, base.AdminTimeFormat, base.Lang, templateZone(base), base.T)
}

func (rt *Router) serveAdminSecurityReport(w http.ResponseWriter, r *http.Request) {
	report, err := rt.db.GetAdminSecurityReport(r.PathValue("tracking_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body, err := rt.decryptSecurityReportBody(report)
	if err != nil {
		http.Error(w, "Could not decrypt report", 500)
		return
	}
	contact, err := rt.decryptSecurityValue(report.ContactEncrypted)
	if err != nil {
		http.Error(w, "Could not decrypt researcher contact", 500)
		return
	}
	var contactData struct {
		Email string `json:"email"`
		GPG   string `json:"gpg"`
	}
	if err := json.Unmarshal(contact, &contactData); err != nil {
		zeroSecurityReportBytes(body)
		zeroSecurityReportBytes(contact)
		http.Error(w, "Could not read researcher contact", 500)
		return
	}
	defer zeroSecurityReportBytes(body)
	zeroSecurityReportBytes(contact)
	username, _ := server.GetUsernameFromContext(r.Context())
	rt.publicContact.securityEvent(`{"event":"security.report_viewed","tracking_id":%q,"admin":%q}`, report.TrackingID, username)
	rt.auditSecurityReportViewed(r, report.TrackingID, username)
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("security.report.title") + " " + report.TrackingID
	renderTemplate(w, "security_report_admin", securityReportAdminData{BaseTemplateData: base, Report: report, ReportBody: string(body), ResearcherEmail: contactData.Email})
}

func (rt *Router) listAdminSecurityReportsAPI(w http.ResponseWriter, r *http.Request) {
	page, limit := 1, 250
	if raw := r.URL.Query().Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page must be a positive integer")
			return
		}
		page = parsed
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "limit must be between 1 and 250")
			return
		}
		limit = parsed
	}
	if page-1 > int(^uint(0)>>1)/limit {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page is out of range")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !oneOf(status, "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix") {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid status filter")
		return
	}
	reports, total, err := rt.db.ListAdminSecurityReportsPage(status, limit, (page-1)*limit)
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not list security reports")
		return
	}
	pages := (total + limit - 1) / limit
	if (pages == 0 && page > 1) || (pages > 0 && page > pages) {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "page is out of range")
		return
	}
	type securityReportMetadata struct {
		TrackingID string `json:"tracking_id"`
		Severity   string `json:"severity"`
		Component  string `json:"component"`
		Status     string `json:"status"`
		CreatedAt  int64  `json:"created_at"`
	}
	metadata := make([]securityReportMetadata, 0, len(reports))
	for _, report := range reports {
		metadata = append(metadata, securityReportMetadata{
			TrackingID: report.TrackingID, Severity: report.Severity, Component: report.Component,
			Status: report.Status, CreatedAt: report.CreatedAt,
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true, "data": metadata,
		"pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages},
	})
}

func (rt *Router) getAdminSecurityReportAPI(w http.ResponseWriter, r *http.Request) {
	report, err := rt.db.GetAdminSecurityReport(r.PathValue("tracking_id"))
	if errors.Is(err, sql.ErrNoRows) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "security report not found")
		return
	}
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not load security report")
		return
	}
	body, err := rt.decryptSecurityReportBody(report)
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not decrypt security report")
		return
	}
	defer zeroSecurityReportBytes(body)
	username, _ := server.GetUsernameFromContext(r.Context())
	rt.publicContact.securityEvent(`{"event":"security.report_viewed","tracking_id":%q,"admin":%q}`, report.TrackingID, username)
	rt.auditSecurityReportViewed(r, report.TrackingID, username)
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"tracking_id": report.TrackingID, "severity": report.Severity, "component": report.Component,
		"status": report.Status, "researcher_comment": report.ResearcherComment,
		"disclosure_date": report.DisclosureDate, "cve_id": report.CVEID,
		"created_at": report.CreatedAt, "updated_at": report.UpdatedAt, "body": string(body),
	}})
}

func (rt *Router) updateAdminSecurityReport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid update", 400)
		return
	}
	id := r.PathValue("tracking_id")
	if _, err := rt.applyAdminSecurityReportUpdate(r, id, strings.TrimSpace(r.FormValue("status")), strings.TrimSpace(r.FormValue("severity")), strings.TrimSpace(r.FormValue("researcher_comment")), strings.TrimSpace(r.FormValue("disclosure_date")), strings.TrimSpace(r.FormValue("cve_id"))); err != nil {
		switch err {
		case errSecurityReportNotFound:
			http.NotFound(w, r)
		case errSecurityReportConflict:
			http.Error(w, "Security report was changed by another request", http.StatusConflict)
		case errSecurityReportInvalidTransition, errSecurityReportInvalidUpdate:
			http.Error(w, "Invalid security report update", http.StatusBadRequest)
		case errSecurityReportInvalidCVE:
			http.Error(w, "CVE ID must use CVE-YYYY-NNNN format", http.StatusUnprocessableEntity)
		default:
			http.Error(w, "Could not update security report", http.StatusInternalServerError)
		}
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/security/reports/"+id, http.StatusSeeOther)
}

func (rt *Router) updateAdminSecurityReportAPI(w http.ResponseWriter, r *http.Request) {
	type patchRequest struct {
		Status            *string `json:"status"`
		Severity          *string `json:"severity"`
		ResearcherComment *string `json:"researcher_comment"`
		DisclosureDate    *string `json:"disclosure_date"`
		CVEID             *string `json:"cve_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request patchRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid security report update")
		return
	}
	if request.Status == nil && request.Severity == nil && request.ResearcherComment == nil && request.DisclosureDate == nil && request.CVEID == nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "at least one field is required")
		return
	}
	id := r.PathValue("tracking_id")
	current, err := rt.db.GetAdminSecurityReport(id)
	if err != nil {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "security report not found")
		return
	}
	status, severity := current.Status, current.Severity
	comment, date, cveID := current.ResearcherComment, current.DisclosureDate, current.CVEID
	if request.Status != nil {
		status = strings.TrimSpace(*request.Status)
	}
	if request.Severity != nil {
		severity = strings.TrimSpace(*request.Severity)
	}
	if request.ResearcherComment != nil {
		comment = strings.TrimSpace(*request.ResearcherComment)
	}
	if request.DisclosureDate != nil {
		date = strings.TrimSpace(*request.DisclosureDate)
	}
	if request.CVEID != nil {
		cveID = strings.TrimSpace(*request.CVEID)
	}
	updated, err := rt.applyAdminSecurityReportUpdate(r, id, status, severity, comment, date, cveID)
	if err != nil {
		switch err {
		case errSecurityReportNotFound:
			respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "security report not found")
		case errSecurityReportConflict:
			respondAPIError(w, http.StatusConflict, "CONFLICT", "security report was changed by another request")
		case errSecurityReportInvalidCVE:
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CVE ID must use CVE-YYYY-NNNN format")
		case errSecurityReportInvalidTransition:
			respondAPIError(w, http.StatusUnprocessableEntity, "INVALID_TRANSITION", "security report status cannot move backward")
		case errSecurityReportInvalidUpdate:
			respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "invalid security report update")
		default:
			respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not update security report")
		}
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"tracking_id": updated.TrackingID, "status": updated.Status, "severity": updated.Severity,
		"researcher_comment": updated.ResearcherComment, "disclosure_date": updated.DisclosureDate, "cve_id": updated.CVEID,
	}})
}

var (
	errSecurityReportNotFound          = errors.New("security report not found")
	errSecurityReportConflict          = errors.New("security report changed concurrently")
	errSecurityReportInvalidCVE        = errors.New("invalid security report CVE")
	errSecurityReportInvalidTransition = errors.New("invalid security report transition")
	errSecurityReportInvalidUpdate     = errors.New("invalid security report update")
)

func (rt *Router) applyAdminSecurityReportUpdate(r *http.Request, id, status, severity, comment, date, cveID string) (store.AdminSecurityReport, error) {
	report, err := rt.db.GetAdminSecurityReport(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.AdminSecurityReport{}, errSecurityReportNotFound
		}
		return store.AdminSecurityReport{}, err
	}
	if cveID != "" && !securityCVEPattern.MatchString(cveID) {
		return store.AdminSecurityReport{}, errSecurityReportInvalidCVE
	}
	if status != report.Status && !validSecurityTransition(report.Status, status) {
		return store.AdminSecurityReport{}, errSecurityReportInvalidTransition
	}
	if !oneOf(severity, "critical", "high", "medium", "low", "informational") || utf8.RuneCountInString(comment) > 2000 || (date != "" && !validDisclosureDate(date)) {
		return store.AdminSecurityReport{}, errSecurityReportInvalidUpdate
	}
	now := time.Now().UTC()
	if err := rt.db.UpdateAdminSecurityReport(id, report.Status, status, severity, comment, date, cveID, now); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.AdminSecurityReport{}, errSecurityReportConflict
		}
		return store.AdminSecurityReport{}, err
	}
	username, _ := server.GetUsernameFromContext(r.Context())
	rt.publicContact.securityEvent(`{"event":"security.report_updated","tracking_id":%q,"old_status":%q,"new_status":%q,"admin":%q}`, id, report.Status, status, username)
	adminID, _ := server.GetUserIDFromContext(r.Context())
	if rt.logger != nil {
		auditSource := "web"
		if strings.HasPrefix(r.URL.Path, "/api/") {
			auditSource = "api"
		}
		rt.logger.LogAuditSource(adminID, "security.report_updated", "server.security.report", auditSource, map[string]any{
			"tracking_id": id, "old_status": report.Status, "new_status": status, "admin": username,
		})
	}
	statusChanged := status != report.Status
	cveAssigned := cveID != "" && cveID != report.CVEID
	if len(report.ContactEncrypted) > 0 && rt.publicContact.mailer != nil && rt.publicContact.mailer.IsEnabled() && (statusChanged || cveAssigned) {
		if contact, err := rt.decryptSecurityValue(report.ContactEncrypted); err == nil {
			defer zeroSecurityReportBytes(contact)
			var value struct {
				Email string `json:"email"`
				GPG   string `json:"gpg"`
			}
			if json.Unmarshal(contact, &value) == nil && value.Email != "" {
				language := report.ResearcherLanguage
				statusLabel := rt.Translate("security.report.status."+status, language)
				translationKey := "security.notification.status"
				values := map[string]string{"tracking_id": id, "status": statusLabel}
				if cveAssigned {
					translationKey = "security.notification.cve"
					values["cve_id"] = cveID
				}
				subject := rt.securityEmailText(language, translationKey+".subject", nil)
				body := rt.securityEmailText(language, translationKey+".body", values)
				if !rt.sendResearcherSecurityNotification(value.Email, value.GPG, subject, body) {
					notice := "status"
					if cveAssigned {
						notice = "cve"
					}
					rt.publicContact.securityEvent(`{"event":"security.researcher_notification_failed","tracking_id":%q,"notice":%q}`, id, notice)
				}
			}
			zeroSecurityReportBytes(contact)
		}
	}
	report.Status = status
	report.Severity = severity
	report.ResearcherComment = comment
	report.DisclosureDate = date
	if cveID != "" {
		report.CVEID = cveID
	}
	return report, nil
}

func validDisclosureDate(value string) bool {
	_, err := time.Parse("2006-01-02", value)
	return err == nil
}
func validSecurityTransition(old, next string) bool {
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4}
	if next == "wont_fix" {
		return old != "disclosed" && old != "wont_fix"
	}
	a, ok := order[old]
	if !ok {
		return false
	}
	b, ok := order[next]
	return ok && b >= a && old != "wont_fix"
}
func (rt *Router) securityEmailText(language, key string, values map[string]string) string {
	message := rt.Translate(key, language)
	for name, value := range values {
		message = strings.ReplaceAll(message, "{"+name+"}", value)
	}
	return message
}

func (rt *Router) decryptSecurityValue(value []byte) ([]byte, error) {
	block, err := aes.NewCipher(rt.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(value) < gcm.NonceSize() {
		return nil, fmt.Errorf("encrypted value is truncated")
	}
	nonce := value[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, value[gcm.NonceSize():], nil)
}

func (rt *Router) decryptSecurityReportBody(report store.AdminSecurityReport) ([]byte, error) {
	installationSecret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		return nil, err
	}
	defer zeroSecurityReportBytes(installationSecret)
	return service.DecryptSecurityReportBody(rt.cfg.ConfigDir, installationSecret, rt.cfg.Server.Security.EncryptionKey, report.BodyAlgorithm, report.BodyEncrypted)
}

func (rt *Router) auditSecurityReportViewed(r *http.Request, trackingID, username string) {
	if rt.logger == nil {
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	source := "web"
	if strings.HasPrefix(r.URL.Path, "/api/") {
		source = "api"
	}
	rt.logger.LogAuditSource(adminID, "security.report_viewed", "server.security.report", source, map[string]any{
		"tracking_id": trackingID,
		"username":    username,
	})
}

func zeroSecurityReportBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

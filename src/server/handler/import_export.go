package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

// ImportExportHandler handles import/export operations
type ImportExportHandler struct {
	config *config.Config
	db     *store.DB
}

// NewImportExportHandler creates a new import/export handler
func NewImportExportHandler(cfg *config.Config, db *store.DB) *ImportExportHandler {
	return &ImportExportHandler{
		config: cfg,
		db:     db,
	}
}

// ImportRequest represents an import request
type ImportRequest struct {
	Source string          `json:"source"` // linktree, linkstack, carrd, aboutme, csv, json
	Data   json.RawMessage `json:"data"`
}

// newImportService builds an ImportService wired to the same DB-backed
// profile/link services HandleExport already uses.
func (h *ImportExportHandler) newImportService() *service.ImportService {
	return service.NewImportService(
		h.db,
		service.NewProfileService(h.db),
		service.NewLinkService(h.db),
	)
}

// HandleImport handles importing from various sources, delegating the actual
// parsing/profile-creation work to service.ImportService so every supported
// source (linktree, linkstack, carrd, aboutme, csv, json) genuinely creates a
// profile and links rather than reporting a fake success count.
func (h *ImportExportHandler) HandleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ImportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	// CSV import is plain text, not a JSON object. The client sends it as a
	// JSON string in the "data" field; every other source's data is already
	// a well-formed JSON object/array and passes through unchanged.
	importData := []byte(req.Data)
	if req.Source == "csv" {
		var csvText string
		if err := json.Unmarshal(req.Data, &csvText); err != nil {
			h.renderError(w, http.StatusBadRequest, "CSV data must be a JSON string")
			return
		}
		importData = []byte(csvText)
	}

	importService := h.newImportService()

	jobID, err := importService.ImportData(userID, req.Source, importData)
	if err != nil {
		if errors.Is(err, service.ErrUnsupportedImportSource) {
			h.renderError(w, http.StatusBadRequest, "Unsupported import source")
			return
		}
		h.renderError(w, http.StatusInternalServerError, err.Error())
		return
	}

	job, err := importService.GetImportJob(jobID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to load import result")
		return
	}

	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Import completed successfully",
		"job_id":  jobID,
		"source":  req.Source,
		"result":  job["result"],
	})
}

// HandleImportStatus returns the status/result of a previously submitted
// import job, scoped to the requesting user.
func (h *ImportExportHandler) HandleImportStatus(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	jobID := r.URL.Query().Get("job_id")
	if jobID == "" {
		h.renderError(w, http.StatusBadRequest, "Job ID required")
		return
	}

	job, err := h.newImportService().GetImportJob(jobID)
	if err != nil {
		h.renderError(w, http.StatusNotFound, "Import job not found")
		return
	}

	if job["user_id"] != userID {
		h.renderError(w, http.StatusForbidden, "Access denied")
		return
	}

	h.renderJSON(w, http.StatusOK, job)
}

// HandleExport handles exporting profile data. It delegates to ExportService,
// which enforces profile ownership and produces real data for every supported
// format (json, csv, html, pdf, vcard).
func (h *ImportExportHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	profileID := r.URL.Query().Get("profile_id")
	format := r.URL.Query().Get("format")

	if profileID == "" {
		h.renderError(w, http.StatusBadRequest, "Profile ID required")
		return
	}

	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	exportService := service.NewExportService(
		h.db,
		service.NewProfileService(h.db),
		service.NewLinkService(h.db),
	)

	var data []byte
	var filename string
	var err error
	if format == "html" {
		exportedAt := localizedExportTimestamp(h.config, h.db, r, userID, time.Now())
		data, filename, err = exportService.ExportProfileWithTimestamp(profileID, userID, format, exportedAt)
	} else {
		data, filename, err = exportService.ExportProfile(profileID, userID, format)
	}
	if err != nil {
		switch {
		case errors.Is(err, service.ErrProfileAccessDenied):
			h.renderError(w, http.StatusForbidden, "You do not have access to this profile")
		case errors.Is(err, service.ErrUnsupportedExportFormat):
			h.renderError(w, http.StatusBadRequest, "Invalid format. Use json, csv, html, pdf, or vcard")
		default:
			h.renderError(w, http.StatusInternalServerError, "Failed to export profile")
		}
		return
	}

	w.Header().Set("Content-Type", exportContentType(format))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	_, _ = w.Write(data)
}

func localizedExportTimestamp(cfg *config.Config, db *store.DB, r *http.Request, userID string, value time.Time) string {
	defaultLanguage := "en"
	configDir := ""
	if cfg != nil {
		configDir = cfg.ConfigDir
		defaultLanguage = cfg.Server.I18N.DefaultLanguage
	}
	i18n := server.NewI18N(configDir, defaultLanguage)
	lang := i18n.DetectLanguage(r)
	translate := func(key string) string { return i18n.Translate(key, lang) }
	dateFormat, timeFormat := "auto", "auto"
	if settings, err := db.GetUserSettings(userID); err == nil {
		dateFormat = settings.Appearance.DateFormat
		timeFormat = settings.Appearance.TimeFormat
	}
	zoneName := resolveDateTimeZone(&Router{db: db}, r)
	zone, err := time.LoadLocation(zoneName)
	if err != nil {
		zone = time.UTC
	}
	return formatLocalizedDateTime(value, dateFormat, timeFormat, lang, zone, translate)
}

// exportContentType maps an export format to its response MIME type.
func exportContentType(format string) string {
	switch format {
	case "json":
		return "application/json"
	case "csv":
		return "text/csv"
	case "html":
		return "text/html; charset=utf-8"
	case "pdf":
		return "application/pdf"
	case "vcard":
		return "text/vcard"
	default:
		return "application/octet-stream"
	}
}

// renderJSON renders a JSON response
func (h *ImportExportHandler) renderJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// renderError renders an error response
func (h *ImportExportHandler) renderError(w http.ResponseWriter, status int, message string) {
	h.renderJSON(w, status, map[string]string{
		"error": message,
	})
}

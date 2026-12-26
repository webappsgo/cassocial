package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (rt *Router) downloadUserDataExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		rt.userDataExportError(w, r, http.StatusNotFound)
		return
	}
	requestID := chi.URLParam(r, "id")
	if requestID == "" {
		requestID = chi.URLParam(r, "export_id")
	}
	request, err := rt.db.GetUserDataRequest(requestID, userID)
	if err != nil || request == nil || request.Kind != store.UserDataRequestExport {
		if errors.Is(err, sql.ErrNoRows) || request != nil && request.Kind != store.UserDataRequestExport {
			rt.recordFileAccessAnomaly(r)
		}
		rt.userDataExportError(w, r, http.StatusNotFound)
		return
	}
	if request.Status != store.UserDataRequestReady || request.ExpiresAt == nil || !request.ExpiresAt.After(time.Now().UTC()) {
		status := http.StatusConflict
		if request.Status == store.UserDataRequestExpired || request.ExpiresAt == nil || !request.ExpiresAt.After(time.Now().UTC()) {
			status = http.StatusGone
		}
		rt.userDataExportError(w, r, status)
		return
	}
	plaintext, err := service.ReadEncryptedUserPrivacyExport(rt.cfg.DataDir, rt.cfg.Server.Security.EncryptionKey, request.ID, request.FilePath)
	if err != nil {
		rt.userDataExportError(w, r, http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\"cassocial-export-"+request.ID+".json\"")
	w.Header().Set("Content-Length", strconv.Itoa(len(plaintext)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(plaintext)
	}
}

func (rt *Router) userDataExportError(w http.ResponseWriter, r *http.Request, status int) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		respondAPIError(w, status, "EXPORT_UNAVAILABLE", "the export is not available")
		return
	}
	renderFallbackError(w, r, status)
}

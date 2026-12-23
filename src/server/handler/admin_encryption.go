package handler

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	rotationservice "github.com/webappsgo/cassocial/src/server/service"
)

type encryptionPageData struct {
	BaseTemplateData
	Configured    bool
	Version       int
	Fingerprint   string
	RotatedAt     string
	PreviousUntil string
	Rotated       bool
}

func (rt *Router) serveAdminEncryption(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Encryption key"
	base.ActiveNav = "security/encryption"
	data := encryptionPageData{BaseTemplateData: base, Version: rt.cfg.Server.Security.EncryptionKeyVersion, Configured: len(rt.cfg.Server.Security.EncryptionKey) == 32, Rotated: r.URL.Query().Get("rotated") == "1"}
	if data.Configured {
		fingerprint := sha256.Sum256(rt.cfg.Server.Security.EncryptionKey)
		data.Fingerprint = hex.EncodeToString(fingerprint[:])
	}
	if value, err := rt.db.GetAppSecret("encryption_key_rotated_at"); err == nil {
		if parsed, parseErr := time.Parse(time.RFC3339, value); parseErr == nil {
			data.RotatedAt = parsed.UTC().Format(time.RFC3339)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Could not read encryption key status", http.StatusInternalServerError)
		return
	}
	if value, err := rt.db.GetAppSecret("encryption_key_previous_until"); err == nil {
		if parsed, parseErr := time.Parse(time.RFC3339, value); parseErr == nil {
			data.PreviousUntil = parsed.UTC().Format(time.RFC3339)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Could not read encryption key status", http.StatusInternalServerError)
		return
	}
	renderTemplate(w, "admin_encryption", data)
}

func (rt *Router) rotateAdminEncryptionKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	adminID, err := rt.verifyCurrentAdminPassword(r, r.FormValue("current_password"))
	if err != nil {
		http.Error(w, "Current password is invalid", http.StatusUnauthorized)
		return
	}
	if strings.TrimSpace(r.FormValue("confirm")) != "ROTATE" {
		http.Error(w, "Type ROTATE to confirm the key rotation", http.StatusUnprocessableEntity)
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if len(reason) < 10 || len(reason) > 500 {
		http.Error(w, "Reason must contain 10 to 500 characters", http.StatusUnprocessableEntity)
		return
	}
	admin, err := rt.db.GetServerAdminByID(adminID)
	if err != nil {
		http.Error(w, "Could not identify the authenticated Server Admin", http.StatusInternalServerError)
		return
	}
	if err := rotationservice.RotateEncryptionKey(rt.cfg, rt.db, admin.Username, server.ClientIP(r), reason); err != nil {
		if strings.Contains(err.Error(), "previous key is retained") {
			http.Error(w, "A previous encryption key is still in its grace period", http.StatusConflict)
			return
		}
		if strings.Contains(err.Error(), "cluster") {
			http.Error(w, "Encryption key rotation is unavailable while the cluster is degraded", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Encryption key rotation failed; review server logs", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/encryption?rotated=1", http.StatusSeeOther)
}

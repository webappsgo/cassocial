package handler

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
)

const (
	pgpActionLimit        = 5
	pgpActionWindow       = time.Hour
	pgpPrivateExportLimit = 1
)

type adminKeypairPageData struct {
	BaseTemplateData
	Metadata                               service.PGPKeypairMetadata
	CreatedAtDisplay                       string
	ExpiresAtDisplay                       string
	LastRotatedAtDisplay                   string
	Available                              bool
	PublicAvailable                        bool
	InstallationSecretRotated              bool
	InstallationSecretPreviousUntil        string
	InstallationSecretPreviousUntilDisplay string
	Mismatch                               bool
	Imported                               bool
	Rotated                                bool
	Generated                              bool
	Deleted                                bool
	Republished                            bool
	RepublishFailed                        bool
	PublicURL                              string
}

func (rt *Router) serveAdminKeypair(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	data := adminKeypairPageData{BaseTemplateData: newBaseData(rt, r), PublicURL: "/.well-known/pgp-key.asc"}
	data.MetaTitle = rt.i18n.Translate("admin.pgp.title", data.Lang)
	data.ActiveNav = "security/keypair"
	if metadata, err := service.LoadPGPKeypairMetadata(rt.db); err == nil {
		data.Metadata = metadata
		data.CreatedAtDisplay = formatAdminTimestamp(metadata.CreatedAt, data.BaseTemplateData)
		data.ExpiresAtDisplay = formatAdminTimestamp(metadata.ExpiresAt, data.BaseTemplateData)
		data.LastRotatedAtDisplay = formatAdminTimestamp(metadata.LastRotatedAt, data.BaseTemplateData)
		data.Available = !metadata.Revoked
	} else if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Could not read PGP key status", http.StatusInternalServerError)
		return
	}
	if _, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir); err == nil {
		data.PublicAvailable = true
	}
	data.Mismatch = r.URL.Query().Get("identity_mismatch") == "1"
	data.Imported = r.URL.Query().Get("imported") == "1"
	data.Rotated = r.URL.Query().Get("rotated") == "1"
	data.Generated = r.URL.Query().Get("generated") == "1"
	data.Deleted = r.URL.Query().Get("deleted") == "1"
	data.Republished = r.URL.Query().Get("republished") == "1"
	data.RepublishFailed = r.URL.Query().Get("republish_failed") == "1"
	data.InstallationSecretRotated = r.URL.Query().Get("installation_secret_rotated") == "1"
	if value, err := rt.db.GetAppSecret("installation_secret_previous_until"); err == nil {
		if expiry, parseErr := time.Parse(time.RFC3339, value); parseErr == nil && expiry.After(time.Now().UTC()) {
			data.InstallationSecretPreviousUntil = expiry.UTC().Format(time.RFC3339)
			data.InstallationSecretPreviousUntilDisplay = formatAdminTimestamp(data.InstallationSecretPreviousUntil, data.BaseTemplateData)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Could not read installation secret rotation status", http.StatusInternalServerError)
		return
	}
	renderTemplate(w, "admin_keypair", data)
}

func (rt *Router) generateAdminKeypair(w http.ResponseWriter, r *http.Request) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Admin session is unavailable", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_generated", "rejected", "")
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_generated", "rejected", "")
		http.Error(w, "Could not read installation secret", http.StatusInternalServerError)
		return
	}
	defer zeroPGPBytes(secret)
	_, err = service.GeneratePGPKeypair(rt.cfg.ConfigDir, rt.cfg.Cassocial.SiteName, rt.cfg.Server.Contact.Security.Email, secret, rt.db, time.Now().UTC())
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_generated", "rejected", "")
		if errors.Is(err, service.ErrPGPKeypairExists) {
			http.Error(w, "A PGP keypair already exists", http.StatusConflict)
			return
		}
		http.Error(w, "PGP key generation failed", http.StatusInternalServerError)
		return
	}
	rt.publishCurrentPGPKey()
	rt.auditPGPAction(r, adminID, "security.pgp_keypair_generated", "accepted", "")
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?generated=1", http.StatusSeeOther)
}

func (rt *Router) rotateAdminKeypair(w http.ResponseWriter, r *http.Request) {
	adminID, reason, ok := rt.authorizePGPAction(w, r, "rotate", "ROTATE PGP KEY", "security.pgp_keypair_rotated")
	if !ok {
		return
	}
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_rotated", "rejected", reason)
		http.Error(w, "Could not read installation secret", http.StatusInternalServerError)
		return
	}
	defer zeroPGPBytes(secret)
	_, err = service.RotatePGPKeypair(rt.cfg.ConfigDir, rt.cfg.Cassocial.SiteName, rt.cfg.Server.Contact.Security.Email, secret, rt.db, time.Now().UTC())
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_rotated", "rejected", reason)
		http.Error(w, "PGP key rotation failed", http.StatusInternalServerError)
		return
	}
	rt.publishCurrentPGPKey()
	rt.auditPGPAction(r, adminID, "security.pgp_keypair_rotated", "accepted", reason)
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?rotated=1", http.StatusSeeOther)
}

func (rt *Router) publishCurrentPGPKey() {
	if rt.keyserverPublisher == nil || rt.cfg == nil {
		return
	}
	metadata, err := service.LoadPGPKeypairMetadata(rt.db)
	if err != nil {
		return
	}
	if len(rt.cfg.Web.Security.Keyservers) > 0 {
		publicKey, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir)
		if err != nil {
			return
		}
		for _, host := range rt.cfg.Web.Security.Keyservers {
			if err := rt.keyserverPublisher.PublishPublicKey(context.Background(), host, metadata.Fingerprint, string(publicKey)); err != nil && rt.logger != nil {
				rt.logger.LogError("security", "PGP public key publication is pending or failed for "+host, err)
			}
		}
	}
	if err := rt.syncPublishedPGPKeyservers(metadata.Fingerprint); err != nil && rt.logger != nil {
		rt.logger.LogError("security", "could not synchronize PGP keyserver publication metadata", err)
	}
}

func (rt *Router) syncPublishedPGPKeyservers(fingerprint string) error {
	if rt.keyserverPublisher == nil {
		return errors.New("PGP keyserver publisher is unavailable")
	}
	return rt.db.SetSecurityPGPPublishedKeyservers(fingerprint, rt.keyserverPublisher.PublishedKeyserverRecords(fingerprint))
}

func (rt *Router) republishAdminKeypair(w http.ResponseWriter, r *http.Request) {
	adminID, reason, ok := rt.authorizePGPAction(w, r, "republish", "REPUBLISH PGP KEY", "security.pgp_keypair_republished")
	if !ok {
		return
	}
	if rt.keyserverPublisherErr != nil || rt.keyserverPublisher == nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_republished", "unavailable", reason)
		http.Error(w, "Keyserver publishing state is unavailable", http.StatusServiceUnavailable)
		return
	}
	publicKey, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir)
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_republished", "rejected", reason)
		http.Error(w, "No PGP public key is available", http.StatusConflict)
		return
	}
	metadata, err := service.LoadPGPKeypairMetadata(rt.db)
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_republished", "rejected", reason)
		http.Error(w, "Could not read PGP key status", http.StatusInternalServerError)
		return
	}
	var failures []error
	for _, host := range rt.cfg.Web.Security.Keyservers {
		if err := rt.keyserverPublisher.RepublishPublicKey(r.Context(), host, metadata.Fingerprint, string(publicKey)); err != nil {
			failures = append(failures, err)
		}
	}
	if err := rt.syncPublishedPGPKeyservers(metadata.Fingerprint); err != nil {
		failures = append(failures, err)
	}
	if len(failures) > 0 {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_republished", "partial", reason)
		if rt.logger != nil {
			rt.logger.LogError("security", "manual PGP keyserver republish had pending or failed submissions", errors.Join(failures...))
		}
		http.Redirect(w, r, rt.adminBase()+"/security/keypair?republish_failed=1", http.StatusSeeOther)
		return
	}
	rt.auditPGPAction(r, adminID, "security.pgp_keypair_republished", "accepted", reason)
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?republished=1", http.StatusSeeOther)
}

func (rt *Router) rotateAdminInstallationSecret(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "Type ROTATE to confirm the installation secret rotation", http.StatusUnprocessableEntity)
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
	if err := service.RotateInstallationSecret(rt.cfg.ConfigDir, rt.cfg.LogDir, rt.db, admin.Username, server.ClientIP(r), reason); err != nil {
		if strings.Contains(err.Error(), "previous secret is retained") {
			http.Error(w, "A previous installation secret is still in its grace period", http.StatusConflict)
			return
		}
		if strings.Contains(err.Error(), "cluster") {
			http.Error(w, "Installation secret rotation is unavailable while the cluster is degraded", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Installation secret rotation failed; review server logs", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?installation_secret_rotated=1", http.StatusSeeOther)
}

func (rt *Router) exportAdminPublicKey(w http.ResponseWriter, r *http.Request) {
	key, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.pub.asc"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(key)
}

func (rt *Router) exportWellKnownPGPKey(w http.ResponseWriter, r *http.Request) {
	key, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(key)
	}
}

func (rt *Router) exportAdminPrivateKey(w http.ResponseWriter, r *http.Request) {
	adminID, reason, ok := rt.authorizePGPAction(w, r, "private_export", "EXPORT PGP KEY", "security.private_key_exported")
	if !ok {
		return
	}
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.private_key_exported", "rejected", reason)
		http.Error(w, "Could not read installation secret", http.StatusInternalServerError)
		return
	}
	defer zeroPGPBytes(secret)
	key, err := service.ExportPGPPrivateKey(rt.cfg.ConfigDir, secret)
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.private_key_exported", "rejected", reason)
		http.Error(w, "Private-key export failed", http.StatusInternalServerError)
		return
	}
	rt.auditPGPAction(r, adminID, "security.private_key_exported", "accepted", reason)
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(key)
	for index := range key {
		key[index] = 0
	}
}

func (rt *Router) importAdminPrivateKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		if adminID, ok := server.GetUserIDFromContext(r.Context()); ok {
			reason := strings.TrimSpace(r.FormValue("reason"))
			limitErr := service.RecordPGPSensitiveAction(rt.db, adminID, "all", time.Now().UTC(), pgpActionLimit, pgpActionWindow)
			outcome := "rejected"
			if errors.Is(limitErr, service.ErrPGPRateLimited) {
				outcome = "rate_limited"
			} else if limitErr != nil {
				outcome = "unavailable"
			}
			rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", outcome, reason)
			if errors.Is(limitErr, service.ErrPGPRateLimited) {
				http.Error(w, "Sensitive-action limit reached", http.StatusTooManyRequests)
				return
			}
			if limitErr != nil {
				http.Error(w, "Sensitive-action limits are unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		http.Error(w, "Invalid import form", http.StatusBadRequest)
		return
	}
	adminID, reason, ok := rt.authorizePGPAction(w, r, "import", "IMPORT PGP KEY", "security.pgp_keypair_imported")
	if !ok {
		return
	}
	file, header, err := r.FormFile("private_key")
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "rejected", reason)
		http.Error(w, "Select an ASCII-armored private key file", http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()
	if filepath.Ext(header.Filename) != ".asc" {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "rejected", reason)
		http.Error(w, "Private key file must use the .asc extension", http.StatusUnprocessableEntity)
		return
	}
	armored, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
	defer zeroPGPBytes(armored)
	if err != nil || len(armored) > 8<<20 {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "rejected", reason)
		http.Error(w, "Private key file is too large or unreadable", http.StatusBadRequest)
		return
	}
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "rejected", reason)
		http.Error(w, "Could not read installation secret", http.StatusInternalServerError)
		return
	}
	defer zeroPGPBytes(secret)
	_, mismatch, err := service.ImportPGPPrivateKey(rt.cfg.ConfigDir, secret, armored, rt.cfg.Cassocial.SiteName+" Security", rt.cfg.Server.Contact.Security.Email, r.FormValue("allow_identity_mismatch") == "true", rt.db, time.Now().UTC())
	if err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "rejected", reason)
		if mismatch {
			http.Redirect(w, r, rt.adminBase()+"/security/keypair?identity_mismatch=1", http.StatusSeeOther)
			return
		}
		http.Error(w, "Private-key import failed", http.StatusUnprocessableEntity)
		return
	}
	if mismatch {
		reason += " (identity mismatch override)"
	}
	rt.auditPGPAction(r, adminID, "security.pgp_keypair_imported", "accepted", reason)
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?imported=1", http.StatusSeeOther)
}

func (rt *Router) deleteAdminKeypair(w http.ResponseWriter, r *http.Request) {
	adminID, reason, ok := rt.authorizePGPAction(w, r, "delete", "DELETE PGP KEY", "security.pgp_keypair_deleted")
	if !ok {
		return
	}
	if err := service.DeletePGPKeypair(rt.cfg.ConfigDir, rt.db, time.Now().UTC()); err != nil {
		rt.auditPGPAction(r, adminID, "security.pgp_keypair_deleted", "rejected", reason)
		http.Error(w, "PGP key deletion failed", http.StatusInternalServerError)
		return
	}
	rt.auditPGPAction(r, adminID, "security.pgp_keypair_deleted", "accepted", reason)
	http.Redirect(w, r, rt.adminBase()+"/security/keypair?deleted=1", http.StatusSeeOther)
}

func (rt *Router) authorizePGPAction(w http.ResponseWriter, r *http.Request, action, confirmation, event string) (string, string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Admin session is unavailable", http.StatusUnauthorized)
		return "", "", false
	}
	if err := r.ParseForm(); err != nil {
		rt.auditPGPAction(r, adminID, event, "rejected", "")
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return "", "", false
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if err := service.RecordPGPSensitiveAction(rt.db, adminID, "all", time.Now().UTC(), pgpActionLimit, pgpActionWindow); err != nil {
		if !errors.Is(err, service.ErrPGPRateLimited) {
			rt.auditPGPAction(r, adminID, event, "unavailable", reason)
			http.Error(w, "Sensitive-action limits are unavailable", http.StatusServiceUnavailable)
			return adminID, reason, false
		}
		rt.auditPGPAction(r, adminID, event, "rate_limited", reason)
		http.Error(w, "Sensitive-action limit reached", http.StatusTooManyRequests)
		return adminID, reason, false
	}
	if action == "private_export" {
		if err := service.RecordPGPSensitiveAction(rt.db, adminID, "private_export", time.Now().UTC(), pgpPrivateExportLimit, pgpActionWindow); err != nil {
			if !errors.Is(err, service.ErrPGPRateLimited) {
				rt.auditPGPAction(r, adminID, event, "unavailable", reason)
				http.Error(w, "Private-key export limits are unavailable", http.StatusServiceUnavailable)
				return adminID, reason, false
			}
			rt.auditPGPAction(r, adminID, event, "rate_limited", reason)
			http.Error(w, "Private-key export limit reached", http.StatusTooManyRequests)
			return adminID, reason, false
		}
	}
	if strings.TrimSpace(r.FormValue("password")) != r.FormValue("password") || utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 || r.FormValue("confirm") != confirmation {
		rt.auditPGPAction(r, adminID, event, "rejected", reason)
		http.Error(w, "Re-enter the current password, type the confirmation phrase, and provide a 10 to 500 character reason", http.StatusUnprocessableEntity)
		return adminID, reason, false
	}
	verifiedID, err := rt.verifyCurrentAdminPassword(r, r.FormValue("password"))
	if err != nil || verifiedID != adminID {
		rt.auditPGPAction(r, adminID, event, "rejected", reason)
		http.Error(w, "Current password is invalid", http.StatusUnauthorized)
		return adminID, reason, false
	}
	return adminID, reason, true
}

func (rt *Router) auditPGPAction(r *http.Request, adminID, event, outcome, reason string) {
	admin, err := rt.db.GetServerAdminByID(adminID)
	username := "unknown"
	if err == nil {
		username = admin.Username
	}
	rt.logger.LogAuditSource(adminID, event, "server.security.pgp_keypair", "web", map[string]any{
		"username": username,
		"ip":       server.ClientIP(r),
		"reason":   reason,
		"outcome":  outcome,
	})
}

func zeroPGPBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

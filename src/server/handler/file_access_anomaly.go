package handler

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type fileAccessResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *fileAccessResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *fileAccessResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *fileAccessResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (rt *Router) protectBackupDownload(next http.Handler) http.Handler {
	protected := rt.middleware.RequireAdmin(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := &fileAccessResponseWriter{ResponseWriter: w}
		protected.ServeHTTP(response, r)
		if response.status == http.StatusUnauthorized {
			rt.recordFileAccessAnomaly(r)
		}
	})
}

func (rt *Router) recordFileAccessAnomaly(r *http.Request) {
	if rt == nil || rt.db == nil || r == nil || rt.cfg == nil {
		return
	}
	now := time.Now().UTC()
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityCritical, standards)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate file-access breach notification deadline", err)
		}
		return
	}
	windowStart := now.Truncate(time.Hour)
	breachID := fileAccessAnomalyBreachID(server.ClientIP(r), windowStart)
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID: breachID, Severity: store.SeverityCritical, Type: "file_access_anomaly",
		Summary:     "A backup or user export was requested without the required authorization",
		Description: "The server rejected access to a backup or user export because the request lacked required authorization or an owner-matched export request. The protected file was not opened.",
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated",
		Trigger: "file_access_anomaly", AffectedData: []string{"backup or user data export"},
		Compliance: standards, NotifyDeadline: deadline, Actor: "system", At: now,
	})
	created := err == nil
	if err != nil {
		breach, err = rt.db.GetBreach(breachID)
		if err != nil {
			if rt.logger != nil {
				rt.logger.LogError("security", "record file-access breach", err)
			}
			return
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "file_access_anomaly")
	if rt.logger != nil && created {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", "file_access_anomaly", map[string]any{"trigger": "file_access_anomaly", "severity": breach.Severity})
		rt.logger.LogSecurity("security.breach_auto_action", "Unrequested backup or user export access was blocked", "file_access_anomaly", map[string]any{"action": "block", "trigger": "file_access_anomaly", "breach_id": breach.ID})
	}
}

func fileAccessAnomalyBreachID(clientIP string, windowStart time.Time) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("cassocial:file-access-anomaly:%s:%d", clientIP, windowStart.UTC().Unix())))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

package handler

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (rt *Router) recordSessionAnomaly(r *http.Request, session *server.Session, invalidated bool) {
	if rt == nil || rt.db == nil || r == nil || session == nil || session.ID == "" {
		return
	}
	now := time.Now().UTC()
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityHigh, standards)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate session-anomaly breach notification deadline", err)
		}
		return
	}
	breachID := sessionAnomalyBreachID(session.ID)
	description := "A browser session request arrived from an IP address different from the one recorded when the session was created. The request was rejected, but the session could not be invalidated because the session store rejected the deletion."
	if invalidated {
		description = "The session was invalidated after a request arrived from an IP address different from the one recorded when the session was created."
	}
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID: breachID, Severity: store.SeverityHigh, Type: "session_anomaly",
		Summary:     "A browser session was used from a different network address",
		Description: description,
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated",
		AffectedData: []string{"authentication"}, Compliance: standards, NotifyDeadline: deadline,
		Actor: "system", Trigger: "session_anomaly", At: now,
	})
	created := err == nil
	if err != nil {
		breach, err = rt.db.GetBreach(breachID)
		if err != nil {
			if rt.logger != nil {
				rt.logger.LogError("security", "record session-anomaly breach", err)
			}
			return
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "session_anomaly")
	link := "/users/security/sessions"
	if session.UserType == "admin" {
		link = ""
	}
	base := newBaseData(rt, r)
	message := base.T("users.notifications.session_anomaly.invalidation_failed")
	title := base.T("users.notifications.event.security_alert")
	if invalidated {
		message = base.T("users.notifications.session_anomaly.invalidated")
	}
	notification := &store.WebNotification{
		ID: "session-anomaly-" + session.ID, Type: "security", Title: title,
		Message: message,
		Link:    link, CreatedAt: now,
	}
	if session.UserType == "admin" {
		if err := rt.db.AddAdminNotification(session.UserID, notification); err != nil && rt.logger != nil {
			rt.logger.LogError("security", "notify administrator about session anomaly", err)
		}
	} else {
		if err := rt.db.AddUserNotification(session.UserID, notification); err != nil && rt.logger != nil {
			rt.logger.LogError("security", "notify user about session anomaly", err)
		}
	}
	if created && rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", "session_anomaly", map[string]any{"trigger": "session_anomaly", "severity": breach.Severity})
		if invalidated {
			rt.logger.LogSecurity("security.breach_auto_action", "Browser session invalidated after an IP address change", "session_anomaly", map[string]any{"action": "invalidate_session", "trigger": "session_anomaly", "breach_id": breach.ID})
		}
	}
}

func sessionAnomalyBreachID(sessionID string) string {
	digest := sha256.Sum256([]byte("cassocial:session-anomaly:" + sessionID))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

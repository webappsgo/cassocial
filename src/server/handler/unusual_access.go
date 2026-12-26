package handler

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (rt *Router) unusualAccessCountry(r *http.Request, userID string) (string, bool) {
	if rt == nil || rt.db == nil || rt.geoIPCountryCode == nil || rt.sessions == nil || r == nil || userID == "" {
		return "", false
	}
	country, err := rt.geoIPCountryCode(server.ClientIP(r))
	if err != nil || country == "" {
		return "", false
	}
	cookie, err := r.Cookie("user_session")
	if err != nil || cookie.Value == "" {
		return "", false
	}
	current, err := rt.sessions.GetTypedSession(cookie.Value, "user")
	if err != nil || current == nil || current.UserID != userID {
		return "", false
	}
	sessions, err := rt.db.ListWebSessions(userID, "user")
	if err != nil {
		return "", false
	}
	knownCountry := false
	for _, session := range sessions {
		if session == nil || session.ID == current.ID || session.IPAddress == "" {
			continue
		}
		previousCountry, lookupErr := rt.geoIPCountryCode(session.IPAddress)
		if lookupErr != nil || previousCountry == "" {
			continue
		}
		knownCountry = true
		if strings.EqualFold(country, previousCountry) {
			return country, false
		}
	}
	return country, knownCountry
}

func (rt *Router) recordUnusualAccess(r *http.Request, userID, country string) {
	if rt == nil || rt.db == nil || rt.cfg == nil || r == nil || userID == "" || country == "" {
		return
	}
	now := time.Now().UTC()
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityMedium, standards)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate unusual-access breach notification deadline", err)
		}
		return
	}
	breachID := unusualAccessBreachID(userID, country)
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID: breachID, Severity: store.SeverityMedium, Type: "unusual_access",
		Summary:     "A sensitive account action requires two-factor verification from a new country",
		Description: "A sensitive account action was attempted from a country not present in the account's other stored browser sessions. Two-factor verification was required before the action could continue.",
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated",
		AffectedData: []string{"authentication"}, Compliance: standards, NotifyDeadline: deadline,
		Actor: "system", Trigger: "unusual_access", At: now,
	})
	created := err == nil
	if err != nil {
		breach, err = rt.db.GetBreach(breachID)
		if err != nil {
			if rt.logger != nil {
				rt.logger.LogError("security", "record unusual-access breach", err)
			}
			return
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "unusual_access")
	base := newBaseData(rt, r)
	if err := rt.db.AddUserNotification(userID, &store.WebNotification{
		ID: "unusual-access-" + breach.ID, Type: "security",
		Title:   base.T("users.notifications.event.security_alert"),
		Message: base.T("users.notifications.unusual_access"),
		Link:    "/users/security", CreatedAt: now,
	}); err != nil && rt.logger != nil {
		rt.logger.LogError("security", "notify user about unusual access", err)
	}
	if created && rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", "unusual_access", map[string]any{
			"trigger": "unusual_access", "severity": breach.Severity,
		})
	}
}

func unusualAccessBreachID(userID, country string) string {
	digest := sha256.Sum256([]byte("cassocial:unusual-access:" + userID + ":" + strings.ToUpper(country)))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

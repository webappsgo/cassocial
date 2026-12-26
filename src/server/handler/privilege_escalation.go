package handler

import (
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (rt *Router) recordPrivilegeEscalation(r *http.Request, tokenRevoked bool) {
	now := time.Now().UTC()
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityCritical, standards)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate privilege-escalation breach deadline", err)
		}
		return
	}
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		Severity:        store.SeverityCritical,
		Type:            "Unauthorized admin action",
		Summary:         "A Regular User API token attempted to access a Server Admin endpoint",
		Description:     "A valid Regular User API token was denied access to a Server Admin API endpoint. The request was blocked and the token revocation was attempted.",
		OccurredAt:      now,
		DiscoveredAt:    now,
		DetectedBy:      "automated privilege-escalation detector",
		DetectionMethod: "automated",
		Trigger:         "privilege_escalation",
		AffectedData:    []string{"server admin API access"},
		Compliance:      standards,
		NotifyDeadline:  deadline,
		Actor:           "system",
		At:              now,
	})
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "record privilege-escalation breach", err)
		}
		return
	}
	rt.queueBreachAdminAlerts(r, breach, "privilege_escalation")
	if rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", server.ClientIP(r), map[string]interface{}{
			"trigger":  "privilege_escalation",
			"severity": breach.Severity,
		})
		rt.logger.LogSecurity("security.breach_auto_action", "Unauthorized admin API request blocked", server.ClientIP(r), map[string]interface{}{
			"action":        "revoke_regular_user_api_token",
			"token_revoked": tokenRevoked,
			"breach_id":     breach.ID,
			"reason":        "regular_user_token_on_admin_endpoint",
		})
	}
}

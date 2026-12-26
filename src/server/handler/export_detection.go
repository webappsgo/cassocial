package handler

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	massExportThreshold = 10
	massExportWindow    = time.Hour
)

func (rt *Router) detectMassUserDataExport(r *http.Request, request store.UserDataRequest) {
	now := time.Now().UTC()
	count, err := rt.db.CountUserDataExportsSince(request.UserID, now.Add(-massExportWindow))
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "count recent user data exports", err)
		}
		return
	}
	if count < massExportThreshold+1 {
		return
	}
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityHigh, enabledComplianceStandards(rt.cfg.Server.Compliance))
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate mass-export breach notification deadline", err)
		}
		return
	}
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID:              massExportBreachID(request.UserID, now),
		Severity:        store.SeverityHigh,
		Type:            "Mass Data Export",
		Summary:         "An account exceeded the data export request threshold",
		Description:     "More than ten data export requests were created for one account within one hour. Review the account activity and determine whether the requests were authorized.",
		OccurredAt:      request.CreatedAt,
		DiscoveredAt:    now,
		DetectedBy:      "automated mass-export detector",
		DetectionMethod: "automated",
		Trigger:         "mass_export",
		AffectedData:    []string{"user data export"},
		AffectedCount:   1,
		NotifyDeadline:  deadline,
	})
	if err != nil {
		if existing, existingErr := rt.db.GetBreach(massExportBreachID(request.UserID, now)); existingErr == nil {
			rt.queueBreachAdminAlerts(r, existing, "mass_export")
			return
		}
		if rt.logger != nil {
			rt.logger.LogError("security", "record mass-export breach", err)
		}
		return
	}
	rt.queueBreachAdminAlerts(r, breach, "mass_export")
	if rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": "mass_export", "severity": breach.Severity})
	}
}

func massExportBreachID(userID string, now time.Time) string {
	bucket := now.UTC().Truncate(time.Hour).Unix()
	digest := sha256.Sum256([]byte(fmt.Sprintf("cassocial:mass-export:%s:%d", userID, bucket)))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	encoded := fmt.Sprintf("%x", digest[:16])
	return strings.Join([]string{encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:32]}, "-")
}

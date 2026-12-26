package handler

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const apiAbuseMultiplier = 10

func (rt *Router) detectAPIAbuse(r *http.Request, bucket rateLimitBucket) {
	if rt == nil || rt.db == nil || r == nil || bucket.limit <= 0 || bucket.window <= 0 {
		return
	}
	count := rt.rateLimitCount(bucket)
	if count < float64(bucket.limit*apiAbuseMultiplier) {
		return
	}
	now := time.Now().UTC()
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityMedium, enabledComplianceStandards(rt.cfg.Server.Compliance))
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate API-abuse breach notification deadline", err)
		}
		return
	}
	breachID := apiAbuseBreachID(bucket, now.Truncate(bucket.window))
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID:              breachID,
		Severity:        store.SeverityMedium,
		Type:            "API Abuse",
		Summary:         "API request volume exceeded ten times its configured rate limit",
		Description:     "One API rate-limit bucket exceeded ten times its configured request limit within the configured time window. Requests were throttled with 429 responses.",
		OccurredAt:      now,
		DiscoveredAt:    now,
		DetectedBy:      "automated API rate-limit detector",
		DetectionMethod: "automated",
		Trigger:         "api_abuse",
		AffectedData:    []string{"API availability"},
		Compliance:      enabledComplianceStandards(rt.cfg.Server.Compliance),
		NotifyDeadline:  deadline,
		Actor:           "system",
		At:              now,
	})
	if err != nil {
		if _, existingErr := rt.db.GetBreach(breachID); existingErr == nil {
			return
		}
		if rt.logger != nil {
			rt.logger.LogError("security", "record API-abuse breach", err)
		}
		return
	}
	rt.queueBreachAdminAlerts(r, breach, "api_abuse")
	if rt.logger != nil {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", "api_abuse", map[string]any{"trigger": "api_abuse", "severity": breach.Severity})
		rt.logger.LogSecurity("security.breach_auto_action", "API requests were throttled after excessive rate-limit usage", "api_abuse", map[string]any{
			"action":           "throttle",
			"trigger":          "api_abuse",
			"request_count":    int(count),
			"configured_limit": bucket.limit,
			"window_seconds":   int(bucket.window / time.Second),
			"breach_id":        breach.ID,
		})
	}
}

func apiAbuseBreachID(bucket rateLimitBucket, windowStart time.Time) string {
	key := fmt.Sprintf("cassocial:api-abuse:%s:%s:%d", bucket.group, bucket.identity, windowStart.UTC().Unix())
	digest := sha256.Sum256([]byte(key))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

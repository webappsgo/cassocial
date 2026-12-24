package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	bruteForceWindow    = 5 * time.Minute
	bruteForceThreshold = 10
)

func (rt *Router) recordFailedLogin(r *http.Request, target string) {
	if rt == nil || r == nil {
		return
	}
	clientIP := server.ClientIP(r)
	rt.recordAuthFailure(clientIP)
	if rt.db == nil {
		return
	}
	now := time.Now().UTC()
	rt.loginDetectionMu.Lock()
	if rt.loginFailures == nil {
		rt.loginFailures = make(map[string][]time.Time)
	}
	if rt.loginDetections == nil {
		rt.loginDetections = make(map[string]time.Time)
	}
	cutoff := now.Add(-bruteForceWindow)
	if now.Sub(rt.loginDetectionSweptAt) >= time.Minute {
		for address, attempts := range rt.loginFailures {
			if len(attempts) == 0 || !attempts[len(attempts)-1].After(cutoff) {
				delete(rt.loginFailures, address)
			}
		}
		for address, until := range rt.loginDetections {
			if !until.After(now) {
				delete(rt.loginDetections, address)
			}
		}
		rt.loginDetectionSweptAt = now
	}
	failures := rt.loginFailures[clientIP][:0]
	for _, at := range rt.loginFailures[clientIP] {
		if at.After(cutoff) {
			failures = append(failures, at)
		}
	}
	failures = append(failures, now)
	rt.loginFailures[clientIP] = failures
	detectedUntil := rt.loginDetections[clientIP]
	detected := len(failures) >= bruteForceThreshold && !detectedUntil.After(now)
	if detected {
		rt.loginDetections[clientIP] = now.Add(bruteForceWindow)
	}
	attemptCount := len(failures)
	rt.loginDetectionMu.Unlock()
	if !detected {
		return
	}
	if target == "" {
		target = "unknown"
	}
	target = maskLoginTarget(target)
	if rt.logger != nil {
		rt.logger.LogSecurity("security.brute_force_detected", "Repeated failed login attempts detected", clientIP, map[string]any{"target": target, "attempt_count": attemptCount})
	}
	blockErr := rt.applyAutomaticIPBlock(r, clientIP, "brute_force")
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityMedium, enabledComplianceStandards(rt.cfg.Server.Compliance))
	if err != nil {
		rt.clearLoginDetection(clientIP, now)
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate brute-force breach notification deadline", err)
		}
		return
	}
	breachID := bruteForceBreachID(clientIP, now)
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID:       breachID,
		Severity: store.SeverityMedium, Type: "brute_force", Summary: "Repeated failed login attempts from one IP address",
		Description: fmt.Sprintf("The source IP reached the fixed threshold of %d failed login attempts in five minutes. The attempted account was %s.", bruteForceThreshold, target),
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated", AffectedData: []string{"authentication"},
		Compliance: enabledComplianceStandards(rt.cfg.Server.Compliance), NotifyDeadline: deadline,
		Actor: "system", Trigger: "brute_force", At: now,
	})
	created := err == nil
	if err != nil {
		breach, err = rt.db.GetBreach(breachID)
		if err != nil {
			rt.clearLoginDetection(clientIP, now)
			if rt.logger != nil {
				rt.logger.LogError("security", "record brute-force breach", err)
			}
			return
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "brute_force")
	if blockErr != nil {
		rt.clearLoginDetection(clientIP, now)
	}
	if rt.logger != nil && created {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": "brute_force", "severity": breach.Severity})
	}
}

func bruteForceBreachID(clientIP string, at time.Time) string {
	digest := sha256.Sum256([]byte(clientIP))
	return "brute-force-" + hex.EncodeToString(digest[:8]) + "-" + fmt.Sprint(at.Unix()/int64(bruteForceWindow.Seconds()))
}

func (rt *Router) clearLoginDetection(clientIP string, detectedAt time.Time) {
	rt.loginDetectionMu.Lock()
	if rt.loginDetections[clientIP].Equal(detectedAt.Add(bruteForceWindow)) {
		delete(rt.loginDetections, clientIP)
	}
	rt.loginDetectionMu.Unlock()
}

func maskLoginTarget(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return "unknown"
	}
	if len(target) <= 2 {
		return "**"
	}
	return target[:1] + strings.Repeat("*", min(len(target)-2, 12)) + target[len(target)-1:]
}

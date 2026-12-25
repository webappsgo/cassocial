package handler

import (
	"bytes"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	bruteForceWindow            = 5 * time.Minute
	bruteForceThreshold         = 10
	credentialStuffingWindow    = 10 * time.Minute
	credentialStuffingThreshold = 50
)

type credentialStuffingTracker struct {
	accounts      map[[32]byte]time.Time
	detectedUntil time.Time
	key           [32]byte
	keyReady      bool
}

func (tracker *credentialStuffingTracker) recordFailure(target string, now time.Time) (time.Time, bool, error) {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return time.Time{}, false, nil
	}
	if !tracker.keyReady {
		if _, err := crand.Read(tracker.key[:]); err != nil {
			return time.Time{}, false, fmt.Errorf("initialize credential-stuffing identifier key: %w", err)
		}
		tracker.keyReady = true
	}
	if tracker.accounts == nil {
		tracker.accounts = make(map[[32]byte]time.Time)
	}
	cutoff := now.Add(-credentialStuffingWindow)
	for account, at := range tracker.accounts {
		if at.After(cutoff) {
			continue
		}
		delete(tracker.accounts, account)
	}
	digest := hmac.New(sha256.New, tracker.key[:])
	_, _ = digest.Write([]byte(target))
	var account [32]byte
	copy(account[:], digest.Sum(nil))
	tracker.accounts[account] = now
	if len(tracker.accounts) > credentialStuffingThreshold {
		var oldestAccount [32]byte
		var oldestAt time.Time
		first := true
		for candidate, at := range tracker.accounts {
			if first || at.Before(oldestAt) {
				oldestAccount, oldestAt = candidate, at
				first = false
			}
		}
		delete(tracker.accounts, oldestAccount)
	}
	if len(tracker.accounts) < credentialStuffingThreshold {
		return time.Time{}, false, nil
	}
	oldestAt := now
	for _, at := range tracker.accounts {
		if at.Before(oldestAt) {
			oldestAt = at
		}
	}
	retryAt := oldestAt.Add(credentialStuffingWindow)
	detected := !tracker.detectedUntil.After(now)
	if detected {
		tracker.detectedUntil = retryAt
	}
	return retryAt, detected, nil
}

func (rt *Router) recordFailedLogin(r *http.Request, target string) time.Time {
	if rt == nil || r == nil {
		return time.Time{}
	}
	clientIP := server.ClientIP(r)
	rt.recordAuthFailure(clientIP)
	if rt.db == nil {
		return time.Time{}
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
	stuffingRetryAt, stuffingDetected, stuffingKeyErr := rt.credentialStuffing.recordFailure(target, now)
	logStuffingKeyErr := stuffingKeyErr != nil && !rt.credentialStuffingKeyErrorLogged
	if logStuffingKeyErr {
		rt.credentialStuffingKeyErrorLogged = true
	}
	rt.loginDetectionMu.Unlock()
	if logStuffingKeyErr && rt.logger != nil {
		rt.logger.LogError("security", "initialize credential-stuffing identifier key", stuffingKeyErr)
	}
	if stuffingDetected {
		rt.recordCredentialStuffingBreach(r, now, stuffingRetryAt)
	}
	if !detected {
		return stuffingRetryAt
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
		return stuffingRetryAt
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
			return stuffingRetryAt
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "brute_force")
	if blockErr != nil {
		rt.clearLoginDetection(clientIP, now)
	}
	if rt.logger != nil && created {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": "brute_force", "severity": breach.Severity})
	}
	return stuffingRetryAt
}

const maxLoginDetectionBodyBytes = 16 << 10

type replayRequestBody struct {
	io.Reader
	source io.ReadCloser
}

func (body *replayRequestBody) Close() error {
	if body.source == nil {
		return nil
	}
	return body.source.Close()
}

func loginIdentifierFromRequest(r *http.Request) string {
	if r == nil || r.Body == nil {
		return ""
	}
	source := r.Body
	data, err := io.ReadAll(io.LimitReader(source, maxLoginDetectionBodyBytes+1))
	r.Body = &replayRequestBody{Reader: io.MultiReader(bytes.NewReader(data), source), source: source}
	if err != nil || len(data) > maxLoginDetectionBodyBytes {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	switch mediaType {
	case "application/json":
		var request struct {
			Username string `json:"username"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			return ""
		}
		return request.Username
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(data))
		if err != nil {
			return ""
		}
		return values.Get("username")
	default:
		return ""
	}
}

func (rt *Router) recordCredentialStuffingBreach(r *http.Request, now, retryAt time.Time) {
	if rt.logger != nil {
		rt.logger.LogSecurity("security.breach_auto_action", "Credential stuffing login attempts were rate limited", "credential_stuffing", map[string]any{"action": "rate_limit", "trigger": "credential_stuffing", "attempt_count": credentialStuffingThreshold})
	}
	standards := enabledComplianceStandards(rt.cfg.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityHigh, standards)
	if err != nil {
		rt.clearCredentialStuffingDetection(retryAt)
		if rt.logger != nil {
			rt.logger.LogError("security", "calculate credential-stuffing breach notification deadline", err)
		}
		return
	}
	breachID := credentialStuffingBreachID(now)
	breach, err := rt.db.CreateBreach(r.Context(), store.CreateBreachInput{
		ID: breachID, Severity: store.SeverityHigh, Type: "credential_stuffing", Summary: "Failed login attempts across accounts exceeded the credential-stuffing threshold",
		Description: fmt.Sprintf("At least %d failed login attempts were received across accounts in a rolling ten-minute interval. Further failed login attempts are rate limited until the window clears.", credentialStuffingThreshold),
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated", AffectedData: []string{"authentication"},
		Compliance: standards, NotifyDeadline: deadline, Actor: "system", Trigger: "credential_stuffing", At: now,
	})
	created := err == nil
	if err != nil {
		breach, err = rt.db.GetBreach(breachID)
		if err != nil {
			rt.clearCredentialStuffingDetection(retryAt)
			if rt.logger != nil {
				rt.logger.LogError("security", "record credential-stuffing breach", err)
			}
			return
		}
	}
	rt.queueBreachAdminAlerts(r, breach, "credential_stuffing")
	if rt.logger != nil && created {
		rt.logger.LogSecurity("security.breach_detected", "Automated breach detection triggered", breach.ID, map[string]any{"trigger": "credential_stuffing", "severity": breach.Severity})
	}
}

func (rt *Router) clearCredentialStuffingDetection(detectedUntil time.Time) {
	rt.loginDetectionMu.Lock()
	if rt.credentialStuffing.detectedUntil.Equal(detectedUntil) {
		rt.credentialStuffing.detectedUntil = time.Time{}
	}
	rt.loginDetectionMu.Unlock()
}

func bruteForceBreachID(clientIP string, at time.Time) string {
	digest := sha256.Sum256([]byte(clientIP))
	return "brute-force-" + hex.EncodeToString(digest[:8]) + "-" + fmt.Sprint(at.Unix()/int64(bruteForceWindow.Seconds()))
}

func credentialStuffingBreachID(at time.Time) string {
	return "credential-stuffing-" + fmt.Sprint(at.Unix()/int64(credentialStuffingWindow.Seconds()))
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

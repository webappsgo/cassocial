package handler

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) rateLimitIdentity(r *http.Request, clientIP, method, path string) (string, string) {
	if circuitID, ok := server.TorCircuitID(r.Context()); ok {
		identity := fmt.Sprintf("tor:%d", circuitID)
		return identity, identity
	}
	strictIdentity := clientIP
	if (isStrictRateLimitRequest(method, path) || isFileUploadRequest(path)) && rt.middleware != nil && rt.db != nil {
		strictIdentity = rt.strictOwnerIdentity(r, clientIP)
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return clientIP, strictIdentity
	}
	rawToken := parts[1]
	if rt.db == nil || len(rawToken) != 36 || (rawToken[:4] != "adm_" && rawToken[:4] != "usr_") {
		return clientIP, strictIdentity
	}
	token, err := rt.db.LookupAPIToken(server.HashToken(rawToken))
	if err != nil || token.TokenPrefix != rawToken[:8] {
		return clientIP, strictIdentity
	}
	switch token.OwnerType {
	case "admin":
		if _, err := rt.db.GetServerAdminByID(token.OwnerID); err != nil {
			return clientIP, strictIdentity
		}
	case "user":
		user, err := rt.db.GetUserByID(token.OwnerID)
		if err != nil || user.Status != "active" {
			return clientIP, strictIdentity
		}
	default:
		return clientIP, strictIdentity
	}
	return "token:" + strconv.FormatInt(token.ID, 10), "owner:" + token.OwnerType + ":" + token.OwnerID
}

func (rt *Router) strictOwnerIdentity(r *http.Request, clientIP string) string {
	for _, cookieIdentity := range []struct{ name, ownerType string }{{"admin_session", "admin"}, {"user_session", "user"}} {
		cookie, err := r.Cookie(cookieIdentity.name)
		if err != nil {
			continue
		}
		ownerID, ok := rt.middleware.BrowserSessionOwner(cookie.Value, cookieIdentity.ownerType)
		if !ok {
			continue
		}
		if cookieIdentity.ownerType == "admin" {
			if _, err := rt.db.GetServerAdminByID(ownerID); err == nil {
				return "owner:admin:" + ownerID
			}
		} else if user, err := rt.db.GetUserByID(ownerID); err == nil && user.Status == "active" {
			return "owner:user:" + ownerID
		}
	}
	return clientIP
}

func (rt *Router) allowRequest(method, path, clientIP string) bool {
	return rt.allowRequestWithConfig(rt.rateLimitConfig(), method, path, clientIP)
}

func (rt *Router) allowRequestWithConfig(limits config.RateLimitConfig, method, path, clientIP string) bool {
	allowed, _ := rt.allowRequestWithConfigUntil(limits, method, path, clientIP, clientIP, clientIP)
	return allowed
}

func (rt *Router) allowRequestWithConfigUntil(limits config.RateLimitConfig, method, path, rateIdentity, clientIP, ownerIdentity string) (bool, time.Time) {
	allowed, resetAt, _ := rt.allowRequestWithConfigSource(limits, method, path, rateIdentity, clientIP, ownerIdentity)
	return allowed, resetAt
}

type rateLimitBucket struct {
	group    string
	identity string
	limit    int
	window   time.Duration
}

func (rt *Router) allowRequestWithConfigSource(limits config.RateLimitConfig, method, path, rateIdentity, clientIP, ownerIdentity string) (bool, time.Time, *rateLimitBucket) {
	for _, bucket := range requestRateLimitBuckets(limits, method, path, rateIdentity, clientIP, ownerIdentity) {
		allowed, resetAt := rt.allowRate(bucket.group, bucket.identity, bucket.limit, bucket.window)
		if !allowed {
			return false, resetAt, &bucket
		}
	}
	return true, time.Time{}, nil
}

func requestRateLimitBuckets(limits config.RateLimitConfig, method, path, rateIdentity, clientIP, ownerIdentity string) []rateLimitBucket {
	buckets := make([]rateLimitBucket, 0, 3)
	if limits.GlobalBurst > 0 {
		buckets = append(buckets, rateLimitBucket{group: "global", identity: rateIdentity, limit: limits.GlobalBurst, window: time.Minute})
	}
	if isStrictRateLimitRequest(method, path) {
		buckets = append(buckets, rateLimitBucket{group: "strict", identity: ownerIdentity, limit: limits.Strict.Requests, window: time.Duration(limits.Strict.Window) * time.Second})
	}
	rule := limits.Read
	group := "read"
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		rule = limits.Write
		group = "write"
	}
	if strings.Contains(path, "healthz") {
		rule = limits.Health
		group = "health"
	}
	if isFileUploadRequest(path) {
		rule = limits.FileUpload
		group = "file_upload"
	}
	if authRule := authRateLimitRule(path, limits.Auth); authRule != nil {
		rule = *authRule
		group = "auth:" + path
	}
	identity := rateIdentity
	if group == "file_upload" {
		identity = ownerIdentity + "\x00" + clientIP
	}
	buckets = append(buckets, rateLimitBucket{group: group, identity: identity, limit: rule.Requests, window: time.Duration(rule.Window) * time.Second})
	return buckets
}

func (rt *Router) rateLimitCount(bucket rateLimitBucket) float64 {
	rt.cacheMu.RLock()
	cache := rt.cache
	rt.cacheMu.RUnlock()
	if cache != nil && cache.External() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		count, _, err := cache.RateLimitState(ctx, bucket.group+":"+bucket.identity, bucket.window)
		cancel()
		if err == nil {
			rt.cacheFallbackWarned.Store(false)
			return float64(count) + rt.localRateLimitCount(bucket)
		}
		if !rt.cacheFallbackWarned.Swap(true) {
			log.Printf("WARN: external cache rate-limit state unavailable; using local counters")
		}
	}
	limiter := rt.localRateLimiter(bucket.group, bucket.identity, bucket.limit, bucket.window)
	return limiter.GetCount(bucket.identity)
}

func (rt *Router) localRateLimitCount(bucket rateLimitBucket) float64 {
	if !rt.hasLocalRateCounter(bucket.group, bucket.identity) {
		return 0
	}
	limiter := rt.localRateLimiter(bucket.group, bucket.identity, bucket.limit, bucket.window)
	return limiter.GetCount(bucket.identity)
}

func isFileUploadRequest(path string) bool {
	return strings.HasSuffix(strings.TrimRight(path, "/"), "/upload")
}

func writeRateLimitResponse(w http.ResponseWriter, resetAt time.Time) {
	retryAfter := int(time.Until(resetAt).Seconds()) + 1
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	respondJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
}

func (rt *Router) recordAuthFailure(clientIP string) {
	limits := rt.rateLimitConfig()
	rt.allowRate("auth_failures", clientIP, limits.AuthFailures.Requests, time.Duration(limits.AuthFailures.Window)*time.Second)
}

func (rt *Router) recordTokenAuthFailure(token string) (bool, time.Time) {
	limits := rt.rateLimitConfig().AuthFailures
	window := time.Duration(limits.Window) * time.Second
	globalAllowed, globalReset := rt.allowRate("auth_failures_global", "server", limits.GlobalRequests, window)
	if len(token) != 36 || (token[:4] != "adm_" && token[:4] != "usr_") {
		return !globalAllowed, globalReset
	}
	prefix := token[:8]
	if rt.db == nil {
		return !globalAllowed, globalReset
	}
	exists, err := rt.db.HasAPITokenPrefix(prefix)
	if err != nil || !exists {
		return !globalAllowed, globalReset
	}
	prefixAllowed, prefixReset := rt.allowRate("auth_failures_prefix", prefix, limits.PrefixRequests, window)
	if !globalAllowed {
		return true, globalReset
	}
	return !prefixAllowed, prefixReset
}

func isLoginSubmission(method, path string) bool {
	return method == http.MethodPost && (strings.HasSuffix(strings.TrimRight(path, "/"), "/auth/login") || strings.HasSuffix(strings.TrimRight(path, "/"), "/login"))
}

func (rt *Router) authFailureLockedOut(clientIP string) (bool, time.Time) {
	limits := rt.rateLimitConfig()
	window := time.Duration(limits.AuthFailures.Window) * time.Second
	rt.cacheMu.RLock()
	cache := rt.cache
	rt.cacheMu.RUnlock()
	if cache != nil && cache.External() && limits.AuthFailures.Requests > 0 && window > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		count, resetAt, err := cache.RateLimitState(ctx, "auth_failures:"+clientIP, window)
		cancel()
		if err == nil {
			return count >= limits.AuthFailures.Requests, resetAt
		}
		if !rt.cacheFallbackWarned.Swap(true) {
			log.Printf("WARN: external cache rate-limit state unavailable; using local counters")
		}
	}
	if !rt.hasLocalRateCounter("auth_failures", clientIP) {
		return false, time.Time{}
	}
	limiter := rt.localRateLimiter("auth_failures", clientIP, limits.AuthFailures.Requests, window)
	if limiter.GetRemaining(clientIP) > 0 {
		return false, time.Time{}
	}
	return true, limiter.GetResetTime(clientIP)
}

func isStrictRateLimitRequest(method, path string) bool {
	path = strings.ToLower(path)
	if strings.Contains(path, "/tokens") && (method == http.MethodPost || method == http.MethodDelete) {
		return true
	}
	if strings.HasSuffix(path, "/setup/token") || strings.HasSuffix(path, "/profile/token") {
		return method == http.MethodPost
	}
	return strings.Contains(path, "/backup/restore") && (method == http.MethodPost || method == http.MethodPut)
}

func (rt *Router) rateLimitConfig() config.RateLimitConfig {
	rt.rateLimitConfigMu.RLock()
	defer rt.rateLimitConfigMu.RUnlock()
	return rt.cfg.RateLimit
}

func (rt *Router) saveRateLimitConfig(updated config.RateLimitConfig) error {
	rt.rateLimitConfigMu.Lock()
	defer rt.rateLimitConfigMu.Unlock()
	old := rt.cfg.RateLimit
	rt.cfg.RateLimit = updated
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.RateLimit = old
		return err
	}
	rt.limitersMu.Lock()
	for group, limiter := range rt.limiters {
		if limit, window, ok := configuredRateLimit(group, updated); ok {
			limiter.Configure(limit, window)
		}
	}
	rt.limitersMu.Unlock()
	return nil
}

func configuredRateLimit(group string, limits config.RateLimitConfig) (int, time.Duration, bool) {
	if group == "global" {
		return limits.GlobalBurst, time.Minute, true
	}
	var rule config.RateLimitRule
	switch group {
	case "read":
		rule = limits.Read
	case "write":
		rule = limits.Write
	case "health":
		rule = limits.Health
	case "strict":
		rule = limits.Strict
	case "auth_failures":
		rule = limits.AuthFailures
	case "file_upload":
		rule = limits.FileUpload
	default:
		if strings.HasPrefix(group, "auth:") {
			authRule := authRateLimitRule(strings.TrimPrefix(group, "auth:"), limits.Auth)
			if authRule == nil {
				return 0, 0, false
			}
			rule = *authRule
		} else {
			return 0, 0, false
		}
	}
	return rule.Requests, time.Duration(rule.Window) * time.Second, true
}

func authRateLimitRule(path string, settings config.RateLimitAuthConfig) *config.RateLimitRule {
	lower := strings.ToLower(path)
	switch {
	case strings.Contains(lower, "login"):
		return &settings.Login
	case strings.Contains(lower, "register"):
		return &settings.Registration
	case strings.Contains(lower, "password") && (strings.Contains(lower, "reset") || strings.Contains(lower, "forgot")):
		return &settings.PasswordReset
	default:
		return nil
	}
}

func (rt *Router) allowRate(group, clientIP string, limit int, window time.Duration) (bool, time.Time) {
	if limit <= 0 || window <= 0 {
		return true, time.Time{}
	}
	rt.cacheMu.RLock()
	cache := rt.cache
	rt.cacheMu.RUnlock()
	if cache != nil && cache.External() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		allowed, resetAt, err := cache.AllowRate(ctx, group+":"+clientIP, limit, window)
		cancel()
		if err == nil {
			rt.cacheFallbackWarned.Store(false)
			return allowed, resetAt
		}
		if !rt.cacheFallbackWarned.Swap(true) {
			log.Printf("WARN: external cache rate-limit operation failed; using local counters")
		}
	}
	limiter := rt.localRateLimiter(group, clientIP, limit, window)
	allowed := limiter.Allow(clientIP)
	return allowed, limiter.GetResetTime(clientIP)
}

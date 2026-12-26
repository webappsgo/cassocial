package handler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestRouterRateLimitUsesIPAndConfiguredEndpointRules(t *testing.T) {
	router := &Router{
		cfg: &config.Config{RateLimit: config.RateLimitConfig{
			GlobalBurst: 100,
			Read:        config.RateLimitRule{Requests: 1, Window: 60},
			Write:       config.RateLimitRule{Requests: 2, Window: 60},
			Health:      config.RateLimitRule{Requests: 3, Window: 60},
			Auth:        config.RateLimitAuthConfig{Login: config.RateLimitRule{Requests: 1, Window: 60}},
		}},
		limiters: make(map[string]*server.RateLimiter),
	}
	if !router.allowRequest("GET", "/profiles", "192.0.2.1") || router.allowRequest("GET", "/profiles", "192.0.2.1") {
		t.Fatal("read limit did not apply per client IP")
	}
	if !router.allowRequest("POST", "/server/auth/login", "192.0.2.2") || router.allowRequest("POST", "/server/auth/login", "192.0.2.2") {
		t.Fatal("login limit did not apply")
	}
	for request := 0; request < 3; request++ {
		if !router.allowRequest("GET", "/server/healthz", "192.0.2.3") {
			t.Fatal("health limit rejected a request before its configured limit")
		}
	}
	if router.allowRequest("GET", "/server/healthz", "192.0.2.3") {
		t.Fatal("health limit did not reject the request after the configured limit")
	}
}

func TestStrictRateLimitCountsEverySensitiveTokenAttempt(t *testing.T) {
	router := &Router{
		cfg:      &config.Config{RateLimit: config.RateLimitConfig{GlobalBurst: 100, Strict: config.RateLimitRule{Requests: 2, Window: 900}, Read: config.RateLimitRule{Requests: 20, Window: 60}, Write: config.RateLimitRule{Requests: 20, Window: 60}}},
		limiters: make(map[string]*server.RateLimiter),
	}
	path := "/api/v1/server/administration/security/tokens/123/rotate"
	for attempt := 1; attempt <= 2; attempt++ {
		if !router.allowRequest("POST", path, "192.0.2.4") {
			t.Fatalf("strict token action %d was rejected before the configured limit", attempt)
		}
	}
	if router.allowRequest("POST", path, "192.0.2.4") {
		t.Fatal("strict token actions were allowed above the configured limit")
	}
	if !router.allowRequest("GET", "/profiles", "192.0.2.4") {
		t.Fatal("strict token action limit incorrectly blocked an unrelated read")
	}
}

func TestStrictRateLimitUsesTokenOwnerIdentity(t *testing.T) {
	router := &Router{cfg: &config.Config{RateLimit: config.RateLimitConfig{
		GlobalBurst: 100, Strict: config.RateLimitRule{Requests: 1, Window: 900},
		Write: config.RateLimitRule{Requests: 20, Window: 60},
	}}, limiters: make(map[string]*server.RateLimiter)}
	limits := router.rateLimitConfig()
	path := "/api/v1/server/administration/security/tokens/123/rotate"
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:1", "192.0.2.10", "owner:admin:one"); !allowed {
		t.Fatal("first owner token action was rejected")
	}
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:2", "192.0.2.11", "owner:admin:one"); allowed {
		t.Fatal("second token for the same owner bypassed strict action limit")
	}
}

func TestFileUploadRateLimitUsesPrincipalAndClientIP(t *testing.T) {
	router := &Router{
		cfg: &config.Config{RateLimit: config.RateLimitConfig{
			GlobalBurst: 100,
			FileUpload:  config.RateLimitRule{Requests: 1, Window: 3600},
			Read:        config.RateLimitRule{Requests: 100, Window: 60},
			Write:       config.RateLimitRule{Requests: 100, Window: 60},
		}},
		limiters: make(map[string]*server.RateLimiter),
	}
	limits := router.rateLimitConfig()
	path := "/api/v1/server/uploads/upload"
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:1", "192.0.2.10", "owner:user:1"); !allowed {
		t.Fatal("first principal upload was rejected")
	}
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:1", "192.0.2.10", "owner:user:1"); allowed {
		t.Fatal("same principal and client IP exceeded the upload limit")
	}
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:1", "192.0.2.11", "owner:user:1"); !allowed {
		t.Fatal("a different client IP shared the upload bucket")
	}
	if allowed, _ := router.allowRequestWithConfigUntil(limits, "POST", path, "token:2", "192.0.2.10", "owner:user:2"); !allowed {
		t.Fatal("a different principal shared the upload bucket")
	}
}

func TestAuthFailureCounterBlocksSubsequentRequests(t *testing.T) {
	router := &Router{
		cfg:      &config.Config{RateLimit: config.RateLimitConfig{AuthFailures: config.RateLimitRule{Requests: 2, Window: 900}}},
		limiters: make(map[string]*server.RateLimiter),
	}
	for attempt := 0; attempt < 2; attempt++ {
		router.recordAuthFailure("192.0.2.5")
	}
	lockedOut, resetAt := router.authFailureLockedOut("192.0.2.5")
	if !lockedOut || resetAt.IsZero() {
		t.Fatal("failed authentication limit did not lock the client IP")
	}
}

type rateLimitCacheFake struct {
	allowed bool
	resetAt time.Time
	err     error
	calls   int
	count   int
}

func (cache *rateLimitCacheFake) Health(context.Context) error { return cache.err }
func (cache *rateLimitCacheFake) AllowRate(context.Context, string, int, time.Duration) (bool, time.Time, error) {
	cache.calls++
	return cache.allowed, cache.resetAt, cache.err
}
func (cache *rateLimitCacheFake) RateLimitState(context.Context, string, time.Duration) (int, time.Time, error) {
	return cache.count, cache.resetAt, cache.err
}
func (*rateLimitCacheFake) External() bool       { return true }
func (cache *rateLimitCacheFake) Fallback() bool { return cache.err != nil }
func (*rateLimitCacheFake) Close() error         { return nil }

func TestRateLimitUsesExternalCacheAndFallsBackLocally(t *testing.T) {
	resetAt := time.Now().Add(time.Minute)
	remote := &rateLimitCacheFake{allowed: false, resetAt: resetAt}
	router := &Router{cfg: &config.Config{}, limiters: make(map[string]*server.RateLimiter)}
	router.SetCacheBackend(remote)
	allowed, reset := router.allowRate("read", "192.0.2.20", 1, time.Minute)
	if allowed || !reset.Equal(resetAt) || remote.calls != 1 || len(router.limiters) != 0 {
		t.Fatalf("external result = allowed:%t reset:%v calls:%d local:%d", allowed, reset, remote.calls, len(router.limiters))
	}

	remote.err = errors.New("cache unavailable")
	if allowed, _ := router.allowRate("read", "192.0.2.21", 1, time.Minute); !allowed {
		t.Fatal("first fallback request was rejected")
	}
	if allowed, _ := router.allowRate("read", "192.0.2.21", 1, time.Minute); allowed {
		t.Fatal("local fallback opened the rate limit after cache failure")
	}
	if !router.cacheFallbackWarned.Load() {
		t.Fatal("cache failure did not record that local fallback is active")
	}
}

func TestRateLimitAbuseCountIncludesLocalFallbackAfterCacheRecovery(t *testing.T) {
	remote := &rateLimitCacheFake{err: errors.New("cache unavailable")}
	router := &Router{cfg: &config.Config{}, limiters: make(map[string]*server.RateLimiter)}
	router.SetCacheBackend(remote)
	bucket := rateLimitBucket{group: "read", identity: "192.0.2.24", limit: 1, window: time.Minute}
	for attempt := 0; attempt < 3; attempt++ {
		router.allowRate(bucket.group, bucket.identity, bucket.limit, bucket.window)
	}
	remote.err = nil
	remote.count = 4
	remote.resetAt = time.Now().Add(time.Minute)
	if count := router.rateLimitCount(bucket); count != 7 {
		t.Fatalf("rate-limit abuse count after cache recovery = %v, want external 4 plus local fallback 3", count)
	}
}

func TestAuthFailureLockoutReadsExternalCounter(t *testing.T) {
	resetAt := time.Now().Add(10 * time.Minute)
	remote := &rateLimitCacheFake{count: 2, resetAt: resetAt}
	router := &Router{
		cfg:      &config.Config{RateLimit: config.RateLimitConfig{AuthFailures: config.RateLimitRule{Requests: 2, Window: 900}}},
		limiters: make(map[string]*server.RateLimiter),
	}
	router.SetCacheBackend(remote)
	lockedOut, gotReset := router.authFailureLockedOut("192.0.2.22")
	if !lockedOut || !gotReset.Equal(resetAt) {
		t.Fatalf("external auth lockout = %t reset %v, want true and %v", lockedOut, gotReset, resetAt)
	}
}

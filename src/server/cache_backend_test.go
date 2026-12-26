package server

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func testCacheConfig(cacheType string) config.CacheConfig {
	return config.CacheConfig{
		Type: cacheType, Host: "localhost", Port: 6379, TLSSkipVerify: true,
		PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: "test:", TTL: "1h",
	}
}

func TestMemoryCacheBackendOperationsAndSlidingWindow(t *testing.T) {
	backend, err := NewCacheBackend(testCacheConfig("memory"), t.TempDir())
	if err != nil {
		t.Fatalf("NewCacheBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err := backend.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if err := backend.Set(context.Background(), "key", "value", time.Minute); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if value, exists, err := backend.Get(context.Background(), "key"); err != nil || !exists || value != "value" {
		t.Fatalf("Get = %q, %t, %v", value, exists, err)
	}
	if err := backend.Delete(context.Background(), "key"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, exists, err := backend.Get(context.Background(), "key"); err != nil || exists {
		t.Fatalf("Get after Delete exists=%t err=%v", exists, err)
	}
	if allowed, _, err := backend.AllowRate(context.Background(), "read:192.0.2.1", 2, time.Minute); err != nil || !allowed {
		t.Fatalf("first AllowRate = %t, %v", allowed, err)
	}
	if allowed, _, err := backend.AllowRate(context.Background(), "read:192.0.2.1", 2, time.Minute); err != nil || !allowed {
		t.Fatalf("second AllowRate = %t, %v", allowed, err)
	}
	if allowed, resetAt, err := backend.AllowRate(context.Background(), "read:192.0.2.1", 2, time.Minute); err != nil || allowed || resetAt.IsZero() {
		t.Fatalf("third AllowRate = %t, %v, reset %v", allowed, err, resetAt)
	}
}

func TestMemoryRateLimitDoesNotExtendWindowForRejectedRequests(t *testing.T) {
	backend, err := NewCacheBackend(testCacheConfig("memory"), t.TempDir())
	if err != nil {
		t.Fatalf("NewCacheBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	window := 100 * time.Millisecond
	if allowed, _, err := backend.AllowRate(context.Background(), "auth:192.0.2.2", 1, window); err != nil || !allowed {
		t.Fatalf("first AllowRate = %t, %v", allowed, err)
	}
	time.Sleep(20 * time.Millisecond)
	if allowed, _, err := backend.AllowRate(context.Background(), "auth:192.0.2.2", 1, window); err != nil || allowed {
		t.Fatalf("second AllowRate = %t, %v; want rejected", allowed, err)
	}
	time.Sleep(20 * time.Millisecond)
	if allowed, _, err := backend.AllowRate(context.Background(), "auth:192.0.2.2", 1, window); err != nil || allowed {
		t.Fatalf("third AllowRate = %t, %v; want rejected", allowed, err)
	}
	time.Sleep(70 * time.Millisecond)
	if allowed, _, err := backend.AllowRate(context.Background(), "auth:192.0.2.2", 1, window); err != nil || !allowed {
		t.Fatalf("request after the original event expired = %t, %v; want allowed", allowed, err)
	}
}

func TestMemoryRateLimitStateCountsRejectedRequestsUpToAbuseThreshold(t *testing.T) {
	backend, err := NewCacheBackend(testCacheConfig("memory"), t.TempDir())
	if err != nil {
		t.Fatalf("NewCacheBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	key := "api:192.0.2.3"
	window := time.Minute
	for attempt := 1; attempt <= 15; attempt++ {
		allowed, _, err := backend.AllowRate(context.Background(), key, 1, window)
		if err != nil {
			t.Fatalf("AllowRate attempt %d: %v", attempt, err)
		}
		if allowed != (attempt == 1) {
			t.Fatalf("AllowRate attempt %d = %t", attempt, allowed)
		}
	}
	count, resetAt, err := backend.RateLimitState(context.Background(), key, window)
	if err != nil || count != 10 || resetAt.IsZero() {
		t.Fatalf("RateLimitState = count:%d reset:%v err:%v; want capped count 10", count, resetAt, err)
	}
}

func TestRedisRateLimitStateCountsRejectedRequestsUpToAbuseThreshold(t *testing.T) {
	redisURL := os.Getenv("CASSOCIAL_TEST_REDIS_URL")
	if redisURL == "" {
		t.Skip("CASSOCIAL_TEST_REDIS_URL is not configured")
	}
	cfg := testCacheConfig("redis")
	cfg.URL = redisURL
	backend, err := NewCacheBackend(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("NewCacheBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	key := "api-abuse-test-" + time.Now().UTC().Format("20060102T150405.000000000")
	window := time.Minute
	for attempt := 1; attempt <= 15; attempt++ {
		allowed, _, err := backend.AllowRate(context.Background(), key, 1, window)
		if err != nil {
			t.Fatalf("AllowRate attempt %d: %v", attempt, err)
		}
		if allowed != (attempt == 1) {
			t.Fatalf("AllowRate attempt %d = %t", attempt, allowed)
		}
	}
	count, resetAt, err := backend.RateLimitState(context.Background(), key, window)
	if err != nil || count != 10 || resetAt.IsZero() {
		t.Fatalf("RateLimitState = count:%d reset:%v err:%v; want capped count 10", count, resetAt, err)
	}
}

func TestCacheClientOptionsParseRedisValkeyAndUnixURLs(t *testing.T) {
	configDir := t.TempDir()
	t.Run("valkey URL", func(t *testing.T) {
		cfg := testCacheConfig("valkey")
		cfg.URL = "valkeys://cache-user:cache-password@cache.example.invalid:6380/2"
		options, err := cacheClientOptions(cfg, configDir)
		if err != nil {
			t.Fatalf("cacheClientOptions: %v", err)
		}
		got := options.standalone
		if got.Network != "tcp" || got.Addr != "cache.example.invalid:6380" || got.Username != "cache-user" || got.Password != "cache-password" || got.DB != 2 || got.TLSConfig == nil || !got.TLSConfig.InsecureSkipVerify {
			t.Fatalf("standalone options = %+v", got)
		}
	})
	t.Run("Unix socket URL", func(t *testing.T) {
		cfg := testCacheConfig("valkey")
		cfg.URL = "unix://:cache-password@/run/valkey/valkey.sock?db=2"
		options, err := cacheClientOptions(cfg, configDir)
		if err != nil {
			t.Fatalf("cacheClientOptions: %v", err)
		}
		got := options.standalone
		if got.Network != "unix" || got.Addr != "/run/valkey/valkey.sock" || got.Password != "cache-password" || got.DB != 2 {
			t.Fatalf("Unix socket options = %+v", got)
		}
	})
}

func TestCacheClientOptionsUseSharedBooleanParserForTLS(t *testing.T) {
	cfg := testCacheConfig("redis")
	cfg.URL = "redis://cache.example.invalid:6379/0?tls=yes"
	options, err := cacheClientOptions(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("cacheClientOptions: %v", err)
	}
	if options.standalone.TLSConfig == nil {
		t.Fatal("TLS option tls=yes did not enable TLS")
	}
}

func TestCacheClusterCanUseConfiguredNodesWithoutSingleHost(t *testing.T) {
	cfg := testCacheConfig("redis")
	cfg.Host = ""
	cfg.Cluster = true
	cfg.ClusterNodes = []string{"cache-1.example.invalid:6379", "cache-2.example.invalid:6379"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate cluster config: %v", err)
	}
	options, err := cacheClientOptions(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("cacheClientOptions: %v", err)
	}
	if options.clusterOptions == nil || len(options.clusterOptions.Addrs) != 2 {
		t.Fatalf("cluster options = %+v", options.clusterOptions)
	}
}

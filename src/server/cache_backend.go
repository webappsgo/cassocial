package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/cassocial/src/config"
)

var ErrCacheDisabled = errors.New("cache is disabled")

// CacheBackend provides prefixed memory or Valkey/Redis operations.
type CacheBackend struct {
	client    redis.UniversalClient
	config    config.CacheConfig
	prefix    string
	ttl       time.Duration
	external  bool
	fallback  atomic.Bool
	mu        sync.Mutex
	values    map[string]cacheValue
	sequence  atomic.Uint64
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

type cacheValue struct {
	value     string
	expiresAt time.Time
}

// Cache is the shared backend contract used by request handling and health checks.
type Cache interface {
	Health(context.Context) error
	AllowRate(context.Context, string, int, time.Duration) (bool, time.Time, error)
	RateLimitState(context.Context, string, time.Duration) (int, time.Time, error)
	External() bool
	Fallback() bool
	Close() error
}

// NewCacheBackend creates the configured local or external cache client.
func NewCacheBackend(cfg config.CacheConfig, configDir string) (*CacheBackend, error) {
	if cfg.Type == "" {
		cfg.Type = "memory"
		cfg.Host = "localhost"
		cfg.Port = 6379
		cfg.TLSSkipVerify = true
		cfg.PoolSize = 10
		cfg.MinIdle = 2
		cfg.Timeout = "5s"
		cfg.Prefix = config.ProjectName + ":"
		cfg.TTL = "1h"
		cfg.ClusterNodes = []string{}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ttl, err := time.ParseDuration(cfg.TTL)
	if err != nil || ttl <= 0 {
		return nil, fmt.Errorf("invalid cache TTL")
	}
	backend := &CacheBackend{config: cfg, prefix: cfg.Prefix, ttl: ttl, values: make(map[string]cacheValue)}
	if backend.prefix == "" {
		backend.prefix = config.ProjectName + ":"
	}
	if cfg.Type == "none" || cfg.Type == "memory" {
		if cfg.Type == "memory" {
			backend.stop = make(chan struct{})
			backend.done = make(chan struct{})
			go func() {
				defer close(backend.done)
				backend.cleanupMemory()
			}()
		}
		return backend, nil
	}
	options, err := cacheClientOptions(cfg, configDir)
	if err != nil {
		return nil, err
	}
	if cfg.Cluster {
		backend.client = redis.NewClusterClient(options.clusterOptions)
	} else {
		backend.client = redis.NewClient(options.standalone)
	}
	backend.external = true
	return backend, nil
}

type cacheOptions struct {
	standalone     *redis.Options
	clusterOptions *redis.ClusterOptions
}

// cacheClientOptions converts the configured URL or individual fields without exposing credentials.
func cacheClientOptions(cfg config.CacheConfig, configDir string) (cacheOptions, error) {
	connection := cfg.ConnectionString()
	parsed := &url.URL{}
	var err error
	if connection != "" {
		parsed, err = url.Parse(connection)
		if err != nil {
			return cacheOptions{}, fmt.Errorf("invalid cache connection URL")
		}
	}
	network := "tcp"
	host := cfg.Host
	port := cfg.Port
	username := cfg.Username
	password := cfg.Password
	database := cfg.DB
	tlsEnabled := cfg.TLS
	if connection != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "unix" {
			network = "unix"
			host = parsed.Path
			if parsed.User != nil {
				username = parsed.User.Username()
				if parsedPassword, hasPassword := parsed.User.Password(); hasPassword {
					password = parsedPassword
				} else if username != "" {
					password = username
					username = ""
				}
			}
			if value := parsed.Query().Get("db"); value != "" {
				database, err = strconv.Atoi(value)
				if err != nil || database < 0 {
					return cacheOptions{}, fmt.Errorf("invalid cache database index")
				}
			}
		} else {
			host = parsed.Hostname()
			if parsed.Port() != "" {
				port, err = strconv.Atoi(parsed.Port())
				if err != nil || port < 1 || port > 65535 {
					return cacheOptions{}, fmt.Errorf("invalid cache port")
				}
			}
			if parsed.User != nil {
				username = parsed.User.Username()
				if parsedPassword, hasPassword := parsed.User.Password(); hasPassword {
					password = parsedPassword
				} else if username != "" {
					password = username
					username = ""
				}
			}
			if path := strings.TrimPrefix(parsed.Path, "/"); path != "" {
				database, err = strconv.Atoi(path)
				if err != nil || database < 0 {
					return cacheOptions{}, fmt.Errorf("invalid cache database index")
				}
			}
			if value := parsed.Query().Get("db"); value != "" {
				database, err = strconv.Atoi(value)
				if err != nil || database < 0 {
					return cacheOptions{}, fmt.Errorf("invalid cache database index")
				}
			}
		}
		if value := parsed.Query().Get("tls"); value != "" {
			tlsEnabled, err = config.ParseBool(value, false)
			if err != nil {
				return cacheOptions{}, fmt.Errorf("invalid cache TLS option")
			}
		}
		if scheme == "rediss" || scheme == "valkeys" {
			tlsEnabled = true
		}
	}
	if strings.HasPrefix(host, "unix://") {
		parsedSocket, parseErr := url.Parse(host)
		if parseErr != nil || parsedSocket.Scheme != "unix" || !filepath.IsAbs(parsedSocket.Path) || parsedSocket.Host != "" {
			return cacheOptions{}, fmt.Errorf("invalid cache Unix socket path")
		}
		network = "unix"
		host = parsedSocket.Path
	}
	if network == "tcp" && cfg.Cluster && len(cfg.ClusterNodes) > 0 && connection == "" {
		host = ""
	} else if network == "tcp" {
		if host == "" || port < 1 || port > 65535 {
			return cacheOptions{}, fmt.Errorf("cache host and port are required")
		}
		host = net.JoinHostPort(host, strconv.Itoa(port))
	} else if !filepath.IsAbs(host) {
		return cacheOptions{}, fmt.Errorf("cache Unix socket path must be absolute")
	}
	if cfg.Cluster && database != 0 {
		return cacheOptions{}, fmt.Errorf("redis cluster supports only cache database zero")
	}
	tlsConfig, err := cacheTLSConfig(cfg, configDir, tlsEnabled)
	if err != nil {
		return cacheOptions{}, err
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil || timeout <= 0 {
		return cacheOptions{}, fmt.Errorf("invalid cache timeout")
	}
	if cfg.Cluster {
		addrs := append([]string(nil), cfg.ClusterNodes...)
		if len(addrs) == 0 && connection != "" && network == "tcp" {
			addrs = []string{host}
		}
		if len(addrs) == 0 {
			return cacheOptions{}, fmt.Errorf("cache cluster nodes are required")
		}
		return cacheOptions{clusterOptions: &redis.ClusterOptions{
			Addrs: addrs, Username: username, Password: password,
			PoolSize: cfg.PoolSize, MinIdleConns: cfg.MinIdle,
			DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
			TLSConfig: tlsConfig,
		}}, nil
	}
	return cacheOptions{standalone: &redis.Options{
		Network: network, Addr: host, Username: username, Password: password, DB: database,
		PoolSize: cfg.PoolSize, MinIdleConns: cfg.MinIdle,
		DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
		TLSConfig: tlsConfig,
	}}, nil
}

// cacheTLSConfig loads configured certificate material only from configDir/ssl.
func cacheTLSConfig(cfg config.CacheConfig, configDir string, enabled bool) (*tls.Config, error) {
	if !enabled && cfg.TLSCA == "" && cfg.TLSCert == "" && cfg.TLSKey == "" {
		return nil, nil
	}
	if !enabled {
		return nil, fmt.Errorf("cache TLS files require TLS to be enabled")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.TLSSkipVerify}
	if cfg.TLSCA != "" {
		caPath, err := cacheTLSFile(configDir, cfg.TLSCA)
		if err != nil {
			return nil, err
		}
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read cache TLS CA file: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("cache TLS CA file contains no certificates")
		}
		config.RootCAs = roots
		config.InsecureSkipVerify = false
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, fmt.Errorf("cache TLS certificate and key must be set together")
	}
	if cfg.TLSCert != "" {
		certPath, err := cacheTLSFile(configDir, cfg.TLSCert)
		if err != nil {
			return nil, err
		}
		keyPath, err := cacheTLSFile(configDir, cfg.TLSKey)
		if err != nil {
			return nil, err
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load cache TLS client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

// cacheTLSFile confines cache TLS paths to the config SSL directory.
func cacheTLSFile(configDir, name string) (string, error) {
	root, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", fmt.Errorf("resolve cache TLS directory: %w", err)
	}
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve cache TLS file: %w", err)
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("cache TLS file must be inside the config SSL directory")
	}
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	resolvedPath, pathErr := filepath.EvalSymlinks(path)
	if rootErr == nil && pathErr == nil {
		resolvedRel, relErr := filepath.Rel(resolvedRoot, resolvedPath)
		if relErr != nil || resolvedRel == ".." || strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("cache TLS file must be inside the config SSL directory")
		}
	}
	return path, nil
}

// External reports whether this backend uses a remote cache service.
func (b *CacheBackend) External() bool {
	return b != nil && b.external
}

// Fallback reports whether the most recent external operation failed.
func (b *CacheBackend) Fallback() bool {
	return b != nil && b.external && b.fallback.Load()
}

// Key applies the configured application namespace to a cache key.
func (b *CacheBackend) Key(key string) string {
	if b == nil {
		return key
	}
	return b.prefix + key
}

// Set stores a cache value with the configured default TTL when ttl is omitted.
func (b *CacheBackend) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if b == nil || b.config.Type == "none" {
		return ErrCacheDisabled
	}
	if ttl <= 0 {
		ttl = b.ttl
	}
	key = b.Key(key)
	if b.client != nil {
		err := b.client.Set(ctx, key, value, ttl).Err()
		b.fallback.Store(err != nil)
		return err
	}
	b.mu.Lock()
	b.values[key] = cacheValue{value: value, expiresAt: time.Now().Add(ttl)}
	b.mu.Unlock()
	return nil
}

// Get returns the stored value and whether it exists.
func (b *CacheBackend) Get(ctx context.Context, key string) (string, bool, error) {
	if b == nil || b.config.Type == "none" {
		return "", false, ErrCacheDisabled
	}
	key = b.Key(key)
	if b.client != nil {
		value, err := b.client.Get(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			b.fallback.Store(false)
			return "", false, nil
		}
		if err != nil {
			b.fallback.Store(true)
			return "", false, err
		}
		b.fallback.Store(false)
		return value, true, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	entry, exists := b.values[key]
	if !exists {
		return "", false, nil
	}
	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		delete(b.values, key)
		return "", false, nil
	}
	return entry.value, true, nil
}

// Delete removes one cache key.
func (b *CacheBackend) Delete(ctx context.Context, key string) error {
	if b == nil || b.config.Type == "none" {
		return ErrCacheDisabled
	}
	key = b.Key(key)
	if b.client != nil {
		err := b.client.Del(ctx, key).Err()
		b.fallback.Store(err != nil)
		return err
	}
	b.mu.Lock()
	delete(b.values, key)
	b.mu.Unlock()
	return nil
}

// Health performs the same short-lived SET/GET/DEL cache probe used by healthz.
func (b *CacheBackend) Health(ctx context.Context) (healthErr error) {
	if b == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	value, err := randomCacheValue()
	if err != nil {
		return fmt.Errorf("create cache health probe value: %w", err)
	}
	if b.config.Type == "none" {
		key := b.Key("healthz:probe")
		b.mu.Lock()
		b.values[key] = cacheValue{value: value, expiresAt: time.Now().Add(time.Second)}
		got := b.values[key]
		delete(b.values, key)
		b.mu.Unlock()
		if got.value != value || !got.expiresAt.After(time.Now()) {
			return fmt.Errorf("in-process cache health probe value did not match")
		}
		return nil
	}
	if err := b.Set(ctx, "healthz:probe", value, time.Second); err != nil {
		return err
	}
	defer func() {
		if err := b.Delete(ctx, "healthz:probe"); err != nil {
			if b.external {
				b.fallback.Store(true)
			}
			if healthErr == nil {
				healthErr = err
			}
		}
		if b.external && healthErr != nil {
			b.fallback.Store(true)
		}
	}()
	got, exists, err := b.Get(ctx, "healthz:probe")
	if err != nil {
		return err
	}
	if !exists || got != value {
		b.fallback.Store(b.external)
		return fmt.Errorf("cache health probe value did not match")
	}
	b.fallback.Store(false)
	return nil
}

// AllowRate atomically applies a sliding-window limit and retains bounded denied counts.
func (b *CacheBackend) AllowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Time, error) {
	if b == nil || b.config.Type == "none" {
		return false, time.Time{}, ErrCacheDisabled
	}
	if limit < 1 || window <= 0 {
		return false, time.Time{}, fmt.Errorf("rate limit and window must be positive")
	}
	key = b.Key("rate:" + key)
	rejectedKey := b.Key("rate-rejected:" + key)
	now := time.Now()
	cutoff := now.Add(-window).UnixMilli()
	if b.client != nil {
		member, err := b.nextMember()
		if err != nil {
			return false, time.Time{}, err
		}
		result, err := redisRateLimitScript.Run(ctx, b.client, []string{key, rejectedKey}, cutoff, now.UnixMilli(), member, window.Milliseconds(), limit, limit*10).Slice()
		if err != nil {
			b.fallback.Store(true)
			return false, time.Time{}, err
		}
		if len(result) != 3 {
			b.fallback.Store(true)
			return false, time.Time{}, fmt.Errorf("cache returned an invalid rate limit result")
		}
		allowed, allowedErr := redisInt64(result[0])
		oldest, oldestErr := redisInt64(result[2])
		if allowedErr != nil || oldestErr != nil {
			b.fallback.Store(true)
			return false, time.Time{}, fmt.Errorf("cache returned an invalid rate limit result")
		}
		b.fallback.Store(false)
		return allowed == 1, time.UnixMilli(oldest).Add(window), nil
	}
	return b.allowMemoryRateLimit(key, rejectedKey, limit, window, now)
}

// RateLimitState reads allowed and capped denied counts without consuming a request.
func (b *CacheBackend) RateLimitState(ctx context.Context, key string, window time.Duration) (int, time.Time, error) {
	if b == nil || b.config.Type == "none" {
		return 0, time.Time{}, ErrCacheDisabled
	}
	if window <= 0 {
		return 0, time.Time{}, fmt.Errorf("rate-limit window must be positive")
	}
	key = b.Key("rate:" + key)
	rejectedKey := b.Key("rate-rejected:" + key)
	now := time.Now()
	cutoff := now.Add(-window).UnixMilli()
	if b.client != nil {
		result, err := redisRateLimitStateScript.Run(ctx, b.client, []string{key, rejectedKey}, cutoff).Slice()
		if err != nil {
			b.fallback.Store(true)
			return 0, time.Time{}, err
		}
		if len(result) != 2 {
			b.fallback.Store(true)
			return 0, time.Time{}, fmt.Errorf("cache returned an invalid rate-limit state")
		}
		count, countErr := redisInt64(result[0])
		oldest, oldestErr := redisInt64(result[1])
		if countErr != nil || oldestErr != nil {
			b.fallback.Store(true)
			return 0, time.Time{}, fmt.Errorf("cache returned an invalid rate-limit state")
		}
		b.fallback.Store(false)
		if count == 0 {
			return 0, time.Time{}, nil
		}
		return int(count), time.UnixMilli(oldest).Add(window), nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	allowed := b.rateEventsLocked(key, now, window)
	rejected := b.rateEventsLocked(rejectedKey, now, window)
	if len(allowed)+len(rejected) == 0 {
		return 0, time.Time{}, nil
	}
	oldest := allowed
	if len(oldest) == 0 || len(rejected) > 0 && rejected[0].Before(oldest[0]) {
		oldest = rejected
	}
	return len(allowed) + len(rejected), oldest[0].Add(window), nil
}

var redisRateLimitScript = redis.NewScript(`
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
local allowed_count = redis.call('ZCARD', KEYS[1])
local rejected_count = redis.call('ZCARD', KEYS[2])
local count = allowed_count + rejected_count
local allowed = 0
if allowed_count < tonumber(ARGV[5]) then
  redis.call('ZADD', KEYS[1], ARGV[2], ARGV[3])
  allowed = 1
  count = count + 1
elseif count < tonumber(ARGV[6]) then
  redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])
  count = count + 1
end
redis.call('PEXPIRE', KEYS[1], ARGV[4])
redis.call('PEXPIRE', KEYS[2], ARGV[4])
local first = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
return {allowed, count, tonumber(first[2])}
`)

var redisRateLimitStateScript = redis.NewScript(`
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
local count = redis.call('ZCARD', KEYS[1]) + redis.call('ZCARD', KEYS[2])
local allowed_first = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
local rejected_first = redis.call('ZRANGE', KEYS[2], 0, 0, 'WITHSCORES')
local oldest = 0
if #allowed_first > 0 then oldest = tonumber(allowed_first[2]) end
if #rejected_first > 0 and (oldest == 0 or tonumber(rejected_first[2]) < oldest) then oldest = tonumber(rejected_first[2]) end
return {count, oldest}
`)

// allowMemoryRateLimit applies the same sliding-window policy without a remote service.
func (b *CacheBackend) allowMemoryRateLimit(key, rejectedKey string, limit int, window time.Duration, now time.Time) (bool, time.Time, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	events := b.rateEventsLocked(key, now, window)
	rejected := b.rateEventsLocked(rejectedKey, now, window)
	allowed := len(events) < limit
	if allowed {
		events = append(events, now)
	} else {
		if len(events)+len(rejected) < limit*10 {
			rejected = append(rejected, now)
		}
		reset := events[0].Add(window)
		b.values[key] = cacheValue{value: encodeRateEvents(events), expiresAt: reset}
		if len(rejected) > 0 {
			b.values[rejectedKey] = cacheValue{value: encodeRateEvents(rejected), expiresAt: rejected[0].Add(window)}
		}
		return false, reset, nil
	}
	reset := events[0].Add(window)
	b.values[key] = cacheValue{value: encodeRateEvents(events), expiresAt: reset}
	if len(rejected) > 0 {
		b.values[rejectedKey] = cacheValue{value: encodeRateEvents(rejected), expiresAt: rejected[0].Add(window)}
	}
	return true, reset, nil
}

func (b *CacheBackend) rateEventsLocked(key string, now time.Time, window time.Duration) []time.Time {
	entry, exists := b.values[key]
	if !exists {
		return nil
	}
	events, valid := decodeRateEvents(entry.value)
	if !valid {
		delete(b.values, key)
		return nil
	}
	retained := events[:0]
	for _, event := range events {
		if event.After(now.Add(-window)) {
			retained = append(retained, event)
		}
	}
	if len(retained) == 0 {
		delete(b.values, key)
		return nil
	}
	b.values[key] = cacheValue{value: encodeRateEvents(retained), expiresAt: retained[0].Add(window)}
	return retained
}

// encodeRateEvents stores sorted Unix nanosecond values for local sliding windows.
func encodeRateEvents(events []time.Time) string {
	values := make([]string, 0, len(events))
	for _, event := range events {
		values = append(values, strconv.FormatInt(event.UnixNano(), 10))
	}
	return strings.Join(values, ",")
}

// decodeRateEvents restores local sliding-window timestamps.
func decodeRateEvents(value string) ([]time.Time, bool) {
	parts := strings.Split(value, ",")
	events := make([]time.Time, 0, len(parts))
	for _, part := range parts {
		nanoseconds, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, false
		}
		events = append(events, time.Unix(0, nanoseconds))
	}
	return events, true
}

// nextMember returns a collision-resistant sorted-set member for concurrent requests.
func (b *CacheBackend) nextMember() (string, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("create cache rate limit event id: %w", err)
	}
	sequence := b.sequence.Add(1)
	return strconv.FormatInt(time.Now().UnixNano(), 10) + ":" + strconv.FormatUint(sequence, 10) + ":" + hex.EncodeToString(random[:]), nil
}

// redisInt64 converts the integer reply formats used by go-redis scripts.
func redisInt64(value any) (int64, error) {
	switch number := value.(type) {
	case int64:
		return number, nil
	case string:
		return strconv.ParseInt(number, 10, 64)
	case []byte:
		return strconv.ParseInt(string(number), 10, 64)
	case float64:
		return int64(number), nil
	default:
		return 0, fmt.Errorf("unexpected Redis integer type %T", value)
	}
}

// Close releases the external cache connection pool.
func (b *CacheBackend) Close() error {
	if b == nil {
		return nil
	}
	var closeErr error
	b.closeOnce.Do(func() {
		if b.stop != nil {
			close(b.stop)
			<-b.done
		}
		if b.client != nil {
			closeErr = b.client.Close()
		}
	})
	return closeErr
}

func (b *CacheBackend) cleanupMemory() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-b.stop:
			return
		case now := <-ticker.C:
			b.mu.Lock()
			for key, entry := range b.values {
				if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
					delete(b.values, key)
				}
			}
			b.mu.Unlock()
		}
	}
}

// randomCacheValue generates an unpredictable temporary health-probe value.
func randomCacheValue() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

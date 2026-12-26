package server

import (
	"math"
	"sync"
	"time"
)

const maxRateLimitEntries = 100000

// RateLimiter implements a bounded, weighted sliding-window counter.
type RateLimiter struct {
	mu              sync.Mutex
	requests        map[string]*rateLimitEntry
	limit           int
	window          time.Duration
	cleanupInterval time.Duration
	stop            chan struct{}
	done            chan struct{}
	stopOnce        sync.Once
}

type rateLimitEntry struct {
	count       int
	prevCount   int
	windowStart time.Time
	updatedAt   time.Time
}

// RateLimitSnapshot is the durable state needed to restore one counter.
type RateLimitSnapshot struct {
	Identifier  string
	Count       int
	PrevCount   int
	WindowStart time.Time
	UpdatedAt   time.Time
}

// NewRateLimiter creates a rate limiter with periodic expiration cleanup.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		requests:        make(map[string]*rateLimitEntry),
		limit:           limit,
		window:          window,
		cleanupInterval: time.Minute * 5,
		stop:            make(chan struct{}),
		done:            make(chan struct{}),
	}
	go rl.cleanupLoop()
	return rl
}

// Configure applies the active rule to existing counters without clearing their history.
func (rl *RateLimiter) Configure(limit int, window time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.limit = limit
	rl.window = window
	now := time.Now()
	for identifier, entry := range rl.requests {
		rl.advance(entry, now)
		if entry.count == 0 && entry.prevCount == 0 {
			delete(rl.requests, identifier)
		}
	}
}

// Allow counts the request before deciding whether it fits the weighted window.
func (rl *RateLimiter) Allow(identifier string) bool {
	return rl.allowAt(identifier, time.Now())
}

func (rl *RateLimiter) allowAt(identifier string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.limit <= 0 || rl.window <= 0 {
		return true
	}
	entry := rl.entry(identifier, now)
	rl.advance(entry, now)
	if entry.count < int(^uint(0)>>1) {
		entry.count++
	}
	entry.updatedAt = now
	return rl.weightedCount(entry, now) <= float64(rl.limit)
}

func (rl *RateLimiter) entry(identifier string, now time.Time) *rateLimitEntry {
	entry := rl.requests[identifier]
	if entry != nil {
		return entry
	}
	if len(rl.requests) >= maxRateLimitEntries {
		var oldestIdentifier string
		var oldest time.Time
		for key, candidate := range rl.requests {
			if oldest.IsZero() || candidate.updatedAt.Before(oldest) {
				oldestIdentifier = key
				oldest = candidate.updatedAt
			}
		}
		delete(rl.requests, oldestIdentifier)
	}
	start := windowStart(now, rl.window)
	entry = &rateLimitEntry{windowStart: start, updatedAt: now}
	rl.requests[identifier] = entry
	return entry
}

func windowStart(now time.Time, window time.Duration) time.Time {
	return time.Unix(0, (now.UnixNano()/int64(window))*int64(window)).UTC()
}

func (rl *RateLimiter) advance(entry *rateLimitEntry, now time.Time) {
	if rl.window <= 0 {
		return
	}
	if entry.windowStart.IsZero() {
		entry.windowStart = windowStart(now, rl.window)
		return
	}
	if now.Before(entry.windowStart.Add(rl.window)) {
		return
	}
	periods := int(now.Sub(entry.windowStart) / rl.window)
	if periods == 1 {
		entry.prevCount = entry.count
	} else {
		entry.prevCount = 0
	}
	entry.count = 0
	entry.windowStart = entry.windowStart.Add(time.Duration(periods) * rl.window)
}

func (rl *RateLimiter) weightedCount(entry *rateLimitEntry, now time.Time) float64 {
	elapsed := now.Sub(entry.windowStart)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed > rl.window {
		elapsed = rl.window
	}
	return float64(entry.prevCount)*(1-float64(elapsed)/float64(rl.window)) + float64(entry.count)
}

// Reset removes one client's counter.
func (rl *RateLimiter) Reset(identifier string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.requests, identifier)
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(rl.cleanupInterval)
	defer ticker.Stop()
	if rl.done != nil {
		defer close(rl.done)
	}
	for {
		select {
		case <-ticker.C:
			rl.cleanup()
		case <-rl.stop:
			return
		}
	}
}

// Close stops the limiter's expiration worker and waits for it to exit.
func (rl *RateLimiter) Close() {
	if rl == nil || rl.stop == nil {
		return
	}
	rl.stopOnce.Do(func() { close(rl.stop) })
	<-rl.done
}

func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.window <= 0 {
		return
	}
	now := time.Now()
	for identifier, entry := range rl.requests {
		rl.advance(entry, now)
		if entry.count == 0 && entry.prevCount == 0 {
			delete(rl.requests, identifier)
		}
	}
}

// GetRemaining returns the whole-request budget remaining in the weighted window.
func (rl *RateLimiter) GetRemaining(identifier string) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	entry := rl.requests[identifier]
	if entry == nil || rl.limit <= 0 || rl.window <= 0 {
		return rl.limit
	}
	now := time.Now()
	rl.advance(entry, now)
	remaining := int(math.Floor(float64(rl.limit) - rl.weightedCount(entry, now)))
	if remaining < 0 {
		return 0
	}
	return remaining
}

// GetCount returns the weighted request count in the active sliding window.
func (rl *RateLimiter) GetCount(identifier string) float64 {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	entry := rl.requests[identifier]
	if entry == nil || rl.window <= 0 {
		return 0
	}
	now := time.Now()
	rl.advance(entry, now)
	return rl.weightedCount(entry, now)
}

// GetResetTime returns the end of the current fixed window.
func (rl *RateLimiter) GetResetTime(identifier string) time.Time {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	entry := rl.requests[identifier]
	if entry == nil || rl.window <= 0 {
		return time.Now().Add(rl.window)
	}
	now := time.Now()
	rl.advance(entry, now)
	return entry.windowStart.Add(rl.window)
}

// Snapshot returns current and previous window counters for persistence.
func (rl *RateLimiter) Snapshot(now time.Time) []RateLimitSnapshot {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.window <= 0 {
		return nil
	}
	snapshots := make([]RateLimitSnapshot, 0, len(rl.requests))
	for identifier, entry := range rl.requests {
		rl.advance(entry, now)
		if entry.count == 0 && entry.prevCount == 0 {
			delete(rl.requests, identifier)
			continue
		}
		snapshots = append(snapshots, RateLimitSnapshot{Identifier: identifier, Count: entry.count, PrevCount: entry.prevCount, WindowStart: entry.windowStart, UpdatedAt: entry.updatedAt})
	}
	return snapshots
}

// Restore loads a persisted counter into the limiter without consuming a request.
func (rl *RateLimiter) Restore(snapshot RateLimitSnapshot, now time.Time) {
	if snapshot.Identifier == "" || snapshot.WindowStart.IsZero() || snapshot.UpdatedAt.IsZero() || snapshot.Count < 0 || snapshot.PrevCount < 0 {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.window <= 0 || now.Sub(snapshot.UpdatedAt) >= 2*rl.window {
		return
	}
	entry := &rateLimitEntry{count: snapshot.Count, prevCount: snapshot.PrevCount, windowStart: snapshot.WindowStart, updatedAt: snapshot.UpdatedAt}
	rl.advance(entry, now)
	if len(rl.requests) >= maxRateLimitEntries {
		var oldestIdentifier string
		var oldest time.Time
		for key, candidate := range rl.requests {
			if oldest.IsZero() || candidate.updatedAt.Before(oldest) {
				oldestIdentifier = key
				oldest = candidate.updatedAt
			}
		}
		delete(rl.requests, oldestIdentifier)
	}
	rl.requests[snapshot.Identifier] = entry
}

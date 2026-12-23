package server

import (
	"sync"
	"time"
)

// RateLimiter implements a simple in-memory rate limiter
type RateLimiter struct {
	mu              sync.Mutex
	requests        map[string]*rateLimitEntry
	limit           int           // Maximum requests allowed
	window          time.Duration // Time window for rate limiting
	cleanupInterval time.Duration // Cleanup interval
}

type rateLimitEntry struct {
	count     int
	requests  []time.Time
	resetTime time.Time
}

// NewRateLimiter creates a new RateLimiter
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		requests:        make(map[string]*rateLimitEntry),
		limit:           limit,
		window:          window,
		cleanupInterval: time.Minute * 5,
	}

	// Start cleanup goroutine
	go rl.cleanupLoop()

	return rl
}

// Configure changes the active rule and starts a fresh window for every client.
func (rl *RateLimiter) Configure(limit int, window time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.limit = limit
	rl.window = window
	rl.requests = make(map[string]*rateLimitEntry)
}

// Allow checks if a request from the given identifier is allowed
func (rl *RateLimiter) Allow(identifier string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()

	entry := rl.requests[identifier]
	if entry == nil {
		entry = &rateLimitEntry{}
		rl.requests[identifier] = entry
	}
	rl.pruneEntry(entry, now)
	if entry.count >= rl.limit {
		return false
	}
	entry.requests = append(entry.requests, now)
	entry.count = len(entry.requests)
	entry.resetTime = entry.requests[0].Add(rl.window)
	return true
}

func (rl *RateLimiter) pruneEntry(entry *rateLimitEntry, now time.Time) {
	cutoff := now.Add(-rl.window)
	firstValid := 0
	for firstValid < len(entry.requests) && !entry.requests[firstValid].After(cutoff) {
		firstValid++
	}
	if firstValid > 0 {
		entry.requests = append([]time.Time(nil), entry.requests[firstValid:]...)
	}
	entry.count = len(entry.requests)
	if entry.count == 0 {
		entry.resetTime = time.Time{}
	} else {
		entry.resetTime = entry.requests[0].Add(rl.window)
	}
}

// Reset resets the rate limit for a given identifier
func (rl *RateLimiter) Reset(identifier string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.requests, identifier)
}

// cleanupLoop periodically removes old entries
func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(rl.cleanupInterval)
	defer ticker.Stop()

	for range ticker.C {
		rl.cleanup()
	}
}

// cleanup removes expired entries from the rate limiter
func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	for identifier, entry := range rl.requests {
		rl.pruneEntry(entry, now)
		if entry.count == 0 {
			delete(rl.requests, identifier)
		}
	}
}

// GetRemaining returns the remaining requests for an identifier
func (rl *RateLimiter) GetRemaining(identifier string) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	entry := rl.requests[identifier]
	if entry == nil {
		return rl.limit
	}

	now := time.Now()
	rl.pruneEntry(entry, now)
	if entry.count == 0 {
		return rl.limit
	}

	remaining := rl.limit - entry.count
	if remaining < 0 {
		return 0
	}

	return remaining
}

// GetResetTime returns the reset time for an identifier
func (rl *RateLimiter) GetResetTime(identifier string) time.Time {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	entry := rl.requests[identifier]
	if entry == nil {
		return time.Now().Add(rl.window)
	}
	rl.pruneEntry(entry, time.Now())
	if entry.count == 0 {
		return time.Now().Add(rl.window)
	}
	return entry.resetTime
}

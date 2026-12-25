package handler

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	rateLimitFlushInterval        = 30 * time.Second
	maxPersistedRateLimitCounters = 100000
)

// StartWorkers loads durable local counters and starts their bounded flush loop.
func (rt *Router) StartWorkers() error {
	if rt == nil || rt.db == nil {
		return fmt.Errorf("rate-limit persistence requires a database")
	}
	rt.rateLimitWorkerStart.Do(func() {
		retention := 2 * maximumRateLimitWindow(rt.rateLimitConfig())
		cutoff := time.Now().UTC().Add(-retention).Unix()
		counters, err := rt.db.LoadRateLimitCounters(cutoff, maxPersistedRateLimitCounters)
		if err != nil {
			rt.rateLimitWorkerStartErr = err
			return
		}
		rt.limitersMu.Lock()
		rt.persistedRateLimits = make(map[string]store.RateLimitCounter, len(counters))
		for _, counter := range counters {
			rt.persistedRateLimits[counter.Key] = counter
		}
		rt.limitersMu.Unlock()
		rt.rateLimitWorkerStop = make(chan struct{})
		rt.rateLimitWorkerDone = make(chan error, 1)
		go rt.rateLimitFlushLoop()
	})
	if rt.rateLimitWorkerStartErr != nil {
		return fmt.Errorf("load durable rate-limit counters: %w", rt.rateLimitWorkerStartErr)
	}
	return nil
}

func (rt *Router) rateLimitFlushLoop() {
	ticker := time.NewTicker(rateLimitFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := rt.flushRateLimitCounters(); err != nil {
				log.Printf("WARN: persist rate-limit counters: %v", err)
			}
		case <-rt.rateLimitWorkerStop:
			rt.rateLimitWorkerDone <- rt.flushRateLimitCounters()
			close(rt.rateLimitWorkerDone)
			return
		}
	}
}

func (rt *Router) flushRateLimitCounters() error {
	now := time.Now().UTC()
	rt.limitersMu.Lock()
	limiters := make(map[string]*server.RateLimiter, len(rt.limiters))
	for group, limiter := range rt.limiters {
		limiters[group] = limiter
	}
	rt.limitersMu.Unlock()

	counters := make([]store.RateLimitCounter, 0)
	for group, limiter := range limiters {
		for _, snapshot := range limiter.Snapshot(now) {
			counters = append(counters, store.RateLimitCounter{
				Key:         rateLimitCounterKey(group, snapshot.Identifier),
				Count:       snapshot.Count,
				PrevCount:   snapshot.PrevCount,
				WindowStart: snapshot.WindowStart.Unix(),
				UpdatedAt:   snapshot.UpdatedAt.Unix(),
			})
		}
	}
	retention := 2 * maximumRateLimitWindow(rt.rateLimitConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	expireBefore := now.Add(-retention).Unix()
	if err := rt.db.SaveRateLimitCounters(ctx, counters, expireBefore); err != nil {
		return err
	}
	rt.limitersMu.Lock()
	for key, counter := range rt.persistedRateLimits {
		if counter.WindowStart <= expireBefore {
			delete(rt.persistedRateLimits, key)
		}
	}
	rt.limitersMu.Unlock()
	return nil
}

func (rt *Router) localRateLimiter(group string, identifier string, limit int, window time.Duration) *server.RateLimiter {
	rt.limitersMu.Lock()
	defer rt.limitersMu.Unlock()
	limiter := rt.limiters[group]
	if limiter == nil {
		limiter = server.NewRateLimiter(limit, window)
		rt.limiters[group] = limiter
	}
	if rt.persistedRateLimits != nil {
		key := rateLimitCounterKey(group, identifier)
		if counter, ok := rt.persistedRateLimits[key]; ok {
			restoreRateLimitCounter(limiter, identifier, counter)
			delete(rt.persistedRateLimits, key)
		}
	}
	return limiter
}

func (rt *Router) hasLocalRateCounter(group, identifier string) bool {
	rt.limitersMu.Lock()
	defer rt.limitersMu.Unlock()
	if rt.limiters[group] != nil {
		return true
	}
	_, ok := rt.persistedRateLimits[rateLimitCounterKey(group, identifier)]
	return ok
}

func restoreRateLimitCounter(limiter *server.RateLimiter, identifier string, counter store.RateLimitCounter) {
	limiter.Restore(server.RateLimitSnapshot{
		Identifier:  identifier,
		Count:       counter.Count,
		PrevCount:   counter.PrevCount,
		WindowStart: time.Unix(counter.WindowStart, 0).UTC(),
		UpdatedAt:   time.Unix(counter.UpdatedAt, 0).UTC(),
	}, time.Now().UTC())
}

func rateLimitCounterKey(group, identifier string) string {
	return group + ":" + identifier
}

func maximumRateLimitWindow(limits config.RateLimitConfig) time.Duration {
	maximum := time.Minute
	rules := []config.RateLimitRule{
		limits.Read, limits.Write, limits.Health, limits.Strict,
		limits.AuthFailures, limits.FileUpload, limits.Auth.Login,
		limits.Auth.PasswordReset, limits.Auth.Registration,
	}
	for _, rule := range rules {
		window := time.Duration(rule.Window) * time.Second
		if window > maximum {
			maximum = window
		}
	}
	return maximum
}

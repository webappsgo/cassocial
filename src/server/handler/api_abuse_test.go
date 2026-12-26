package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAPIAbuseCreatesOneBreachAtTenTimesConfiguredRate(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.RateLimit = config.RateLimitConfig{
		GlobalBurst: 1000,
		Read:        config.RateLimitRule{Requests: 2, Window: 60},
		Write:       config.RateLimitRule{Requests: 2, Window: 60},
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/public/action", nil)

	for attempt := 1; attempt <= 19; attempt++ {
		allowed, _, bucket := rt.allowRequestWithConfigSource(rt.cfg.RateLimit, request.Method, request.URL.Path, "token:417", "192.0.2.40", "owner:user:1")
		if allowed {
			if attempt > 2 {
				t.Fatalf("request %d exceeded the configured base rate but was allowed", attempt)
			}
			continue
		}
		if bucket == nil {
			t.Fatal("rate-limited API request did not identify its bucket")
		}
		rt.detectAPIAbuse(request, *bucket)
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 0 {
		t.Fatalf("breaches below 10x threshold = %#v, %v", breaches, err)
	}

	allowed, _, bucket := rt.allowRequestWithConfigSource(rt.cfg.RateLimit, request.Method, request.URL.Path, "token:417", "192.0.2.40", "owner:user:1")
	if allowed || bucket == nil {
		t.Fatal("20th API request did not exceed its configured rate limit")
	}
	rt.detectAPIAbuse(request, *bucket)
	rt.detectAPIAbuse(request, *bucket)

	breaches, err = rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("breaches at 10x threshold = %#v, %v; want one", breaches, err)
	}
	breach, err := rt.db.GetBreach(breaches[0].ID)
	if err != nil {
		t.Fatalf("load API-abuse breach: %v", err)
	}
	if breach.Severity != store.SeverityMedium || breach.DetectionMethod != "automated" || len(breach.Timeline) != 1 || breach.Timeline[0].Details["trigger"] != "api_abuse" {
		t.Fatalf("API-abuse breach = %#v", breach)
	}
	if breach.Status != store.BreachDetected || breach.NotifyDeadline.Before(time.Now().UTC()) {
		t.Fatalf("API-abuse breach status or deadline is invalid: %#v", breach)
	}
}

func TestAPIRateLimitReturns429WithoutBlockingAtBaseThreshold(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.RateLimit = config.RateLimitConfig{
		GlobalBurst: 100,
		Read:        config.RateLimitRule{Requests: 1, Window: 60},
	}
	handler := rt.Handler()
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
		req.RemoteAddr = "192.0.2.41:12345"
		handler.ServeHTTP(response, req)
		return response
	}
	if response := request(); response.Code != http.StatusOK {
		t.Fatalf("first API request returned %d; want 200", response.Code)
	}
	if response := request(); response.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit API request returned %d; want 429", response.Code)
	}
	blocked, err := rt.ipBlocks.IsBlocked("192.0.2.41")
	if err != nil || blocked {
		t.Fatalf("base API rate limit blocked client = %t, %v", blocked, err)
	}
}

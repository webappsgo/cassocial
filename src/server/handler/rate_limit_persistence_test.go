package handler

import (
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

func TestRateLimitCountersReloadFromServerStore(t *testing.T) {
	router := newTestRouter(t)
	if err := router.StartWorkers(); err != nil {
		t.Fatalf("start rate-limit persistence: %v", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		router.allowRate("read", "192.0.2.91", 2, time.Minute)
	}
	if err := router.StopWorkers(); err != nil {
		t.Fatalf("stop rate-limit worker: %v", err)
	}

	restarted := &Router{db: router.db, cfg: router.cfg, limiters: make(map[string]*server.RateLimiter)}
	if err := restarted.StartWorkers(); err != nil {
		t.Fatalf("reload rate-limit persistence: %v", err)
	}
	t.Cleanup(func() {
		if err := restarted.StopWorkers(); err != nil {
			t.Errorf("stop restarted rate-limit worker: %v", err)
		}
	})
	if allowed, _ := restarted.allowRate("read", "192.0.2.91", 2, time.Minute); allowed {
		t.Fatal("request was allowed after restarting with an exhausted persisted counter")
	}
}

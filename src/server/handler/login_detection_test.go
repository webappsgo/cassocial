package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestFailedLoginsTriggerBruteForceBlockAndBreachAtFixedThreshold(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetIPBlockManager(server.NewIPBlockManager(rt.db))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.45:43210"
	for i := 0; i < bruteForceThreshold-1; i++ {
		rt.recordFailedLogin(request, "private-account@example.invalid")
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 0 {
		t.Fatalf("breaches before threshold = %d, %v", len(breaches), err)
	}
	rt.recordFailedLogin(request, "private-account@example.invalid")
	breaches, err = rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("breaches at threshold = %d, %v", len(breaches), err)
	}
	if breaches[0].Type != "brute_force" || breaches[0].Severity != store.SeverityMedium || !strings.Contains(breaches[0].Description, "p"+strings.Repeat("*", 12)+"d") || strings.Contains(breaches[0].Description, "private-account") {
		t.Fatalf("brute-force breach contains incorrect or unmasked details: %#v", breaches[0])
	}
	block, err := rt.ipBlocks.Get("192.0.2.45")
	if err != nil || block == nil || block.Reason != "brute_force" || !block.AutoBlocked {
		t.Fatalf("automatic brute-force block = %#v, %v", block, err)
	}
	rt.recordFailedLogin(request, "private-account@example.invalid")
	breaches, err = rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 {
		t.Fatalf("repeated threshold crossing created duplicate breach: %d, %v", len(breaches), err)
	}
}

func TestIsLoginSubmission(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   bool
	}{{http.MethodPost, "/api/v1/server/auth/login", true}, {http.MethodPost, "/login/", true}, {http.MethodGet, "/login", false}, {http.MethodPost, "/register", false}} {
		if got := isLoginSubmission(test.method, test.path); got != test.want {
			t.Errorf("isLoginSubmission(%q, %q) = %t, want %t", test.method, test.path, got, test.want)
		}
	}
}

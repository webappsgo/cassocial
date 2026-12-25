package handler

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func TestCredentialStuffingTrackerUsesRollingTenMinuteWindow(t *testing.T) {
	tracker := credentialStuffingTracker{}
	start := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	for attempt := 0; attempt < credentialStuffingThreshold-1; attempt++ {
		retryAt, detected := mustRecordCredentialStuffingFailure(t, &tracker, fmt.Sprintf("account-%d", attempt), start.Add(time.Duration(attempt)*time.Second))
		if !retryAt.IsZero() || detected {
			t.Fatalf("attempt %d returned retry=%v detected=%t before threshold", attempt+1, retryAt, detected)
		}
	}
	retryAt, detected := mustRecordCredentialStuffingFailure(t, &tracker, fmt.Sprintf("account-%d", credentialStuffingThreshold-1), start.Add(time.Duration(credentialStuffingThreshold-1)*time.Second))
	wantRetryAt := start.Add(credentialStuffingWindow)
	if !detected || !retryAt.Equal(wantRetryAt) {
		t.Fatalf("threshold result = retry %v detected=%t, want retry %v and detection", retryAt, detected, wantRetryAt)
	}
	retryAt, detected = mustRecordCredentialStuffingFailure(t, &tracker, fmt.Sprintf("account-%d", credentialStuffingThreshold), start.Add(time.Duration(credentialStuffingThreshold)*time.Second))
	if detected || !retryAt.Equal(wantRetryAt.Add(time.Second)) || len(tracker.accounts) != credentialStuffingThreshold {
		t.Fatalf("continued activity = retry %v detected=%t retained=%d", retryAt, detected, len(tracker.accounts))
	}
	retryAt, detected = mustRecordCredentialStuffingFailure(t, &tracker, "fresh-account", wantRetryAt.Add(credentialStuffingWindow))
	if detected || !retryAt.IsZero() || len(tracker.accounts) != 1 {
		t.Fatalf("expired window result = retry %v detected=%t retained=%d", retryAt, detected, len(tracker.accounts))
	}

	sameAccount := credentialStuffingTracker{}
	for attempt := 0; attempt < credentialStuffingThreshold; attempt++ {
		retryAt, detected := mustRecordCredentialStuffingFailure(t, &sameAccount, "one-account", start.Add(time.Duration(attempt)*time.Second))
		if !retryAt.IsZero() || detected {
			t.Fatalf("repeated account attempt %d triggered credential stuffing", attempt+1)
		}
	}
}

func mustRecordCredentialStuffingFailure(t *testing.T, tracker *credentialStuffingTracker, target string, now time.Time) (time.Time, bool) {
	t.Helper()
	retryAt, detected, err := tracker.recordFailure(target, now)
	if err != nil {
		t.Fatalf("record credential-stuffing failure: %v", err)
	}
	return retryAt, detected
}

func TestCredentialStuffingRateLimitsFailedLoginAndCreatesHighBreach(t *testing.T) {
	rt := newTestRouter(t)
	t.Cleanup(func() { _ = rt.Close() })
	rt.SetIPBlockManager(server.NewIPBlockManager(rt.db))
	admin := &store.ServerAdmin{ID: "credential-stuffing-admin", Username: "credential-admin", Email: "credential-admin@example.invalid", PasswordHash: "test-hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create breach alert administrator: %v", err)
	}
	for attempt := 0; attempt < credentialStuffingThreshold-1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
		request.RemoteAddr = fmt.Sprintf("198.51.100.%d:4000", attempt+1)
		rt.recordFailedLogin(request, fmt.Sprintf("account-%d@example.invalid", attempt))
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"username":"last-account@example.invalid","password":"invalid"}`))
	request.Header.Set("Content-Type", "application/json")
	request.RemoteAddr = "198.51.100.90:4000"
	response := httptest.NewRecorder()
	rt.authHandlers.Login(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || !strings.Contains(response.Body.String(), `"error":"RATE_LIMITED"`) {
		t.Fatalf("credential-stuffing response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil {
		t.Fatalf("list credential-stuffing breaches: %v", err)
	}
	if len(breaches) != 1 || breaches[0].Type != "credential_stuffing" || breaches[0].Severity != store.SeverityHigh || !strings.Contains(breaches[0].Description, "rolling ten-minute interval") || strings.Contains(breaches[0].Description, "last-account") {
		t.Fatalf("credential-stuffing breach = %#v", breaches)
	}
	notifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(notifications) != 1 || !strings.Contains(notifications[0].Message, "credential_stuffing") || strings.Contains(notifications[0].Message, "last-account") {
		t.Fatalf("credential-stuffing admin alert = %#v, %v", notifications, err)
	}
	if block, err := rt.ipBlocks.Get("198.51.100.90"); err != nil || block != nil {
		t.Fatalf("credential-stuffing rate limit created an IP block: %#v, %v", block, err)
	}
}

func TestLoginIdentifierFromRequestRestoresJSONAndFormBodies(t *testing.T) {
	for _, test := range []struct {
		contentType string
		body        string
		want        string
	}{
		{contentType: "application/json", body: `{"username":"admin@example.invalid","password":"secret"}`, want: "admin@example.invalid"},
		{contentType: "application/x-www-form-urlencoded", body: "username=admin%40example.invalid&password=secret", want: "admin@example.invalid"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(test.body))
		request.Header.Set("Content-Type", test.contentType)
		if got := loginIdentifierFromRequest(request); got != test.want {
			t.Errorf("login identifier = %q, want %q", got, test.want)
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || string(body) != test.body {
			t.Errorf("replayed body = %q, %v; want %q", body, err, test.body)
		}
	}
}

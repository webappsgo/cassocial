package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

type retryTestTransport func(*http.Request) (*http.Response, error)

func (transport retryTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestResolveClientRetrySettings(t *testing.T) {
	defaultAttempts, defaultDelay, err := resolveClientRetrySettings("", "", nil, "")
	if err != nil || defaultAttempts != 3 || defaultDelay != time.Second {
		t.Fatalf("default retry settings = %d, %v, %v", defaultAttempts, defaultDelay, err)
	}
	configuredAttempts := 2
	attempts, delay, err := resolveClientRetrySettings("4", "250ms", &configuredAttempts, "2s")
	if err != nil || attempts != 4 || delay != 250*time.Millisecond {
		t.Fatalf("environment retry settings = %d, %v, %v", attempts, delay, err)
	}
	for _, test := range []struct{ attempts, delay string }{{"-1", ""}, {"bad", ""}, {"", "-1s"}, {"", "bad"}} {
		if _, _, err := resolveClientRetrySettings(test.attempts, test.delay, nil, ""); err == nil {
			t.Errorf("retry settings (%q, %q) were accepted", test.attempts, test.delay)
		}
	}
}

func TestClientGetRetriesTransientResponseWithBackoff(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if requestCount == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	var delays []time.Duration
	c := &client{
		server:        server.URL,
		http:          server.Client(),
		retryAttempts: 3,
		retryDelay:    time.Second,
		waitRetry: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			return nil
		},
	}
	body, err := c.get("/health")
	if err != nil || string(body) != `{"status":"healthy"}` {
		t.Fatalf("get after retry = %q, %v", body, err)
	}
	if requestCount != 2 || len(delays) != 1 || delays[0] < 500*time.Millisecond || delays[0] > time.Second {
		t.Fatalf("retry requests/delays = %d/%v, want 2/one jittered delay in [500ms,1s]", requestCount, delays)
	}
}

func TestClientRetryHonorsRetryAfterAndNeverRepeatsMutations(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	var delays []time.Duration
	c := &client{
		server:        server.URL,
		http:          server.Client(),
		retryAttempts: 3,
		retryDelay:    time.Second,
		waitRetry: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			return nil
		},
	}
	_, err := c.post("/write", map[string]string{"value": "once"})
	if err == nil || requestCount != 1 {
		t.Fatalf("POST result = %v after %d requests; mutation must not be replayed", err, requestCount)
	}
	if len(delays) != 0 {
		t.Fatalf("mutation retry delays = %v, want none", delays)
	}
	requestCount = 0
	_, err = c.get("/read")
	if err == nil {
		t.Fatal("GET returning 503 unexpectedly succeeded")
	}
	if requestCount != 4 || len(delays) != 3 {
		t.Fatalf("GET retry requests/delays = %d/%v, want 4 attempts and 3 waits", requestCount, delays)
	}
	for index, delay := range delays {
		if delay != 4*time.Second {
			t.Errorf("Retry-After wait %d = %s, want 4s", index+1, delay)
		}
	}
}

func TestClientRetryDoesNotRetryClientErrors(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount++
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	defer server.Close()
	c := &client{server: server.URL, http: server.Client(), retryAttempts: 3, retryDelay: time.Second,
		waitRetry: func(context.Context, time.Duration) error { return fmt.Errorf("unexpected retry wait") }}
	_, err := c.get("/read")
	if err == nil || !strings.Contains(err.Error(), "server returned 400") || requestCount != 1 {
		t.Fatalf("4xx handling = %v after %d requests, want one request without retry", err, requestCount)
	}
}

func TestClientRetryWaitHonorsRequestDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	c := &client{
		server:        server.URL,
		http:          server.Client(),
		retryAttempts: 3,
		retryDelay:    time.Second,
		waitRetry: func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/read", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	if _, err := c.do(request); err == nil || !strings.Contains(err.Error(), "server returned 503") {
		t.Fatalf("request deadline result = %v, want last retryable HTTP error", err)
	}
}

func TestClientRetriesOnlySpecifiedStatuses(t *testing.T) {
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(status)
			}))
			defer server.Close()
			c := &client{server: server.URL, http: server.Client(), retryAttempts: 1, retryDelay: time.Second,
				waitRetry: func(context.Context, time.Duration) error { return nil }}
			_, _ = c.get("/read")
			if requests != 2 {
				t.Fatalf("status %d requests = %d, want 2", status, requests)
			}
		})
	}
	for _, status := range []int{http.StatusInternalServerError, http.StatusNotImplemented} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(status)
			}))
			defer server.Close()
			c := &client{server: server.URL, http: server.Client(), retryAttempts: 1, retryDelay: time.Second}
			_, _ = c.get("/read")
			if requests != 1 {
				t.Fatalf("status %d requests = %d, want 1", status, requests)
			}
		})
	}
}

func TestRetryableRequestMethods(t *testing.T) {
	for _, test := range []struct {
		method string
		key    string
		want   bool
	}{
		{method: http.MethodGet, want: true},
		{method: http.MethodHead, want: true},
		{method: http.MethodPut, want: true},
		{method: http.MethodDelete, want: true},
		{method: http.MethodPost, want: false},
		{method: http.MethodPost, key: "delivery-1", want: true},
	} {
		request := httptest.NewRequest(test.method, "/", nil)
		request.Header.Set("Idempotency-Key", test.key)
		if got := retryableRequest(request); got != test.want {
			t.Errorf("retryableRequest(%s, key=%q) = %t, want %t", test.method, test.key, got, test.want)
		}
	}
}

func TestClientRetriesPostWithIdempotencyKey(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Idempotency-Key") != "delivery-1" {
			t.Errorf("Idempotency-Key = %q, want delivery-1", r.Header.Get("Idempotency-Key"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"value":"once"}` {
			t.Errorf("request body = %q, err=%v", body, err)
		}
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/write", strings.NewReader(`{"value":"once"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Idempotency-Key", "delivery-1")
	c := &client{server: server.URL, http: server.Client(), retryAttempts: 1, retryDelay: time.Second,
		waitRetry: func(context.Context, time.Duration) error { return nil }}
	response, err := c.sendWithRetry(request)
	if err != nil || response == nil || response.StatusCode != http.StatusNoContent || requests != 2 {
		t.Fatalf("idempotent POST response=%v err=%v requests=%d", response, err, requests)
	}
	_ = response.Body.Close()
}

func TestClientRetriesNonIdempotentPostOnlyBeforePeerCouldReceiveIt(t *testing.T) {
	requests := 0
	var delays []time.Duration
	transport := retryTestTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		if requests == 1 {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})
	request, err := http.NewRequest(http.MethodPost, "https://server.example/write", strings.NewReader(`{"value":"once"}`))
	if err != nil {
		t.Fatal(err)
	}
	c := &client{http: &http.Client{Transport: transport}, retryAttempts: 1, retryDelay: time.Second,
		waitRetry: func(_ context.Context, delay time.Duration) error { delays = append(delays, delay); return nil }}
	response, err := c.sendWithRetry(request)
	if err != nil || response == nil || response.StatusCode != http.StatusNoContent || requests != 2 || len(delays) != 1 {
		t.Fatalf("pre-send POST retry = response %v, err %v, requests %d, delays %v", response, err, requests, delays)
	}
	_ = response.Body.Close()

	requests = 0
	c.http = &http.Client{Transport: retryTestTransport(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	})}
	response, err = c.sendWithRetry(request)
	if err == nil || response != nil || requests != 1 {
		t.Fatalf("ambiguous POST failure = response %v, err %v, requests %d; want one attempt", response, err, requests)
	}
}

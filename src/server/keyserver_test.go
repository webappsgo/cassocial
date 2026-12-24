package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type keyserverRoundTripper func(*http.Request) (*http.Response, error)

func (f keyserverRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func keyserverResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestPublishPublicKeyVKSAndPersistedSkip(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.URL.String() != "https://keys.openpgp.org/vks/v1/upload" {
			t.Errorf("URL = %s", request.URL)
		}
		if request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", request.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(request.Body)
		if !strings.Contains(string(body), `"keytext":"public-key"`) {
			t.Errorf("request body = %s", body)
		}
		return keyserverResponse(http.StatusOK, `{"key_fpr":"0123456789ABCDEF0123456789ABCDEF01234567","status":"ok"}`), nil
	})}
	configDir := t.TempDir()
	publisher, err := NewKeyserverPublisher(configDir, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.PublishPublicKey(context.Background(), "keys.openpgp.org", "0123456789abcdef0123456789abcdef01234567", "public-key"); err != nil {
		t.Fatal(err)
	}
	if err := publisher.PublishPublicKey(context.Background(), "keys.openpgp.org", "0123456789abcdef0123456789abcdef01234567", "public-key"); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewKeyserverPublisher(configDir, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.PublishPublicKey(context.Background(), "keys.openpgp.org", "0123456789abcdef0123456789abcdef01234567", "public-key"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("publish calls = %d, want 1", calls)
	}
	if got := publisher.PublishedKeyservers("0123456789abcdef0123456789abcdef01234567"); len(got) != 1 || got[0] != "keys.openpgp.org" {
		t.Fatalf("published hosts = %v", got)
	}
	records := publisher.PublishedKeyserverRecords("0123456789abcdef0123456789abcdef01234567")
	if len(records) != 1 || records[0].Host != "keys.openpgp.org" || records[0].PublishedAt.IsZero() {
		t.Fatalf("published keyserver records = %v", records)
	}
}

func TestPublishPublicKeyHKPAndRetryDue(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.URL.String() != "https://keyserver.ubuntu.com/pks/add" {
			t.Errorf("URL = %s", request.URL)
		}
		if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("Content-Type = %q", request.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(request.Body)
		if !strings.Contains(string(body), "keytext=armored%2Bkey") {
			t.Errorf("form body = %s", body)
		}
		if calls == 1 {
			return keyserverResponse(http.StatusTooManyRequests, "later"), nil
		}
		return keyserverResponse(http.StatusOK, ""), nil
	})}
	publisher, err := NewKeyserverPublisher(t.TempDir(), client)
	if err != nil {
		t.Fatal(err)
	}
	publisher.now = func() time.Time { return now }
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	if err := publisher.PublishPublicKey(context.Background(), "keyserver.ubuntu.com", fingerprint, "armored+key"); err == nil {
		t.Fatal("429 response should be reported")
	}
	if calls != 1 {
		t.Fatalf("calls before due time = %d", calls)
	}
	now = now.Add(time.Minute)
	if err := publisher.RetryDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls after retry = %d, want 2", calls)
	}
}

func TestKeyserverRetryLimitAndFinalClientError(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return keyserverResponse(http.StatusBadRequest, "bad key"), nil
		}
		return nil, errors.New("network down")
	})}
	publisher, err := NewKeyserverPublisher(t.TempDir(), client)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.PublishPublicKey(context.Background(), "keys.example.org", "0123456789ABCDEF0123456789ABCDEF01234567", "key"); err == nil {
		t.Fatal("400 response should be reported")
	}
	if err := publisher.RepublishPublicKey(context.Background(), "keys.example.org", "0123456789ABCDEF0123456789ABCDEF01234567", "key"); err != nil {
		t.Fatalf("manual republish should skip final 400 state: %v", err)
	}
	if err := publisher.PublishPublicKey(context.Background(), "keys.example.org", "0123456789ABCDEF0123456789ABCDEF01234567", "key"); err != nil {
		t.Fatalf("final 400 state should be skipped: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls after final response = %d", calls)
	}

	other, err := NewKeyserverPublisher(t.TempDir(), &http.Client{Transport: keyserverRoundTripper(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("network down") })})
	if err != nil {
		t.Fatal(err)
	}
	other.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	if err := other.PublishPublicKey(context.Background(), "keys.example.org", "0123456789ABCDEF0123456789ABCDEF01234567", "key"); err == nil {
		t.Fatal("network error should be reported")
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for attempt := 1; attempt < keyserverMaxAttempts; attempt++ {
		now = now.Add(time.Duration(1<<(attempt-1)) * time.Minute)
		other.now = func() time.Time { return now }
		_ = other.RetryDue(context.Background())
	}
	if other.state.Entries[0].Status != "failed" || other.state.Entries[0].Attempts != keyserverMaxAttempts {
		t.Fatalf("retry state = %+v", other.state.Entries[0])
	}
}

func TestManualRepublishRetriesOnlyPendingWork(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return keyserverResponse(http.StatusOK, ""), nil
	})}
	publisher, err := NewKeyserverPublisher(t.TempDir(), client)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	if err := publisher.RepublishPublicKey(context.Background(), "keyserver.ubuntu.com", fingerprint, "key"); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("manual republish created work for an untracked key: %d calls", calls)
	}
	if err := publisher.PublishPublicKey(context.Background(), "keyserver.ubuntu.com", fingerprint, "key"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("automatic publish calls = %d, want 1", calls)
	}
	if err := publisher.RepublishPublicKey(context.Background(), "keyserver.ubuntu.com", fingerprint, "key"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("manual republish resubmitted a successful key: %d calls", calls)
	}
}

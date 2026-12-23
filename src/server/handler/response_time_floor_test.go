package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResponseTimeFloorPadsCoveredResponsesAndSkipsRateLimits(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		minimum time.Duration
		maximum time.Duration
	}{
		{name: "covered response", status: http.StatusUnauthorized, minimum: responseTimeFloor, maximum: 250 * time.Millisecond},
		{name: "rate limited response", status: http.StatusTooManyRequests, maximum: 75 * time.Millisecond},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := withResponseTimeFloor(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
			}))
			started := time.Now()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/auth/login", nil))
			elapsed := time.Since(started)
			if elapsed < test.minimum || elapsed > test.maximum {
				t.Fatalf("response completed in %s; want [%s,%s]", elapsed, test.minimum, test.maximum)
			}
			if response.Code != test.status {
				t.Fatalf("response status = %d, want %d", response.Code, test.status)
			}
		})
	}
}

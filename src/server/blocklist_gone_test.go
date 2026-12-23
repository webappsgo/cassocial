package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestBlocklistGoneWithoutLastGoodCopyRemainsDegraded(t *testing.T) {
	enabled := true
	cfg := config.BlocklistConfig{Enabled: true, ExtraSources: []config.BlocklistSourceConfig{{ID: "missing_list", Type: "ip", URL: "https://lists.example/missing.txt", Enabled: &enabled}}}
	service := NewBlocklistService(cfg, t.TempDir(), nil)
	service.client = &http.Client{Transport: blocklistRoundTripper(func(request *http.Request) (*http.Response, error) {
		status := http.StatusOK
		body := "198.51.100.8\n"
		if request.URL.String() == "https://lists.example/missing.txt" {
			status = http.StatusNotFound
			body = ""
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: request}, nil
	})}
	if err := service.Update(context.Background()); err == nil {
		t.Fatal("missing source update unexpectedly succeeded")
	}
	if got := service.HealthChecks()["blocklist_missing_list"]; got != "degraded" {
		t.Fatalf("missing source health=%q, want degraded", got)
	}
}

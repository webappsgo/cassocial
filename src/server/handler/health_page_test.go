package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthPageRendersMaintenanceHealthDetails(t *testing.T) {
	router := newTestRouter(t)
	since := time.Date(2026, time.December, 5, 20, 0, 0, 0, time.UTC)
	lastAttempt := since.Add(5 * time.Minute)
	nextAttempt := lastAttempt.Add(30 * time.Second)
	maintenance := &healthMaintenance{
		Reason:  "database_connection",
		Message: "Database connection failed",
		Since:   since.Format(time.RFC3339),
	}
	maintenance.SelfHealing.Enabled = true
	maintenance.SelfHealing.Attempts = 15
	maintenance.SelfHealing.LastAttempt = &lastAttempt
	maintenance.SelfHealing.NextAttempt = &nextAttempt
	body := healthDocument{
		Project:     healthProject{Name: "Cassocial"},
		Status:      "maintenance",
		Version:     "1.0.0",
		GoVersion:   "go1.27.4",
		Build:       healthBuild{Commit: "abcdef0", Date: since.Format(time.RFC3339)},
		Uptime:      "1h",
		Mode:        "production",
		Timestamp:   since.Format(time.RFC3339),
		Maintenance: maintenance,
	}
	response := httptest.NewRecorder()
	router.healthPage(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil), http.StatusServiceUnavailable, body)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("health page status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	for _, expected := range []string{
		"database_connection",
		"Database connection failed",
		"Automatic recovery",
		"Enabled",
		"Recovery limit",
		"Not exhausted",
		"Attempts",
		"15",
		"Last attempt",
		"Next attempt",
		`datetime="2026-12-05T20:05:00Z"`,
		`datetime="2026-12-05T20:05:30Z"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("maintenance health page is missing %q", expected)
		}
	}
}

func TestHealthPageDisplaysCacheFallbackState(t *testing.T) {
	router := newTestRouter(t)
	body := healthDocument{Project: healthProject{Name: "Cassocial"}}
	body.Features.Cache.Fallback = true
	response := httptest.NewRecorder()
	router.healthPage(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil), http.StatusOK, body)
	if !strings.Contains(response.Body.String(), "Local cache fallback") || !strings.Contains(response.Body.String(), "Enabled") {
		t.Fatalf("health page did not show enabled cache fallback: %s", response.Body.String())
	}
}

func TestHealthPageRendersRequiredSectionsInOrder(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.healthPage(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil), http.StatusOK, healthDocument{Project: healthProject{Name: "Cassocial"}})
	body := response.Body.String()
	sections := []string{
		`aria-labelledby="health-version-heading"`,
		`aria-labelledby="health-runtime-heading"`,
		`aria-labelledby="health-cluster-heading"`,
		`aria-labelledby="health-features-heading"`,
		`aria-labelledby="health-checks-heading"`,
		`aria-labelledby="health-stats-heading"`,
	}
	previous := -1
	for _, section := range sections {
		position := strings.Index(body, section)
		if position < 0 {
			t.Errorf("health page is missing required section %s", section)
			continue
		}
		if position <= previous {
			t.Errorf("health page section %s is out of order", section)
		}
		previous = position
	}
}

func TestHealthStatusPresentationCoversDocumentedStatuses(t *testing.T) {
	tests := []struct {
		status, class, icon, key string
	}{
		{"healthy", "status-ok", "✅", "health.status.healthy"},
		{"degraded", "status-warning", "⚠️", "health.status.degraded"},
		{"restart_required", "status-warning", "🔄", "health.status.restart_required"},
		{"unhealthy", "status-error", "❌", "health.status.unhealthy"},
		{"maintenance", "status-error", "🚧", "health.status.maintenance"},
		{"shutting_down", "status-error", "🛑", "health.status.shutting_down"},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			class, icon, key := healthStatusPresentation(test.status)
			if class != test.class || icon != test.icon || key != test.key {
				t.Fatalf("healthStatusPresentation(%q) = %q, %q, %q", test.status, class, icon, key)
			}
		})
	}
}

func TestHealthPageUsesTranslatedFallbacksForUnknownValues(t *testing.T) {
	translate := func(key string) string {
		switch key {
		case "health.check.unknown":
			return "Check: {key}"
		case "health.mode.unknown":
			return "Unknown mode: {mode}"
		default:
			return key
		}
	}
	checks := healthChecks{Extra: map[string]string{"blocklist_ads": "ok"}}
	rows := healthPageChecks(checks, translate)
	if len(rows) != 1 || rows[0].Name != "Check: blocklist_ads" {
		t.Fatalf("health check rows = %#v, want translated stable-key label", rows)
	}
	if got := healthModeLabel("custom_mode", translate); got != "Unknown mode: custom_mode" {
		t.Fatalf("healthModeLabel(custom_mode) = %q", got)
	}
}

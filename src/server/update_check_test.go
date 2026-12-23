package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAvailableUpdateDispatchesOneAdminNotification(t *testing.T) {
	previousURL := releaseListURL
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[{"tag_name":"v1.2.3","published_at":"2026-12-01T12:00:00Z"},{"tag_name":"v1.2.4","published_at":"2026-12-20T12:00:00Z"}]`)
	}))
	releaseListURL = server.URL
	t.Cleanup(func() {
		releaseListURL = previousURL
		server.Close()
	})
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect update state database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure update state schema: %v", err)
	}
	admin := &store.ServerAdmin{Username: "operator", Email: "operator@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	checker := &Server{
		config: &config.Config{Server: config.ServerConfig{AdminPath: "admin", Update: config.UpdateConfig{Branch: "stable"}}},
		db:     db, version: "1.2.3",
	}
	for range 2 {
		if err := checker.checkForUpdates(context.Background(), false); err != nil {
			t.Fatalf("check for updates: %v", err)
		}
	}
	items, err := db.ListAdminNotifications(admin.ID, false, 100)
	if err != nil {
		t.Fatalf("list administrator notifications: %v", err)
	}
	if len(items) != 1 || items[0].ID != "update-1.2.4-"+admin.ID || items[0].Link != "/server/admin/"+admin.Username+"/notifications" {
		t.Fatalf("update notification = %+v, want one owner-scoped notification", items)
	}
	for _, phrase := range []string{"Current version: 1.2.3", "Channel: stable"} {
		if !strings.Contains(items[0].Message, phrase) {
			t.Errorf("update notification message %q does not contain %q", items[0].Message, phrase)
		}
	}
}

func TestFailedUpdateCheckPreservesLastSuccessfulState(t *testing.T) {
	updateSourceWarnings.Lock()
	previousWarnings := updateSourceWarnings.dayBySource
	updateSourceWarnings.dayBySource = make(map[string]string)
	updateSourceWarnings.Unlock()
	t.Cleanup(func() {
		updateSourceWarnings.Lock()
		updateSourceWarnings.dayBySource = previousWarnings
		updateSourceWarnings.Unlock()
	})
	previousURL := releaseListURL
	endpointRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		endpointRequests++
		http.Error(w, "release service unavailable", http.StatusGone)
	}))
	releaseListURL = server.URL
	t.Cleanup(func() {
		releaseListURL = previousURL
		server.Close()
	})

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect update state database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure update state schema: %v", err)
	}
	previous := store.UpdateCheckState{
		Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true,
		CheckedAt: time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC),
	}
	if err := db.SaveUpdateCheckState(previous); err != nil {
		t.Fatalf("save previous update state: %v", err)
	}
	logger := &sourceWarningLog{}
	checker := &Server{
		config: &config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{Update: config.UpdateConfig{Branch: "stable"}}},
		db:     db, version: "1.2.3", remoteSourceLogger: logger,
	}
	for range 2 {
		err := checker.checkForUpdates(context.Background(), false)
		if err == nil {
			t.Fatal("checkForUpdates succeeded for gone release service")
		} else if !strings.Contains(err.Error(), "server_release_api") {
			t.Errorf("gone release error = %v, want source ID", err)
		}
	}
	if len(logger.messages) != 1 || logger.messages[0] != "Data source server_release_api is gone: HTTP 410 for "+server.URL {
		t.Fatalf("gone-source warnings = %q", logger.messages)
	}
	if endpointRequests != 1 {
		t.Fatalf("gone release API requests = %d, want one before permanent status is cached", endpointRequests)
	}
	if health := remoteSourceHealthChecks(checker.config.DataDir); health["server_release_api"] != "error" {
		t.Fatalf("release source health = %#v, want server_release_api=error", health)
	}
	got, err := db.GetUpdateCheckState()
	if err != nil {
		t.Fatalf("read update state after failed check: %v", err)
	}
	if got.Channel != previous.Channel || got.CurrentVersion != previous.CurrentVersion ||
		got.LatestVersion != previous.LatestVersion || got.Available != previous.Available || !got.CheckedAt.Equal(previous.CheckedAt) {
		t.Fatalf("failed check replaced last successful state: got %#v, want %#v", got, previous)
	}
}

func TestManualUpdateCheckLogsGoneReleaseSourceOncePerDay(t *testing.T) {
	updateSourceWarnings.Lock()
	previousWarnings := updateSourceWarnings.dayBySource
	updateSourceWarnings.dayBySource = make(map[string]string)
	updateSourceWarnings.Unlock()
	t.Cleanup(func() {
		updateSourceWarnings.Lock()
		updateSourceWarnings.dayBySource = previousWarnings
		updateSourceWarnings.Unlock()
	})
	previousURL := releaseListURL
	endpointRequests := 0
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		endpointRequests++
		http.Error(w, "release not found", http.StatusNotFound)
	}))
	releaseListURL = endpoint.URL
	t.Cleanup(func() {
		releaseListURL = previousURL
		endpoint.Close()
	})
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect update state database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure update state schema: %v", err)
	}
	cfg := &config.Config{
		DataDir: t.TempDir(),
		LogDir:  t.TempDir(),
		Logging: config.LoggingConfig{Format: "text"},
		Server:  config.ServerConfig{Update: config.UpdateConfig{Branch: "stable"}},
	}
	for range 2 {
		if err := CheckUpdateChannel(context.Background(), cfg, db, "1.2.3", false); err == nil {
			t.Fatal("manual update check succeeded for a gone release source")
		}
	}
	data, err := os.ReadFile(filepath.Join(cfg.LogDir, "server.log"))
	if err != nil {
		t.Fatalf("read server log: %v", err)
	}
	want := "Data source server_release_api is gone: HTTP 404 for " + endpoint.URL
	if count := strings.Count(string(data), want); count != 1 {
		t.Fatalf("manual update warning count = %d, want 1: %s", count, data)
	}
	if endpointRequests != 1 {
		t.Fatalf("manual release API requests = %d, want one before permanent status is cached", endpointRequests)
	}
}

func TestSelectScheduledReleaseUsesChannelOrdering(t *testing.T) {
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	ago := func(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }
	releases := []releaseRecord{
		{TagName: "v1.9.0", PublishedAt: ago(60)},
		{TagName: "v1.10.0", PublishedAt: ago(50)},
		{TagName: "20261201120000-beta", Prerelease: true, PublishedAt: ago(2)},
		{TagName: "20261202120000-beta", Prerelease: true, PublishedAt: ago(1)},
		{TagName: "devel", Prerelease: true, PublishedAt: ago(0)},
		{TagName: "v99.0.0", Draft: true, PublishedAt: ago(0)},
		{TagName: "v100.0.0", Prerelease: true, PublishedAt: ago(0)},
	}
	tests := []struct {
		name      string
		channel   string
		deferDays int
		want      string
	}{
		{name: "stable uses semantic version ordering", channel: "stable", want: "v1.10.0"},
		{name: "beta uses publication time across newest stable and beta", channel: "beta", want: "20261202120000-beta"},
		{name: "devel chooses newest eligible release", channel: "devel", want: "devel"},
		{name: "defer filters each stable release before selection", channel: "stable", deferDays: 55, want: "v1.9.0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, found, err := selectScheduledRelease(releases, test.channel, test.deferDays, now)
			if err != nil {
				t.Fatalf("selectScheduledRelease() error = %v", err)
			}
			if !found || got.TagName != test.want {
				t.Fatalf("selectScheduledRelease() = (%q, %v), want (%q, true)", got.TagName, found, test.want)
			}
		})
	}
}

func TestSelectScheduledReleaseRejectsInvalidChannelAndTags(t *testing.T) {
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	if _, _, err := selectScheduledRelease(nil, "daily", 0, now); err == nil {
		t.Fatal("unsupported channel was accepted")
	}
	bad := []releaseRecord{
		{TagName: "20261301120000-beta", Prerelease: true, PublishedAt: now},
		{TagName: "v1.2.3", Prerelease: true, PublishedAt: now},
		{TagName: "v1.2.3", PublishedAt: now, Draft: true},
		{TagName: "devel", PublishedAt: now},
	}
	if got, found, err := selectScheduledRelease(bad, "devel", 0, now); err != nil || found {
		t.Fatalf("selectScheduledRelease(invalid tags) = (%q, %v, %v), want no candidate", got.TagName, found, err)
	}
}

func TestReleaseIsNewerComparesRunningBuildAndFormats(t *testing.T) {
	base := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		candidate  releaseRecord
		current    string
		releases   []releaseRecord
		buildEpoch time.Time
		want       bool
	}{
		{name: "stable semver", candidate: releaseRecord{TagName: "v1.10.0", PublishedAt: base.Add(24 * time.Hour)}, current: "1.9.0", releases: []releaseRecord{{TagName: "v1.9.0", PublishedAt: base}}, want: true},
		{name: "stable downgrade", candidate: releaseRecord{TagName: "v1.9.0", PublishedAt: base.Add(24 * time.Hour)}, current: "1.10.0", releases: []releaseRecord{{TagName: "v1.10.0", PublishedAt: base}}, want: false},
		{name: "beta timestamp", candidate: releaseRecord{TagName: "20261202120000-beta", Prerelease: true, PublishedAt: base.Add(24 * time.Hour)}, current: "20261201120000-beta", releases: []releaseRecord{{TagName: "20261201120000-beta", Prerelease: true, PublishedAt: base}}, want: true},
		{name: "cross format uses exact running release publication", candidate: releaseRecord{TagName: "20261203120000-beta", Prerelease: true, PublishedAt: base.Add(48 * time.Hour)}, current: "1.2.0", releases: []releaseRecord{{TagName: "v1.2.0", PublishedAt: base}}, want: true},
		{name: "missing running metadata uses build epoch", candidate: releaseRecord{TagName: "v1.2.0", PublishedAt: base.Add(48 * time.Hour)}, current: "devel", buildEpoch: base, want: true},
		{name: "missing metadata is not automatically newer", candidate: releaseRecord{TagName: "v1.2.0", PublishedAt: base.Add(48 * time.Hour)}, current: "devel", want: false},
		{name: "devel requires more than one hour", candidate: releaseRecord{TagName: "devel", Prerelease: true, PublishedAt: base.Add(time.Hour)}, current: "1.2.0", releases: []releaseRecord{{TagName: "v1.2.0", PublishedAt: base}}, want: false},
		{name: "devel after one hour is newer", candidate: releaseRecord{TagName: "devel", Prerelease: true, PublishedAt: base.Add(time.Hour + time.Second)}, current: "1.2.0", releases: []releaseRecord{{TagName: "v1.2.0", PublishedAt: base}}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := releaseIsNewer(test.candidate, test.current, test.releases, test.buildEpoch); got != test.want {
				t.Fatalf("releaseIsNewer() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCompareStableTagsHandlesUnboundedSemVerNumbers(t *testing.T) {
	if got := compareStableTags("v18446744073709551616.0.0", "v18446744073709551615.999.999"); got <= 0 {
		t.Fatalf("large SemVer comparison = %d, want newer left version", got)
	}
	if got := compareStableTags("v1.999999999999999999999.0", "v1.1000000000000000000000.0"); got >= 0 {
		t.Fatalf("large minor SemVer comparison = %d, want older left version", got)
	}
}

func TestSelectReleaseIgnoresScheduledDeferral(t *testing.T) {
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	releases := []ReleaseRecord{
		{TagName: "v1.2.0", PublishedAt: now.Add(-40 * 24 * time.Hour)},
		{TagName: "v1.3.0", PublishedAt: now.Add(-24 * time.Hour)},
	}
	got, found, err := SelectRelease(releases, "stable", 30, now)
	if err != nil {
		t.Fatalf("SelectRelease: %v", err)
	}
	if !found || got.TagName != "v1.3.0" {
		t.Fatalf("manual selection = (%q, %v), want newest release v1.3.0", got.TagName, found)
	}
}

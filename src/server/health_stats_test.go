package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestHealthStatsMiddlewareExcludesProbesAndPersistsAggregates(t *testing.T) {
	databasePath := t.TempDir() + "/health.sqlite"
	db, err := store.Connect("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := NewHealthStats(db)
	if err != nil {
		t.Fatal(err)
	}
	handler := stats.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, active := stats.Snapshot()
		if active < 1 {
			t.Errorf("active connections during %s = %d, want at least one", r.URL.Path, active)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	paths := []string{"/", "/static/app.css", "/api/v1/server/healthz", "/api/v1/server/healthz.txt", "/api/healthz", "/healthz", "/server/metrics", "/metrics"}
	for _, path := range paths {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	total, day, active := stats.Snapshot()
	if total != 2 || day != 2 || active != 0 {
		t.Fatalf("snapshot total=%d day=%d active=%d, want 2, 2, 0", total, day, active)
	}
	if err := stats.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := stats.Refresh(); err != nil {
		t.Fatal(err)
	}
	total, day, _ = stats.Snapshot()
	if total != 2 || day != 2 {
		t.Fatalf("persisted snapshot total=%d day=%d, want 2, 2", total, day)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := store.Connect("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened health database: %v", err)
		}
	})
	restarted, err := NewHealthStats(reopened)
	if err != nil {
		t.Fatal(err)
	}
	total, day, _ = restarted.Snapshot()
	if total != 2 || day != 2 {
		t.Fatalf("restart snapshot total=%d day=%d, want persisted 2, 2", total, day)
	}
}

func TestHealthStatsNodesAddToSharedDatabaseRow(t *testing.T) {
	db, err := store.Connect("sqlite", t.TempDir()+"/cluster-health.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close health database: %v", err)
		}
	})
	primary, err := NewHealthStats(db)
	if err != nil {
		t.Fatal(err)
	}
	member, err := NewHealthStats(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, stats := range []*HealthStats{primary, member} {
		stats.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		if err := stats.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := primary.Refresh(); err != nil {
		t.Fatal(err)
	}
	total, day, _ := primary.Snapshot()
	if total != 2 || day != 2 {
		t.Fatalf("shared snapshot total=%d day=%d, want 2, 2", total, day)
	}
}

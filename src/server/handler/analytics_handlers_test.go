package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func newTestAnalyticsHandlers(t *testing.T) (*AnalyticsHandlers, *ProfileHandlers, *store.DB) {
	t.Helper()

	ph, db := newTestProfileHandlers(t)
	ah := NewAnalyticsHandlers(db)

	return ah, ph, db
}

// newPostgresDriverAnalyticsHandlers creates an AnalyticsHandlers whose
// underlying SQLite DB has its Driver field overridden to "postgres".  This
// makes the handler choose the $1/$2 placeholder branch.  The actual queries
// fail (SQLite rejects $ placeholders), but the branch code is executed and
// the handlers degrade gracefully.
func newPostgresDriverAnalyticsHandlers(t *testing.T) (*AnalyticsHandlers, *store.DB) {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	db.Driver = "postgres"
	return NewAnalyticsHandlers(db), db
}

func TestGetProfileAnalytics_NoAuth(t *testing.T) {
	ah, _, _ := newTestAnalyticsHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/profile/someid", nil)
	req.SetPathValue("id", "someid")

	rr := httptest.NewRecorder()
	ah.GetProfileAnalytics(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("GetProfileAnalytics without auth returned %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestGetProfileAnalytics_NotOwner(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	ownerID := createTestUser(t, db, "analyticsowner", "analyticsowner@cassocial.invalid")
	otherID := createTestUser(t, db, "analyticsother", "analyticsother@cassocial.invalid")
	profileID := createTestProfile(t, ph, ownerID, "analyticsownedslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/profile/"+profileID, nil)
	req.SetPathValue("id", profileID)
	req = withUserID(req, otherID)

	rr := httptest.NewRecorder()
	ah.GetProfileAnalytics(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("GetProfileAnalytics by non-owner returned %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestGetProfileAnalytics_Valid(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "analyticsuser", "analyticsuser@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "analyticsslug")

	tests := []struct {
		name   string
		period string
	}{
		{"default period", ""},
		{"day", "day"},
		{"week", "week"},
		{"month", "month"},
		{"year", "year"},
		{"all", "all"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := "/api/analytics/profile/" + profileID
			if tt.period != "" {
				url += "?period=" + tt.period
			}

			req := httptest.NewRequest(http.MethodGet, url, nil)
			req.SetPathValue("id", profileID)
			req = withUserID(req, userID)

			rr := httptest.NewRecorder()
			ah.GetProfileAnalytics(rr, req)

			if rr.Code != http.StatusOK {
				t.Errorf("GetProfileAnalytics(period=%q) returned %d, want %d; body: %s",
					tt.period, rr.Code, http.StatusOK, rr.Body.String())
			}

			var resp map[string]interface{}
			if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}

			for _, field := range []string{"total_views", "unique_visitors", "total_clicks"} {
				if _, ok := resp[field]; !ok {
					t.Errorf("response missing field %q", field)
				}
			}
		})
	}
}

func TestGetLinkAnalytics_NoAuth(t *testing.T) {
	ah, _, _ := newTestAnalyticsHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/links/someid", nil)
	req.SetPathValue("profile_id", "someid")

	rr := httptest.NewRecorder()
	ah.GetLinkAnalytics(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("GetLinkAnalytics without auth returned %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestGetLinkAnalytics_Valid(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "linkanalyticsuser", "linkanalytics@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "linkanalyticsslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/links/"+profileID, nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.GetLinkAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetLinkAnalytics returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if _, ok := resp["links"]; !ok {
		t.Errorf("response missing 'links' field")
	}
}

// ---- GetLinkAnalytics missing branches ----

func TestGetLinkAnalytics_MissingID(t *testing.T) {
	ah, _, _ := newTestAnalyticsHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/links/", nil)
	// PathValue("profile_id") returns "" when not set.
	req = withUserID(req, "999")

	rr := httptest.NewRecorder()
	ah.GetLinkAnalytics(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("GetLinkAnalytics with missing profile_id returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestGetLinkAnalytics_NotOwner(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	ownerID := createTestUser(t, db, "linkanalyticsowner", "linkanalyticsowner@cassocial.invalid")
	otherID := createTestUser(t, db, "linkanalyticsother", "linkanalyticsother@cassocial.invalid")
	profileID := createTestProfile(t, ph, ownerID, "linkanalyticsownedslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/links/"+profileID, nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, otherID)

	rr := httptest.NewRecorder()
	ah.GetLinkAnalytics(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("GetLinkAnalytics by non-owner returned %d, want %d; body: %s",
			rr.Code, http.StatusForbidden, rr.Body.String())
	}
}

// ---- GetProfileAnalytics with actual analytics rows exercises getViewsByDay/etc inner loops ----

// TestGetProfileAnalytics_WithData inserts analytics rows so the helper
// query functions (getViewsByDay, getTopReferrers, getDeviceBreakdown,
// getCountryBreakdown) scan actual rows and exercise their inner loop bodies.
func TestGetProfileAnalytics_WithData(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "analyticsdatauser", "analyticsdata@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "analyticsdataslug")

	// Insert analytics events so inner loops execute.
	for _, row := range []struct {
		eventType string
		referrer  string
		country   string
		device    string
		ipHash    string
	}{
		{"view", "https://cassocial.invalid", "US", "mobile", "hash1"},
		{"view", "https://cassocial.invalid", "US", "desktop", "hash2"},
		{"view", "https://other.com", "CA", "tablet", "hash3"},
		{"click", "", "US", "mobile", "hash4"},
	} {
		_, err := db.Exec(
			`INSERT INTO analytics (id, profile_id, event_type, referrer, country, device_type, ip_hash, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))`,
			generateUUID(), profileID, row.eventType, row.referrer, row.country, row.device, row.ipHash,
		)
		if err != nil {
			t.Fatalf("insert analytics row: %v", err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/profile/"+profileID+"?period=all", nil)
	req.SetPathValue("id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.GetProfileAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetProfileAnalytics with data returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	// With actual view rows, total_views must be > 0.
	if views, _ := resp["total_views"].(float64); views == 0 {
		t.Errorf("expected total_views > 0, got %v", resp["total_views"])
	}
}

// TestGetProfileAnalytics_WeekData exercises the "week" period path (most common)
// with actual data so the sub-queries return rows.
func TestGetProfileAnalytics_WeekData(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "analyticsweekuser", "analyticsweek@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "analyticsweekslug")

	// Insert a recent view event.
	_, err := db.Exec(
		`INSERT INTO analytics (id, profile_id, event_type, referrer, country, device_type, ip_hash, created_at)
		 VALUES (?, ?, 'view', 'https://ref.cassocial.invalid', 'DE', 'mobile', 'hashweek', datetime('now'))`,
		generateUUID(), profileID,
	)
	if err != nil {
		t.Fatalf("insert analytics row: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/profile/"+profileID+"?period=week", nil)
	req.SetPathValue("id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.GetProfileAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetProfileAnalytics week with data returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

// TestGetLinkAnalytics_WithData inserts links so the rows.Next() body is exercised.
func TestGetLinkAnalytics_WithData(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	lh := NewLinkHandlers(db)
	userID := createTestUser(t, db, "linkanalyticsdatauser", "linkanalyticsdata@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "linkanalyticsdataslug")

	// Create a link so the query returns rows.
	createTestLink(t, lh, userID, profileID)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/links/"+profileID, nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.GetLinkAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetLinkAnalytics with data returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	links, _ := resp["links"].([]interface{})
	if len(links) == 0 {
		t.Errorf("expected at least one link in analytics response, got none")
	}
}

// ---- ExportAnalytics missing branches ----

func TestExportAnalytics_MissingID(t *testing.T) {
	ah, _, _ := newTestAnalyticsHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/export/", nil)
	req = withUserID(req, "999")

	rr := httptest.NewRecorder()
	ah.ExportAnalytics(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("ExportAnalytics with missing profile_id returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestExportAnalytics_NotOwner(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	ownerID := createTestUser(t, db, "exportowner", "exportowner@cassocial.invalid")
	otherID := createTestUser(t, db, "exportother", "exportother@cassocial.invalid")
	profileID := createTestProfile(t, ph, ownerID, "exportownedslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/export/"+profileID+"?format=csv", nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, otherID)

	rr := httptest.NewRecorder()
	ah.ExportAnalytics(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("ExportAnalytics by non-owner returned %d, want %d; body: %s",
			rr.Code, http.StatusForbidden, rr.Body.String())
	}
}

func TestExportAnalytics_CSV(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "exportcsvuser", "exportcsv@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "exportcsvslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/export/"+profileID+"?format=csv", nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.ExportAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("ExportAnalytics csv returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "text/csv; charset=utf-8" {
		t.Errorf("ExportAnalytics csv Content-Type = %q, want text/csv; charset=utf-8", got)
	}
	if got := rr.Header().Get("Content-Disposition"); got == "" {
		t.Error("ExportAnalytics csv missing Content-Disposition")
	}
	if !strings.Contains(rr.Body.String(), "Date,Event Type,Count") {
		t.Errorf("ExportAnalytics csv missing exported column header: %s", rr.Body.String())
	}
}

func TestExportAnalytics_NoAuth(t *testing.T) {
	ah, _, _ := newTestAnalyticsHandlers(t)

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/export/someid", nil)
	req.SetPathValue("profile_id", "someid")

	rr := httptest.NewRecorder()
	ah.ExportAnalytics(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("ExportAnalytics without auth returned %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestExportAnalytics_Valid(t *testing.T) {
	ah, ph, db := newTestAnalyticsHandlers(t)

	userID := createTestUser(t, db, "exportanalyticsuser", "exportanalytics@cassocial.invalid")
	profileID := createTestProfile(t, ph, userID, "exportanalyticsslug")

	req := httptest.NewRequest(http.MethodGet, "/api/analytics/export/"+profileID+"?format=json", nil)
	req.SetPathValue("profile_id", profileID)
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	ah.ExportAnalytics(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("ExportAnalytics returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("ExportAnalytics json Content-Type = %q, want application/json", got)
	}
	var response map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Fatalf("ExportAnalytics json response is invalid: %v", err)
	}
	if response["profile_id"] != profileID {
		t.Errorf("ExportAnalytics profile_id = %v, want %s", response["profile_id"], profileID)
	}
}

// ---- postgres-driver branch coverage ----
// These tests override db.Driver to "postgres" so the handler selects the $1/$2
// placeholder queries.  The underlying SQLite rejects those queries, but the
// code inside the branch is executed and the handlers degrade gracefully.

// TestAnalyticsHelpers_PostgresDriver directly exercises the helper methods
// with the postgres driver so their $1/$2 branches are covered.
func TestAnalyticsHelpers_PostgresDriver(t *testing.T) {
	ah, _ := newPostgresDriverAnalyticsHandlers(t)

	// All helpers accept failure gracefully (return 0 / empty slice / empty
	// map) when the query fails — which it will, because SQLite rejects the
	// $1 placeholders chosen by the postgres branch.
	pid := "nonexistent-profile"
	var zeroTime time.Time

	views := ah.getTotalViews(pid, zeroTime, zeroTime)
	if views != 0 {
		t.Errorf("getTotalViews(postgres, no data) = %d, want 0", views)
	}

	uniq := ah.getUniqueVisitors(pid, zeroTime, zeroTime)
	if uniq != 0 {
		t.Errorf("getUniqueVisitors(postgres, no data) = %d, want 0", uniq)
	}

	clicks := ah.getTotalClicks(pid, zeroTime, zeroTime)
	if clicks != 0 {
		t.Errorf("getTotalClicks(postgres, no data) = %d, want 0", clicks)
	}

	vbd := ah.getViewsByDay(pid, zeroTime, zeroTime)
	if vbd == nil {
		t.Error("getViewsByDay(postgres) returned nil, want empty slice")
	}

	refs := ah.getTopReferrers(pid, zeroTime, zeroTime, 10)
	if refs == nil {
		t.Error("getTopReferrers(postgres) returned nil, want empty slice")
	}

	dev := ah.getDeviceBreakdown(pid, zeroTime, zeroTime)
	if dev == nil {
		t.Error("getDeviceBreakdown(postgres) returned nil, want empty map")
	}

	countries := ah.getCountryBreakdown(pid, zeroTime, zeroTime, 10)
	if countries == nil {
		t.Error("getCountryBreakdown(postgres) returned nil, want empty slice")
	}

	owns := ah.userOwnsProfile("nonexistent-user", pid)
	if owns {
		t.Error("userOwnsProfile(postgres, no data) = true, want false")
	}
}

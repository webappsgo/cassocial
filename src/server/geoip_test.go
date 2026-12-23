package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

type fakeGeoIPReader struct {
	country  string
	city     GeoIPCity
	asn      uint
	org      string
	err      error
	lookups  int
	metadata maxminddb.Metadata
}

func (f *fakeGeoIPReader) Lookup(_ net.IP, destination any) error {
	f.lookups++
	if f.err != nil {
		return f.err
	}
	switch value := destination.(type) {
	case *geoIPCountryRecord:
		value.Country.ISOCode = f.country
	case *GeoIPCity:
		*value = f.city
	case *geoIPASNRecord:
		value.Number, value.Organization = f.asn, f.org
	default:
		return errors.New("unexpected GeoIP record type")
	}
	return nil
}
func (*fakeGeoIPReader) Verify() error                  { return nil }
func (f *fakeGeoIPReader) Metadata() maxminddb.Metadata { return f.metadata }
func (*fakeGeoIPReader) Close() error                   { return nil }

func testGeoIP(country string) (*GeoIP, *fakeGeoIPReader) {
	reader := &fakeGeoIPReader{country: country, city: GeoIPCity{City: "Example", Country: country}, asn: 64500, org: "Example Network"}
	return &GeoIP{readers: map[string]geoIPReader{"country": reader, "city_ipv4": reader, "city_ipv6": reader, "asn": reader}, loadErrors: map[string]string{}}, reader
}

func TestNewGeoIPIsActiveAndMissingDatabaseFailsOpen(t *testing.T) {
	geoip := NewGeoIP(t.TempDir())
	if _, err := geoip.LookupCountry("8.8.8.8"); !errors.Is(err, ErrGeoIPDatabaseUnavailable) {
		t.Fatalf("lookup error = %v, want database unavailable", err)
	}
}

func TestGeoIPLookupRecordsAndPrivateAddresses(t *testing.T) {
	geoip, reader := testGeoIP("us")
	country, err := geoip.LookupCountry("8.8.8.8")
	if err != nil || country != "US" {
		t.Fatalf("country = %q, %v", country, err)
	}
	city, err := geoip.LookupCity("2001:4860:4860::8888")
	if err != nil || city.City != "Example" || city.Country != "US" {
		t.Fatalf("city = %#v, %v", city, err)
	}
	number, org, err := geoip.LookupASN("1.1.1.1")
	if err != nil || number != 64500 || org != "Example Network" {
		t.Fatalf("ASN = %d %q, %v", number, org, err)
	}
	before := reader.lookups
	for _, address := range []string{"10.0.0.1", "fd00::1", "127.0.0.1", "::1", "169.254.1.1"} {
		if _, err := geoip.LookupCountry(address); err != nil {
			t.Errorf("private address %s lookup error: %v", address, err)
		}
	}
	if reader.lookups != before {
		t.Fatalf("private addresses reached the database: lookups %d -> %d", before, reader.lookups)
	}
}

func TestGeoIPCountryPolicyAllowTakesPrecedenceAndFailsOpen(t *testing.T) {
	geoip, _ := testGeoIP("US")
	if blocked, err := geoip.CheckCountryBlocked("8.8.8.8", []string{"us"}); err != nil || !blocked {
		t.Fatalf("deny match = %v, %v", blocked, err)
	}
	if blocked, err := geoip.CheckCountryBlocked("8.8.8.8", nil); err != nil || blocked {
		t.Fatalf("empty deny list = %v, %v", blocked, err)
	}
	nextCalled := false
	handler := GeoIPPolicyMiddleware(geoip, []string{"US"}, []string{"CA"}, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true }))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusForbidden || nextCalled {
		t.Fatalf("allowlist precedence status=%d next=%v", response.Code, nextCalled)
	}

	missing := NewGeoIP(t.TempDir())
	nextCalled = false
	handler = GeoIPPolicyMiddleware(missing, []string{"US"}, nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true }))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !nextCalled {
		t.Fatal("missing database must fail open")
	}
}

func TestGeoIPPolicyAllowlistedIPBypassesCountryFilter(t *testing.T) {
	geoip, reader := testGeoIP("US")
	called := false
	handler := GeoIPPolicyMiddleware(geoip, nil, []string{"CA"}, func(ip string) bool { return ip == "8.8.8.8" })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !called || reader.lookups != 0 {
		t.Fatalf("allowlisted request called=%v lookups=%d", called, reader.lookups)
	}
}

func TestGeoIPStaleThreshold(t *testing.T) {
	geoip := &GeoIP{updated: make(map[string]time.Time, len(geoIPAssets))}
	if !geoip.IsStale() {
		t.Fatal("missing timestamp must be stale")
	}
	for _, asset := range geoIPAssets {
		geoip.updated[asset.name] = time.Now()
	}
	geoip.updated["country"] = time.Now().Add(-22 * 24 * time.Hour)
	if !geoip.IsStale() {
		t.Fatal("timestamp older than 21 days must be stale")
	}
	for _, asset := range geoIPAssets {
		geoip.updated[asset.name] = time.Now().Add(-time.Hour)
	}
	if geoip.IsStale() {
		t.Fatal("recent timestamp must not be stale")
	}
}

func TestGeoIPHealthChecksReportMissingOrStaleDatasets(t *testing.T) {
	missing := NewGeoIP(t.TempDir())
	checks := missing.HealthChecks()
	if checks["geoip_country"] != "degraded" || checks["geoip_city_ipv4"] != "degraded" || checks["geoip_city_ipv6"] != "degraded" || checks["geoip_asn"] != "degraded" {
		t.Fatalf("missing dataset checks = %#v", checks)
	}
	ready, _ := testGeoIP("US")
	ready.updated = map[string]time.Time{}
	for key, status := range ready.HealthChecks() {
		if status != "degraded" {
			t.Fatalf("dataset %s status=%q, want degraded without freshness timestamp", key, status)
		}
	}
	ready.lastUpdated = time.Now()
	for _, asset := range geoIPAssets {
		ready.updated[asset.name] = ready.lastUpdated
	}
	for key, status := range ready.HealthChecks() {
		if status != "ok" {
			t.Fatalf("dataset %s status=%q, want ok", key, status)
		}
	}
}

func TestGeoIPHealthChecksUsePerDatabaseFreshness(t *testing.T) {
	geoip, _ := testGeoIP("US")
	geoip.updated = make(map[string]time.Time, len(geoIPAssets))
	for _, asset := range geoIPAssets {
		geoip.updated[asset.name] = time.Now()
	}
	geoip.updated["asn"] = time.Now().Add(-22 * 24 * time.Hour)

	checks := geoip.HealthChecks()
	if checks["geoip_asn"] != "degraded" {
		t.Fatalf("stale ASN check = %q, want degraded", checks["geoip_asn"])
	}
	for _, database := range []string{"country", "city_ipv4", "city_ipv6"} {
		if checks["geoip_"+database] != "ok" {
			t.Errorf("fresh %s check = %q, want ok", database, checks["geoip_"+database])
		}
	}
}

func TestDownloadDatabaseValidatesMMDBAndInstallsAllAssets(t *testing.T) {
	content := []byte("test mmdb content")
	previousGet, previousOpen := httpGetFn, openGeoIPReader
	t.Cleanup(func() { httpGetFn, openGeoIPReader = previousGet, previousOpen })
	var requested []string
	httpGetFn = func(rawURL string) (*http.Response, error) {
		requested = append(requested, rawURL)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(content)))}, nil
	}
	openGeoIPReader = func(path string) (geoIPReader, error) {
		file := filepath.Base(path)
		for _, asset := range geoIPAssets {
			if strings.HasPrefix(file, "."+asset.file+"-") {
				file = asset.file
				break
			}
		}
		return validFakeGeoIPReader(file), nil
	}
	geoip := NewGeoIP(t.TempDir())
	if err := geoip.DownloadDatabase(); err != nil {
		t.Fatalf("DownloadDatabase: %v", err)
	}
	for _, asset := range geoIPAssets {
		data, err := os.ReadFile(filepath.Join(geoip.geoIPDir, asset.file))
		if err != nil || string(data) != string(content) {
			t.Fatalf("asset %s data=%q err=%v", asset.file, data, err)
		}
	}
	if geoip.IsStale() {
		t.Fatal("successful download must update freshness timestamp")
	}
	if len(requested) != len(geoIPAssets) {
		t.Fatalf("requested URLs = %#v, want one release asset URL per database", requested)
	}
	for index, asset := range geoIPAssets {
		want := geoIPReleaseBase + "/latest/" + asset.file
		if requested[index] != want {
			t.Fatalf("requested URL[%d] = %q, want %q", index, requested[index], want)
		}
	}
}

func TestDownloadDatabaseRejectsInvalidMMDBWithoutReplacingLiveFile(t *testing.T) {
	geoip := NewGeoIP(t.TempDir())
	if err := os.MkdirAll(geoip.geoIPDir, 0755); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(geoip.geoIPDir, geoIPAssets[0].file)
	if err := os.WriteFile(first, []byte("existing"), 0644); err != nil {
		t.Fatal(err)
	}
	previousGet, previousOpen := httpGetFn, openGeoIPReader
	t.Cleanup(func() { httpGetFn, openGeoIPReader = previousGet, previousOpen })
	httpGetFn = func(rawURL string) (*http.Response, error) {
		body := "new content"
		if strings.HasSuffix(rawURL, ".sha256") {
			body = strings.Repeat("0", 64)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	openGeoIPReader = func(string) (geoIPReader, error) {
		reader := validFakeGeoIPReader("origin-asn.mmdb")
		reader.metadata.DatabaseType = "wrong database"
		return reader, nil
	}
	if err := geoip.DownloadDatabase(); err == nil {
		t.Fatal("invalid MMDB must fail")
	}
	data, err := os.ReadFile(first)
	if err != nil || string(data) != "existing" {
		t.Fatalf("existing database changed: %q, %v", data, err)
	}
}

func validFakeGeoIPReader(file string) *fakeGeoIPReader {
	databaseType := map[string]string{
		"origin-asn.mmdb":     "ASN (compat=GeoLite2-ASN)",
		"user-country.mmdb":   "Country (compat=GeoLite2-Country)",
		"dbip-city-ipv4.mmdb": "city ipv4",
		"dbip-city-ipv6.mmdb": "city ipv6",
	}[file]
	return &fakeGeoIPReader{
		metadata: maxminddb.Metadata{DatabaseType: databaseType, BuildEpoch: uint(time.Now().Add(-time.Hour).Unix()), NodeCount: 1, RecordSize: 24},
	}
}

func TestValidateGeoIPReaderRejectsInvalidMetadataAndLookup(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fakeGeoIPReader)
	}{
		{name: "database type", change: func(r *fakeGeoIPReader) { r.metadata.DatabaseType = "wrong" }},
		{name: "missing build epoch", change: func(r *fakeGeoIPReader) { r.metadata.BuildEpoch = 0 }},
		{name: "future build epoch", change: func(r *fakeGeoIPReader) { r.metadata.BuildEpoch = uint(time.Now().Add(48 * time.Hour).Unix()) }},
		{name: "missing nodes", change: func(r *fakeGeoIPReader) { r.metadata.NodeCount = 0 }},
		{name: "unsupported record size", change: func(r *fakeGeoIPReader) { r.metadata.RecordSize = 16 }},
		{name: "known address lookup", change: func(r *fakeGeoIPReader) { r.err = errors.New("lookup failed") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := validFakeGeoIPReader("origin-asn.mmdb")
			test.change(reader)
			if err := validateGeoIPReader("origin-asn.mmdb", reader); err == nil {
				t.Fatal("invalid database must be rejected")
			}
		})
	}
}

func TestDownloadDatabaseRejectsHTTPFailure(t *testing.T) {
	geoip := NewGeoIP(t.TempDir())
	original := httpGetFn
	t.Cleanup(func() { httpGetFn = original })
	httpGetFn = func(string) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable"))}, nil
	}
	if err := geoip.DownloadDatabase(); err == nil {
		t.Fatal("HTTP failure must be returned")
	}
}

type sourceWarningLog struct{ messages []string }

func (logger *sourceWarningLog) LogWarn(_, message string) {
	logger.messages = append(logger.messages, message)
}

func TestGeoIPGoneSourcesReportErrorAndWarnOncePerDay(t *testing.T) {
	geoip := NewGeoIP(t.TempDir())
	logger := &sourceWarningLog{}
	geoip.SetLogger(logger)
	original := httpGetFn
	t.Cleanup(func() { httpGetFn = original })
	httpGetFn = func(string) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusGone, Body: io.NopCloser(strings.NewReader("gone"))}, nil
	}
	for range 2 {
		if err := geoip.DownloadDatabase(); err == nil {
			t.Fatal("gone GeoIP source update unexpectedly succeeded")
		}
	}
	for _, asset := range geoIPAssets {
		id := "geoip_" + asset.name
		if got := geoip.HealthChecks()[id]; got != "error" {
			t.Errorf("health for gone source %q = %q, want error", id, got)
		}
		want := "Data source " + id + " is gone: HTTP 410 for " + geoIPReleaseBase + "/latest/" + asset.file
		found := false
		for _, message := range logger.messages {
			if message == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing warning for %q: %q", id, logger.messages)
		}
	}
	if got, want := len(logger.messages), len(geoIPAssets); got != want {
		t.Fatalf("warnings = %d, want one per source (%d): %q", got, want, logger.messages)
	}
}

package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const geoIPReleaseBase = "https://github.com/sapics/ip-location-db/releases/download"

var geoIPAssets = []struct {
	name string
	file string
}{
	{name: "asn", file: "origin-asn.mmdb"},
	{name: "country", file: "user-country.mmdb"},
	{name: "city_ipv4", file: "dbip-city-ipv4.mmdb"},
	{name: "city_ipv6", file: "dbip-city-ipv6.mmdb"},
}

var (
	ErrGeoIPDatabaseUnavailable = errors.New("GeoIP database unavailable")
	ErrGeoIPDatabaseStale       = errors.New("GeoIP database is stale")
)

type geoIPReader interface {
	Lookup(net.IP, any) error
	Verify() error
	Metadata() maxminddb.Metadata
	Close() error
}

type maxMindGeoIPReader struct{ *maxminddb.Reader }

func (r maxMindGeoIPReader) Metadata() maxminddb.Metadata { return r.Reader.Metadata }

var openGeoIPReader = func(path string) (geoIPReader, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return maxMindGeoIPReader{Reader: reader}, nil
}

var httpGetFn = func(rawURL string) (*http.Response, error) {
	client := &http.Client{Timeout: 10 * time.Minute}
	return client.Get(rawURL)
}

// GeoIP provides country, city, and autonomous-system lookup from local MMDB files.
type GeoIP struct {
	mu          sync.RWMutex
	dataDir     string
	geoIPDir    string
	readers     map[string]geoIPReader
	loadErrors  map[string]string
	lastUpdated time.Time
	updated     map[string]time.Time
	logger      interface{ LogWarn(string, string) }
	httpClient  *http.Client
	warnedGone  map[string]string
	goneSources map[string]int
}

func (g *GeoIP) SetHTTPClient(client *http.Client) {
	g.mu.Lock()
	g.httpClient = client
	g.mu.Unlock()
}

type GeoIPCity struct {
	City      string  `json:"city" maxminddb:"city"`
	Country   string  `json:"country_code" maxminddb:"country_code"`
	State1    string  `json:"state1" maxminddb:"state1"`
	State2    string  `json:"state2" maxminddb:"state2"`
	Postcode  string  `json:"postcode" maxminddb:"postcode"`
	Latitude  float64 `json:"latitude" maxminddb:"latitude"`
	Longitude float64 `json:"longitude" maxminddb:"longitude"`
	Timezone  string  `json:"timezone" maxminddb:"timezone"`
}

type geoIPCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type geoIPASNRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

// NewGeoIP keeps GeoIP active and loads whichever verified local datasets exist.
func NewGeoIP(dataDir string) *GeoIP {
	geoip := &GeoIP{
		dataDir:     dataDir,
		geoIPDir:    filepath.Join(dataDir, "security", "geoip"),
		readers:     make(map[string]geoIPReader),
		loadErrors:  make(map[string]string),
		updated:     make(map[string]time.Time),
		warnedGone:  make(map[string]string),
		goneSources: make(map[string]int),
	}
	geoip.loadReaders()
	geoip.readLastUpdated()
	return geoip
}

func (g *GeoIP) SetLogger(logger interface{ LogWarn(string, string) }) {
	g.mu.Lock()
	g.logger = logger
	g.mu.Unlock()
}

func (g *GeoIP) loadReaders() {
	loaded := make(map[string]geoIPReader)
	loadErrors := make(map[string]string)
	for _, asset := range geoIPAssets {
		path := filepath.Join(g.geoIPDir, asset.file)
		reader, err := openGeoIPReader(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				loadErrors[asset.name] = err.Error()
			}
			continue
		}
		if err := validateGeoIPReader(asset.file, reader); err != nil {
			_ = reader.Close()
			loadErrors[asset.name] = err.Error()
			continue
		}
		loaded[asset.name] = reader
	}
	g.mu.Lock()
	old := g.readers
	g.readers = loaded
	g.loadErrors = loadErrors
	g.mu.Unlock()
	closeGeoIPReaders(old)
}

func closeGeoIPReaders(readers map[string]geoIPReader) {
	for _, reader := range readers {
		_ = reader.Close()
	}
}

// Lookup returns city name and ISO 3166-1 alpha-2 country code.
func (g *GeoIP) Lookup(ip string) (string, string, error) {
	city, err := g.LookupCity(ip)
	if err != nil {
		return "", "", err
	}
	return city.City, city.Country, nil
}

// LookupCountry returns a two-letter country code, or an empty code when no record matches.
func (g *GeoIP) LookupCountry(ip string) (string, error) {
	address, err := parsePublicGeoIP(ip)
	if err != nil {
		return "", err
	}
	if !address.IsValid() {
		return "", nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	reader := g.readers["country"]
	if reader == nil {
		return "", ErrGeoIPDatabaseUnavailable
	}
	var record geoIPCountryRecord
	if err := reader.Lookup(net.IP(address.AsSlice()), &record); err != nil {
		return "", err
	}
	code := record.Country.ISOCode
	return strings.ToUpper(strings.TrimSpace(code)), nil
}

// LookupCity returns the DB-IP city record for a public IP address.
func (g *GeoIP) LookupCity(ip string) (GeoIPCity, error) {
	address, err := parsePublicGeoIP(ip)
	if err != nil {
		return GeoIPCity{}, err
	}
	if !address.IsValid() {
		return GeoIPCity{}, nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	readerName := "city_ipv6"
	if address.Is4() {
		readerName = "city_ipv4"
	}
	reader := g.readers[readerName]
	countryReader := g.readers["country"]
	var city GeoIPCity
	if reader != nil {
		if err := reader.Lookup(net.IP(address.AsSlice()), &city); err != nil {
			return GeoIPCity{}, err
		}
	}
	if city.Country == "" && countryReader != nil {
		var country geoIPCountryRecord
		if err := countryReader.Lookup(net.IP(address.AsSlice()), &country); err != nil {
			return GeoIPCity{}, err
		}
		city.Country = country.Country.ISOCode
	}
	city.Country = strings.ToUpper(strings.TrimSpace(city.Country))
	return city, nil
}

// LookupASN returns the network's autonomous system number and organization.
func (g *GeoIP) LookupASN(ip string) (uint, string, error) {
	address, err := parsePublicGeoIP(ip)
	if err != nil {
		return 0, "", err
	}
	if !address.IsValid() {
		return 0, "", nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	reader := g.readers["asn"]
	if reader == nil {
		return 0, "", ErrGeoIPDatabaseUnavailable
	}
	var record geoIPASNRecord
	if err := reader.Lookup(net.IP(address.AsSlice()), &record); err != nil {
		return 0, "", err
	}
	return record.Number, record.Organization, nil
}

func parsePublicGeoIP(value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse IP address: %w", err)
	}
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() {
		return netip.Addr{}, nil
	}
	return address, nil
}

// httpGetFn is injectable so update behavior can be tested without network access.

// DownloadDatabase independently downloads and installs each GeoIP database.
func (g *GeoIP) DownloadDatabase() error {
	if err := os.MkdirAll(g.geoIPDir, 0755); err != nil {
		return fmt.Errorf("create GeoIP directory: %w", err)
	}
	var failures []error
	for _, asset := range geoIPAssets {
		sourceID := "geoip_" + asset.name
		sourceURL := geoIPReleaseBase + "/latest/" + asset.file
		path, err := g.downloadAndVerifyAsset(asset.file)
		if err != nil {
			if status, gone := goneSourceStatus(err); gone {
				g.markSourceGone(sourceID, sourceURL, status)
			}
			failures = append(failures, fmt.Errorf("download %s database: %w", asset.name, err))
			continue
		}
		target := filepath.Join(g.geoIPDir, asset.file)
		if err := replaceGeoIPFile(path, target); err != nil {
			_ = os.Remove(path)
			failures = append(failures, fmt.Errorf("install %s database: %w", asset.name, err))
			continue
		}
		g.clearSourceGone(sourceID)
		if err := g.writeLastUpdated(asset.name, time.Now().UTC()); err != nil {
			failures = append(failures, err)
		}
	}
	g.loadReaders()
	return errors.Join(failures...)
}

func (g *GeoIP) downloadAndVerifyAsset(file string) (string, error) {
	url := geoIPReleaseBase + "/latest/" + file
	g.mu.RLock()
	client := g.httpClient
	g.mu.RUnlock()
	var response *http.Response
	var err error
	if client != nil {
		response, err = client.Get(url)
	} else {
		response, err = httpGetFn(url)
	}
	if err != nil {
		return "", fmt.Errorf("request database: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return "", remoteHTTPError{statusCode: response.StatusCode}
	}
	temporary, err := os.CreateTemp(g.geoIPDir, "."+file+"-*.tmp")
	if err != nil {
		_ = response.Body.Close()
		return "", fmt.Errorf("create temporary database: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	const maxGeoIPDatabaseSize = 512 << 20
	written, copyErr := io.Copy(temporary, io.LimitReader(response.Body, maxGeoIPDatabaseSize+1))
	closeBodyErr := response.Body.Close()
	closeFileErr := temporary.Close()
	if copyErr != nil {
		return "", fmt.Errorf("write temporary database: %w", copyErr)
	}
	if closeBodyErr != nil {
		return "", fmt.Errorf("close database response: %w", closeBodyErr)
	}
	if closeFileErr != nil {
		return "", fmt.Errorf("close temporary database: %w", closeFileErr)
	}
	if written == 0 || written > maxGeoIPDatabaseSize {
		return "", fmt.Errorf("database size %d is outside the allowed range", written)
	}
	if err := os.Chmod(temporaryPath, 0644); err != nil {
		return "", fmt.Errorf("set database permissions: %w", err)
	}
	reader, err := openGeoIPReader(temporaryPath)
	if err != nil {
		return "", fmt.Errorf("open downloaded MMDB: %w", err)
	}
	verifyErr := validateGeoIPReader(file, reader)
	_ = reader.Close()
	if verifyErr != nil {
		return "", fmt.Errorf("verify downloaded MMDB: %w", verifyErr)
	}
	removeTemporary = false
	return temporaryPath, nil
}

func (g *GeoIP) markSourceGone(id, rawURL string, status int) {
	day := time.Now().UTC().Format("2006-01-02")
	g.mu.Lock()
	g.goneSources[id] = status
	shouldWarn := g.warnedGone[id] != day
	if shouldWarn {
		g.warnedGone[id] = day
	}
	logger := g.logger
	g.mu.Unlock()
	if shouldWarn && logger != nil {
		logger.LogWarn("data-source", fmt.Sprintf("Data source %s is gone: HTTP %d for %s", id, status, rawURL))
	}
}

func (g *GeoIP) clearSourceGone(id string) {
	g.mu.Lock()
	delete(g.goneSources, id)
	g.mu.Unlock()
}

func validateGeoIPReader(file string, reader geoIPReader) error {
	if err := reader.Verify(); err != nil {
		return err
	}
	metadata := reader.Metadata()
	expectedType := map[string]string{
		"origin-asn.mmdb":     "ASN (compat=GeoLite2-ASN)",
		"user-country.mmdb":   "Country (compat=GeoLite2-Country)",
		"dbip-city-ipv4.mmdb": "city ipv4",
		"dbip-city-ipv6.mmdb": "city ipv6",
	}[file]
	if expectedType == "" || metadata.DatabaseType != expectedType {
		return fmt.Errorf("unexpected GeoIP database_type %q", metadata.DatabaseType)
	}
	buildEpoch := time.Unix(int64(metadata.BuildEpoch), 0)
	if metadata.BuildEpoch == 0 || buildEpoch.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) || buildEpoch.After(time.Now().UTC().Add(24*time.Hour)) {
		return fmt.Errorf("invalid GeoIP build_epoch %d", metadata.BuildEpoch)
	}
	if metadata.NodeCount == 0 || (metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32) {
		return fmt.Errorf("invalid GeoIP node_count/record_size %d/%d", metadata.NodeCount, metadata.RecordSize)
	}
	address := net.ParseIP("8.8.8.8")
	if file == "dbip-city-ipv6.mmdb" {
		address = net.ParseIP("2001:4860:4860::8888")
	}
	var record any = &geoIPCountryRecord{}
	switch file {
	case "origin-asn.mmdb":
		record = &geoIPASNRecord{}
	case "dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb":
		record = &GeoIPCity{}
	}
	if err := reader.Lookup(address, record); err != nil {
		return fmt.Errorf("known-address GeoIP lookup failed: %w", err)
	}
	return nil
}

func replaceGeoIPFile(source, target string) error {
	if err := os.Rename(source, target); err == nil {
		return nil
	}
	backupFile, err := os.CreateTemp(filepath.Dir(target), ".geoip-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create database backup path: %w", err)
	}
	backup := backupFile.Name()
	if err := backupFile.Close(); err != nil {
		_ = os.Remove(backup)
		return err
	}
	if err := os.Remove(backup); err != nil {
		return err
	}
	if err := os.Rename(target, backup); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.Rename(source, target)
		}
		return err
	}
	if err := os.Rename(source, target); err != nil {
		if restoreErr := os.Rename(backup, target); restoreErr != nil {
			return fmt.Errorf("install database: %v; restore previous database: %w", err, restoreErr)
		}
		return err
	}
	if err := os.Remove(backup); err != nil {
		return fmt.Errorf("remove replaced database: %w", err)
	}
	return nil
}

func (g *GeoIP) writeLastUpdated(database string, updated time.Time) error {
	temporary, err := os.CreateTemp(g.geoIPDir, ".last-updated-*.tmp")
	if err != nil {
		return fmt.Errorf("create GeoIP update timestamp: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set GeoIP timestamp permissions: %w", err)
	}
	if _, err := io.WriteString(temporary, updated.Format(time.RFC3339)+"\n"); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write GeoIP timestamp: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close GeoIP timestamp: %w", err)
	}
	if err := replaceGeoIPFile(temporaryPath, filepath.Join(g.geoIPDir, database+".last_updated")); err != nil {
		return fmt.Errorf("install GeoIP timestamp: %w", err)
	}
	g.mu.Lock()
	if g.updated == nil {
		g.updated = make(map[string]time.Time)
	}
	g.updated[database] = updated
	g.lastUpdated = updated
	g.mu.Unlock()
	return nil
}

func (g *GeoIP) readLastUpdated() {
	updated := make(map[string]time.Time)
	for _, asset := range geoIPAssets {
		data, err := os.ReadFile(filepath.Join(g.geoIPDir, asset.name+".last_updated"))
		if err != nil {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if err == nil {
			updated[asset.name] = parsed
		}
	}
	g.mu.Lock()
	g.updated = updated
	for _, value := range updated {
		if value.After(g.lastUpdated) {
			g.lastUpdated = value
		}
	}
	g.mu.Unlock()
}

// IsStale reports whether the last verified update is missing or older than 21 days.
func (g *GeoIP) IsStale() bool {
	g.mu.RLock()
	updated := make(map[string]time.Time, len(g.updated))
	for database, value := range g.updated {
		updated[database] = value
	}
	g.mu.RUnlock()
	for _, asset := range geoIPAssets {
		value := updated[asset.name]
		if value.IsZero() || time.Since(value) > 21*24*time.Hour {
			return true
		}
	}
	return false
}

// CheckCountryBlocked checks a deny list. An unavailable lookup fails open.
func (g *GeoIP) CheckCountryBlocked(ip string, blockedCountries []string) (bool, error) {
	if len(blockedCountries) == 0 {
		return false, nil
	}
	country, err := g.LookupCountry(ip)
	if err != nil {
		return false, err
	}
	for _, blocked := range blockedCountries {
		if strings.EqualFold(strings.TrimSpace(blocked), country) {
			return true, nil
		}
	}
	return false, nil
}

// GeoIPMiddleware returns a fail-open country-deny middleware.
func GeoIPMiddleware(geoip *GeoIP, blockedCountries []string) func(http.Handler) http.Handler {
	return GeoIPPolicyMiddleware(geoip, blockedCountries, nil, nil)
}

// GeoIPPolicyMiddleware applies allow-country precedence and bypasses an explicit IP allowlist.
func GeoIPPolicyMiddleware(geoip *GeoIP, deniedCountries, allowedCountries []string, ipAllowlist func(string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if geoip == nil || (len(deniedCountries) == 0 && len(allowedCountries) == 0) {
				next.ServeHTTP(w, r)
				return
			}
			ip := ClientIP(r)
			if ipAllowlist != nil && ipAllowlist(ip) {
				next.ServeHTTP(w, r)
				return
			}
			country, err := geoip.LookupCountry(ip)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			blocked := false
			if len(allowedCountries) > 0 {
				blocked = !containsCountry(allowedCountries, country)
			} else {
				blocked = containsCountry(deniedCountries, country)
			}
			if blocked {
				http.Error(w, "Access denied from your location", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func containsCountry(countries []string, country string) bool {
	for _, candidate := range countries {
		if strings.EqualFold(strings.TrimSpace(candidate), country) {
			return true
		}
	}
	return false
}

// GetStats returns health details without exposing database contents.
func (g *GeoIP) GetStats() map[string]any {
	g.mu.RLock()
	defer g.mu.RUnlock()
	databaseStatus := make(map[string]string, len(geoIPAssets))
	databaseSizes := make(map[string]int64, len(geoIPAssets))
	updated := make(map[string]time.Time, len(geoIPAssets))
	stale := false
	for _, asset := range geoIPAssets {
		updatedAt := g.updated[asset.name]
		updated[asset.name] = updatedAt
		if info, err := os.Stat(filepath.Join(g.geoIPDir, asset.file)); err == nil {
			databaseSizes[asset.name] = info.Size()
		}
		if updatedAt.IsZero() || time.Since(updatedAt) > 21*24*time.Hour {
			stale = true
		}
		if _, ok := g.readers[asset.name]; ok {
			databaseStatus[asset.name] = "ready"
		} else if err := g.loadErrors[asset.name]; err != "" {
			databaseStatus[asset.name] = "error"
		} else {
			databaseStatus[asset.name] = "missing"
		}
	}
	return map[string]any{
		"db_path":                  filepath.Join(g.geoIPDir, "user-country.mmdb"),
		"db_exists":                g.readers["country"] != nil,
		"stale":                    stale,
		"last_updated":             g.lastUpdated,
		"last_updated_by_database": updated,
		"database_sizes":           databaseSizes,
		"databases":                databaseStatus,
	}
}

// HealthChecks reports one public-safe health value per active GeoIP dataset.
func (g *GeoIP) HealthChecks() map[string]string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	checks := make(map[string]string)
	for _, asset := range geoIPAssets {
		key := "geoip_" + asset.name
		updated := g.updated[asset.name]
		switch {
		case g.goneSources[key] == http.StatusNotFound || g.goneSources[key] == http.StatusGone:
			checks[key] = "error"
		case g.readers[asset.name] == nil:
			checks[key] = "degraded"
		case updated.IsZero() || time.Since(updated) > 21*24*time.Hour:
			checks[key] = "degraded"
		default:
			checks[key] = "ok"
		}
	}
	return checks
}

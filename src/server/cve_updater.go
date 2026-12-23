package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultNVDSource = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdPageSize      = 2000
	nvdWindowMax     = 120 * 24 * time.Hour
)

var ErrNVDRateLimited = errors.New("NVD rate limit reached; update will retry on the next scheduler run")

type nvdPage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdRecord struct {
	ID  string `json:"id"`
	Raw json.RawMessage
}

// NVDUpdater updates the NVD CVE array while preserving the last good copy on failure.
// APIKey is supplied by the caller so configuration and secret loading stay outside this service.
type NVDUpdater struct {
	DataDir     string
	APIKey      string
	Endpoint    string
	Client      *http.Client
	Now         func() time.Time
	Logger      interface{ LogWarn(string, string) }
	mu          sync.Mutex
	rateMu      sync.Mutex
	lastRequest time.Time
	warnedGone  map[string]string
}

func NewNVDUpdater(dataDir, apiKey string, client *http.Client) *NVDUpdater {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	} else if client.Timeout <= 0 {
		copy := *client
		copy.Timeout = 60 * time.Second
		client = &copy
	}
	return &NVDUpdater{DataDir: dataDir, APIKey: strings.TrimSpace(apiKey), Endpoint: defaultNVDSource, Client: client, Now: time.Now, warnedGone: make(map[string]string)}
}

func (u *NVDUpdater) SetLogger(logger interface{ LogWarn(string, string) }) {
	u.Logger = logger
}

// NVDHealthCheck reports whether the last successful NVD update is fresh.
// A missing or invalid marker means no usable NVD database has been initialized.
func NVDHealthCheck(dataDir string, now time.Time) string {
	if gone, err := remoteSourceGone(dataDir, "nvd_cve_api"); err != nil || gone {
		return "error"
	}
	markerPath := filepath.Join(dataDir, "security", "cve", ".last_updated")
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		return "error"
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil || updatedAt.After(now.Add(time.Minute)) {
		return "error"
	}
	if now.Sub(updatedAt) > 72*time.Hour {
		return "degraded"
	}
	return "ok"
}

func (u *NVDUpdater) now() time.Time {
	if u.Now != nil {
		return u.Now().UTC()
	}
	return time.Now().UTC()
}

// Update downloads a full feed on first use and then merges bounded last-modified windows.
func (u *NVDUpdater) Update(ctx context.Context) error {
	if strings.TrimSpace(u.DataDir) == "" {
		return errors.New("security data directory is required")
	}
	if u.Client == nil {
		return errors.New("NVD HTTP client is required")
	}
	if u.Endpoint == "" {
		u.Endpoint = defaultNVDSource
	}
	if _, err := url.ParseRequestURI(u.Endpoint); err != nil {
		return fmt.Errorf("invalid NVD endpoint: %w", err)
	}
	if !strings.HasPrefix(strings.ToLower(u.Endpoint), "https://") {
		return errors.New("NVD endpoint must use HTTPS")
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	dir := filepath.Join(u.DataDir, "security", "cve")
	dataPath := filepath.Join(dir, "nvd.json")
	markerPath := filepath.Join(dir, ".last_updated")
	old, oldExists, err := readNVDRecords(dataPath)
	if err != nil {
		return err
	}
	marker, markerErr := os.ReadFile(markerPath)
	fullDownload := errors.Is(markerErr, os.ErrNotExist) || !oldExists
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fmt.Errorf("read NVD update marker: %w", markerErr)
	}
	var lastUpdated time.Time
	if !fullDownload {
		lastUpdated, err = time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
		if err != nil {
			return fmt.Errorf("parse NVD update marker: %w", err)
		}
	}
	updatedAt := u.now().Truncate(time.Millisecond)
	result := make(map[string]json.RawMessage, len(old))
	for id, record := range old {
		result[id] = record
	}
	if fullDownload {
		result = make(map[string]json.RawMessage)
		if err := u.fetchWindow(ctx, result, nil, nil); err != nil {
			return u.recordSourceFailure(err)
		}
	} else if updatedAt.After(lastUpdated) {
		for start := lastUpdated; start.Before(updatedAt); {
			end := start.Add(nvdWindowMax)
			if end.After(updatedAt) {
				end = updatedAt
			}
			if err := u.fetchWindow(ctx, result, &start, &end); err != nil {
				return u.recordSourceFailure(err)
			}
			start = end
		}
	}
	if len(result) == 0 {
		return errors.New("NVD update contained no valid CVE records")
	}
	encoded, err := encodeNVDRecords(result)
	if err != nil {
		return err
	}
	if err := atomicWriteNVD(dir, dataPath, markerPath, encoded, []byte(updatedAt.Format(time.RFC3339)+"\n")); err != nil {
		return err
	}
	if err := clearRemoteSourceGone(u.DataDir, "nvd_cve_api"); err != nil {
		return err
	}
	return nil
}

func (u *NVDUpdater) recordSourceFailure(err error) error {
	status, gone := goneSourceStatus(err)
	if !gone {
		return err
	}
	if markErr := markRemoteSourceGone(u.DataDir, "nvd_cve_api", status); markErr != nil {
		return errors.Join(err, markErr)
	}
	day := u.now().Format("2006-01-02")
	if u.warnedGone == nil {
		u.warnedGone = make(map[string]string)
	}
	if u.warnedGone["nvd_cve_api"] != day {
		u.warnedGone["nvd_cve_api"] = day
		if u.Logger != nil {
			u.Logger.LogWarn("data-source", fmt.Sprintf("Data source nvd_cve_api is gone: HTTP %d for %s", status, u.Endpoint))
		}
	}
	return err
}

func (u *NVDUpdater) fetchWindow(ctx context.Context, merged map[string]json.RawMessage, start, end *time.Time) error {
	startIndex := 0
	total := -1
	for total < 0 || startIndex < total {
		if err := u.waitForRateLimit(ctx); err != nil {
			return err
		}
		endpoint, err := url.Parse(u.Endpoint)
		if err != nil {
			return err
		}
		query := endpoint.Query()
		query.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		query.Set("startIndex", strconv.Itoa(startIndex))
		if start != nil && end != nil {
			query.Set("lastModStartDate", formatNVDTime(*start))
			query.Set("lastModEndDate", formatNVDTime(*end))
		}
		endpoint.RawQuery = query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return err
		}
		request.Header.Set("Accept", "application/json")
		if u.APIKey != "" {
			request.Header.Set("apiKey", u.APIKey)
		}
		response, err := u.Client.Do(request)
		if err != nil {
			return fmt.Errorf("request NVD CVEs: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 128*1024*1024))
		closeErr := response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read NVD response: %w", readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close NVD response: %w", closeErr)
		}
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests {
			return ErrNVDRateLimited
		}
		if response.StatusCode != http.StatusOK {
			return remoteHTTPError{statusCode: response.StatusCode}
		}
		var page nvdPage
		if err := json.Unmarshal(body, &page); err != nil {
			return fmt.Errorf("decode NVD response: %w", err)
		}
		if page.TotalResults < 0 || len(page.Vulnerabilities) > nvdPageSize {
			return errors.New("NVD response has invalid pagination metadata")
		}
		if total < 0 {
			total = page.TotalResults
		} else if page.TotalResults != total {
			return errors.New("NVD result total changed during pagination")
		}
		for _, vulnerability := range page.Vulnerabilities {
			var record nvdRecord
			if len(vulnerability.CVE) == 0 || json.Unmarshal(vulnerability.CVE, &record) != nil || strings.TrimSpace(record.ID) == "" {
				return errors.New("NVD response contains a CVE without a valid id")
			}
			merged[record.ID] = append(json.RawMessage(nil), vulnerability.CVE...)
		}
		if len(page.Vulnerabilities) == 0 && startIndex < total {
			return errors.New("NVD pagination stopped before totalResults")
		}
		startIndex += len(page.Vulnerabilities)
	}
	return nil
}

func (u *NVDUpdater) waitForRateLimit(ctx context.Context) error {
	interval := 30 * time.Second / 5
	if u.APIKey != "" {
		interval = 30 * time.Second / 50
	}
	u.rateMu.Lock()
	last := u.lastRequest
	u.rateMu.Unlock()
	if !last.IsZero() {
		wait := interval - u.now().Sub(last)
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	u.rateMu.Lock()
	u.lastRequest = u.now()
	u.rateMu.Unlock()
	return nil
}

func formatNVDTime(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000") }

func readNVDRecords(path string) (map[string]json.RawMessage, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read NVD data: %w", err)
	}
	var records []json.RawMessage
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, true, fmt.Errorf("decode NVD data: %w", err)
	}
	if len(records) == 0 {
		return nil, true, errors.New("existing NVD data is empty")
	}
	result := make(map[string]json.RawMessage, len(records))
	for _, raw := range records {
		var record nvdRecord
		if err := json.Unmarshal(raw, &record); err != nil || strings.TrimSpace(record.ID) == "" {
			return nil, true, errors.New("existing NVD data contains an invalid CVE record")
		}
		result[record.ID] = append(json.RawMessage(nil), raw...)
	}
	return result, true, nil
}

func encodeNVDRecords(records map[string]json.RawMessage) ([]byte, error) {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ordered := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		ordered = append(ordered, records[id])
	}
	encoded, err := json.MarshalIndent(ordered, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode NVD records: %w", err)
	}
	return append(encoded, '\n'), nil
}

func atomicWriteNVD(dir, dataPath, markerPath string, data, marker []byte) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create NVD data directory: %w", err)
	}
	dataTemp, err := os.CreateTemp(dir, ".nvd.json-*")
	if err != nil {
		return fmt.Errorf("create NVD temporary file: %w", err)
	}
	dataTempPath := dataTemp.Name()
	defer func() { _ = os.Remove(dataTempPath) }()
	if _, err := io.Copy(dataTemp, bytes.NewReader(data)); err != nil {
		return errors.Join(err, dataTemp.Close())
	}
	if err := dataTemp.Sync(); err != nil {
		return errors.Join(err, dataTemp.Close())
	}
	if err := dataTemp.Close(); err != nil {
		return err
	}
	markerTemp, err := os.CreateTemp(dir, ".last_updated-*")
	if err != nil {
		return fmt.Errorf("create NVD marker temporary file: %w", err)
	}
	markerTempPath := markerTemp.Name()
	defer func() { _ = os.Remove(markerTempPath) }()
	if _, err := markerTemp.Write(marker); err != nil {
		return errors.Join(err, markerTemp.Close())
	}
	if err := markerTemp.Sync(); err != nil {
		return errors.Join(err, markerTemp.Close())
	}
	if err := markerTemp.Close(); err != nil {
		return err
	}
	if err := os.Rename(dataTempPath, dataPath); err != nil {
		return fmt.Errorf("replace NVD data: %w", err)
	}
	if err := os.Rename(markerTempPath, markerPath); err != nil {
		return fmt.Errorf("replace NVD update marker: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

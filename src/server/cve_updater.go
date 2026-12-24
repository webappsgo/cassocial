package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultNVDSource = "https://nvd.nist.gov/feeds/json/cve/2.0"
	nvdFeedPrefix    = "nvdcve-2.0-"
	nvdFeedTimeout   = 5 * time.Minute
	nvdMaxAge        = 72 * time.Hour
	nvdModifiedGap   = 7 * 24 * time.Hour
)

type nvdRecord struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
}

type nvdFeedMeta struct {
	SHA256 string
}

type nvdFeedVulnerability struct {
	CVE json.RawMessage `json:"cve"`
}

// NVDUpdater applies verified NVD JSON 2.0 feed files without using the API.
type NVDUpdater struct {
	DataDir         string
	Source          string
	Client          *http.Client
	Now             func() time.Time
	Wait            func(context.Context, time.Duration) error
	Logger          interface{ LogWarn(string, string) }
	mu              sync.Mutex
	warnedPermanent string
}

func NewNVDUpdater(dataDir, source string, client *http.Client) *NVDUpdater {
	if strings.TrimSpace(source) == "" {
		source = defaultNVDSource
	}
	if client == nil {
		client = &http.Client{Timeout: nvdFeedTimeout}
	} else {
		copy := *client
		if copy.Timeout <= 0 || copy.Timeout < nvdFeedTimeout {
			copy.Timeout = nvdFeedTimeout
		}
		client = &copy
	}
	return &NVDUpdater{DataDir: dataDir, Source: strings.TrimRight(source, "/"), Client: client, Now: time.Now, Wait: waitContext}
}

func (u *NVDUpdater) SetLogger(logger interface{ LogWarn(string, string) }) {
	u.Logger = logger
}

// NVDHealthCheck reports the feed's last run state and freshness.
func NVDHealthCheck(dataDir string, now time.Time) string {
	dir := filepath.Join(dataDir, "security", "cve")
	if _, err := os.Stat(filepath.Join(dir, "nvd.json")); errors.Is(err, os.ErrNotExist) {
		return "error"
	} else if err != nil {
		return "error"
	}
	failure, err := os.ReadFile(filepath.Join(dir, ".last_failure"))
	if err == nil {
		switch strings.TrimSpace(string(failure)) {
		case "gone", "configuration":
			return "error"
		case "transient":
			return "degraded"
		default:
			return "error"
		}
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "error"
	}
	marker, err := os.ReadFile(filepath.Join(dir, ".last_updated"))
	if err != nil {
		return "error"
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil || updatedAt.After(now.Add(time.Minute)) {
		return "error"
	}
	if now.Sub(updatedAt) > nvdMaxAge {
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

// Update stages changed feeds, verifies them against NVD metadata, and atomically replaces nvd.json.
func (u *NVDUpdater) Update(ctx context.Context) error {
	if strings.TrimSpace(u.DataDir) == "" {
		return errors.New("security data directory is required")
	}
	if u.Client == nil {
		return errors.New("NVD HTTP client is required")
	}
	base, err := url.ParseRequestURI(u.Source)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("NVD feed source must be an HTTPS base URL without query or fragment")
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	dir := filepath.Join(u.DataDir, "security", "cve")
	feedsDir := filepath.Join(dir, "feeds")
	if err := os.MkdirAll(feedsDir, 0750); err != nil {
		return u.fail(dir, fmt.Errorf("create NVD feed directory: %w", err))
	}
	dataPath := filepath.Join(dir, "nvd.json")
	markerPath := filepath.Join(dir, ".last_updated")
	modifiedHashPath := filepath.Join(dir, ".modified.sha256")
	old, oldExists, err := readNVDRecords(dataPath)
	if err != nil {
		return u.fail(dir, err)
	}
	marker, markerErr := os.ReadFile(markerPath)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return u.fail(dir, fmt.Errorf("read NVD update marker: %w", markerErr))
	}
	var lastUpdated time.Time
	if markerErr == nil {
		lastUpdated, err = time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
		if err != nil || lastUpdated.After(u.now().Add(time.Minute)) {
			return u.fail(dir, errors.New("invalid NVD update marker"))
		}
	}
	firstLoad := !oldExists || markerErr != nil
	refreshYears := firstLoad || u.now().Sub(lastUpdated) > nvdModifiedGap
	feedNames := make([]string, 0, u.now().Year()-2001)
	if refreshYears {
		for year := 2002; year <= u.now().Year(); year++ {
			feedNames = append(feedNames, fmt.Sprint(year))
		}
	}
	feedNames = append(feedNames, "modified")
	feeds := make(map[string]string, len(feedNames))
	for _, name := range feedNames {
		feedPath, meta, err := u.ensureFeed(ctx, feedsDir, name)
		if err != nil {
			return u.fail(dir, fmt.Errorf("update NVD %s feed: %w", name, err))
		}
		feeds[name] = feedPath
		if name == "modified" {
			_ = meta
		}
	}

	modifiedMeta, err := readNVDMeta(filepath.Join(feedsDir, nvdFeedPrefix+"modified.meta"))
	if err != nil {
		return u.fail(dir, err)
	}
	if !firstLoad && !refreshYears {
		applied, readErr := os.ReadFile(modifiedHashPath)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return u.fail(dir, fmt.Errorf("read applied NVD modified feed hash: %w", readErr))
		}
		if strings.EqualFold(strings.TrimSpace(string(applied)), modifiedMeta.SHA256) {
			if err := atomicWriteFile(dir, markerPath, []byte(u.now().Format(time.RFC3339)+"\n")); err != nil {
				return u.fail(dir, fmt.Errorf("update NVD freshness marker: %w", err))
			}
			return u.clearFailure(dir)
		}
	}

	result := make(map[string]json.RawMessage, len(old))
	if !firstLoad {
		for id, record := range old {
			result[id] = record
		}
	}
	feedNames = feedNames[:0]
	if refreshYears {
		for year := 2002; year <= u.now().Year(); year++ {
			feedNames = append(feedNames, fmt.Sprint(year))
		}
	}
	feedNames = append(feedNames, "modified")
	warnings := &nvdTimestampWarnings{}
	for _, name := range feedNames {
		if err := mergeNVDFeed(feeds[name], result, warnings); err != nil {
			return u.fail(dir, fmt.Errorf("parse NVD %s feed: %w", name, err))
		}
	}
	if len(result) == 0 {
		return u.fail(dir, errors.New("NVD feeds contained no valid CVE records"))
	}
	if warnings.count > 0 && u.Logger != nil {
		u.Logger.LogWarn("data-source", fmt.Sprintf("Skipped %d NVD CVE records with invalid timestamps; first CVE id %s", warnings.count, warnings.firstID))
	}
	encoded, err := encodeNVDRecords(result)
	if err != nil {
		return u.fail(dir, err)
	}
	updatedAt := u.now().Format(time.RFC3339)
	if err := atomicWriteNVD(dir, dataPath, markerPath, modifiedHashPath, encoded, []byte(updatedAt+"\n"), []byte(modifiedMeta.SHA256+"\n")); err != nil {
		return u.fail(dir, err)
	}
	return u.clearFailure(dir)
}

func (u *NVDUpdater) ensureFeed(ctx context.Context, dir, name string) (string, nvdFeedMeta, error) {
	filename := nvdFeedPrefix + name
	metaURL := u.Source + "/" + filename + ".meta"
	metaBody, err := u.fetch(ctx, metaURL, 128*1024)
	if err != nil {
		return "", nvdFeedMeta{}, err
	}
	meta, err := parseNVDMeta(metaBody)
	if err != nil {
		return "", nvdFeedMeta{}, err
	}
	feedPath := filepath.Join(dir, filename+".json.gz")
	localMetaPath := filepath.Join(dir, filename+".meta")
	localMeta, localErr := readNVDMeta(localMetaPath)
	if localErr == nil && strings.EqualFold(localMeta.SHA256, meta.SHA256) {
		if compressed, readErr := os.ReadFile(feedPath); readErr == nil {
			if verifyErr := verifyNVDGzip(compressed, meta.SHA256); verifyErr == nil {
				return feedPath, meta, nil
			}
		}
	}
	feedURL := u.Source + "/" + filename + ".json.gz"
	compressed, err := u.fetch(ctx, feedURL, 0)
	if err != nil {
		return "", nvdFeedMeta{}, err
	}
	if err := verifyNVDGzip(compressed, meta.SHA256); err != nil {
		return "", nvdFeedMeta{}, err
	}
	if err := atomicWriteFile(dir, feedPath, compressed); err != nil {
		return "", nvdFeedMeta{}, fmt.Errorf("save verified NVD feed: %w", err)
	}
	if err := atomicWriteFile(dir, localMetaPath, metaBody); err != nil {
		return "", nvdFeedMeta{}, fmt.Errorf("save verified NVD metadata: %w", err)
	}
	return feedPath, meta, nil
}

func (u *NVDUpdater) fetch(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		requestCtx, cancel := context.WithTimeout(ctx, nvdFeedTimeout)
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		request.Header.Set("Accept", "application/json, application/gzip, */*")
		response, err := u.Client.Do(request)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("request NVD feed: %w", err)
			if attempt < 2 {
				if waitErr := u.wait(ctx, time.Duration(attempt+1)*time.Second); waitErr != nil {
					return nil, waitErr
				}
				continue
			}
			return nil, lastErr
		}
		if response.StatusCode != http.StatusOK {
			lastErr = remoteHTTPError{statusCode: response.StatusCode}
			wait := retryAfter(response.Header.Get("Retry-After"), u.now())
			_ = response.Body.Close()
			cancel()
			if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone || response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusMethodNotAllowed {
				return nil, lastErr
			}
			if !retryableNVDStatus(response.StatusCode) {
				return nil, lastErr
			}
			if attempt < 2 {
				if waitErr := u.wait(ctx, wait); waitErr != nil {
					return nil, waitErr
				}
				continue
			}
			return nil, lastErr
		}
		var reader io.Reader = response.Body
		if maxBytes > 0 {
			reader = io.LimitReader(reader, maxBytes+1)
		}
		body, readErr := io.ReadAll(reader)
		closeErr := response.Body.Close()
		cancel()
		if readErr == nil && closeErr == nil && (maxBytes <= 0 || int64(len(body)) <= maxBytes) {
			return body, nil
		}
		lastErr = errors.Join(readErr, closeErr)
		if lastErr == nil {
			lastErr = errors.New("NVD response exceeded size limit")
		}
		if attempt < 2 {
			if waitErr := u.wait(ctx, time.Duration(attempt+1)*time.Second); waitErr != nil {
				return nil, waitErr
			}
			continue
		}
		return nil, lastErr
	}
	return nil, lastErr
}

func retryableNVDStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (u *NVDUpdater) wait(ctx context.Context, duration time.Duration) error {
	if duration > 5*time.Minute {
		duration = 5 * time.Minute
	}
	if duration <= 0 {
		return nil
	}
	if u.Wait != nil {
		return u.Wait(ctx, duration)
	}
	return waitContext(ctx, duration)
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := time.ParseDuration(value + "s"); err == nil {
		return min(seconds, 5*time.Minute)
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return min(at.Sub(now), 5*time.Minute)
	}
	return 0
}

func parseNVDMeta(data []byte) (nvdFeedMeta, error) {
	meta := nvdFeedMeta{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "sha256") {
			meta.SHA256 = strings.ToLower(strings.TrimSpace(value))
		}
	}
	if len(meta.SHA256) != sha256.Size*2 {
		return nvdFeedMeta{}, errors.New("NVD metadata has no valid SHA-256")
	}
	if _, err := hex.DecodeString(meta.SHA256); err != nil {
		return nvdFeedMeta{}, errors.New("NVD metadata has no valid SHA-256")
	}
	return meta, nil
}

func readNVDMeta(path string) (nvdFeedMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nvdFeedMeta{}, err
	}
	return parseNVDMeta(data)
}

func verifyNVDGzip(compressed []byte, expected string) error {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("open NVD gzip feed: %w", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		return fmt.Errorf("read NVD gzip feed: %w", err)
	}
	if err := reader.Close(); err != nil {
		return fmt.Errorf("close NVD gzip feed: %w", err)
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expected) {
		return errors.New("NVD feed checksum does not match metadata")
	}
	return nil
}

type nvdTimestampWarnings struct {
	count   int
	firstID string
}

func mergeNVDFeed(path string, records map[string]json.RawMessage, warnings *nvdTimestampWarnings) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open NVD feed: %w", err)
	}
	defer func() { _ = file.Close() }()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open NVD gzip feed: %w", err)
	}
	defer func() { _ = compressed.Close() }()
	decoder := json.NewDecoder(compressed)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("NVD feed is not a JSON object")
	}
	valid := 0
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read NVD feed field: %w", err)
		}
		key, ok := keyToken.(string)
		if !ok {
			return errors.New("NVD feed contains an invalid field name")
		}
		if key != "vulnerabilities" {
			var ignored json.RawMessage
			if err := decoder.Decode(&ignored); err != nil {
				return fmt.Errorf("decode NVD feed field: %w", err)
			}
			continue
		}
		arrayToken, err := decoder.Token()
		if err != nil || arrayToken != json.Delim('[') {
			return errors.New("NVD feed vulnerabilities is not an array")
		}
		for decoder.More() {
			var vulnerability nvdFeedVulnerability
			if err := decoder.Decode(&vulnerability); err != nil {
				return fmt.Errorf("decode NVD vulnerability: %w", err)
			}
			var record nvdRecord
			if len(vulnerability.CVE) == 0 || json.Unmarshal(vulnerability.CVE, &record) != nil || strings.TrimSpace(record.ID) == "" {
				continue
			}
			if _, err := parseNVDTimestamp(record.Published); err != nil {
				warnings.add(record.ID)
				continue
			}
			if _, err := parseNVDTimestamp(record.LastModified); err != nil {
				warnings.add(record.ID)
				continue
			}
			records[record.ID] = append(json.RawMessage(nil), vulnerability.CVE...)
			valid++
		}
		if _, err := decoder.Token(); err != nil {
			return fmt.Errorf("finish NVD vulnerabilities array: %w", err)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("finish NVD feed object: %w", err)
	}
	if valid == 0 {
		return errors.New("non-empty NVD feed contained no valid CVE records")
	}
	return nil
}

func (warnings *nvdTimestampWarnings) add(id string) {
	warnings.count++
	if warnings.firstID == "" {
		warnings.firstID = id
	}
}

func parseNVDTimestamp(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("NVD timestamp is empty")
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("NVD timestamp is invalid")
}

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

func atomicWriteNVD(dir, dataPath, markerPath, hashPath string, data, marker, hash []byte) error {
	return atomicWriteNVDWithRename(dir, dataPath, markerPath, hashPath, data, marker, hash, os.Rename)
}

func atomicWriteNVDWithRename(dir, dataPath, markerPath, hashPath string, data, marker, hash []byte, rename func(string, string) error) error {
	paths := []string{dataPath, markerPath, hashPath}
	contents := [][]byte{data, marker, hash}
	staged := make([]string, len(paths))
	backups := make([]string, len(paths))
	installed := make([]bool, len(paths))
	backedUp := make([]bool, len(paths))
	rollback := func() error {
		var rollbackErr error
		for i, path := range paths {
			if installed[i] {
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					rollbackErr = errors.Join(rollbackErr, err)
				}
			}
			if backedUp[i] {
				if err := os.Rename(backups[i], path); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
				} else {
					backedUp[i] = false
				}
			}
		}
		return rollbackErr
	}
	cleanup := func() {
		for _, path := range staged {
			if path != "" {
				_ = os.Remove(path)
			}
		}
		for i, path := range backups {
			if path != "" && !backedUp[i] {
				_ = os.Remove(path)
			}
		}
	}
	defer cleanup()
	for i := range paths {
		file, err := os.CreateTemp(dir, ".nvd-update-*.tmp")
		if err != nil {
			return fmt.Errorf("stage NVD state: %w", err)
		}
		staged[i] = file.Name()
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return fmt.Errorf("stage NVD state: %w", err)
		}
		if _, err := file.Write(contents[i]); err != nil {
			_ = file.Close()
			return fmt.Errorf("stage NVD state: %w", err)
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			return fmt.Errorf("stage NVD state: %w", err)
		}
	}
	for i, path := range paths {
		backup, err := os.CreateTemp(dir, ".nvd-backup-*.tmp")
		if err != nil {
			return errors.Join(fmt.Errorf("prepare NVD rollback: %w", err), rollback())
		}
		backups[i] = backup.Name()
		if err := backup.Close(); err != nil {
			return errors.Join(fmt.Errorf("prepare NVD rollback: %w", err), rollback())
		}
		if err := os.Remove(backups[i]); err != nil {
			return errors.Join(fmt.Errorf("prepare NVD rollback: %w", err), rollback())
		}
		if err := os.Rename(path, backups[i]); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("preserve previous NVD state: %w", err), rollback())
		} else if errors.Is(err, os.ErrNotExist) {
			backups[i] = ""
		} else {
			backedUp[i] = true
		}
	}
	for i, path := range paths {
		if err := rename(staged[i], path); err != nil {
			return errors.Join(fmt.Errorf("commit NVD state: %w", err), rollback())
		}
		staged[i] = ""
		installed[i] = true
	}
	directory, err := os.Open(dir)
	if err != nil {
		return errors.Join(fmt.Errorf("sync NVD state directory: %w", err), rollback())
	}
	if err := errors.Join(directory.Sync(), directory.Close()); err != nil {
		return errors.Join(fmt.Errorf("sync NVD state directory: %w", err), rollback())
	}
	return nil
}

func atomicWriteFile(dir, path string, data []byte) error {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create NVD directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".nvd-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create NVD temporary file: %w", err)
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0600); err != nil {
		return errors.Join(err, file.Close())
	}
	if _, err := io.Copy(file, bytes.NewReader(data)); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func (u *NVDUpdater) fail(dir string, err error) error {
	state := "transient"
	var statusErr interface{ StatusCode() int }
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode() {
		case http.StatusNotFound, http.StatusGone:
			state = "gone"
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
			state = "configuration"
		}
	}
	if u.Logger != nil {
		if statusErr != nil && state != "transient" {
			day := u.now().Format("2006-01-02")
			if u.warnedPermanent != day {
				u.Logger.LogWarn("data-source", fmt.Sprintf("NVD feed source failed with HTTP %d", statusErr.StatusCode()))
				u.warnedPermanent = day
			}
		} else {
			u.Logger.LogWarn("data-source", fmt.Sprintf("NVD feed update failed: %v", err))
		}
	}
	if writeErr := atomicWriteFile(dir, filepath.Join(dir, ".last_failure"), []byte(state+"\n")); writeErr != nil {
		return errors.Join(err, fmt.Errorf("save NVD failure state: %w", writeErr))
	}
	return err
}

func (u *NVDUpdater) clearFailure(dir string) error {
	if err := os.Remove(filepath.Join(dir, ".last_failure")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear NVD failure state: %w", err)
	}
	return nil
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

var releaseListURL = "https://api.github.com/repos/webappsgo/cassocial/releases?per_page=100"

var (
	errUpdatePending    = errors.New("a prior server update is still pending")
	errUpdateSuppressed = errors.New("this update version already failed and will not be staged again")
)

var updateSourceWarnings struct {
	sync.Mutex
	dayBySource map[string]string
}

var (
	stableTagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaTagPattern   = regexp.MustCompile(`^([0-9]{14})-beta$`)
)

type releaseRecord struct {
	TagName     string         `json:"tag_name"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	PublishedAt time.Time      `json:"published_at"`
	Assets      []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// ReleaseRecord is the public metadata needed by command-line update flows.
type ReleaseRecord = releaseRecord

// SelectRelease applies channel semantics without a scheduled defer window.
func SelectRelease(releases []ReleaseRecord, channel string, _ int, now time.Time) (ReleaseRecord, bool, error) {
	return selectScheduledRelease(releases, channel, 0, now)
}

// ReleaseIsNewer compares a selected release with a running server version.
func ReleaseIsNewer(candidate ReleaseRecord, runningVersion string, releases []ReleaseRecord, build time.Time) bool {
	return releaseIsNewer(candidate, runningVersion, releases, build)
}

// BuildEpoch returns the build timestamp embedded by the release workflow.
func BuildEpoch() time.Time { return buildEpoch() }

type releaseKind int

const (
	releaseInvalid releaseKind = iota
	releaseStable
	releaseBeta
	releaseDevel
)

func classifyRelease(release releaseRecord) releaseKind {
	if release.Draft || release.PublishedAt.IsZero() {
		return releaseInvalid
	}
	if stableTagPattern.MatchString(release.TagName) && !release.Prerelease {
		return releaseStable
	}
	if match := betaTagPattern.FindStringSubmatch(release.TagName); match != nil && release.Prerelease {
		if _, err := time.Parse("20060102150405", match[1]); err == nil {
			return releaseBeta
		}
	}
	if release.TagName == "devel" && release.Prerelease {
		return releaseDevel
	}
	return releaseInvalid
}

// selectScheduledRelease applies channel selection and the scheduled age gate.
func selectScheduledRelease(releases []releaseRecord, channel string, deferDays int, now time.Time) (releaseRecord, bool, error) {
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return releaseRecord{}, false, fmt.Errorf("unsupported release channel %q", channel)
	}
	eligible := make([]releaseRecord, 0, len(releases))
	for _, release := range releases {
		kind := classifyRelease(release)
		if kind == releaseInvalid {
			continue
		}
		if channel != "devel" && deferDays > 0 && now.Sub(release.PublishedAt) < time.Duration(deferDays)*24*time.Hour {
			continue
		}
		if channel == "stable" && kind != releaseStable {
			continue
		}
		if channel == "beta" && kind == releaseDevel {
			continue
		}
		eligible = append(eligible, release)
	}
	if len(eligible) == 0 {
		return releaseRecord{}, false, nil
	}

	stable := make([]releaseRecord, 0, len(eligible))
	betas := make([]releaseRecord, 0, len(eligible))
	for _, release := range eligible {
		switch classifyRelease(release) {
		case releaseStable:
			stable = append(stable, release)
		case releaseBeta:
			betas = append(betas, release)
		}
	}

	if channel == "stable" {
		sort.Slice(stable, func(i, j int) bool { return compareStableTags(stable[i].TagName, stable[j].TagName) > 0 })
		return stable[0], true, nil
	}
	if channel == "beta" {
		var newestStable, newestBeta releaseRecord
		hasStable, hasBeta := len(stable) > 0, len(betas) > 0
		if hasStable {
			sort.Slice(stable, func(i, j int) bool { return compareStableTags(stable[i].TagName, stable[j].TagName) > 0 })
			newestStable = stable[0]
		}
		if hasBeta {
			sort.Slice(betas, func(i, j int) bool {
				left, _ := betaTimestamp(betas[i].TagName)
				right, _ := betaTimestamp(betas[j].TagName)
				return left.After(right)
			})
			newestBeta = betas[0]
		}
		if !hasBeta || hasStable && !newestBeta.PublishedAt.After(newestStable.PublishedAt) {
			return newestStable, hasStable, nil
		}
		return newestBeta, true, nil
	}

	// The rolling devel release, stable tags and beta tags share one publication-time order.
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].PublishedAt.Equal(eligible[j].PublishedAt) {
			return classifyRelease(eligible[i]) == releaseStable && classifyRelease(eligible[j]) != releaseStable
		}
		return eligible[i].PublishedAt.After(eligible[j].PublishedAt)
	})
	return eligible[0], true, nil
}

func compareStableTags(left, right string) int {
	leftParts, rightParts := stableTagPattern.FindStringSubmatch(left), stableTagPattern.FindStringSubmatch(right)
	if leftParts == nil || rightParts == nil {
		return 0
	}
	for index := 1; index < len(leftParts); index++ {
		leftValue, rightValue := leftParts[index], rightParts[index]
		if len(leftValue) > len(rightValue) {
			return 1
		}
		if len(leftValue) < len(rightValue) {
			return -1
		}
		if order := strings.Compare(leftValue, rightValue); order != 0 {
			return order
		}
	}
	return 0
}

func betaTimestamp(tag string) (time.Time, bool) {
	match := betaTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return time.Time{}, false
	}
	value, err := time.Parse("20060102150405", match[1])
	return value.UTC(), err == nil
}

func releaseIsNewer(candidate releaseRecord, runningVersion string, releases []releaseRecord, buildEpoch time.Time) bool {
	candidateKind := classifyRelease(candidate)
	if candidateKind == releaseInvalid {
		return false
	}
	runningVersion = strings.TrimPrefix(strings.TrimSpace(runningVersion), "v")
	candidateVersion := strings.TrimPrefix(candidate.TagName, "v")
	if candidateVersion == runningVersion && candidateKind != releaseDevel {
		return false
	}

	var runningRelease *releaseRecord
	for index := range releases {
		if strings.TrimPrefix(releases[index].TagName, "v") == runningVersion && classifyRelease(releases[index]) != releaseInvalid {
			runningRelease = &releases[index]
			break
		}
	}
	runningKind := releaseInvalid
	if runningRelease != nil {
		runningKind = classifyRelease(*runningRelease)
	}

	if candidateKind == releaseStable && runningKind == releaseStable {
		return compareStableTags(candidate.TagName, runningRelease.TagName) > 0
	}
	if candidateKind == releaseBeta && runningKind == releaseBeta {
		candidateTime, candidateOK := betaTimestamp(candidate.TagName)
		runningTime, runningOK := betaTimestamp(runningRelease.TagName)
		return candidateOK && runningOK && candidateTime.After(runningTime)
	}

	baseline := buildEpoch.UTC()
	if runningRelease != nil {
		baseline = runningRelease.PublishedAt.UTC()
	}
	if baseline.IsZero() {
		return false
	}
	if candidateKind == releaseDevel {
		return candidate.PublishedAt.After(baseline.Add(time.Hour))
	}
	return candidate.PublishedAt.After(baseline)
}

// CheckForUpdates records a successful scheduled release check and notifies administrators once per version.
func (s *Server) CheckForUpdates(ctx context.Context) error {
	return s.checkForUpdates(ctx, true)
}

// CheckUpdateChannel runs the same persisted release check used by the scheduler.
func CheckUpdateChannel(ctx context.Context, cfg *config.Config, db *store.DB, version string, scheduled bool) error {
	logger, err := NewLogger(cfg.LogDir, cfg.Logging.Format)
	if err != nil {
		return fmt.Errorf("initialize update-check logger: %w", err)
	}
	defer func() { _ = logger.Close() }()
	checker := &Server{config: cfg, db: db, version: version, remoteSourceLogger: logger}
	return checker.checkForUpdates(ctx, scheduled)
}

func (s *Server) checkForUpdates(ctx context.Context, scheduled bool) error {
	if dataDir := strings.TrimSpace(s.config.DataDir); dataDir != "" {
		gone, err := remoteSourceGone(dataDir, "server_release_api")
		if err != nil {
			return fmt.Errorf("data source server_release_api status is unavailable: %w", err)
		}
		if gone {
			return fmt.Errorf("data source server_release_api is permanently unavailable")
		}
	}
	client := &http.Client{Timeout: 15 * time.Second}
	if s.tor != nil {
		client = s.tor.NewOutboundHTTPClient(15*time.Second, nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseListURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cassocial/"+s.version)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch release metadata: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			if dataDir := strings.TrimSpace(s.config.DataDir); dataDir != "" {
				if err := markRemoteSourceGone(dataDir, "server_release_api", resp.StatusCode); err != nil {
					return fmt.Errorf("data source server_release_api returned HTTP %d for %s; failed to save source status: %w", resp.StatusCode, releaseListURL, err)
				}
			}
			s.warnGoneUpdateSource("server_release_api", releaseListURL, resp.StatusCode)
			return fmt.Errorf("data source server_release_api returned HTTP %d for %s", resp.StatusCode, releaseListURL)
		}
		return fmt.Errorf("release service returned %s for %s", resp.Status, releaseListURL)
	}
	if dataDir := strings.TrimSpace(s.config.DataDir); dataDir != "" {
		if err := clearRemoteSourceGone(dataDir, "server_release_api"); err != nil {
			return fmt.Errorf("clear server release source status: %w", err)
		}
	}
	var releases []releaseRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return fmt.Errorf("decode release metadata: %w", err)
	}
	deferDays := 0
	if scheduled {
		deferDays = s.config.Server.Update.DeferDays
	}
	candidate, found, err := selectScheduledRelease(releases, s.config.Server.Update.Branch, deferDays, time.Now().UTC())
	if err != nil {
		return err
	}
	current := strings.TrimPrefix(s.version, "v")
	latest := current
	available := found && releaseIsNewer(candidate, current, releases, buildEpoch())
	if available {
		latest = strings.TrimPrefix(candidate.TagName, "v")
	}
	state := store.UpdateCheckState{Channel: s.config.Server.Update.Branch, CurrentVersion: current, LatestVersion: latest, Available: available, CheckedAt: time.Now().UTC()}
	if err := s.db.SaveUpdateCheckState(state); err != nil {
		return fmt.Errorf("save update check result: %w", err)
	}
	if available {
		message := fmt.Sprintf("Cassocial %s is available. Current version: %s. Channel: %s.", latest, current, state.Channel)
		if scheduled && s.config.Server.Update.AutoInstall && !s.autoInstallAllowed {
			command := "cassocial --update yes from an elevated prompt"
			if runtime.GOOS != "windows" {
				command = "sudo cassocial --update yes"
			}
			message += " Automatic installation was skipped because this process did not start elevated. Run " + command + " to install it."
		}
		var mailerInterface *service.Mailer
		if s.config.Server.Notifications.Email.Events["update_available"] {
			siteURL, _ := config.BuildStartupURL(s.config, "")
			mailerInterface = NewMailerFromConfig(s.config, s.config.Cassocial.SiteName, siteURL)
		}
		link := "/server/" + s.config.Server.AdminPath + "/{username}/notifications"
		if err := DispatchAdminNotificationEvent(s.config, s.db, mailerInterface, "update_available", "update-"+latest, "Update available", message, link); err != nil {
			return fmt.Errorf("dispatch update available notification: %w", err)
		}
	}
	if scheduled && s.config.Server.Update.AutoInstall {
		if !s.autoInstallAllowed {
			if err := appendUpdateAudit(s.config.LogDir, "update.install_skipped", map[string]string{"version": latest, "reason": "not_elevated"}); err != nil {
				return fmt.Errorf("record skipped automatic update: %w", err)
			}
			return nil
		}
		if err := s.stageUpdate(ctx, candidate); err != nil {
			if errors.Is(err, errUpdatePending) {
				return err
			}
			if errors.Is(err, errUpdateSuppressed) {
				return nil
			}
			stageDir := filepath.Join(s.config.DataDir, "update")
			_ = os.MkdirAll(stageDir, 0750)
			_ = os.WriteFile(filepath.Join(stageDir, appPaths.InternalName()+".failed-version"), []byte(candidate.TagName+"\n"), 0600)
			reportErr := s.reportUpdateFailure(candidate.TagName, "staging", "staging_failed")
			return errors.Join(err, reportErr)
		}
		admins, err := s.db.ListServerAdmins()
		if err != nil {
			return fmt.Errorf("list server administrators for staged update notice: %w", err)
		}
		for _, admin := range admins {
			notificationID := "update-staged-" + latest + "-" + admin.ID
			found, err := s.db.HasAdminNotification(admin.ID, notificationID)
			if err != nil {
				return fmt.Errorf("check server administrator notification: %w", err)
			}
			if found {
				continue
			}
			link := "/server/" + s.config.Server.AdminPath + "/" + admin.Username + "/notifications"
			if err := s.db.AddAdminNotification(admin.ID, &store.WebNotification{ID: notificationID, Type: "info", Title: "Update staged", Message: "Cassocial " + latest + " is staged and will apply after the service restarts.", Link: link}); err != nil {
				return fmt.Errorf("notify server administrator about staged update: %w", err)
			}
		}
		if s.stagedUpdateRestart && s.updateRestartRequests != nil {
			select {
			case s.updateRestartRequests <- struct{}{}:
			default:
			}
		}
	}
	return nil
}

func (s *Server) warnGoneUpdateSource(sourceID, sourceURL string, status int) {
	day := time.Now().UTC().Format("2006-01-02")
	updateSourceWarnings.Lock()
	if updateSourceWarnings.dayBySource == nil {
		updateSourceWarnings.dayBySource = make(map[string]string)
	}
	if updateSourceWarnings.dayBySource[sourceID] == day {
		updateSourceWarnings.Unlock()
		return
	}
	updateSourceWarnings.dayBySource[sourceID] = day
	updateSourceWarnings.Unlock()
	if s.remoteSourceLogger != nil {
		s.remoteSourceLogger.LogWarn("data-source", fmt.Sprintf("Data source %s is gone: HTTP %d for %s", sourceID, status, sourceURL))
	}
}

func (s *Server) stageUpdate(ctx context.Context, candidate releaseRecord) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable before staging update: %w", err)
	}
	if _, err := os.Stat(executable + ".update-pending.json"); err == nil {
		return errUpdatePending
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect pending server update: %w", err)
	}
	assetName := fmt.Sprintf("%s-%s-%s", appPaths.InternalName(), runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	var downloadURL, checksumURL string
	for _, asset := range candidate.Assets {
		switch asset.Name {
		case assetName:
			downloadURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if downloadURL == "" || checksumURL == "" {
		return fmt.Errorf("release %s is missing the server binary or checksum asset", candidate.TagName)
	}
	checksumClient := &http.Client{Timeout: 15 * time.Second}
	if s.tor != nil {
		checksumClient = s.tor.NewOutboundHTTPClient(15*time.Second, nil)
	}
	checksum, err := fetchUpdateChecksumWithClient(ctx, checksumURL, assetName, checksumClient)
	if err != nil {
		return err
	}
	directory := filepath.Join(s.config.DataDir, "update")
	if err := os.MkdirAll(directory, 0750); err != nil {
		return fmt.Errorf("create staged update directory: %w", err)
	}
	failedVersionPath := filepath.Join(directory, appPaths.InternalName()+".failed-version")
	if failed, err := os.ReadFile(failedVersionPath); err == nil && strings.TrimSpace(string(failed)) == candidate.TagName {
		return errUpdateSuppressed
	}
	_ = os.Remove(failedVersionPath)
	versionPath := filepath.Join(directory, appPaths.InternalName()+".version")
	if existing, err := os.ReadFile(versionPath); err == nil && strings.TrimSpace(string(existing)) == candidate.TagName {
		if info, statErr := os.Lstat(filepath.Join(directory, appPaths.InternalName()+".new")); statErr == nil && info.Mode().IsRegular() {
			return nil
		}
	}
	temp, err := os.CreateTemp(directory, ".cassocial-stage-*")
	if err != nil {
		return fmt.Errorf("create staged update file: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		_ = temp.Close()
		return err
	}
	if request.URL.Scheme != "https" || request.URL.Host == "" {
		_ = temp.Close()
		return fmt.Errorf("server binary download URL must use HTTPS")
	}
	request.Header.Set("User-Agent", "cassocial/"+s.version)
	client := &http.Client{Timeout: 5 * time.Minute}
	if s.tor != nil {
		client = s.tor.NewOutboundHTTPClient(5*time.Minute, nil)
	}
	response, err := client.Do(request)
	if err != nil {
		_ = temp.Close()
		return fmt.Errorf("download staged update: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = temp.Close()
		return fmt.Errorf("staged update download returned %s", response.Status)
	}
	_, copyErr := io.Copy(temp, response.Body)
	bodyCloseErr := response.Body.Close()
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(copyErr, bodyCloseErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("save staged update: %w", err)
	}
	file, err := os.Open(tempPath)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr = io.Copy(hash, file)
	closeErr = file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return fmt.Errorf("verify staged update: %w", err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != checksum {
		return fmt.Errorf("staged update checksum mismatch")
	}
	if err := os.Chmod(tempPath, 0750); err != nil {
		return fmt.Errorf("set staged update permissions: %w", err)
	}
	for path, content := range map[string]string{
		filepath.Join(directory, appPaths.InternalName()+".sha256"):  checksum + "\n",
		filepath.Join(directory, appPaths.InternalName()+".version"): candidate.TagName + "\n",
	} {
		if err := os.WriteFile(path+".tmp", []byte(content), 0600); err != nil {
			return fmt.Errorf("write staged update metadata: %w", err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			_ = os.Remove(path + ".tmp")
			return fmt.Errorf("install staged update metadata: %w", err)
		}
	}
	if err := os.Rename(tempPath, filepath.Join(directory, appPaths.InternalName()+".new")); err != nil {
		return fmt.Errorf("install staged update: %w", err)
	}
	return appendUpdateAudit(s.config.LogDir, "update.staged", map[string]string{"version": candidate.TagName})
}

func (s *Server) reportUpdateFailure(version, stage, reason string) error {
	details := map[string]string{"previous_version": strings.TrimPrefix(s.version, "v"), "attempted_version": version, "failure_stage": stage, "reason": reason}
	if err := appendUpdateAudit(s.config.LogDir, "update.failed", details); err != nil {
		return fmt.Errorf("record failed update: %w", err)
	}
	message := UpdateFailureMessage(details["previous_version"], version, stage, reason)
	var mailerInterface *service.Mailer
	if s.config.Server.Notifications.Email.Events["update_failed"] {
		siteURL, _ := config.BuildStartupURL(s.config, "")
		mailerInterface = NewMailerFromConfig(s.config, s.config.Cassocial.SiteName, siteURL)
	}
	link := "/server/" + s.config.Server.AdminPath + "/{username}/notifications"
	if err := DispatchAdminNotificationEvent(s.config, s.db, mailerInterface, "update_failed", "update-failed-"+version, "Update Failed", message, link); err != nil {
		return fmt.Errorf("dispatch update failure notification: %w", err)
	}
	return nil
}

func fetchUpdateChecksumWithClient(ctx context.Context, checksumURL, assetName string, client *http.Client) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	parsed, err := request.URL.Parse(checksumURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("checksum URL must use HTTPS")
	}
	request.URL = parsed
	request.Header.Set("User-Agent", "cassocial/update-check")
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("fetch update checksum: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum service returned %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != assetName {
			continue
		}
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || len(decoded) != sha256.Size {
			break
		}
		return strings.ToLower(fields[0]), nil
	}
	return "", fmt.Errorf("checksum asset has no valid entry for %s", assetName)
}

func appendUpdateAudit(logDir, action string, details map[string]string) error {
	path := filepath.Join(logDir, "audit.log")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return err
	}
	extra := make(map[string]interface{}, len(details))
	for key, value := range details {
		extra[key] = value
	}
	entry := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "level": "audit", "message": action + " on server.update", "extra": extra}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(append(data, '\n'))
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

func buildEpoch() time.Time {
	if BuildDate == "" || BuildDate == "unknown" {
		return time.Time{}
	}
	epoch, err := time.Parse(time.RFC3339, BuildDate)
	if err != nil {
		return time.Time{}
	}
	return epoch.UTC()
}

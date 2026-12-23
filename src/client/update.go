package main

import (
	"bufio"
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
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type cliReleaseMetadata struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type pendingCLIUpdate struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Platform string `json:"platform"`
}

type cliDiscoveryResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		CLIVersions   map[string]cliReleaseMetadata `json:"cli_versions"`
		CLIMinVersion string                        `json:"cli_min_version"`
		API           struct {
			CurrentVersion string `json:"current_version"`
		} `json:"api"`
	} `json:"data"`
}

var semanticVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)
var timestampBetaPattern = regexp.MustCompile(`^[0-9]{14}-beta$`)
var apiVersionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func (c *client) discoverCLIRelease() (cliReleaseMetadata, string, error) {
	body, err := c.get("/api/autodiscover")
	if err != nil {
		return cliReleaseMetadata{}, "", err
	}
	var envelope cliDiscoveryResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return cliReleaseMetadata{}, "", fmt.Errorf("decode CLI update discovery response: %w", err)
	}
	if !envelope.OK {
		return cliReleaseMetadata{}, "", fmt.Errorf("server returned invalid CLI update discovery data")
	}
	apiVersion := strings.TrimSpace(envelope.Data.API.CurrentVersion)
	if apiVersion != "" {
		if !apiVersionPattern.MatchString(apiVersion) {
			return cliReleaseMetadata{}, "", fmt.Errorf("server published an invalid API version")
		}
		c.apiVersion = apiVersion
		if c.configPath != "" {
			if err := saveClientAPIVersionConfig(c.configPath, apiVersion); err != nil {
				return cliReleaseMetadata{}, "", fmt.Errorf("save discovered API version: %w", err)
			}
		}
	}
	metadata := envelope.Data.CLIVersions[runtime.GOOS+"-"+runtime.GOARCH]
	metadata.Version = strings.TrimSpace(metadata.Version)
	metadata.SHA256 = strings.ToLower(strings.TrimSpace(metadata.SHA256))
	if metadata.Version != "" {
		if _, err := hex.DecodeString(metadata.SHA256); err != nil || len(metadata.SHA256) != sha256.Size*2 {
			return cliReleaseMetadata{}, "", fmt.Errorf("server published an invalid CLI SHA-256 checksum")
		}
	}
	minimum := strings.TrimSpace(envelope.Data.CLIMinVersion)
	if minimum != "" && !validComparableVersion(minimum) {
		return cliReleaseMetadata{}, "", fmt.Errorf("server published an invalid minimum CLI version")
	}
	return metadata, minimum, nil
}

func (c *client) runCLIUpdate(mode string) error {
	if !isHTTPSOrigin(c.server) {
		return fmt.Errorf("CLI updates require an HTTPS server URL")
	}
	metadata, minimum, err := c.discoverCLIRelease()
	if err != nil {
		if isClientNotFound(err) {
			if _, writeErr := fmt.Fprintln(os.Stdout, "No CLI update metadata is available from this server."); writeErr != nil {
				return fmt.Errorf("write CLI update status: %w", writeErr)
			}
			return nil
		}
		return err
	}
	newer := metadata.Version != "" && versionIsOlder(Version, metadata.Version)
	forced := minimum != "" && versionIsOlder(Version, minimum)
	if mode == "check" {
		switch {
		case newer:
			if _, err := fmt.Fprintf(os.Stdout, "CLI update available: %s → %s\n", Version, metadata.Version); err != nil {
				return fmt.Errorf("write CLI update status: %w", err)
			}
		case forced:
			if _, err := fmt.Fprintf(os.Stdout, "This CLI is too old; the server requires %s.\n", minimum); err != nil {
				return fmt.Errorf("write CLI update status: %w", err)
			}
		case metadata.Version == "":
			if _, err := fmt.Fprintf(os.Stdout, "No CLI update is available for %s-%s.\n", runtime.GOOS, runtime.GOARCH); err != nil {
				return fmt.Errorf("write CLI update status: %w", err)
			}
		default:
			if _, err := fmt.Fprintf(os.Stdout, "CLI is up to date (%s).\n", Version); err != nil {
				return fmt.Errorf("write CLI update status: %w", err)
			}
		}
		return nil
	}
	if !newer {
		if forced {
			return &cliExitError{code: 77, err: fmt.Errorf("this CLI is too old; the server requires %s, but no newer binary is available for %s-%s", minimum, runtime.GOOS, runtime.GOARCH)}
		}
		if _, err := fmt.Fprintf(os.Stdout, "CLI is up to date (%s).\n", Version); err != nil {
			return fmt.Errorf("write CLI update status: %w", err)
		}
		return nil
	}
	return c.installCLIRelease(metadata)
}

func (c *client) checkCLIUpdateOnStart(interactive bool) error {
	metadata, minimum, err := c.discoverCLIRelease()
	if err != nil {
		var coded *cliExitError
		if errors.As(err, &coded) && coded.code == 77 {
			return err
		}
		return nil
	}
	newer := metadata.Version != "" && versionIsOlder(Version, metadata.Version)
	forced := minimum != "" && versionIsOlder(Version, minimum)
	if !newer && !forced {
		return nil
	}
	if forced {
		c.recordCLIAudit("cli.update_forced", map[string]string{"current_version": Version, "minimum_version": minimum})
	}
	if !isHTTPSOrigin(c.server) {
		if forced {
			return &cliExitError{code: 77, err: fmt.Errorf("this CLI is too old; the server requires %s — run '%s-cli --update yes' against its HTTPS URL to upgrade", minimum, projectName)}
		}
		return nil
	}
	if forced {
		if !newer || versionIsOlder(metadata.Version, minimum) {
			return &cliExitError{code: 77, err: fmt.Errorf("this CLI is too old; the server requires %s — run '%s-cli --update yes' to upgrade", minimum, projectName)}
		}
	}
	if !interactive {
		if forced {
			return &cliExitError{code: 77, err: fmt.Errorf("this CLI is too old; the server requires %s — run '%s-cli --update yes' to upgrade", minimum, projectName)}
		}
		if c.updateAuto {
			return c.installCLIRelease(metadata)
		}
		return nil
	}
	question := fmt.Sprintf("CLI update %s is available. Install it now? [y/N] ", metadata.Version)
	if forced {
		question = fmt.Sprintf("This CLI is too old. The server requires %s; install %s now? [y/N] ", minimum, metadata.Version)
	}
	confirmed, err := confirmCLIUpdate(question)
	if err != nil {
		return err
	}
	if confirmed {
		return c.installCLIRelease(metadata)
	}
	if forced {
		return &cliExitError{code: 77, err: fmt.Errorf("this CLI is too old; the server requires %s — run '%s-cli --update yes' to upgrade", minimum, projectName)}
	}
	return nil
}

func confirmCLIUpdate(question string) (bool, error) {
	if _, err := fmt.Fprint(os.Stderr, question); err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	confirmed, err := config.ParseBool(answer, false)
	if err != nil {
		return false, fmt.Errorf("invalid update confirmation: %w", err)
	}
	return confirmed, nil
}

func (c *client) installCLIRelease(metadata cliReleaseMetadata) error {
	if !isHTTPSOrigin(c.server) {
		return fmt.Errorf("CLI updates require an HTTPS server URL")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current CLI binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	tempDir, err := createCLIUpdateTempDir()
	if err != nil {
		return fmt.Errorf("create temporary update directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	filename := projectName + "-cli-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	updatePath := filepath.Join(tempDir, "cli.update.tmp")
	if err := c.downloadCLIUpdate(filename, updatePath, metadata); err != nil {
		return err
	}
	if err := writePendingCLIUpdate(c.configPath, Version, metadata.Version, runtime.GOOS+"-"+runtime.GOARCH); err != nil {
		return fmt.Errorf("record pending CLI update: %w", err)
	}
	if err := replaceBinary(executable, updatePath); err != nil {
		_ = os.Remove(pendingCLIUpdatePath(c.configPath))
		if os.IsPermission(err) {
			return &cliExitError{code: 77, err: fmt.Errorf("you do not have permission to update %s; ask your admin or move the binary to a writable path", executable)}
		}
		return fmt.Errorf("replace CLI binary %s: %w", executable, err)
	}
	if err := os.RemoveAll(tempDir); err != nil {
		return fmt.Errorf("remove temporary CLI update directory: %w", err)
	}
	return restartUpdatedBinary(c.args)
}

func (c *client) downloadCLIUpdate(filename, destination string, metadata cliReleaseMetadata) error {
	requestURL := c.server + "/cli/binaries/" + url.PathEscape(filename)
	req, err := http.NewRequest(http.MethodGet, requestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	ctx := req.Context()
	if c.http.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.http.Timeout)
		defer cancel()
	}
	req = req.WithContext(ctx)
	updateHTTP := *c.http
	previousRedirectCheck := updateHTTP.CheckRedirect
	updateHTTP.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" || !strings.EqualFold(request.URL.Host, req.URL.Host) {
			return fmt.Errorf("refusing CLI update redirect outside the configured HTTPS origin")
		}
		if previousRedirectCheck != nil {
			return previousRedirectCheck(request, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 CLI update redirects")
		}
		return nil
	}
	updateClient := *c
	updateClient.http = &updateHTTP
	response, err := updateClient.sendWithRetry(req)
	if (isRetryableClientTransportError(err) || response != nil && isRetryableClientStatus(response.StatusCode)) && len(c.cluster) > 0 {
		if response != nil {
			_ = response.Body.Close()
		}
		for _, node := range c.cluster {
			if !isHTTPSOrigin(node) {
				continue
			}
			candidate, cloneErr := requestForServer(req, strings.TrimRight(node, "/"))
			if cloneErr != nil {
				continue
			}
			candidate = candidate.WithContext(ctx)
			response, err = updateClient.sendWithRetry(candidate)
			if err == nil && response != nil && !isRetryableClientStatus(response.StatusCode) {
				break
			}
			if response != nil {
				_ = response.Body.Close()
			}
		}
	}
	if err != nil {
		return &cliExitError{code: 69, err: fmt.Errorf("download CLI update: %w", err)}
	}
	if response == nil {
		return &cliExitError{code: 69, err: fmt.Errorf("download CLI update returned no response")}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		message := strings.TrimSpace(string(body))
		if response.StatusCode == http.StatusUnauthorized && isRevokedOrExpiredToken(message) {
			if err := c.clearCachedToken(); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not remove cached credentials: %v\n", err)
			}
			return &cliExitError{code: 77, err: fmt.Errorf("your API token has been revoked or expired. Run '%s-cli login' to re-authenticate", projectName)}
		}
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			return &cliExitError{code: 77, err: fmt.Errorf("server refused the CLI binary download: %s", message)}
		}
		return fmt.Errorf("server returned %d while downloading CLI update: %s", response.StatusCode, message)
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return fmt.Errorf("create temporary CLI update file: %w", err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hasher), response.Body)
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(destination)
		return errors.Join(copyErr, syncErr, closeErr)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(digest, metadata.SHA256) {
		_ = os.Remove(destination)
		c.recordCLIAudit("cli.update_checksum_invalid", map[string]string{"current_version": Version, "new_version": metadata.Version, "os_arch": runtime.GOOS + "-" + runtime.GOARCH})
		return fmt.Errorf("downloaded CLI SHA-256 did not match the server's published checksum")
	}
	if err := os.Chmod(destination, 0700); err != nil && runtime.GOOS != "windows" {
		_ = os.Remove(destination)
		return fmt.Errorf("make downloaded CLI executable: %w", err)
	}
	return nil
}

func createCLIUpdateTempDir() (string, error) {
	base := filepath.Join(os.TempDir(), projectOrg)
	if err := os.MkdirAll(base, 0755); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, internalName+"-")
}

func isHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

func isClientNotFound(err error) bool {
	var coded *cliExitError
	return errors.As(err, &coded) && coded.code == 66
}

func validComparableVersion(value string) bool {
	_, semver := parseSemanticVersion(value)
	return semver || timestampBetaPattern.MatchString(value)
}

func versionIsOlder(current, target string) bool {
	if strings.TrimSpace(current) == strings.TrimSpace(target) {
		return false
	}
	currentVersion, currentOK := parseSemanticVersion(current)
	targetVersion, targetOK := parseSemanticVersion(target)
	if currentOK && targetOK {
		return compareSemanticVersions(currentVersion, targetVersion) < 0
	}
	if timestampBetaPattern.MatchString(current) && timestampBetaPattern.MatchString(target) {
		return current < target
	}
	return !currentOK && targetOK
}

type semanticVersion struct {
	major, minor, patch uint64
	prerelease          []string
}

func parseSemanticVersion(value string) (semanticVersion, bool) {
	match := semanticVersionPattern.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return semanticVersion{}, false
	}
	major, errMajor := strconv.ParseUint(match[1], 10, 64)
	minor, errMinor := strconv.ParseUint(match[2], 10, 64)
	patch, errPatch := strconv.ParseUint(match[3], 10, 64)
	if errMajor != nil || errMinor != nil || errPatch != nil {
		return semanticVersion{}, false
	}
	version := semanticVersion{major: major, minor: minor, patch: patch}
	if match[4] != "" {
		version.prerelease = strings.Split(match[4], ".")
		for _, identifier := range version.prerelease {
			if identifier == "" {
				return semanticVersion{}, false
			}
			if isNumericIdentifier(identifier) && len(identifier) > 1 && identifier[0] == '0' {
				return semanticVersion{}, false
			}
		}
	}
	return version, true
}

func compareSemanticVersions(a, b semanticVersion) int {
	for _, pair := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	if len(a.prerelease) == 0 && len(b.prerelease) > 0 {
		return 1
	}
	if len(a.prerelease) > 0 && len(b.prerelease) == 0 {
		return -1
	}
	for index := 0; index < len(a.prerelease) && index < len(b.prerelease); index++ {
		left, right := a.prerelease[index], b.prerelease[index]
		leftNumeric, rightNumeric := isNumericIdentifier(left), isNumericIdentifier(right)
		switch {
		case leftNumeric && rightNumeric && len(left) < len(right):
			return -1
		case leftNumeric && rightNumeric && len(left) > len(right):
			return 1
		case leftNumeric && rightNumeric && left < right:
			return -1
		case leftNumeric && rightNumeric && left > right:
			return 1
		case leftNumeric && !rightNumeric:
			return -1
		case !leftNumeric && rightNumeric:
			return 1
		case left < right:
			return -1
		case left > right:
			return 1
		}
	}
	if len(a.prerelease) < len(b.prerelease) {
		return -1
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1
	}
	return 0
}

func isNumericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func (c *client) recordCLIAudit(event string, fields map[string]string) {
	entry := map[string]interface{}{"timestamp": time.Now().UTC().Format(time.RFC3339), "event": event}
	for key, value := range fields {
		entry[key] = value
	}
	data, err := json.Marshal(entry)
	if err == nil && c.configPath != "" {
		directory := filepath.Dir(c.configPath)
		if os.MkdirAll(directory, 0700) == nil {
			path := filepath.Join(directory, "cli.log")
			if file, openErr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); openErr == nil {
				_, _ = file.Write(append(data, '\n'))
				_ = file.Sync()
				_ = file.Close()
				_ = os.Chmod(path, 0600)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "audit: %s\n", event)
}

func recordPendingCLIUpdate(configPath string) {
	path := pendingCLIUpdatePath(configPath)
	if configPath == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var update pendingCLIUpdate
	if err := json.Unmarshal(data, &update); err != nil {
		_ = os.Remove(path)
		return
	}
	_ = os.Remove(path)
	if update.From == "" || update.To != Version || update.Platform != runtime.GOOS+"-"+runtime.GOARCH {
		return
	}
	line, err := json.Marshal(map[string]string{"timestamp": time.Now().UTC().Format(time.RFC3339), "event": "cli.update_completed", "old_version": update.From, "new_version": update.To, "os_arch": update.Platform})
	if err != nil {
		return
	}
	logPath := filepath.Join(filepath.Dir(configPath), "cli.log")
	if os.MkdirAll(filepath.Dir(logPath), 0700) != nil {
		return
	}
	file, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if openErr != nil {
		return
	}
	_, _ = file.Write(append(line, '\n'))
	_ = file.Sync()
	_ = file.Close()
	_ = os.Chmod(logPath, 0600)
	fmt.Fprintln(os.Stderr, "audit: cli.update_completed")
}

func pendingCLIUpdatePath(configPath string) string {
	if configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(configPath), "cli.update.pending.json")
}

func writePendingCLIUpdate(configPath, from, to, platform string) error {
	if configPath == "" || from == "" || to == "" || platform == "" {
		return errors.New("CLI update marker fields are incomplete")
	}
	directory := filepath.Dir(configPath)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure CLI config directory: %w", err)
	}
	data, err := json.Marshal(pendingCLIUpdate{From: from, To: to, Platform: platform})
	if err != nil {
		return fmt.Errorf("encode CLI update marker: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".cli-update-pending-*")
	if err != nil {
		return fmt.Errorf("create CLI update marker: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure CLI update marker: %w", err)
	}
	if _, err := temporary.Write(append(data, '\n')); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write CLI update marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync CLI update marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close CLI update marker: %w", err)
	}
	path := pendingCLIUpdatePath(configPath)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace existing CLI update marker: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install CLI update marker: %w", err)
	}
	return nil
}

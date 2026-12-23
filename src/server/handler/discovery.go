package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"golang.org/x/net/publicsuffix"
)

type cliBinaryVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

func (rt *Router) autodiscover(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"name":           "cassocial",
		"version":        appVersionString,
		"api":            map[string]string{"current_version": routeSegment(rt.cfg.Server.APIVersion, "v1")},
		"urls":           rt.publicRequestOrigins(r),
		"cli_versions":   rt.cliBinaryVersions(),
		"agent_versions": map[string]cliBinaryVersion{},
	}
	if value := strings.TrimSpace(rt.cfg.Server.Update.CLIMinVersion); value != "" {
		data["cli_min_version"] = value
	}
	if value := strings.TrimSpace(rt.cfg.Server.Update.AgentMinVersion); value != "" {
		data["agent_min_version"] = value
	}
	if rt.torConfig().Expose && rt.torService != nil {
		if address := rt.torService.GetOnionAddress(); validOverlayAddress(address, ".onion") {
			data["onion"] = address
		}
	}
	if rt.cfg.Server.I2P.Enabled && rt.cfg.Server.I2P.Expose && rt.i2pManager != nil {
		if _, _, address := rt.i2pManager.State(); validOverlayAddress(address, ".b32.i2p") {
			data["i2p"] = address
		}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "data": data})
}

func (rt *Router) cliBinaryDirectory() string {
	directory := strings.TrimSpace(rt.cfg.CLI.BinaryDownload.Dir)
	if directory == "" {
		return filepath.Join(rt.cfg.DataDir, "cli")
	}
	directory = strings.ReplaceAll(directory, "{data_dir}", rt.cfg.DataDir)
	if !filepath.IsAbs(directory) {
		directory = filepath.Join(rt.cfg.DataDir, directory)
	}
	return filepath.Clean(directory)
}

func (rt *Router) cliBinaryVersions() map[string]cliBinaryVersion {
	result := make(map[string]cliBinaryVersion)
	directory := rt.cliBinaryDirectory()
	version, checksums, err := cliReleaseMetadata(directory)
	if err != nil {
		return result
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		name := entry.Name()
		platform, ok := cliBinaryPlatform(name)
		if !ok {
			continue
		}
		file, _, metadata, ok := openVerifiedCLIBinary(directory, name, version, checksums)
		if !ok {
			continue
		}
		_ = file.Close()
		result[platform] = metadata
	}
	return result
}

func (rt *Router) serveCLIBinary(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "filename")
	platform, ok := cliBinaryPlatform(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	version, checksums, err := cliReleaseMetadata(rt.cliBinaryDirectory())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	file, info, metadata, ok := openVerifiedCLIBinary(rt.cliBinaryDirectory(), name, version, checksums)
	if !ok {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	if rt.logger != nil {
		rt.logger.LogAudit("", "cli.update_started", name, map[string]interface{}{"os_arch": platform, "version": metadata.Version, "client_ip": server.ClientIP(r)})
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	if rt.cfg.CLI.BinaryDownload.RequireAuth {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func cliReleaseMetadata(directory string) (string, map[string]string, error) {
	versionBytes, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil {
		return "", nil, err
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" || strings.ContainsAny(version, "\r\n") {
		return "", nil, fmt.Errorf("invalid CLI release version")
	}
	checksums, err := readChecksumManifest(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		return "", nil, err
	}
	return version, checksums, nil
}

func openVerifiedCLIBinary(directory, name, version string, checksums map[string]string) (*os.File, os.FileInfo, cliBinaryVersion, bool) {
	_, ok := cliBinaryPlatform(name)
	if !ok {
		return nil, nil, cliBinaryVersion{}, false
	}
	path := filepath.Join(directory, name)
	linkInfo, err := os.Lstat(path)
	if err != nil || !linkInfo.Mode().IsRegular() {
		return nil, nil, cliBinaryVersion{}, false
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, cliBinaryVersion{}, false
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(linkInfo, info) {
		_ = file.Close()
		return nil, nil, cliBinaryVersion{}, false
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		_ = file.Close()
		return nil, nil, cliBinaryVersion{}, false
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if expected := checksums[name]; expected == "" || !strings.EqualFold(digest, expected) {
		log.Printf("WARN: CLI binary checksum mismatch or missing checksum for %s", name)
		_ = file.Close()
		return nil, nil, cliBinaryVersion{}, false
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, nil, cliBinaryVersion{}, false
	}
	return file, info, cliBinaryVersion{Version: version, SHA256: digest}, true
}

func readChecksumManifest(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	result := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			continue
		}
		name := strings.TrimLeft(fields[len(fields)-1], "*")
		if filepath.Base(name) == name {
			result[name] = strings.ToLower(fields[0])
		}
	}
	return result, nil
}

func cliBinaryPlatform(name string) (string, bool) {
	for _, operatingSystem := range []string{"linux", "darwin", "windows", "freebsd"} {
		for _, architecture := range []string{"amd64", "arm64"} {
			base := "cassocial-cli-" + operatingSystem + "-" + architecture
			if operatingSystem == "windows" {
				base += ".exe"
			}
			if name == base {
				return operatingSystem + "-" + architecture, true
			}
		}
	}
	return "", false
}

func publicRequestOrigins(r *http.Request) []string {
	return publicRequestOriginsWithLearned(r, nil)
}

func (rt *Router) publicRequestOrigins(r *http.Request) []string {
	now := time.Now()
	learned, _ := rt.learnedURLData(now)
	return publicRequestOriginsWithLearnedAndWildcard(r, learned, rt.inferredWildcardDomain(now))
}

func publicRequestOriginsWithLearned(r *http.Request, learned []string) []string {
	return publicRequestOriginsWithLearnedAndWildcard(r, learned, "")
}

func publicRequestOriginsWithLearnedAndWildcard(r *http.Request, learned []string, wildcard string) []string {
	domains := configuredPublicDomains()
	if len(domains) == 0 {
		if detected := config.DetectPublicHost(); validPublicHost(detected) {
			domains = append(domains, detected)
		}
	}
	trustedLearned := make([]string, 0, len(learned))
	for _, learnedHost := range learned {
		if validLearnedOriginHost(learnedHost) {
			trustedLearned = append(trustedLearned, learnedHost)
		}
	}
	host := r.Host
	if server.IsTrustedProxyRequest(r) {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate := strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0]); candidate != "" {
				host = applyForwardedPort(candidate, r.Header.Get("X-Forwarded-Port"))
				break
			}
		}
	}
	if validPublicHost(host) && (domainAllowed(host, domains, wildcard) || domainAllowed(host, trustedLearned, "")) {
		domains = append([]string{host}, domains...)
	}
	scheme := requestScheme(r)
	seen := make(map[string]struct{}, len(domains))
	result := make([]string, 0, len(domains)+len(trustedLearned))
	for _, domain := range domains {
		origin, ok := publicOrigin(scheme, domain)
		if !ok {
			continue
		}
		if _, ok := seen[origin]; ok {
			continue
		}
		seen[origin] = struct{}{}
		result = append(result, origin)
	}
	for _, learnedHost := range trustedLearned {
		origin, ok := publicOrigin("https", learnedHost)
		if !ok {
			continue
		}
		if _, ok := seen[origin]; ok {
			continue
		}
		seen[origin] = struct{}{}
		result = append(result, origin)
	}
	return result
}

func validLearnedOriginHost(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "/?#@\r\n\t ") {
		return false
	}
	hostname, port, err := net.SplitHostPort(value)
	if err != nil {
		hostname = value
		port = ""
	}
	hostname, _, normalizeErr := config.NormalizeDomainEntry(hostname)
	if normalizeErr != nil {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(hostname, "[]")); err == nil || !validPublicHost(hostname) {
		return false
	}
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 || portNumber == 443 {
			return false
		}
		return value == net.JoinHostPort(hostname, strconv.Itoa(portNumber))
	}
	return value == hostname
}

func learnedProxyOriginHost(r *http.Request) string {
	if r == nil || !server.IsTrustedProxyRequest(r) {
		return ""
	}
	value := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	value = applyForwardedPort(value, r.Header.Get("X-Forwarded-Port"))
	if value == "" || strings.ContainsAny(value, "/?#@\r\n\t ") {
		return ""
	}
	hostname, port, err := net.SplitHostPort(value)
	if err != nil {
		hostname = value
		port = ""
	}
	hostname, _, normalizeErr := config.NormalizeDomainEntry(hostname)
	if normalizeErr != nil {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(hostname, "[]")); err == nil || !validPublicHost(hostname) {
		return ""
	}
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return ""
		}
		if portNumber == 443 {
			return hostname
		}
		return net.JoinHostPort(hostname, strconv.Itoa(portNumber))
	}
	return hostname
}

func applyForwardedPort(host, forwardedPort string) string {
	if strings.TrimSpace(host) == "" {
		return host
	}
	port := strings.TrimSpace(strings.Split(forwardedPort, ",")[0])
	if port == "" {
		return host
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return host
	}
	var hostname string
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsed
	} else {
		hostname = strings.Trim(host, "[]")
	}
	return net.JoinHostPort(hostname, strconv.Itoa(portNumber))
}

func configuredPublicDomains() []string {
	var domains []string
	seen := make(map[string]struct{})
	for _, domain := range config.NormalizeDomainList(os.Getenv("DOMAIN")) {
		if !validPublicHost(domain) {
			continue
		}
		normalized := strings.ToLower(domain)
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func (rt *Router) inferredWildcardDomain(now time.Time) string {
	if rt == nil || rt.db == nil || rt.cfg == nil {
		return ""
	}
	_, samples := rt.learnedURLData(now)
	domains := config.NormalizeDomainList(os.Getenv("DOMAIN"))
	hostsByBase := make(map[string]map[string]struct{})
	explicitByBase := make(map[string]int)
	sampleCount := make(map[string]int)
	baseOrder := make([]string, 0)
	add := func(value string, sampled bool) {
		host := value
		if parsed, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = parsed
		}
		base, baseErr := publicsuffix.EffectiveTLDPlusOne(host)
		if baseErr != nil {
			return
		}
		if hostsByBase[base] == nil {
			hostsByBase[base] = make(map[string]struct{})
			baseOrder = append(baseOrder, base)
		}
		hostsByBase[base][host] = struct{}{}
		if sampled {
			sampleCount[base]++
		} else {
			explicitByBase[base]++
		}
	}
	for _, host := range domains {
		add(host, false)
	}
	if len(domains) < 2 {
		for _, host := range samples {
			add(host, true)
		}
	}
	for _, base := range baseOrder {
		hosts := hostsByBase[base]
		if len(hosts) < 2 {
			continue
		}
		strictSubdomain := false
		for host := range hosts {
			if host != base && strings.HasSuffix(host, "."+base) {
				strictSubdomain = true
				break
			}
		}
		if strictSubdomain && (explicitByBase[base] >= 2 || sampleCount[base] >= rt.cfg.Server.URLDetection.MinSamples) {
			return "*." + base
		}
	}
	return ""
}

func publicOrigin(scheme, host string) (string, bool) {
	if !validPublicHost(host) || (scheme != "http" && scheme != "https") {
		return "", false
	}
	hostname, port, err := net.SplitHostPort(host)
	if err != nil {
		hostname = strings.Trim(host, "[]")
		port = ""
	}
	if port == "80" && scheme == "http" || port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(strings.ToLower(hostname), port), true
	}
	if strings.Contains(hostname, ":") {
		return scheme + "://[" + strings.ToLower(hostname) + "]", true
	}
	return scheme + "://" + strings.ToLower(hostname), true
}

func validPublicHost(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "/?#@\r\n\t ") {
		return false
	}
	host := value
	if parsed, port, err := net.SplitHostPort(value); err == nil {
		portNumber, portErr := strconv.Atoi(port)
		if portErr != nil || portNumber < 1 || portNumber > 65535 {
			return false
		}
		host = parsed
	}
	host = strings.Trim(strings.TrimSuffix(host, "."), "[]")
	if address, err := netip.ParseAddr(host); err == nil {
		return netutil.IsPublicIP(address)
	}
	if len(host) > 253 || host == "localhost" || strings.HasSuffix(strings.ToLower(host), ".localhost") || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".internal") || strings.HasSuffix(strings.ToLower(host), ".onion") || strings.HasSuffix(strings.ToLower(host), ".i2p") || strings.HasSuffix(strings.ToLower(host), ".exit") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func domainAllowed(host string, domains []string, wildcard string) bool {
	hostname, _, err := net.SplitHostPort(host)
	if err != nil {
		hostname = host
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, domain := range domains {
		base, _, err := net.SplitHostPort(domain)
		if err != nil {
			base = domain
		}
		base = strings.ToLower(strings.TrimSuffix(base, "."))
		if hostname == base {
			return true
		}
	}
	base := strings.TrimPrefix(strings.ToLower(wildcard), "*.")
	return base != "" && hostname != base && strings.HasSuffix(hostname, "."+base)
}

func validOverlayAddress(address, suffix string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(address)), suffix) && !strings.ContainsAny(address, "/?#@ \r\n\t")
}

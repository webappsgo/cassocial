package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/webappsgo/cassocial/src/config"
)

const (
	builtinBlocklistID  = "firehol_level1"
	builtinBlocklistURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	blocklistMaxAge     = 72 * time.Hour
	blocklistMaxBytes   = 64 << 20
)

type sourceHTTPError struct {
	statusCode int
}

func (err sourceHTTPError) Error() string {
	return fmt.Sprintf("blocklist server returned HTTP %d", err.statusCode)
}

func (err sourceHTTPError) StatusCode() int { return err.statusCode }

type BlocklistEntry struct {
	Source string
	Prefix netip.Prefix
	Domain string
}

type BlocklistSourceStatus struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Enabled     bool       `json:"enabled"`
	RuleCount   int        `json:"rule_count"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	FileSize    int64      `json:"file_size"`
}

type blocklistNode struct {
	children [2]*blocklistNode
	source   string
}

// BlocklistLookup performs prefix and normalized-domain matches.
type BlocklistLookup struct {
	mu      sync.RWMutex
	ipv4    *blocklistNode
	ipv6    *blocklistNode
	domains []BlocklistEntry
	count   int
}

func NewBlocklistLookup() *BlocklistLookup { return &BlocklistLookup{} }

func (lookup *BlocklistLookup) Load(entries []BlocklistEntry) error {
	ipv4, ipv6 := &blocklistNode{}, &blocklistNode{}
	domains := make([]BlocklistEntry, 0)
	count := 0
	for _, entry := range entries {
		if entry.Prefix.IsValid() {
			prefix := entry.Prefix.Masked()
			if prefix.Addr().Is4In6() {
				return fmt.Errorf("blocklist prefix must use a native IP address")
			}
			if overlapsProtectedPrefix(prefix) {
				continue
			}
			root := ipv6
			if prefix.Addr().Is4() {
				root = ipv4
			}
			bits := prefix.Addr().As16()
			start := 0
			if prefix.Addr().Is4() {
				v4 := prefix.Addr().As4()
				bits = [16]byte{}
				copy(bits[12:], v4[:])
				start = 96
			}
			node := root
			for bit := 0; bit < prefix.Bits(); bit++ {
				index := (bits[(start+bit)/8] >> (7 - uint((start+bit)%8))) & 1
				if node.children[index] == nil {
					node.children[index] = &blocklistNode{}
				}
				node = node.children[index]
			}
			node.source = entry.Source
			count++
			continue
		}
		if entry.Domain != "" {
			domain, err := normalizeBlocklistDomain(entry.Domain)
			if err != nil {
				return err
			}
			entry.Domain = domain
			domains = append(domains, entry)
			count++
			continue
		}
		return fmt.Errorf("blocklist entry must include an IP prefix or domain")
	}
	lookup.mu.Lock()
	lookup.ipv4, lookup.ipv6, lookup.domains, lookup.count = ipv4, ipv6, domains, count
	lookup.mu.Unlock()
	return nil
}

func (lookup *BlocklistLookup) Contains(address netip.Addr) bool {
	_, ok := lookup.MatchedList(address)
	return ok
}

func (lookup *BlocklistLookup) MatchedList(address netip.Addr) (string, bool) {
	if !address.IsValid() {
		return "", false
	}
	address = address.Unmap()
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	node := lookup.ipv6
	bits := address.As16()
	start, limit := 0, 128
	if address.Is4() {
		node = lookup.ipv4
		v4 := address.As4()
		bits = [16]byte{}
		copy(bits[12:], v4[:])
		start, limit = 96, 32
	}
	matched := ""
	if node != nil {
		matched = node.source
	}
	for bit := 0; node != nil && bit < limit; bit++ {
		index := (bits[(start+bit)/8] >> (7 - uint((start+bit)%8))) & 1
		node = node.children[index]
		if node != nil && node.source != "" {
			matched = node.source
		}
	}
	if matched != "" {
		return matched, true
	}
	return "", false
}

func (lookup *BlocklistLookup) MatchedDomain(value string) (string, bool) {
	host, err := normalizeBlocklistTarget(value)
	if err != nil || host == "" {
		return "", false
	}
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	for _, entry := range lookup.domains {
		if entry.Domain == host || strings.HasPrefix(entry.Domain, "*.") && strings.HasSuffix(host, entry.Domain[1:]) && len(host) > len(entry.Domain)-1 {
			return entry.Source, true
		}
	}
	return "", false
}

func (lookup *BlocklistLookup) Count() int {
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	return lookup.count
}

func (lookup *BlocklistLookup) HasDomainRules() bool {
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	return len(lookup.domains) > 0
}

type BlocklistService struct {
	mu           sync.RWMutex
	updateMu     sync.Mutex
	warnMu       sync.Mutex
	cfg          config.BlocklistConfig
	dir          string
	lookup       *BlocklistLookup
	statuses     map[string]BlocklistSourceStatus
	goneSources  map[string]bool
	client       *http.Client
	logger       interface{ LogWarn(string, string) }
	warnedGone   map[string]string
	trusted      []netip.Prefix
	blockedDay   string
	blockedToday int
}

func NewBlocklistService(cfg config.BlocklistConfig, dataDir string, trustedProxies []string) *BlocklistService {
	service := &BlocklistService{
		cfg: cfg, dir: filepath.Join(dataDir, "security", "blocklists"), lookup: NewBlocklistLookup(), statuses: make(map[string]BlocklistSourceStatus), goneSources: make(map[string]bool), warnedGone: make(map[string]string),
		client: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 5 {
				return fmt.Errorf("blocklist redirects must remain HTTPS")
			}
			return nil
		}},
	}
	for _, value := range trustedProxies {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			service.trusted = append(service.trusted, prefix.Masked())
		} else if address, err := netip.ParseAddr(value); err == nil {
			service.trusted = append(service.trusted, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	return service
}

func (service *BlocklistService) SetLogger(logger interface{ LogWarn(string, string) }) {
	service.mu.Lock()
	service.logger = logger
	service.mu.Unlock()
}

func (service *BlocklistService) SetOutboundTransport(transport http.RoundTripper) {
	if transport == nil {
		return
	}
	service.mu.Lock()
	if service.client != nil {
		service.client.Transport = transport
	}
	service.mu.Unlock()
}

func (service *BlocklistService) Lookup() *BlocklistLookup { return service.lookup }

func (service *BlocklistService) SetConfig(cfg config.BlocklistConfig) {
	service.mu.Lock()
	service.cfg = cfg
	service.mu.Unlock()
}

func (service *BlocklistService) Reload(cfg config.BlocklistConfig) error {
	service.updateMu.Lock()
	defer service.updateMu.Unlock()
	service.SetConfig(cfg)
	return service.LoadExisting()
}

func (service *BlocklistService) RemoveSourceData(id string) error {
	if id == "" || id == builtinBlocklistID {
		return fmt.Errorf("invalid blocklist source")
	}
	service.updateMu.Lock()
	defer service.updateMu.Unlock()
	if err := os.Remove(filepath.Join(service.dir, id+".txt")); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(filepath.Join(service.dir, id+".last_updated")); err != nil && !os.IsNotExist(err) {
		return err
	}
	service.mu.Lock()
	delete(service.statuses, id)
	service.mu.Unlock()
	return nil
}

func (service *BlocklistService) Sources() []BlocklistSourceStatus {
	service.mu.RLock()
	defer service.mu.RUnlock()
	result := make([]BlocklistSourceStatus, 0, len(service.statuses))
	for _, status := range service.statuses {
		result = append(result, status)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (service *BlocklistService) RecordBlocked() {
	service.mu.Lock()
	day := time.Now().UTC().Format("2006-01-02")
	if service.blockedDay != day {
		service.blockedDay, service.blockedToday = day, 0
	}
	service.blockedToday++
	service.mu.Unlock()
}

func (service *BlocklistService) BlockedToday() int {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.blockedDay != time.Now().UTC().Format("2006-01-02") {
		service.blockedDay, service.blockedToday = time.Now().UTC().Format("2006-01-02"), 0
	}
	return service.blockedToday
}

func (service *BlocklistService) Update(ctx context.Context) error {
	return service.update(ctx, "")
}

func (service *BlocklistService) UpdateSource(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("invalid blocklist source")
	}
	service.mu.RLock()
	cfg := service.cfg
	service.mu.RUnlock()
	found := id == builtinBlocklistID
	for _, source := range cfg.ExtraSources {
		if source.ID == id && (source.Enabled == nil || *source.Enabled) {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("blocklist source is not enabled")
	}
	return service.update(ctx, id)
}

func (service *BlocklistService) update(ctx context.Context, only string) error {
	service.updateMu.Lock()
	defer service.updateMu.Unlock()
	if err := os.MkdirAll(service.dir, 0700); err != nil {
		return fmt.Errorf("create blocklist directory: %w", err)
	}
	service.mu.RLock()
	cfg := service.cfg
	service.mu.RUnlock()
	type source struct {
		id, kind, url string
		enabled       bool
	}
	sources := []source{{builtinBlocklistID, "ip", builtinBlocklistURL, true}}
	for _, configured := range cfg.ExtraSources {
		enabled := configured.Enabled == nil || *configured.Enabled
		sources = append(sources, source{configured.ID, configured.Type, configured.URL, enabled})
	}
	loaded := make([]BlocklistEntry, 0)
	var errs []string
	for _, source := range sources {
		status := BlocklistSourceStatus{ID: source.id, Type: source.kind, Enabled: source.enabled}
		if only != "" && source.id != only {
			if source.enabled {
				service.addExistingSource(source.id, source.kind, &loaded, &status)
			}
			service.setStatus(status)
			continue
		}
		if !source.enabled {
			service.setStatus(status)
			continue
		}
		content, err := service.download(ctx, source.url)
		if err == nil {
			var entries []BlocklistEntry
			var skipped int
			entries, skipped, err = ParseBlocklist(bytes.NewReader(content), source.id, source.kind)
			if err == nil {
				if len(entries) == 0 {
					err = fmt.Errorf("source contains no valid rules")
				} else {
					for index := range entries {
						if entries[index].Prefix.IsValid() && service.trustedOverlap(entries[index].Prefix) {
							entries[index].Prefix = netip.Prefix{}
							skipped++
						}
					}
					entries = compactBlocklistEntries(entries)
					if len(entries) == 0 {
						err = fmt.Errorf("source has no rules after protected-range filtering")
					} else {
						listPath := filepath.Join(service.dir, source.id+".txt")
						previous, readErr := os.ReadFile(listPath)
						if readErr != nil && !os.IsNotExist(readErr) {
							err = readErr
						} else {
							if writeErr := atomicBlocklistWrite(listPath, content); writeErr != nil {
								err = writeErr
							} else {
								updatedAt := time.Now().UTC()
								if writeErr := atomicBlocklistWrite(filepath.Join(service.dir, source.id+".last_updated"), []byte(updatedAt.Format(time.RFC3339)+"\n")); writeErr != nil {
									err = writeErr
									if readErr == nil {
										_ = atomicBlocklistWrite(listPath, previous)
									} else {
										_ = os.Remove(listPath)
									}
								} else {
									loaded = append(loaded, entries...)
									status.RuleCount, status.FileSize = len(entries), int64(len(content))
									status.LastUpdated = &updatedAt
									if skipped > 0 {
										log.Printf("blocklist %s skipped %d invalid or protected entries", source.id, skipped)
									}
								}
							}
						}
					}
				}
			}
		}
		if err != nil {
			status.LastError = err.Error()
			errs = append(errs, source.id+": "+err.Error())
			service.addExistingSource(source.id, source.kind, &loaded, &status)
			if statusCode, gone := goneSourceStatus(err); gone {
				service.mu.Lock()
				service.goneSources[source.id] = true
				service.mu.Unlock()
				service.warnGoneSource(source.id, source.url, statusCode)
			} else {
				log.Printf("warning: blocklist %s update failed; retaining last good copy: %v", source.id, err)
			}
		} else {
			service.mu.Lock()
			delete(service.goneSources, source.id)
			service.mu.Unlock()
		}
		service.setStatus(status)
	}
	if err := service.lookup.Load(loaded); err != nil {
		return err
	}
	if len(errs) > 0 {
		return fmt.Errorf("blocklist update incomplete: %s", strings.Join(errs, "; "))
	}
	return nil
}

func goneSourceStatus(err error) (int, bool) {
	var statusErr interface{ StatusCode() int }
	if !errors.As(err, &statusErr) {
		return 0, false
	}
	status := statusErr.StatusCode()
	return status, status == http.StatusNotFound || status == http.StatusGone
}

func (service *BlocklistService) warnGoneSource(id, rawURL string, status int) {
	day := time.Now().UTC().Format("2006-01-02")
	service.warnMu.Lock()
	if service.warnedGone[id] == day {
		service.warnMu.Unlock()
		return
	}
	service.warnedGone[id] = day
	service.warnMu.Unlock()
	service.mu.RLock()
	logger := service.logger
	service.mu.RUnlock()
	if logger != nil {
		logger.LogWarn("data-source", fmt.Sprintf("Data source %s is gone: HTTP %d for %s", id, status, rawURL))
	}
}

func (service *BlocklistService) LoadExisting() error {
	entries := make([]BlocklistEntry, 0)
	service.mu.RLock()
	cfg := service.cfg
	service.mu.RUnlock()
	service.mu.Lock()
	service.statuses = make(map[string]BlocklistSourceStatus)
	service.mu.Unlock()
	if !cfg.Enabled {
		return service.lookup.Load(entries)
	}
	type sourceConfig struct {
		id, kind string
		enabled  bool
	}
	sources := []sourceConfig{{builtinBlocklistID, "ip", true}}
	for _, source := range cfg.ExtraSources {
		sources = append(sources, sourceConfig{source.ID, source.Type, source.Enabled == nil || *source.Enabled})
	}
	for _, source := range sources {
		if !source.enabled {
			service.setStatus(BlocklistSourceStatus{ID: source.id, Type: source.kind, Enabled: false})
			continue
		}
		path := filepath.Join(service.dir, source.id+".txt")
		content, err := os.ReadFile(path)
		lastUpdated, _ := service.readLastUpdated(source.id)
		status := BlocklistSourceStatus{ID: source.id, Type: source.kind, Enabled: true, LastUpdated: lastUpdated}
		if err != nil {
			status.LastError = "dataset has not loaded"
			service.setStatus(status)
			continue
		}
		parsed, skipped, err := ParseBlocklist(bytes.NewReader(content), source.id, source.kind)
		if err != nil || len(parsed) == 0 {
			status.LastError = "stored dataset is invalid"
			service.setStatus(status)
			continue
		}
		for index := range parsed {
			if parsed[index].Prefix.IsValid() && service.trustedOverlap(parsed[index].Prefix) {
				parsed[index].Prefix = netip.Prefix{}
				skipped++
			}
		}
		parsed = compactBlocklistEntries(parsed)
		entries = append(entries, parsed...)
		status.RuleCount, status.FileSize = len(parsed), int64(len(content))
		service.setStatus(status)
	}
	return service.lookup.Load(entries)
}

func (service *BlocklistService) HealthChecks() map[string]string {
	service.mu.RLock()
	defer service.mu.RUnlock()
	if !service.cfg.Enabled {
		return map[string]string{}
	}
	checks := make(map[string]string, len(service.statuses))
	now := time.Now().UTC()
	for id, status := range service.statuses {
		if !status.Enabled {
			continue
		}
		value := "ok"
		if status.LastUpdated == nil {
			if service.goneSources[id] {
				value = "degraded"
			} else {
				value = "error"
			}
		} else if now.Sub(*status.LastUpdated) > blocklistMaxAge || status.LastError != "" {
			value = "degraded"
		}
		checks["blocklist_"+id] = value
	}
	return checks
}

func (service *BlocklistService) setStatus(status BlocklistSourceStatus) {
	service.mu.Lock()
	service.statuses[status.ID] = status
	service.mu.Unlock()
}

func (service *BlocklistService) addExistingSource(id, kind string, entries *[]BlocklistEntry, status *BlocklistSourceStatus) {
	content, err := os.ReadFile(filepath.Join(service.dir, id+".txt"))
	if err != nil {
		if status.LastUpdated == nil {
			status.LastError = "dataset has not loaded"
		}
		return
	}
	loaded, _, err := ParseBlocklist(bytes.NewReader(content), id, kind)
	if err != nil {
		return
	}
	for index := range loaded {
		if loaded[index].Prefix.IsValid() && service.trustedOverlap(loaded[index].Prefix) {
			loaded[index].Prefix = netip.Prefix{}
		}
	}
	loaded = compactBlocklistEntries(loaded)
	*entries = append(*entries, loaded...)
	if status.LastUpdated == nil {
		if updatedAt, err := service.readLastUpdated(id); err == nil {
			status.LastUpdated = updatedAt
		}
	}
	status.RuleCount, status.FileSize = len(loaded), int64(len(content))
}

func (service *BlocklistService) download(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("blocklist URL must use HTTPS")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := service.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, sourceHTTPError{statusCode: response.StatusCode}
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, blocklistMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > blocklistMaxBytes {
		return nil, fmt.Errorf("blocklist exceeds the 64 MiB limit")
	}
	return content, nil
}

func (service *BlocklistService) trustedOverlap(prefix netip.Prefix) bool {
	if overlapsProtectedPrefix(prefix) {
		return true
	}
	for _, trusted := range service.trusted {
		if prefix.Contains(trusted.Addr()) || trusted.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// BlocklistMiddleware rejects matching IPs or submitted domain targets before handlers run.
func BlocklistMiddleware(lookup *BlocklistLookup, cfg config.BlocklistConfig, logBlocked func(ip, path, source string)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !cfg.Enabled || lookup == nil || IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			clientIP := ClientIP(r)
			source := ""
			if address, err := netip.ParseAddr(clientIP); err == nil {
				source, _ = lookup.MatchedList(address)
			}
			targets, complete := blocklistRequestTargets(r)
			for _, target := range targets {
				if domainSource, matched := lookup.MatchedDomain(target); matched {
					source = domainSource
					break
				}
			}
			if !complete && lookup.HasDomainRules() {
				http.Error(w, "Request body is too large to inspect", http.StatusRequestEntityTooLarge)
				return
			}
			if source == "" {
				next.ServeHTTP(w, r)
				return
			}
			if logBlocked != nil {
				logBlocked(clientIP, redactOneShotTokenPath(r.URL.Path), source)
			}
			if cfg.Action == "drop" {
				if hijacker, ok := w.(http.Hijacker); ok {
					connection, _, err := hijacker.Hijack()
					if err == nil {
						_ = connection.Close()
						return
					}
				}
			}
			message := cfg.RejectMessage
			if message == "" {
				message = "Forbidden"
			}
			http.Error(w, message, http.StatusForbidden)
		})
	}
}

func blocklistRequestTargets(r *http.Request) ([]string, bool) {
	targets := make([]string, 0)
	for key, group := range r.URL.Query() {
		for _, value := range group {
			appendNamedBlocklistTarget(&targets, key, value)
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || origin == "null" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if origin != "" {
		targets = append(targets, origin)
	}
	if r.Body == nil {
		return targets, true
	}
	originalBody := r.Body
	body, err := io.ReadAll(io.LimitReader(originalBody, blocklistMaxBodyBytes+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), originalBody))
	if err != nil || len(body) > blocklistMaxBodyBytes {
		return targets, false
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(contentType, "application/json") || strings.Contains(contentType, "+json") {
		var value any
		if json.Unmarshal(body, &value) == nil {
			appendJSONBlocklistTargets(&targets, "", value)
		}
	} else if strings.Contains(contentType, "multipart/form-data") {
		if _, params, parseErr := mime.ParseMediaType(contentType); parseErr == nil && params["boundary"] != "" {
			reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				part, partErr := reader.NextPart()
				if partErr != nil {
					break
				}
				value, readErr := io.ReadAll(io.LimitReader(part, blocklistMaxBodyBytes+1))
				_ = part.Close()
				if readErr != nil || len(value) > blocklistMaxBodyBytes {
					return targets, false
				}
				appendNamedBlocklistTarget(&targets, part.FormName(), string(value))
			}
		}
	} else if values, parseErr := url.ParseQuery(string(body)); parseErr == nil {
		for key, group := range values {
			for _, value := range group {
				appendNamedBlocklistTarget(&targets, key, value)
			}
		}
	}
	return targets, true
}

const blocklistMaxBodyBytes = 1 << 20

func appendJSONBlocklistTargets(targets *[]string, key string, value any) {
	switch item := value.(type) {
	case string:
		appendNamedBlocklistTarget(targets, key, item)
	case []any:
		for _, child := range item {
			appendJSONBlocklistTargets(targets, key, child)
		}
	case map[string]any:
		for childKey, child := range item {
			appendJSONBlocklistTargets(targets, childKey, child)
		}
	}
}

func appendNamedBlocklistTarget(targets *[]string, key, value string) {
	key = strings.ToLower(strings.TrimSpace(key))
	if strings.Contains(key, "email") {
		address, err := mail.ParseAddress(value)
		if err == nil {
			*targets = append(*targets, address.Address)
		}
		return
	}
	if key == "url" || strings.HasSuffix(key, "_url") || strings.Contains(key, "webhook") && strings.Contains(key, "target") {
		*targets = append(*targets, value)
	}
}

func (service *BlocklistService) readLastUpdated(id string) (*time.Time, error) {
	data, err := os.ReadFile(filepath.Join(service.dir, id+".last_updated"))
	if err != nil {
		return nil, err
	}
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return nil, err
	}
	parsed = parsed.UTC()
	return &parsed, nil
}

func ParseBlocklist(reader io.Reader, source, kind string) ([]BlocklistEntry, int, error) {
	content, err := io.ReadAll(io.LimitReader(reader, blocklistMaxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if len(content) > blocklistMaxBytes {
		return nil, 0, fmt.Errorf("blocklist exceeds the 64 MiB limit")
	}
	if bytes.HasPrefix(content, []byte{0x1f, 0x8b}) {
		compressed, err := gzip.NewReader(bytes.NewReader(content))
		if err != nil {
			return nil, 0, fmt.Errorf("open compressed blocklist: %w", err)
		}
		defer func() { _ = compressed.Close() }()
		content, err = io.ReadAll(io.LimitReader(compressed, blocklistMaxBytes+1))
		if err != nil || len(content) > blocklistMaxBytes {
			return nil, 0, fmt.Errorf("read compressed blocklist within size limit")
		}
	}
	entries := make([]BlocklistEntry, 0)
	skipped := 0
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if source == "firehol_level1" {
			if strings.ContainsAny(line, " \t;#") {
				skipped++
				continue
			}
		} else {
			if strings.HasPrefix(line, ";") {
				continue
			}
			if index := strings.IndexAny(line, " \t;"); index >= 0 {
				line = line[:index]
			}
		}
		if line == "" {
			continue
		}
		if kind == "ip" {
			prefix, err := netip.ParsePrefix(line)
			if err != nil {
				if address, addrErr := netip.ParseAddr(line); addrErr == nil && !address.Is4In6() {
					prefix = netip.PrefixFrom(address, address.BitLen())
				} else {
					skipped++
					continue
				}
			}
			if prefix.Addr().Is4In6() {
				skipped++
				continue
			}
			if source == "firehol_level1" && !prefix.Addr().Is4() {
				skipped++
				continue
			}
			entries = append(entries, BlocklistEntry{Source: source, Prefix: prefix.Masked()})
		} else if kind == "domain" {
			domain, err := normalizeBlocklistDomain(line)
			if err != nil {
				skipped++
				continue
			}
			entries = append(entries, BlocklistEntry{Source: source, Domain: domain})
		} else {
			return nil, skipped, fmt.Errorf("unsupported blocklist type %q", kind)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	if len(entries) == 0 {
		return nil, skipped, fmt.Errorf("blocklist contains no valid entries")
	}
	return entries, skipped, nil
}

func normalizeBlocklistDomain(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	wildcard := strings.HasPrefix(value, "*.")
	name := strings.TrimPrefix(value, "*.")
	name = strings.TrimSuffix(name, ".")
	if name == "" || strings.ContainsAny(name, "/:@") {
		return "", fmt.Errorf("invalid blocklist domain")
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("invalid blocklist domain")
	}
	ascii = strings.ToLower(ascii)
	if net.ParseIP(ascii) != nil {
		return "", fmt.Errorf("blocklist domain must be a hostname")
	}
	if wildcard {
		suffix, _ := publicsuffix.PublicSuffix(ascii)
		if suffix == ascii {
			return "", fmt.Errorf("wildcard blocklist domain cannot be a public suffix")
		}
		return "*." + ascii, nil
	}
	return ascii, nil
}

func normalizeBlocklistTarget(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.Contains(value, "@") && !strings.Contains(value, "://") {
		_, domain, ok := strings.Cut(value, "@")
		if !ok {
			return "", fmt.Errorf("invalid email")
		}
		value = domain
	} else {
		candidate := value
		if !strings.Contains(candidate, "://") && strings.Contains(candidate, "/") {
			candidate = "//" + candidate
		}
		if parsed, err := url.Parse(candidate); err == nil && parsed.Host != "" {
			value = parsed.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	if net.ParseIP(value) != nil {
		return "", nil
	}
	return normalizeBlocklistDomain(value)
}

func overlapsProtectedPrefix(prefix netip.Prefix) bool {
	protected := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	}
	for _, reserved := range protected {
		if prefix.Addr().Is4() != reserved.Addr().Is4() {
			continue
		}
		if prefix.Contains(reserved.Addr()) || reserved.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func compactBlocklistEntries(entries []BlocklistEntry) []BlocklistEntry {
	result := entries[:0]
	for _, entry := range entries {
		if entry.Prefix.IsValid() || entry.Domain != "" {
			result = append(result, entry)
		}
	}
	return result
}

func atomicBlocklistWrite(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".blocklist-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return replaceBlocklistFile(temp, path)
}

func replaceBlocklistFile(source, target string) error {
	if err := os.Rename(source, target); err == nil {
		return nil
	} else if _, statErr := os.Stat(target); os.IsNotExist(statErr) {
		return err
	}
	backup := target + ".old"
	_ = os.Remove(backup)
	if err := os.Rename(target, backup); err != nil {
		return err
	}
	if err := os.Rename(source, target); err != nil {
		_ = os.Rename(backup, target)
		return err
	}
	return os.Remove(backup)
}

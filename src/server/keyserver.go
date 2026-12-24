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
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	keyserverStateVersion = 1
	keyserverMaxAttempts  = 8
	keyserverMaxBackoff   = 6 * time.Hour
)

type keyserverState struct {
	Version int              `json:"version"`
	Entries []keyserverEntry `json:"entries"`
}

type keyserverEntry struct {
	Host        string     `json:"host"`
	Fingerprint string     `json:"fingerprint"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	NextAttempt time.Time  `json:"next_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Retryable   bool       `json:"retryable,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	PublicKey   string     `json:"public_key,omitempty"`
}

// KeyserverPublisher publishes public keys and persists retry state at
// {configDir}/security/keyservers.state.
type KeyserverPublisher struct {
	mu     sync.Mutex
	path   string
	client *http.Client
	state  keyserverState
	now    func() time.Time
}

// NewKeyserverPublisher loads durable keyserver publish state. Its HTTP client
// has a bounded timeout and does not follow redirects to another endpoint.
func NewKeyserverPublisher(configDir string, client *http.Client) (*KeyserverPublisher, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("config directory is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	} else {
		copy := *client
		if copy.Timeout <= 0 {
			copy.Timeout = 20 * time.Second
		}
		client = &copy
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := &KeyserverPublisher{path: filepath.Join(configDir, "security", "keyservers.state"), client: client, now: time.Now}
	state, err := loadKeyserverState(p.path)
	if err != nil {
		return nil, err
	}
	p.state = state
	return p, nil
}

// PublishPublicKey posts an armored public key once to a configured keyserver.
// A successful keyserver/fingerprint pair is never submitted again.
func (p *KeyserverPublisher) PublishPublicKey(ctx context.Context, host, fingerprint, armoredKey string) error {
	host, fingerprint, err := normalizeKeyserverIdentity(host, fingerprint)
	if err != nil {
		return err
	}
	if strings.TrimSpace(armoredKey) == "" {
		return errors.New("public key is empty")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	index := p.find(host, fingerprint)
	if index >= 0 {
		entry := &p.state.Entries[index]
		if entry.Status == "published" || entry.Status == "pending" || entry.Status == "retry" || entry.Status == "failed" {
			return nil
		}
	} else {
		p.state.Entries = append(p.state.Entries, keyserverEntry{Host: host, Fingerprint: fingerprint, Status: "pending"})
		index = len(p.state.Entries) - 1
	}
	entry := &p.state.Entries[index]
	entry.PublicKey = armoredKey
	if err := p.saveLocked(); err != nil {
		return err
	}
	return p.submitLocked(ctx, entry)
}

// RepublishPublicKey immediately retries a pending or retryable failed upload.
// A successful upload, permanent rejection, or exhausted attempt budget is
// never bypassed by the manual action.
func (p *KeyserverPublisher) RepublishPublicKey(ctx context.Context, host, fingerprint, armoredKey string) error {
	host, fingerprint, err := normalizeKeyserverIdentity(host, fingerprint)
	if err != nil {
		return err
	}
	if strings.TrimSpace(armoredKey) == "" {
		return errors.New("public key is empty")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	index := p.find(host, fingerprint)
	if index >= 0 {
		entry := &p.state.Entries[index]
		if entry.Status != "pending" && entry.Status != "retry" && entry.Status != "failed" {
			return nil
		}
		if entry.Status == "published" {
			return nil
		}
		if entry.Status == "failed" && (!entry.Retryable || entry.Attempts >= keyserverMaxAttempts) {
			return nil
		}
	} else {
		return nil
	}
	entry := &p.state.Entries[index]
	entry.PublicKey = armoredKey
	entry.Status = "pending"
	entry.NextAttempt = time.Time{}
	if err := p.saveLocked(); err != nil {
		return err
	}
	return p.submitLocked(ctx, entry)
}

// RetryDue submits every persisted retry whose next_attempt has passed.
// It continues through all due entries and returns any submission or storage errors.
func (p *KeyserverPublisher) RetryDue(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now().UTC()
	var failures []error
	for i := range p.state.Entries {
		entry := &p.state.Entries[i]
		if entry.Status != "pending" && (entry.Status != "retry" || entry.NextAttempt.After(now)) {
			continue
		}
		if strings.TrimSpace(entry.PublicKey) == "" {
			entry.Status = "failed"
			entry.LastError = "public key missing from persisted retry state"
			entry.NextAttempt = time.Time{}
			if err := p.saveLocked(); err != nil {
				failures = append(failures, err)
			}
			failures = append(failures, fmt.Errorf("keyserver %s fingerprint %s: %s", entry.Host, entry.Fingerprint, entry.LastError))
			continue
		}
		if err := p.submitLocked(ctx, entry); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// PublishedKeyservers returns the hosts already recorded as published for a fingerprint.
func (p *KeyserverPublisher) PublishedKeyservers(fingerprint string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	var hosts []string
	for _, entry := range p.state.Entries {
		if entry.Fingerprint == fingerprint && entry.Status == "published" {
			hosts = append(hosts, entry.Host)
		}
	}
	sort.Strings(hosts)
	return hosts
}

// PublishedKeyserverRecords returns successful publication hosts and timestamps.
func (p *KeyserverPublisher) PublishedKeyserverRecords(fingerprint string) []store.SecurityPGPPublishedKeyserver {
	p.mu.Lock()
	defer p.mu.Unlock()
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	var keyservers []store.SecurityPGPPublishedKeyserver
	for _, entry := range p.state.Entries {
		if entry.Fingerprint != fingerprint || entry.Status != "published" || entry.PublishedAt == nil {
			continue
		}
		keyservers = append(keyservers, store.SecurityPGPPublishedKeyserver{Host: entry.Host, PublishedAt: entry.PublishedAt.UTC()})
	}
	sort.Slice(keyservers, func(i, j int) bool { return keyservers[i].Host < keyservers[j].Host })
	return keyservers
}

func (p *KeyserverPublisher) submitLocked(ctx context.Context, entry *keyserverEntry) error {
	request, err := keyserverRequest(ctx, p.client, entry.Host, entry.PublicKey)
	if err != nil {
		return p.recordFailureLocked(entry, err, false)
	}
	if entry.Attempts >= keyserverMaxAttempts {
		entry.Status = "failed"
		entry.Retryable = true
		entry.NextAttempt = time.Time{}
		if err := p.saveLocked(); err != nil {
			return err
		}
		return fmt.Errorf("keyserver %s retry limit reached for fingerprint %s", entry.Host, entry.Fingerprint)
	}
	entry.Attempts++
	entry.Status = "pending"
	entry.NextAttempt = time.Time{}
	if err := p.saveLocked(); err != nil {
		return err
	}
	response, requestErr := p.client.Do(request)
	if requestErr != nil {
		return p.recordFailureLocked(entry, requestErr, true)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusOK {
		if entry.Host == "keys.openpgp.org" {
			var result struct {
				Fingerprint string `json:"key_fpr"`
				Status      string `json:"status"`
			}
			if err := json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&result); err != nil || strings.ToUpper(strings.TrimSpace(result.Fingerprint)) != entry.Fingerprint || strings.TrimSpace(result.Status) == "" {
				if err == nil {
					err = errors.New("VKS success response has an unexpected key_fpr or missing status")
				}
				return p.recordFailureLocked(entry, fmt.Errorf("invalid VKS response: %w", err), false)
			}
		}
		publishedAt := p.now().UTC()
		entry.Status = "published"
		entry.Retryable = false
		entry.NextAttempt = time.Time{}
		entry.LastError = ""
		entry.PublishedAt = &publishedAt
		if err := p.saveLocked(); err != nil {
			return err
		}
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	statusErr := fmt.Errorf("keyserver %s returned HTTP %d: %s", entry.Host, response.StatusCode, strings.TrimSpace(string(body)))
	retry := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	return p.recordFailureLocked(entry, statusErr, retry)
}

func (p *KeyserverPublisher) recordFailureLocked(entry *keyserverEntry, cause error, retry bool) error {
	entry.LastError = cause.Error()
	entry.Retryable = retry
	if retry {
		if entry.Attempts >= keyserverMaxAttempts {
			entry.Status = "failed"
			entry.NextAttempt = time.Time{}
		} else {
			entry.Status = "retry"
			attempt := entry.Attempts
			if attempt < 1 {
				attempt = 1
			}
			backoff := time.Minute << (attempt - 1)
			if backoff > keyserverMaxBackoff {
				backoff = keyserverMaxBackoff
			}
			entry.NextAttempt = p.now().UTC().Add(backoff)
		}
	} else {
		entry.Status = "failed"
		entry.NextAttempt = time.Time{}
	}
	if err := p.saveLocked(); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func keyserverRequest(ctx context.Context, client *http.Client, host, armoredKey string) (*http.Request, error) {
	var body io.Reader
	endpoint := "https://" + host
	contentType := ""
	if host == "keys.openpgp.org" {
		endpoint += "/vks/v1/upload"
		encoded, err := json.Marshal(struct {
			KeyText string `json:"keytext"`
		}{KeyText: armoredKey})
		if err != nil {
			return nil, err
		}
		body, contentType = bytes.NewReader(encoded), "application/json"
	} else {
		endpoint += "/pks/add"
		body, contentType = strings.NewReader(url.Values{"keytext": []string{armoredKey}}.Encode()), "application/x-www-form-urlencoded"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", contentType)
	return request, nil
}

func normalizeKeyserverIdentity(host, fingerprint string) (string, string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	if !validKeyserverHost(host) {
		return "", "", errors.New("keyserver must be a bare host name")
	}
	if len(fingerprint) != 40 {
		return "", "", errors.New("public key fingerprint must be a full OpenPGP v4 fingerprint")
	}
	for _, char := range fingerprint {
		switch {
		case char >= '0' && char <= '9', char >= 'A' && char <= 'F':
		default:
			return "", "", errors.New("invalid public key fingerprint")
		}
	}
	return host, fingerprint, nil
}

func validKeyserverHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			switch {
			case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
			default:
				return false
			}
		}
	}
	return true
}

func (p *KeyserverPublisher) find(host, fingerprint string) int {
	for i := range p.state.Entries {
		if p.state.Entries[i].Host == host && p.state.Entries[i].Fingerprint == fingerprint {
			return i
		}
	}
	return -1
}

func loadKeyserverState(path string) (keyserverState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return keyserverState{Version: keyserverStateVersion}, nil
	}
	if err != nil {
		return keyserverState{}, fmt.Errorf("read keyserver state: %w", err)
	}
	var state keyserverState
	if err := json.Unmarshal(data, &state); err != nil {
		return keyserverState{}, fmt.Errorf("decode keyserver state: %w", err)
	}
	if state.Version != keyserverStateVersion {
		return keyserverState{}, fmt.Errorf("unsupported keyserver state version %d", state.Version)
	}
	return state, nil
}

func (p *KeyserverPublisher) saveLocked() error {
	dir := filepath.Dir(p.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create keyserver state directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("secure keyserver state directory: %w", err)
	}
	data, err := json.MarshalIndent(p.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode keyserver state: %w", err)
	}
	file, err := os.CreateTemp(dir, ".keyservers.state-*")
	if err != nil {
		return fmt.Errorf("create keyserver state temporary file: %w", err)
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		return errors.Join(err, file.Close())
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write keyserver state: %w", errors.Join(err, file.Close()))
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync keyserver state: %w", errors.Join(err, file.Close()))
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close keyserver state: %w", err)
	}
	if err := os.Rename(temporary, p.path); err != nil {
		return fmt.Errorf("replace keyserver state: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

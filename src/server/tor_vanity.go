package server

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	torutil "github.com/cretz/bine/torutil"
	tored25519 "github.com/cretz/bine/torutil/ed25519"
	"github.com/webappsgo/cassocial/src/config"
)

var ErrTorVanityAlreadyRunning = errors.New("a Tor vanity search is already running")

func (t *TorService) SetVanityNotifier(notify func(string)) {
	t.mu.Lock()
	t.vanityNotify = notify
	t.mu.Unlock()
}

type torVanityJob struct {
	mu        sync.RWMutex
	prefix    string
	workers   int
	startedAt time.Time
	state     string
	cancel    context.CancelFunc
	attempts  atomic.Uint64
	candidate string
}

type TorVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts"`
	Rate           uint64   `json:"rate"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

func (t *TorService) StartVanitySearch(prefix string, workers int) error {
	if len(prefix) < 1 || len(prefix) > 6 {
		return fmt.Errorf("vanity prefix must be 1 to 6 characters")
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return fmt.Errorf("vanity prefix must use lowercase base32 characters a-z and 2-7")
		}
	}
	maxWorkers := runtime.NumCPU()
	if workers == 0 {
		workers = maxWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maxWorkers {
		return fmt.Errorf("vanity workers must be between 1 and %d", maxWorkers)
	}
	if err := os.MkdirAll(filepath.Join(t.torDataDir, "vanity"), 0700); err != nil {
		return fmt.Errorf("create Tor vanity directory: %w", err)
	}
	if err := enforcePrivate(filepath.Join(t.torDataDir, "vanity"), 0700); err != nil {
		return fmt.Errorf("secure Tor vanity directory: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &torVanityJob{prefix: prefix, workers: workers, startedAt: time.Now(), state: "running", cancel: cancel}
	t.mu.Lock()
	if t.vanity != nil {
		t.vanity.mu.RLock()
		running := t.vanity.state == "running"
		currentPrefix := t.vanity.prefix
		t.vanity.mu.RUnlock()
		if running {
			t.mu.Unlock()
			cancel()
			return fmt.Errorf("%w for prefix %q", ErrTorVanityAlreadyRunning, currentPrefix)
		}
	}
	t.vanity = job
	t.mu.Unlock()
	go t.runVanitySearch(ctx, job)
	return nil
}

func (t *TorService) runVanitySearch(ctx context.Context, job *torVanityJob) {
	var found sync.Once
	var workerGroup sync.WaitGroup
	for worker := 0; worker < job.workers; worker++ {
		workerGroup.Add(1)
		go func() {
			defer workerGroup.Done()
			for ctx.Err() == nil {
				keyPair, err := tored25519.GenerateKey(rand.Reader)
				if err != nil {
					job.mu.Lock()
					job.state = "idle"
					job.mu.Unlock()
					job.cancel()
					return
				}
				address := torutil.OnionServiceIDFromV3PublicKey(keyPair.PublicKey()) + ".onion"
				job.attempts.Add(1)
				if strings.HasPrefix(strings.TrimSuffix(address, ".onion"), job.prefix) {
					found.Do(func() {
						if err := t.writeVanityCandidate(address, keyPair.PrivateKey(), keyPair.PublicKey()); err != nil {
							job.mu.Lock()
							job.state = "idle"
							job.mu.Unlock()
							return
						}
						job.mu.Lock()
						job.candidate = address
						job.state = "found"
						job.mu.Unlock()
						t.mu.RLock()
						notify := t.vanityNotify
						t.mu.RUnlock()
						if notify != nil {
							notify(address)
						}
					})
					job.cancel()
					return
				}
			}
		}()
	}
	workerGroup.Wait()
	if ctx.Err() != nil {
		job.mu.Lock()
		if job.state == "running" {
			job.state = "idle"
		}
		job.mu.Unlock()
	}
}

func (t *TorService) writeVanityCandidate(address string, secret, public []byte) error {
	if !validTorOnionAddress(address) {
		return fmt.Errorf("invalid generated Tor vanity address")
	}
	root := filepath.Join(t.torDataDir, "vanity")
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	if err := enforcePrivate(root, 0700); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	if err := enforcePrivate(staging, 0700); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	keepStaging := false
	defer func() {
		if !keepStaging {
			_ = os.RemoveAll(staging)
		}
	}()
	files := map[string][]byte{
		"hs_ed25519_secret_key": torKeyFile("secret", secret),
		"hs_ed25519_public_key": torKeyFile("public", public),
		"hostname":              []byte(address + "\n"),
	}
	for name, content := range files {
		path := filepath.Join(staging, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			return fmt.Errorf("write Tor vanity candidate file: %w", err)
		}
		if err := enforcePrivate(path, 0600); err != nil {
			return err
		}
	}
	destination := filepath.Join(root, address)
	if err := os.Rename(staging, destination); err != nil {
		return fmt.Errorf("publish Tor vanity candidate: %w", err)
	}
	keepStaging = true
	return nil
}

func torKeyFile(kind string, key []byte) []byte {
	header := "== ed25519v1-secret: type0 ==\x00\x00\x00\x40"
	if kind == "public" {
		header = "== ed25519v1-public: type0 ==\x00\x00\x00\x20"
	}
	return append([]byte(header), key...)
}

func validTorOnionAddress(address string) bool {
	if !strings.HasSuffix(address, ".onion") || len(address) != 62 {
		return false
	}
	for _, char := range strings.TrimSuffix(address, ".onion") {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return false
		}
	}
	return true
}

func enforcePrivate(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink in Tor key storage: %s", path)
	}
	if err := config.ProtectPrivatePath(path, info.IsDir()); err != nil {
		return err
	}
	info, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("tor key storage permissions for %s are %04o, want %04o", path, info.Mode().Perm(), mode)
	}
	return nil
}

func (t *TorService) CancelVanitySearch() {
	t.mu.RLock()
	job := t.vanity
	t.mu.RUnlock()
	if job != nil {
		job.cancel()
	}
}

func (t *TorService) ImportVanitySecret(secret []byte) (string, error) {
	if len(secret) != len("== ed25519v1-secret: type0 ==\x00\x00\x00\x40")+tored25519.PrivateKeySize {
		return "", fmt.Errorf("invalid Tor secret key size")
	}
	header := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00\x40")
	if string(secret[:len(header)]) != string(header) {
		return "", fmt.Errorf("invalid Tor secret key header")
	}
	private := tored25519.PrivateKey(secret[len(header):])
	public := private.PublicKey()
	address := torutil.OnionServiceIDFromV3PublicKey(public) + ".onion"
	if err := t.writeVanityCandidate(address, private, public); err != nil {
		return "", err
	}
	return address, nil
}

func (t *TorService) RegenerateAddress() (string, error) {
	pair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Tor hidden-service keypair: %w", err)
	}
	address := torutil.OnionServiceIDFromV3PublicKey(pair.PublicKey()) + ".onion"
	if err := t.writeVanityCandidate(address, pair.PrivateKey(), pair.PublicKey()); err != nil {
		return "", fmt.Errorf("stage replacement Tor keypair: %w", err)
	}
	if err := t.ApplyVanityCandidate(address); err != nil {
		return "", err
	}
	return address, nil
}

func (t *TorService) ImportVanityArchive(reader io.ReaderAt, size int64) (string, error) {
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return "", fmt.Errorf("read Tor key archive: %w", err)
	}
	var secret []byte
	var suppliedPublic []byte
	var suppliedHostname string
	seen := make(map[string]bool, 3)
	for _, file := range archive.File {
		if file.FileInfo().IsDir() {
			continue
		}
		if file.UncompressedSize64 > 1<<20 {
			return "", fmt.Errorf("tor key archive member is too large")
		}
		opened, err := file.Open()
		if err != nil {
			return "", err
		}
		content, readErr := io.ReadAll(io.LimitReader(opened, 1<<20+1))
		closeErr := opened.Close()
		if readErr != nil {
			return "", readErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		name := filepath.Base(strings.ReplaceAll(file.Name, "\\", "/"))
		if name == "hs_ed25519_secret_key" || name == "hs_ed25519_public_key" || name == "hostname" {
			if seen[name] {
				return "", fmt.Errorf("tor key archive contains duplicate %s files", name)
			}
			seen[name] = true
		}
		switch name {
		case "hs_ed25519_secret_key":
			secret = content
		case "hs_ed25519_public_key":
			suppliedPublic = content
		case "hostname":
			suppliedHostname = strings.TrimSpace(string(content))
		}
	}
	if len(suppliedPublic) == 0 || suppliedHostname == "" {
		return "", fmt.Errorf("tor key archive must include the public key and hostname")
	}
	address, err := t.ImportVanitySecret(secret)
	if err != nil {
		return "", err
	}
	if len(suppliedPublic) > 0 {
		publicPath := filepath.Join(t.torDataDir, "vanity", address, "hs_ed25519_public_key")
		public, err := os.ReadFile(publicPath)
		if err != nil || string(public) != string(suppliedPublic) {
			_ = os.RemoveAll(filepath.Dir(publicPath))
			return "", fmt.Errorf("imported public key does not match the secret key")
		}
	}
	if suppliedHostname != "" && suppliedHostname != address {
		_ = os.RemoveAll(filepath.Join(t.torDataDir, "vanity", address))
		return "", fmt.Errorf("imported hostname does not match the keypair")
	}
	return address, nil
}

func (t *TorService) ApplyVanityCandidate(address string) error {
	if !validTorOnionAddress(address) {
		return fmt.Errorf("invalid Tor vanity address")
	}
	candidate := filepath.Join(t.torDataDir, "vanity", address)
	if err := validateTorKeyDirectory(candidate, address); err != nil {
		return err
	}
	if err := enforcePrivate(candidate, 0700); err != nil {
		return fmt.Errorf("secure Tor key candidate: %w", err)
	}
	t.mu.RLock()
	settings := t.settings
	configured := t.configured
	active := t.cmd != nil && t.cmd.Process != nil && !torProcessDone(t.done)
	t.mu.RUnlock()
	resumeNeeded := false
	resume := func() {
		if !resumeNeeded {
			return
		}
		t.Configure(settings)
		t.Restart()
		resumeNeeded = false
	}
	defer resume()
	if active || configured && settings.Enabled {
		resumeNeeded = true
		t.mu.Lock()
		t.enabled = false
		t.mu.Unlock()
		t.Restart()
		if err := t.Stop(); err != nil {
			return fmt.Errorf("stop Tor before applying vanity keys: %w", err)
		}
		deadline := time.Now().Add(torStopTimeout + 5*time.Second)
		for time.Now().Before(deadline) {
			t.mu.RLock()
			active = t.cmd != nil && t.cmd.Process != nil && !torProcessDone(t.done)
			t.mu.RUnlock()
			if !active {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if active {
			return fmt.Errorf("timed out waiting for Tor to stop before applying vanity keys")
		}
	}
	backup := filepath.Join(t.torDataDir, ".site-previous")
	if _, err := os.Lstat(backup); err == nil {
		return fmt.Errorf("tor key backup path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect tor key backup path: %w", err)
	}
	if err := os.Rename(t.siteDir, backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stage current Tor keys: %w", err)
	}
	if err := os.Rename(candidate, t.siteDir); err != nil {
		_ = os.Rename(backup, t.siteDir)
		return fmt.Errorf("activate Tor vanity keys: %w", err)
	}
	if err := os.RemoveAll(backup); err != nil {
		return fmt.Errorf("remove replaced Tor keys: %w", err)
	}
	if configured && settings.Enabled {
		resume()
		deadline := time.Now().Add(torBootstrapTimeout + 30*time.Second)
		for time.Now().Before(deadline) {
			if t.GetOnionAddress() == address {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return fmt.Errorf("tor did not publish applied vanity address %s", address)
	}
	return nil
}

func validateTorKeyDirectory(directory, address string) error {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tor key candidate directory is unavailable")
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("invalid Tor key candidate file %s", name)
		}
		maximumSize := int64(1 << 20)
		if name == "hs_ed25519_secret_key" {
			maximumSize = int64(len("== ed25519v1-secret: type0 ==\x00\x00\x00\x40") + tored25519.PrivateKeySize)
		}
		if name == "hs_ed25519_public_key" {
			maximumSize = int64(len("== ed25519v1-public: type0 ==\x00\x00\x00\x20") + tored25519.PublicKeySize)
		}
		if info.Size() > maximumSize {
			return fmt.Errorf("tor key candidate file %s is too large", name)
		}
	}
	secret, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_secret_key"))
	if err != nil {
		return err
	}
	public, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_public_key"))
	if err != nil {
		return err
	}
	h := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00\x40")
	p := []byte("== ed25519v1-public: type0 ==\x00\x00\x00\x20")
	if len(secret) != len(h)+tored25519.PrivateKeySize || string(secret[:len(h)]) != string(h) || len(public) != len(p)+tored25519.PublicKeySize || string(public[:len(p)]) != string(p) {
		return fmt.Errorf("invalid Tor key candidate format")
	}
	privateKey := tored25519.PrivateKey(secret[len(h):])
	publicKey := tored25519.PublicKey(public[len(p):])
	if !strings.EqualFold(torutil.OnionServiceIDFromV3PublicKey(publicKey)+".onion", address) || string(privateKey.PublicKey()) != string(publicKey) {
		return fmt.Errorf("tor key candidate does not match its address")
	}
	hostname, err := os.ReadFile(filepath.Join(directory, "hostname"))
	if err != nil || strings.TrimSpace(string(hostname)) != address {
		return fmt.Errorf("tor key candidate hostname does not match")
	}
	return nil
}

func (t *TorService) VanitySearchStatus() TorVanityStatus {
	t.mu.RLock()
	job := t.vanity
	t.mu.RUnlock()
	status := TorVanityStatus{State: "idle"}
	if job == nil {
		status.Candidates = t.listVanityCandidates()
		if len(status.Candidates) > 0 {
			status.State = "found"
		}
		return status
	}
	job.mu.RLock()
	status.Prefix = job.prefix
	status.Workers = job.workers
	status.Attempts = job.attempts.Load()
	status.ElapsedSeconds = int64(time.Since(job.startedAt).Seconds())
	if status.ElapsedSeconds > 0 {
		status.Rate = status.Attempts / uint64(status.ElapsedSeconds)
	}
	status.State = job.state
	job.mu.RUnlock()
	status.Candidates = t.listVanityCandidates()
	return status
}

func (t *TorService) listVanityCandidates() []string {
	entries, err := os.ReadDir(filepath.Join(t.torDataDir, "vanity"))
	if err != nil {
		return []string{}
	}
	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !validTorOnionAddress(entry.Name()) {
			continue
		}
		info, err := os.Lstat(filepath.Join(t.torDataDir, "vanity", entry.Name()))
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			candidates = append(candidates, entry.Name())
		}
	}
	sort.Strings(candidates)
	return candidates
}

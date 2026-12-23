package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestParseReleaseChecksumRequiresNamedValidSHA256(t *testing.T) {
	digest := sha256.Sum256([]byte("release binary"))
	want := hex.EncodeToString(digest[:])
	got, err := parseReleaseChecksum(want+"  cassocial-linux-amd64\n", "cassocial-linux-amd64")
	if err != nil || got != want {
		t.Fatalf("parseReleaseChecksum() = %q, %v; want %q", got, err, want)
	}
	for _, input := range []string{
		want + "  another-binary\n",
		"not-a-digest  cassocial-linux-amd64\n",
		"abcd  cassocial-linux-amd64\n",
	} {
		if got, err := parseReleaseChecksum(input, "cassocial-linux-amd64"); err == nil {
			t.Errorf("parseReleaseChecksum(%q) = %q, nil; want error", input, got)
		}
	}
}

func TestVerifyFileSHA256RejectsMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(path, []byte("binary"), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("binary"))
	if err := verifyFileSHA256(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatalf("verifyFileSHA256() rejected correct digest: %v", err)
	}
	if err := verifyFileSHA256(path, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("verifyFileSHA256() accepted an incorrect digest")
	}
}

func TestFetchReleaseListAndChecksum(t *testing.T) {
	asset := []byte("release binary")
	digest := sha256.Sum256(asset)
	checksum := hex.EncodeToString(digest[:])
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("User-Agent") == "" {
				t.Errorf("release headers = %v", r.Header)
			}
			_ = json.NewEncoder(w).Encode([]githubReleaseListItem{{TagName: "v1.2.3", PublishedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}})
		case "/sha256.txt":
			_, _ = w.Write([]byte(checksum + "  cassocial-linux-amd64\n"))
		case "/missing.txt":
			_, _ = w.Write([]byte(checksum + "  another-binary\n"))
		case "/status":
			w.WriteHeader(http.StatusBadGateway)
		case "/invalid":
			_, _ = w.Write([]byte("{"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	oldListURL, oldMetadataClient := githubReleaseListAPIURL, updateMetadataHTTPClient
	githubReleaseListAPIURL = server.URL + "/releases"
	metadataClient := server.Client()
	metadataClient.Timeout = 15 * time.Second
	updateMetadataHTTPClient = metadataClient
	t.Cleanup(func() {
		githubReleaseListAPIURL = oldListURL
		updateMetadataHTTPClient = oldMetadataClient
	})

	releases, err := fetchReleaseList()
	if err != nil || len(releases) != 1 || releases[0].TagName != "v1.2.3" {
		t.Fatalf("fetchReleaseList() = %#v, %v", releases, err)
	}
	got, err := fetchReleaseChecksum(server.URL+"/sha256.txt", "cassocial-linux-amd64")
	if err != nil || got != checksum {
		t.Fatalf("fetchReleaseChecksum() = %q, %v; want %q", got, err, checksum)
	}
	if _, err := fetchReleaseChecksum("http://example.test/sha256.txt", "cassocial-linux-amd64"); err == nil {
		t.Fatal("fetchReleaseChecksum() accepted a non-HTTPS URL")
	}
	if _, err := fetchReleaseChecksum("https://[", "cassocial-linux-amd64"); err == nil {
		t.Fatal("fetchReleaseChecksum() accepted a malformed URL")
	}
	if _, err := fetchReleaseChecksum(server.URL+"/missing.txt", "cassocial-linux-amd64"); err == nil {
		t.Fatal("fetchReleaseChecksum() accepted a manifest without the named binary")
	}
	if _, err := fetchReleaseChecksum(server.URL+"/status", "cassocial-linux-amd64"); err == nil {
		t.Fatal("fetchReleaseChecksum() accepted an unsuccessful response")
	}
	githubReleaseListAPIURL = server.URL + "/invalid"
	if _, err := fetchReleaseList(); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("fetchReleaseList() with malformed JSON error = %v", err)
	}
	githubReleaseListAPIURL = server.URL + "/status"
	if _, err := fetchReleaseList(); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("fetchReleaseList() with unsuccessful response error = %v", err)
	}
	githubReleaseListAPIURL = "http://["
	if _, err := fetchReleaseList(); err == nil {
		t.Fatal("fetchReleaseList() accepted a malformed API URL")
	}
}

func TestRunUpdateInstallRequiresLoadedConfiguration(t *testing.T) {
	if code := runUpdateInstall(nil); code != 1 {
		t.Fatalf("runUpdateInstall(nil) = %d, want 1", code)
	}
}

func TestRunUpdateInstallAtSelectsAndVerifiesReleaseBeforeStaging(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows installation uses the Service Control Manager transaction")
	}
	binary := []byte("new verified binary")
	digest := sha256.Sum256(binary)
	assetName := fmt.Sprintf("cassocial-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	serverURL := ""
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			_ = json.NewEncoder(w).Encode([]githubReleaseListItem{
				{TagName: "v1.0.0", PublishedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
				{
					TagName: "v1.0.1", PublishedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
					Assets: []struct {
						Name               string `json:"name"`
						BrowserDownloadURL string `json:"browser_download_url"`
					}{
						{Name: assetName, BrowserDownloadURL: serverURL + "/binary"},
						{Name: "sha256.txt", BrowserDownloadURL: serverURL + "/sha256.txt"},
					},
				},
			})
		case "/sha256.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(digest[:]), assetName)
		case "/binary":
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	oldListURL, oldMetadataClient, oldDownloadClient, oldVersion := githubReleaseListAPIURL, updateMetadataHTTPClient, updateDownloadHTTPClient, Version
	githubReleaseListAPIURL = server.URL + "/releases"
	updateMetadataHTTPClient = server.Client()
	updateDownloadHTTPClient = server.Client()
	Version = "1.0.0"
	t.Cleanup(func() {
		githubReleaseListAPIURL = oldListURL
		updateMetadataHTTPClient = oldMetadataClient
		updateDownloadHTTPClient = oldDownloadClient
		Version = oldVersion
	})

	updateRoot := t.TempDir()
	currentPath := filepath.Join(updateRoot, "cassocial")
	if err := os.WriteFile(currentPath, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: filepath.Join(updateRoot, "data"), LogDir: filepath.Join(updateRoot, "logs"), Server: config.ServerConfig{Update: config.UpdateConfig{Branch: "stable"}}}
	if err := os.MkdirAll(cfg.DataDir, 0750); err != nil {
		t.Fatal(err)
	}
	if code := runUpdateInstallAt(cfg, currentPath); code != 0 {
		t.Fatalf("runUpdateInstallAt() = %d, want 0", code)
	}
	staged, err := os.ReadFile(filepath.Join(cfg.DataDir, "update", "cassocial.new"))
	if err != nil || string(staged) != string(binary) {
		t.Fatalf("staged binary = %q, %v", staged, err)
	}
	current, err := os.ReadFile(currentPath)
	if err != nil || string(current) != "old binary" {
		t.Fatalf("current binary changed before service startup: %q, %v", current, err)
	}
}

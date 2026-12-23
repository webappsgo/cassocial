package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVersionIsOlder(t *testing.T) {
	tests := []struct {
		current string
		target  string
		want    bool
	}{
		{current: "1.2.3", target: "1.2.4", want: true},
		{current: "1.2.3-rc.2", target: "1.2.3-rc.10", want: true},
		{current: "1.2.3-rc.1", target: "1.2.3", want: true},
		{current: "20261124120000-beta", target: "20261124120001-beta", want: true},
		{current: "unknown", target: "1.2.3", want: true},
		{current: "1.2.4", target: "1.2.3", want: false},
		{current: "1.2.3", target: "1.2.3", want: false},
	}
	for _, test := range tests {
		if got := versionIsOlder(test.current, test.target); got != test.want {
			t.Errorf("versionIsOlder(%q, %q) = %t, want %t", test.current, test.target, got, test.want)
		}
	}
}

func TestDiscoverCLIReleaseAndAPIInformation(t *testing.T) {
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte("binary")))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %q, want autodiscover", r.URL.Path)
		}
		if _, err := fmt.Fprintf(w, `{"ok":true,"data":{"api":{"current_version":"v7"},"cli_versions":{"%s-%s":{"version":"1.2.3","sha256":"%s"}},"cli_min_version":"1.2.0"}}`, runtime.GOOS, runtime.GOARCH, checksum); err != nil {
			t.Errorf("write update discovery response: %v", err)
		}
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	c := &client{server: server.URL, configPath: configPath, http: server.Client()}
	metadata, minimum, err := c.discoverCLIRelease()
	if err != nil {
		t.Fatalf("discoverCLIRelease() error = %v", err)
	}
	if metadata.Version != "1.2.3" || metadata.SHA256 != checksum || minimum != "1.2.0" {
		t.Fatalf("discovered release = %#v, minimum = %q", metadata, minimum)
	}
	if c.apiVersion != "v7" {
		t.Fatalf("discovered API version = %q, want v7", c.apiVersion)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read updated config: %v", err)
	}
	if !clientContains(string(contents), "api_version: v7") {
		t.Fatalf("saved config does not contain discovered API version: %s", contents)
	}
}

func TestDownloadCLIUpdateVerifiesChecksum(t *testing.T) {
	binary := []byte("verified-cli-binary")
	digest := sha256.Sum256(binary)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cli/binaries/cassocial-cli-linux-amd64" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write(binary)
	}))
	defer server.Close()
	c := &client{server: server.URL, token: "token", http: server.Client()}
	destination := filepath.Join(t.TempDir(), "download")
	metadata := cliReleaseMetadata{Version: "1.2.3", SHA256: hex.EncodeToString(digest[:])}
	if err := c.downloadCLIUpdate("cassocial-cli-linux-amd64", destination, metadata); err != nil {
		t.Fatalf("downloadCLIUpdate() error = %v", err)
	}
	contents, err := os.ReadFile(destination)
	if err != nil {
		t.Fatalf("read downloaded binary: %v", err)
	}
	if string(contents) != string(binary) {
		t.Fatalf("downloaded content = %q", contents)
	}
}

func TestDownloadCLIUpdateRejectsChecksumMismatch(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("untrusted"))
	}))
	defer server.Close()
	c := &client{server: server.URL, http: server.Client()}
	destination := filepath.Join(t.TempDir(), "download")
	err := c.downloadCLIUpdate("cassocial-cli-linux-amd64", destination, cliReleaseMetadata{Version: "1.2.3", SHA256: "bad"})
	if err == nil {
		t.Fatal("downloadCLIUpdate() accepted a mismatched checksum")
	}
	if _, statErr := os.Stat(destination); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched download remains at destination: stat error = %v", statErr)
	}
}

func TestReplaceBinaryPreservesPermissions(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "cassocial-cli")
	updated := filepath.Join(directory, "download")
	if err := os.WriteFile(current, []byte("old"), 0751); err != nil {
		t.Fatalf("write current binary: %v", err)
	}
	if err := os.WriteFile(updated, []byte("new"), 0700); err != nil {
		t.Fatalf("write update binary: %v", err)
	}
	if err := replaceBinary(current, updated); err != nil {
		t.Fatalf("replaceBinary() error = %v", err)
	}
	contents, err := os.ReadFile(current)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if string(contents) != "new" {
		t.Fatalf("replaced binary content = %q, want new", contents)
	}
	info, err := os.Stat(current)
	if err != nil {
		t.Fatalf("stat replaced binary: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0751 {
		t.Fatalf("replaced binary mode = %o, want 751", info.Mode().Perm())
	}
}

func TestPendingCLIUpdateIsProtectedAndRecordedOnce(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config", "cli.yml")
	if err := writePendingCLIUpdate(configPath, "1.2.2", "1.2.3", runtime.GOOS+"-"+runtime.GOARCH); err != nil {
		t.Fatalf("writePendingCLIUpdate() error = %v", err)
	}
	markerPath := pendingCLIUpdatePath(configPath)
	markerInfo, err := os.Stat(markerPath)
	if err != nil {
		t.Fatalf("stat update marker: %v", err)
	}
	if markerInfo.Mode().Perm() != 0600 {
		t.Fatalf("update marker mode = %o, want 600", markerInfo.Mode().Perm())
	}
	originalVersion := Version
	Version = "1.2.3"
	t.Cleanup(func() { Version = originalVersion })
	recordPendingCLIUpdate(configPath)
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("update marker remains after recording: stat error = %v", err)
	}
	logData, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "cli.log"))
	if err != nil {
		t.Fatalf("read CLI audit log: %v", err)
	}
	var event map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(logData), &event); err != nil {
		t.Fatalf("decode CLI audit event: %v", err)
	}
	if event["event"] != "cli.update_completed" || event["old_version"] != "1.2.2" || event["new_version"] != "1.2.3" || event["os_arch"] != runtime.GOOS+"-"+runtime.GOARCH {
		t.Fatalf("CLI update audit event = %#v", event)
	}
}

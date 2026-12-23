package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type trivyRoundTripper func(*http.Request) (*http.Response, error)

func (f trivyRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func trivyResponse(status int, contentType, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{contentType}}, Body: io.NopCloser(strings.NewReader(body))}
}

func trivyLayer(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(gz)
	for name, content := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestTrivyUpdaterInstallsOCIArtifactAndSkipsFreshDatabase(t *testing.T) {
	nextUpdate := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	layer := trivyLayer(t, map[string]string{"db/trivy.db": "trivy-data", "metadata.json": `{"NextUpdate":"2027-01-01T00:00:00Z"}`})
	digest := sha256.Sum256(layer)
	digestText := "sha256:" + hex.EncodeToString(digest[:])
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []any{map[string]any{"mediaType": trivyLayerMediaType, "digest": digestText, "size": len(layer)}}})
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	client := &http.Client{Transport: trivyRoundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		switch {
		case strings.Contains(request.URL.Path, "/manifests/"):
			if request.Header.Get("Accept") == "" {
				t.Error("manifest request missing Accept")
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/vnd.oci.image.manifest.v1+json"}}, Body: io.NopCloser(bytes.NewReader(manifest))}, nil
		case strings.Contains(request.URL.Path, "/blobs/"):
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(layer))}, nil
		default:
			return trivyResponse(http.StatusNotFound, "text/plain", "not found"), nil
		}
	})}
	updater := NewTrivyUpdater(t.TempDir(), "ghcr.io/aquasecurity/trivy-db:2", client)
	updater.Now = func() time.Time { return nextUpdate.Add(-24 * time.Hour) }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	trivyDir := filepath.Join(updater.DataDir, "security", "trivy")
	database, err := os.ReadFile(filepath.Join(trivyDir, "trivy.db"))
	if err != nil || string(database) != "trivy-data" {
		t.Fatalf("database = %q, err=%v", database, err)
	}
	if _, err := os.Stat(filepath.Join(trivyDir, ".last_updated")); err != nil {
		t.Fatalf("update marker: %v", err)
	}
	if requests != 2 {
		t.Fatalf("OCI requests = %d, want manifest and layer", requests)
	}
	updater.Client = &http.Client{Transport: trivyRoundTripper(func(*http.Request) (*http.Response, error) { requests++; return nil, io.ErrUnexpectedEOF })}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatalf("fresh database was not skipped: %v", err)
	}
	if requests != 2 {
		t.Fatalf("fresh database made OCI requests: %d", requests)
	}
}

func TestTrivyUpdaterKeepsLastGoodDirectoryOnInvalidLayer(t *testing.T) {
	dataDir := t.TempDir()
	trivyDir := filepath.Join(dataDir, "security", "trivy")
	if err := os.MkdirAll(trivyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trivyDir, "trivy.db"), []byte("previous-good"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trivyDir, "metadata.json"), []byte(`{"NextUpdate":"2020-01-01T00:00:00Z"}`), 0644); err != nil {
		t.Fatal(err)
	}
	layer := trivyLayer(t, map[string]string{"metadata.json": `{"NextUpdate":"2027-01-01T00:00:00Z"}`})
	digest := sha256.Sum256(layer)
	manifest, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": []any{map[string]any{"mediaType": trivyLayerMediaType, "digest": "sha256:" + hex.EncodeToString(digest[:]), "size": len(layer)}}})
	client := &http.Client{Transport: trivyRoundTripper(func(request *http.Request) (*http.Response, error) {
		if strings.Contains(request.URL.Path, "/manifests/") {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(manifest))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(layer))}, nil
	})}
	updater := NewTrivyUpdater(dataDir, "ghcr.io/aquasecurity/trivy-db:2", client)
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("layer missing trivy.db should fail validation")
	}
	database, err := os.ReadFile(filepath.Join(trivyDir, "trivy.db"))
	if err != nil || string(database) != "previous-good" {
		t.Fatalf("last-good database changed: %q err=%v", database, err)
	}
}

func TestTrivyGoneSourcePreservesLastGoodMarksHealthAndWarnsOncePerDay(t *testing.T) {
	dataDir := t.TempDir()
	trivyDir := filepath.Join(dataDir, "security", "trivy")
	if err := os.MkdirAll(trivyDir, 0755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := os.WriteFile(filepath.Join(trivyDir, "trivy.db"), []byte("last-good"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trivyDir, "metadata.json"), []byte(`{"NextUpdate":"2026-12-21T00:00:00Z"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trivyDir, ".last_updated"), []byte(now.Format(time.RFC3339)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: trivyRoundTripper(func(*http.Request) (*http.Response, error) {
		return trivyResponse(http.StatusGone, "text/plain", "gone"), nil
	})}
	updater := NewTrivyUpdater(dataDir, "ghcr.io/aquasecurity/trivy-db:2", client)
	updater.Now = func() time.Time { return now }
	logger := &sourceWarningLog{}
	updater.SetLogger(logger)
	for range 2 {
		if err := updater.Update(context.Background()); err == nil {
			t.Fatal("gone Trivy source update unexpectedly succeeded")
		}
	}
	database, err := os.ReadFile(filepath.Join(trivyDir, "trivy.db"))
	if err != nil || string(database) != "last-good" {
		t.Fatalf("last-good Trivy database changed: %q err=%v", database, err)
	}
	if got := TrivyHealthCheck(dataDir, now); got != "error" {
		t.Fatalf("gone Trivy health = %q, want error", got)
	}
	wantWarning := "Data source trivy_oci_db is gone: HTTP 410 for https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2"
	if len(logger.messages) != 1 || logger.messages[0] != wantWarning {
		t.Fatalf("gone Trivy warnings = %q, want [%q]", logger.messages, wantWarning)
	}
}

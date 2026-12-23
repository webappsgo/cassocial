package server

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestRemoteSourceURLsDoNotReturnGoneStatuses(t *testing.T) {
	type source struct {
		id  string
		url string
	}
	sources := []source{
		{id: "firehol_level1", url: builtinBlocklistURL},
		{id: "nvd_cve_api", url: defaultNVDSource},
		{id: "server_release_api", url: releaseListURL},
		{id: "trivy_registry_manifest", url: "https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2"},
	}
	for _, asset := range geoIPAssets {
		sources = append(sources, source{id: "geoip_" + asset.name, url: geoIPReleaseBase + "/latest/" + asset.file})
	}
	for _, endpoint := range ipLookupServices {
		sources = append(sources, source{id: "public_ip_" + publicIPSourceID(endpoint), url: endpoint})
	}

	client := &http.Client{Timeout: 8 * time.Second}
	verified := 0
	var unavailable []source
	for _, candidate := range sources {
		candidate := candidate
		t.Run(candidate.id, func(t *testing.T) {
			status, err := checkRemoteSourceURL(client, candidate.url)
			if err != nil {
				t.Logf("SKIP: could not verify %s at %s: %v", candidate.id, candidate.url, err)
				unavailable = append(unavailable, candidate)
				return
			}
			verified++
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Errorf("remote source %s at %s returned HTTP %d", candidate.id, candidate.url, status)
			}
		})
	}
	if verified == 0 {
		t.Skip("SKIP: no remote source URL could be reached; network access is unavailable")
	}
	for _, candidate := range unavailable {
		t.Errorf("remote source %s at %s could not be verified while network access was available", candidate.id, candidate.url)
	}
}

func checkRemoteSourceURL(client *http.Client, rawURL string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return 0, err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	status := response.StatusCode
	_ = response.Body.Close()
	if status == http.StatusNotFound || status == http.StatusGone || status >= 200 && status < 300 {
		return status, nil
	}

	request, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Range", "bytes=0-1023")
	response, err = client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	return response.StatusCode, nil
}

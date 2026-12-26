package server

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type remoteSourceProbeFailure struct {
	id  string
	url string
	err error
}

func TestRemoteSourceURLsDoNotReturnGoneStatuses(t *testing.T) {
	type source struct {
		id  string
		url string
	}
	sources := []source{
		{id: "firehol_level1", url: builtinBlocklistURL},
		{id: "server_release_api", url: releaseListURL},
		{id: "trivy_registry_manifest", url: "https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2"},
	}
	for year := 2002; year <= time.Now().UTC().Year(); year++ {
		filename := "nvdcve-2.0-" + strconv.Itoa(year)
		sources = append(sources,
			source{id: "nvd_cve_" + strconv.Itoa(year) + "_metadata", url: defaultNVDSource + "/" + filename + ".meta"},
			source{id: "nvd_cve_" + strconv.Itoa(year) + "_feed", url: defaultNVDSource + "/" + filename + ".json.gz"},
		)
	}
	sources = append(sources,
		source{id: "nvd_cve_modified_metadata", url: defaultNVDSource + "/nvdcve-2.0-modified.meta"},
		source{id: "nvd_cve_modified_feed", url: defaultNVDSource + "/nvdcve-2.0-modified.json.gz"},
	)
	for _, asset := range geoIPAssets {
		sources = append(sources, source{id: "geoip_" + asset.name, url: geoIPReleaseBase + "/latest/" + asset.file})
	}
	for _, endpoint := range ipLookupServices {
		sources = append(sources, source{id: "public_ip_" + publicIPSourceID(endpoint), url: endpoint})
	}

	client := &http.Client{Timeout: 8 * time.Second}
	verified := 0
	var failures []remoteSourceProbeFailure
	for _, candidate := range sources {
		candidate := candidate
		t.Run(candidate.id, func(t *testing.T) {
			status, err := checkRemoteSourceURLWithRetry(client, candidate.url)
			if err != nil {
				failures = append(failures, remoteSourceProbeFailure{id: candidate.id, url: candidate.url, err: err})
				return
			}
			verified++
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Errorf("remote source %s at %s returned HTTP %d", candidate.id, candidate.url, status)
			}
		})
	}
	if skip, failures := classifyRemoteSourceProbeResults(verified, failures); skip {
		t.Skip("SKIP: no remote source URL could be reached; network access is unavailable")
	} else {
		for _, failure := range failures {
			t.Errorf("could not verify remote source %s at %s after network access succeeded: %v", failure.id, failure.url, failure.err)
		}
	}
}

func checkRemoteSourceURLWithRetry(client *http.Client, rawURL string) (int, error) {
	var status int
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		status, err = checkRemoteSourceURL(client, rawURL)
		if err == nil {
			return status, nil
		}
		if attempt < 2 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	return status, err
}

func classifyRemoteSourceProbeResults(verified int, failures []remoteSourceProbeFailure) (bool, []remoteSourceProbeFailure) {
	if verified == 0 {
		return true, nil
	}
	return false, failures
}

func TestRemoteSourceProbeFailsUnverifiedSourcesAfterConnectivity(t *testing.T) {
	want := []remoteSourceProbeFailure{{id: "nvd", url: "https://nvd.example/feed", err: context.DeadlineExceeded}}
	skip, failures := classifyRemoteSourceProbeResults(1, want)
	if skip || len(failures) != 1 || failures[0] != want[0] {
		t.Fatalf("probe result with connectivity = skip %t, failures %#v; want the source failure", skip, failures)
	}
	skip, failures = classifyRemoteSourceProbeResults(0, want)
	if !skip || failures != nil {
		t.Fatalf("probe result without connectivity = skip %t, failures %#v; want a network-unavailable skip", skip, failures)
	}
}

type remoteSourceProbeRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip remoteSourceProbeRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestRemoteSourceProbeRetriesTransientTransportErrors(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: remoteSourceProbeRoundTripper(func(request *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})}
	status, err := checkRemoteSourceURLWithRetry(client, "https://source.example/data")
	if err != nil || status != http.StatusOK || attempts != 2 {
		t.Fatalf("probe returned status %d, error %v after %d attempts; want HTTP 200 after one retry", status, err, attempts)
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

package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
)

// ValidateClusterPublicURL validates a node URL, pins a public DNS answer, and
// confirms that the node serves its healthy response over verified HTTPS.
func ValidateClusterPublicURL(ctx context.Context, value string) (string, error) {
	return validateClusterPublicURL(ctx, value,
		func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}, probeClusterNodeHealth)
}

func validateClusterPublicURL(
	ctx context.Context,
	value string,
	lookup func(context.Context, string) ([]netip.Addr, error),
	probe func(context.Context, url.URL, netip.Addr) error,
) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil {
		return "", fmt.Errorf("cluster public URL is invalid")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if !strings.EqualFold(parsed.Scheme, "https") || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", fmt.Errorf("cluster public URL must be an HTTPS origin without userinfo, path, query, or fragment")
	}
	if !config.IsValidFQDN(host) {
		return "", fmt.Errorf("cluster public URL host must be a public DNS name")
	}
	port := parsed.Port()
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", fmt.Errorf("cluster public URL has an invalid port")
		}
	}
	if lookup == nil || probe == nil {
		return "", fmt.Errorf("cluster public URL validation is unavailable")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := lookup(checkCtx, host)
	if err != nil {
		return "", fmt.Errorf("resolve cluster public URL host: %w", err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("cluster public URL host has no addresses")
	}
	for _, address := range addresses {
		if !netutil.IsPublicIP(address) {
			return "", fmt.Errorf("cluster public URL host resolves to a non-public address")
		}
	}

	parsed.Scheme = "https"
	parsed.Host = host
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	}
	if err := probe(checkCtx, *parsed, addresses[0].Unmap()); err != nil {
		return "", fmt.Errorf("cluster node health check failed: %w", err)
	}
	return parsed.String(), nil
}

func probeClusterNodeHealth(ctx context.Context, target url.URL, address netip.Addr) error {
	return probeClusterNodeHealthWithTLSConfig(ctx, target, address, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: target.Hostname(),
	})
}

func probeClusterNodeHealthWithTLSConfig(ctx context.Context, target url.URL, address netip.Addr, tlsConfig *tls.Config) error {
	port := target.Port()
	if port == "" {
		port = "443"
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(address.String(), port))
		},
		TLSClientConfig: tlsConfig.Clone(),
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()
	requestURL := target
	requestURL.Path = "/server/healthz"
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return fmt.Errorf("create health request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("request node health: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("node health returned HTTP %d", response.StatusCode)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&health); err != nil {
		return fmt.Errorf("decode node health response: %w", err)
	}
	if health.Status != "healthy" {
		return fmt.Errorf("node health status is %q", health.Status)
	}
	return nil
}

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
)

var ipLookupServices = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

var publicIPWarningState struct {
	sync.Mutex
	last        time.Time
	dayBySource map[string]string
}

var publicIPHTTPClient = func(network string) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// discoverPublicIPs looks up one public address per family, then falls back to
// a local global IPv6 address when external IPv6 lookup is unavailable.
func discoverPublicIPsWithLogger(dataDir string, logger interface{ LogWarn(string, string) }) ([]net.IP, error) {
	var discovered []net.IP
	var failures []error
	for _, network := range []string{"tcp4", "tcp6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		for _, endpoint := range ipLookupServices {
			sourceID := "public_ip_" + publicIPSourceID(endpoint)
			if dataDir != "" {
				gone, statusErr := remoteSourceGone(dataDir, sourceID)
				if statusErr != nil {
					failures = append(failures, fmt.Errorf("%s: read source status: %w", sourceID, statusErr))
					continue
				}
				if gone {
					continue
				}
			}
			ip, err := fetchPublicIPContext(ctx, endpoint, network)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s via %s: %w", network, endpoint, err))
				var statusError interface{ StatusCode() int }
				if errors.As(err, &statusError) && (statusError.StatusCode() == http.StatusNotFound || statusError.StatusCode() == http.StatusGone) {
					if dataDir != "" {
						if markErr := markRemoteSourceGone(dataDir, sourceID, statusError.StatusCode()); markErr != nil {
							failures = append(failures, fmt.Errorf("%s: persist gone source status: %w", sourceID, markErr))
						}
					}
					warnGonePublicIPSource(logger, sourceID, endpoint, statusError.StatusCode())
				}
				if ctx.Err() != nil {
					break
				}
				continue
			}
			if (network == "tcp4") != (ip.To4() != nil) {
				continue
			}
			discovered = append(discovered, ip)
			break
		}
		cancel()
	}
	if !hasPublicIPv6(discovered) {
		if ip := localGlobalIPv6(); ip != nil {
			discovered = append(discovered, ip)
		}
	}
	if len(discovered) == 0 {
		return nil, fmt.Errorf("discover public IP addresses: %w", errors.Join(failures...))
	}
	return discovered, nil
}

func fetchPublicIP(endpoint, network string) (net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return fetchPublicIPContext(ctx, endpoint, network)
}

func fetchPublicIPContext(ctx context.Context, endpoint, network string) (net.IP, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "cassocial/public-ip")
	client := publicIPHTTPClient(network)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, remoteHTTPError{statusCode: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > 64 {
		return nil, errors.New("response is not a bare IP address")
	}
	value := strings.TrimSpace(string(body))
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return nil, errors.New("response is not a bare IP address")
	}
	address, err := netip.ParseAddr(value)
	if err != nil || !isPublicIP(address) {
		return nil, errors.New("response is not a public IP address")
	}
	return net.IP(address.AsSlice()), nil
}

func warnGonePublicIPSource(logger interface{ LogWarn(string, string) }, sourceID, sourceURL string, status int) {
	day := time.Now().UTC().Format("2006-01-02")
	publicIPWarningState.Lock()
	if publicIPWarningState.dayBySource == nil {
		publicIPWarningState.dayBySource = make(map[string]string)
	}
	if publicIPWarningState.dayBySource[sourceID] == day {
		publicIPWarningState.Unlock()
		return
	}
	publicIPWarningState.dayBySource[sourceID] = day
	publicIPWarningState.Unlock()
	if logger != nil {
		logger.LogWarn("data-source", fmt.Sprintf("Data source %s is gone: HTTP %d for %s", sourceID, status, sourceURL))
	}
}

func publicIPSourceHealth(dataDir string) map[string]string {
	checks := make(map[string]string)
	if dataDir == "" {
		return checks
	}
	for _, endpoint := range ipLookupServices {
		sourceID := "public_ip_" + publicIPSourceID(endpoint)
		gone, err := remoteSourceGone(dataDir, sourceID)
		if err != nil {
			checks[sourceID] = "error"
		} else if gone {
			checks[sourceID] = "error"
		}
	}
	return checks
}

func publicIPSourceID(rawURL string) string {
	name := strings.TrimPrefix(rawURL, "http://")
	name = strings.TrimPrefix(name, "https://")
	name = strings.NewReplacer("/", "_", ".", "_", ":", "_").Replace(name)
	return strings.Trim(name, "_")
}

func isPublicIP(address netip.Addr) bool {
	return netutil.IsPublicIP(address)
}

func localGlobalIPv6() net.IP {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || ip.To4() != nil {
				continue
			}
			parsed, ok := netip.AddrFromSlice(ip)
			if ok && isPublicIP(parsed) {
				return net.IP(parsed.AsSlice())
			}
		}
	}
	return nil
}

func hasPublicIPv6(ips []net.IP) bool {
	for _, ip := range ips {
		if ip.To4() == nil {
			return true
		}
	}
	return false
}

func discoveredPublicIPStrings() []string {
	ips := config.DiscoveredPublicIPs()
	values := make([]string, 0, len(ips))
	for _, ip := range ips {
		values = append(values, ip.String())
	}
	return values
}

func (s *Server) refreshPublicIPs() error {
	ips, err := discoverPublicIPsWithLogger(s.config.DataDir, s.remoteSourceLogger)
	if err != nil {
		publicIPWarningState.Lock()
		if time.Since(publicIPWarningState.last) >= 24*time.Hour {
			if s.remoteSourceLogger != nil {
				s.remoteSourceLogger.LogWarn("public-ip", fmt.Sprintf("Public IP discovery failed; keeping the last-good addresses: %v", err))
			}
			publicIPWarningState.last = time.Now()
		}
		publicIPWarningState.Unlock()
		return err
	}
	config.SetDiscoveredPublicIPs(ips)
	return nil
}

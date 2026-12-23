package config

import (
	"errors"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
)

var lastTrustedProxyScheme struct {
	sync.RWMutex
	value string
}

// SetRememberedProxyScheme records a scheme received from a trusted proxy.
func SetRememberedProxyScheme(scheme string) {
	if scheme != "" && scheme != "http" && scheme != "https" {
		return
	}
	lastTrustedProxyScheme.Lock()
	lastTrustedProxyScheme.value = scheme
	lastTrustedProxyScheme.Unlock()
}

// RememberedProxyScheme returns the last scheme received from a trusted proxy.
func RememberedProxyScheme() string {
	lastTrustedProxyScheme.RLock()
	defer lastTrustedProxyScheme.RUnlock()
	return lastTrustedProxyScheme.value
}

// BuildStartupURL builds an absolute URL from configured listener settings and
// the statically resolved public host. It returns false when no safe URL exists.
func BuildStartupURL(cfg *Config, route string) (string, bool) {
	if cfg == nil {
		return "", false
	}
	return buildStartupURL(cfg.Server, DetectPublicHostForMode(cfg.Server.Mode), route)
}

func buildStartupURL(settings ServerConfig, host, route string) (string, bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	baseURL, err := normalizeConfiguredBaseURL(settings.BaseURL)
	if err != nil {
		return "", false
	}
	parsedRoute, err := parseStartupRoute(route)
	if err != nil {
		return "", false
	}

	scheme := ""
	if configuredOrigin, err := normalizePublicOrigin(settings.PublicOrigin); err == nil && configuredOrigin != "" {
		scheme = strings.SplitN(configuredOrigin, ":", 2)[0]
	}
	if scheme == "" && (settings.SSL.Enabled || settings.Port == 443 || settings.PortPair && settings.HTTPSPort > 0) {
		scheme = "https"
	}
	if scheme == "" {
		scheme = RememberedProxyScheme()
	}
	if scheme == "" {
		scheme = "http"
	}
	port := settings.Port
	if scheme == "https" && settings.PortPair && settings.HTTPSPort > 0 {
		port = settings.HTTPSPort
	}
	if port < 1 || port > 65535 {
		return "", false
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	authority := host
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != defaultPort {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	}
	prefix := ""
	if baseURL != "/" {
		prefix = baseURL
	}
	routeSuffix := ""
	if route != "" {
		routeSuffix = parsedRoute.RequestURI()
	}
	return scheme + "://" + authority + prefix + routeSuffix, true
}

func parseStartupRoute(route string) (*url.URL, error) {
	if route == "" {
		return &url.URL{}, nil
	}
	if !strings.HasPrefix(route, "/") || strings.HasPrefix(route, "//") || strings.ContainsAny(route, "\\\r\n#") {
		return nil, errors.New("invalid startup URL path")
	}
	parsed, err := url.ParseRequestURI(route)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid startup URL path")
	}
	if path.Clean(parsed.Path) != parsed.Path {
		return nil, errors.New("invalid startup URL path")
	}
	return parsed, nil
}

func normalizePublicOrigin(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	origin, err := url.Parse(value)
	if err != nil || !origin.IsAbs() || origin.Opaque != "" || origin.User != nil || origin.Host == "" || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return "", errors.New("server.public_origin must be an absolute origin without a path, query, fragment, or userinfo")
	}
	scheme := strings.ToLower(origin.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("server.public_origin must use HTTP or HTTPS")
	}
	host := strings.ToLower(origin.Hostname())
	if !validPublicOriginHost(host) {
		return "", errors.New("server.public_origin must contain a valid hostname")
	}
	if scheme == "http" {
		ip := net.ParseIP(host)
		localAddress := ip != nil && (ip.IsLoopback() || ip.IsPrivate())
		overlayHost := strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".b32.i2p")
		if !localAddress && !overlayHost {
			return "", errors.New("server.public_origin must use HTTPS for clearnet hosts")
		}
	}
	if port := origin.Port(); port != "" {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return "", errors.New("server.public_origin contains an invalid port")
		}
	}
	return scheme + "://" + origin.Host, nil
}

// NormalizePublicOrigin validates and canonicalizes server.public_origin.
func NormalizePublicOrigin(value string) (string, error) {
	return normalizePublicOrigin(value)
}

func validPublicOriginHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.HasSuffix(host, ".onion") {
		label := strings.TrimSuffix(host, ".onion")
		if len(label) != 56 {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '2' || character > '7') {
				return false
			}
		}
		return true
	}
	if strings.HasSuffix(host, ".b32.i2p") {
		label := strings.TrimSuffix(host, ".b32.i2p")
		if len(label) != 52 {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '2' || character > '7') {
				return false
			}
		}
		return true
	}
	return IsValidFQDN(host)
}

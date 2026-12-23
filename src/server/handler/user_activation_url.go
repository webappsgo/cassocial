package handler

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) userActivationURL(r *http.Request, token string) (string, bool) {
	if rt == nil || rt.cfg == nil || token == "" {
		return "", false
	}
	origin := strings.TrimSpace(rt.urlConfig().publicOrigin)
	if origin == "" {
		host := firstValidDomain(os.Getenv("DOMAIN"), rt.cfg.Server.Mode)
		if host == "" {
			return "", false
		}
		origin = activationDomainOrigin(host, requestOrRememberedScheme(rt, r), rt.cfg.Server)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(rt.cfg.Server.BaseURL), "/")
	if baseURL == "/" {
		baseURL = ""
	}
	return origin + baseURL + "/server/auth/activate/" + url.PathEscape(token), true
}

func activationDomainOrigin(host, scheme string, settings config.ServerConfig) string {
	port := settings.Port
	if settings.PortPair && scheme == "https" && settings.HTTPSPort > 0 {
		port = settings.HTTPSPort
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	if port > 0 && port <= 65535 && port != defaultPort {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return scheme + "://" + host
}

func requestOrRememberedScheme(rt *Router, r *http.Request) string {
	if r != nil {
		if server.IsTrustedProxyRequest(r) {
			if scheme := trustedProxyScheme(r); scheme != "" {
				return scheme
			}
		}
		if r.TLS != nil {
			return "https"
		}
		return "http"
	}
	if rt != nil && rt.cfg != nil {
		if origin, err := config.NormalizePublicOrigin(rt.urlConfig().publicOrigin); err == nil && origin != "" {
			return strings.SplitN(origin, ":", 2)[0]
		}
		settings := rt.cfg.Server
		if settings.SSL.Enabled || settings.Port == 443 || settings.PortPair && settings.HTTPSPort > 0 {
			return "https"
		}
	}
	if rt != nil && rt.db != nil {
		if scheme, err := rt.db.LatestLearnedOriginScheme(); err == nil {
			return scheme
		}
		if scheme, err := rt.db.GetSetting("trusted_proxy_scheme"); err == nil && (scheme == "http" || scheme == "https") {
			return scheme
		}
	}
	return "http"
}

func trustedProxyScheme(r *http.Request) string {
	for _, header := range []string{"X-Forwarded-Proto", "X-Forwarded-Ssl", "X-Url-Scheme"} {
		value := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0]))
		switch {
		case header == "X-Forwarded-Ssl" && value == "on":
			return "https"
		case (header == "X-Forwarded-Proto" || header == "X-Url-Scheme") && (value == "http" || value == "https"):
			return value
		}
	}
	return ""
}

func firstValidDomain(value, mode string) string {
	for _, candidate := range config.NormalizeDomainList(value) {
		if config.IsValidFQDNForMode(candidate, mode, config.ProjectName) {
			return candidate
		}
	}
	return ""
}

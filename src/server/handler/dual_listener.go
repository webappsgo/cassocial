package handler

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// HTTPRedirectHandler serves the HTTP side of a dual HTTP/HTTPS listener.
func (rt *Router) HTTPRedirectHandler(httpsPort int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/acme-challenge" || strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			rt.ServeHTTP(w, r)
			return
		}
		basePath := normalizeRequestPrefix(rt.cfg.Server.BaseURL)
		acmePrefix := strings.TrimRight(basePath, "/") + "/.well-known/acme-challenge/"
		if acmePrefix != "/.well-known/acme-challenge/" && strings.HasPrefix(r.URL.Path, acmePrefix) {
			rt.ServeHTTP(w, r)
			return
		}
		if dualListenerHTTPException(r) {
			rt.ServeHTTP(w, r)
			return
		}
		host := rt.dualListenerRedirectHost(r)
		if host == "" || httpsPort < 1 || httpsPort > 65535 {
			rt.ServeHTTP(w, r)
			return
		}
		authority := net.JoinHostPort(host, strconv.Itoa(httpsPort))
		if httpsPort == 443 {
			authority = host
			if strings.Contains(host, ":") {
				authority = "[" + host + "]"
			}
		}
		location := (&url.URL{Scheme: "https", Host: authority, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}).String()
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusPermanentRedirect)
	})
}

func dualListenerHTTPException(r *http.Request) bool {
	if trackingOverlayRequest(r) {
		return true
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(r.RemoteAddr), "[]")
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func (rt *Router) dualListenerRedirectHost(r *http.Request) string {
	if rt == nil || r == nil {
		return ""
	}
	resolved, err := url.Parse(rt.buildURL(r, ""))
	if err != nil || resolved.Hostname() == "" {
		return ""
	}
	return resolved.Hostname()
}

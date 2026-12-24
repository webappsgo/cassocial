package handler

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) resolvedCORSOrigins(now time.Time) ([]string, bool, bool) {
	configured := strings.TrimSpace(rt.cfg.Web.CORS)
	if configured == "" {
		return nil, false, true
	}
	if configured == "*" {
		return []string{"*"}, false, false
	}
	origins := make([]string, 0)
	seen := make(map[string]struct{})
	add := func(origin string) {
		if origin == "" {
			return
		}
		if _, exists := seen[origin]; exists {
			return
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	for _, item := range strings.Split(configured, ",") {
		item = strings.TrimSpace(item)
		switch strings.ToLower(item) {
		case "fqdn":
			if host := config.DetectPublicHostForMode(rt.cfg.Server.Mode); host != "" {
				if origin, ok := publicOrigin("https", host); ok {
					add(origin)
				}
			}
		case "remote":
		default:
			if origin, ok := normalizeExplicitOrigin(item); ok {
				add(origin)
			}
		}
	}
	for _, domain := range configuredPublicDomains() {
		if origin, ok := publicOrigin("https", domain); ok {
			add(origin)
		}
	}
	learned, _ := rt.learnedURLData(now)
	for _, host := range learned {
		if validLearnedOriginHost(host) {
			add("https://" + host)
		}
	}
	if len(origins) == 0 {
		return nil, true, false
	}
	return origins, true, false
}

func normalizeExplicitOrigin(value string) (string, bool) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	return publicOrigin(parsed.Scheme, parsed.Host)
}

func (rt *Router) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && (r.URL.Path == "/mcp" || r.URL.Path == "/api/mcp" || strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/server/mcp")) {
			w.Header().Set("Allow", http.MethodPost)
			respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		routePath, routeAllowed := rt.resolveAdminRoutePath(r.URL.Path)
		if r.Method == http.MethodOptions && (!routeAllowed || !rt.routePathExists(routePath)) {
			http.NotFound(w, r)
			return
		}
		origins, credentials, disabled := rt.resolvedCORSOrigins(time.Now())
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		normalizedOrigin, valid := normalizeExplicitOrigin(origin)
		allowed := !disabled && valid && originAllowed(normalizedOrigin, origins)
		if allowed {
			if len(origins) == 1 && origins[0] == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", normalizedOrigin)
				w.Header().Add("Vary", "Origin")
				if credentials {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) routePathExists(path string) bool {
	rt.routeMatcherOnce.Do(func() {
		matcher := chi.NewRouter()
		for _, route := range rt.routeRegistry.List() {
			matcher.Method(route.Method, route.Path, http.NotFoundHandler())
		}
		rt.routeMatcher = matcher
	})
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if rt.routeMatcher.Match(chi.NewRouteContext(), method, path) {
			return true
		}
	}
	return false
}

func originAllowed(origin string, allowed []string) bool {
	normalized, ok := normalizeExplicitOrigin(origin)
	if !ok {
		return false
	}
	for _, candidate := range allowed {
		if candidate == "*" || candidate == normalized {
			return true
		}
	}
	return false
}

func (rt *Router) contentSecurityPolicy(r *http.Request) string {
	autoOrigins := make([]string, 0)
	seenOrigins := make(map[string]struct{})
	addAutoOrigin := func(origin string) {
		if origin == "" {
			return
		}
		if _, exists := seenOrigins[origin]; exists {
			return
		}
		seenOrigins[origin] = struct{}{}
		autoOrigins = append(autoOrigins, origin)
	}
	for _, domain := range configuredPublicDomains() {
		if origin, ok := publicOrigin("https", domain); ok {
			addAutoOrigin(origin)
		}
	}
	learned, _ := rt.learnedURLData(time.Now())
	for _, host := range learned {
		if validLearnedOriginHost(host) {
			addAutoOrigin("https://" + host)
		}
	}
	scriptSources := []string{"'self'"}
	connectSources := append([]string{"'self'"}, autoOrigins...)
	if analyticsConsentAllowed(rt.cfg.Server, readCookieConsent(r)) && !trackingOverlayRequest(r) {
		trackingScripts, trackingConnects := trackingCSPHosts(rt.cfg.Server.Tracking)
		scriptSources = append(scriptSources, trackingScripts...)
		connectSources = append(connectSources, trackingConnects...)
	}
	autoFrameSources := append([]string{"'self'"}, autoOrigins...)
	policy := "default-src 'self'; script-src " + strings.Join(scriptSources, " ") + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data: https:; connect-src " + strings.Join(connectSources, " ") + "; media-src 'self' blob:; worker-src 'self' blob:; manifest-src 'self'; frame-src 'self'; frame-ancestors " + strings.Join(autoFrameSources, " ") + "; base-uri 'self'; form-action " + strings.Join(autoFrameSources, " ") + "; object-src 'none'"
	if server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context()) && !overlayHost(r.Host) {
		policy += "; upgrade-insecure-requests"
	}
	if rt.cfg.Web.CSP.ReportsEnabled {
		api := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + "/server/reports/csp"
		policy += "; report-to default; report-uri " + rt.requestBaseURL(r) + api
	}
	return policy
}

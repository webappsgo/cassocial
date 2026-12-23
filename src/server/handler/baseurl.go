package handler

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
)

var (
	rootPathAttribute = regexp.MustCompile(`(?i)(\b(?:href|src|action|formaction|poster)\s*=\s*)(["']?)(/[^"'\s>]*)`)
	quotedRootPath    = regexp.MustCompile(`(["'])(/[^"'\s]*)(["'])`)
	cssRootPath       = regexp.MustCompile(`(?i)(url\(\s*["']?)(/[^)"'\s]+)`)
)

func (rt *Router) baseURLMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiBase := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + "/server/reports/"
		defaultURL := rt.buildURL(r, apiBase+"default")
		nelURL := rt.buildURL(r, apiBase+"nel")
		if defaultURL != "" && nelURL != "" {
			w.Header().Set("Reporting-Endpoints", `default="`+defaultURL+`", nel="`+nelURL+`"`)
			defaultGroup, _ := json.Marshal(map[string]any{"group": "default", "max_age": 10886400, "endpoints": []any{map[string]string{"url": defaultURL}}})
			nelGroup, _ := json.Marshal(map[string]any{"group": "nel", "max_age": 10886400, "endpoints": []any{map[string]string{"url": nelURL}}})
			w.Header().Set("Report-To", string(defaultGroup)+", "+string(nelGroup))
			nelPolicy := map[string]any{"report_to": "nel", "max_age": 2592000, "include_subdomains": true}
			if rt.cfg.Web.Headers.NEL.SampleRate != 1 {
				nelPolicy["failure_fraction"] = rt.cfg.Web.Headers.NEL.SampleRate
			}
			nelHeader, _ := json.Marshal(nelPolicy)
			w.Header().Set("NEL", string(nelHeader))
		}
		prefix := rt.requestBaseURL(r)
		if prefix == "" {
			next.ServeHTTP(w, r)
			return
		}
		if prefix != "" && (r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) {
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimPrefix(r.URL.Path, prefix)
			if urlCopy.Path == "" {
				urlCopy.Path = "/"
			}
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			r = clone
		}
		writer := &baseURLResponseWriter{ResponseWriter: w, prefix: prefix}
		defer writer.finish()
		next.ServeHTTP(writer, r)
	})
}

func (rt *Router) requestBaseURL(r *http.Request) string {
	return requestBaseURL(r, rt.cfg.Server.BaseURL)
}

func requestBaseURL(r *http.Request, configured string) string {
	if server.IsTrustedProxyRequest(r) {
		for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := normalizeRequestPrefix(r.Header.Get(name)); value != "" {
				return value
			}
		}
	}
	return normalizeRequestPrefix(configured)
}

func (rt *Router) buildURL(r *http.Request, route string) string {
	return buildURLFromOrigins(rt.publicRequestOrigins(r), requestBaseURL(r, rt.cfg.Server.BaseURL), route)
}

func buildPublicURL(r *http.Request, configuredBase, route string) string {
	return buildURLFromOrigins(publicRequestOrigins(r), requestBaseURL(r, configuredBase), route)
}

func buildURLFromOrigins(origins []string, prefix, route string) string {
	if len(origins) == 0 {
		return ""
	}
	return origins[0] + prefix + route
}

func normalizeRequestPrefix(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return ""
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\") {
		return ""
	}
	for _, char := range value {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789/_-.", char) {
			return ""
		}
	}
	if strings.Contains(value, "..") {
		return ""
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return ""
		}
	}
	cleaned := path.Clean(value)
	if cleaned == "/" || cleaned == "." {
		return ""
	}
	return cleaned
}

type baseURLResponseWriter struct {
	http.ResponseWriter
	prefix      string
	status      int
	buffer      bytes.Buffer
	bufferPaths bool
	committed   bool
}

func (w *baseURLResponseWriter) WriteHeader(status int) {
	if w.committed || w.status != 0 {
		return
	}
	w.status = status
	contentType := strings.ToLower(w.Header().Get("Content-Type"))
	if strings.HasPrefix(contentType, "text/html") || strings.Contains(contentType, "json") || strings.Contains(contentType, "javascript") || strings.HasPrefix(contentType, "text/css") {
		w.bufferPaths = true
		return
	}
	w.rewriteLocation()
	w.ResponseWriter.WriteHeader(status)
	w.committed = true
}

func (w *baseURLResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 && !w.committed {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(data))
		}
		w.WriteHeader(http.StatusOK)
	}
	if w.bufferPaths {
		return w.buffer.Write(data)
	}
	if !w.committed {
		w.rewriteLocation()
		w.ResponseWriter.WriteHeader(http.StatusOK)
		w.committed = true
	}
	return w.ResponseWriter.Write(data)
}

func (w *baseURLResponseWriter) finish() {
	if w.bufferPaths {
		body := rewriteResponseRootPaths(w.buffer.String(), w.prefix, w.Header().Get("Content-Type"))
		w.Header().Del("Content-Length")
		w.rewriteLocation()
		if allowed := w.Header().Get("Service-Worker-Allowed"); allowed != "" {
			w.Header().Set("Service-Worker-Allowed", prefixRootPath(w.prefix, allowed))
		}
		status := w.status
		if status == 0 {
			status = http.StatusOK
		}
		w.ResponseWriter.WriteHeader(status)
		_, _ = w.ResponseWriter.Write([]byte(body))
		w.committed = true
		w.bufferPaths = false
		return
	}
	if !w.committed && w.status != 0 {
		w.rewriteLocation()
		w.ResponseWriter.WriteHeader(w.status)
		w.committed = true
	}
}

func (w *baseURLResponseWriter) rewriteLocation() {
	if location := w.Header().Get("Location"); location != "" {
		w.Header().Set("Location", prefixRootPath(w.prefix, location))
	}
}

func (w *baseURLResponseWriter) Flush() {
	w.finish()
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *baseURLResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.finish()
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (w *baseURLResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(prefixRootPath(w.prefix, target), options)
}

func (w *baseURLResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func rewriteHTMLRootPaths(document, prefix string) string {
	if prefix == "" {
		return document
	}
	return rootPathAttribute.ReplaceAllStringFunc(document, func(attribute string) string {
		parts := rootPathAttribute.FindStringSubmatch(attribute)
		if len(parts) != 4 {
			return attribute
		}
		return parts[1] + parts[2] + prefixRootPath(prefix, parts[3])
	})
}

func rewriteResponseRootPaths(body, prefix, contentType string) string {
	if strings.Contains(strings.ToLower(contentType), "html") {
		body = rewriteHTMLRootPaths(body, prefix)
	}
	body = quotedRootPath.ReplaceAllStringFunc(body, func(value string) string {
		parts := quotedRootPath.FindStringSubmatch(value)
		if len(parts) != 4 || parts[1] != parts[3] {
			return value
		}
		return parts[1] + prefixRootPath(prefix, parts[2]) + parts[3]
	})
	if strings.HasPrefix(strings.ToLower(contentType), "text/css") {
		body = cssRootPath.ReplaceAllStringFunc(body, func(value string) string {
			parts := cssRootPath.FindStringSubmatch(value)
			if len(parts) != 3 {
				return value
			}
			return parts[1] + prefixRootPath(prefix, parts[2])
		})
	}
	return body
}

func prefixRootPath(prefix, value string) string {
	if prefix == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || value == prefix || strings.HasPrefix(value, prefix+"/") {
		return value
	}
	return prefix + value
}

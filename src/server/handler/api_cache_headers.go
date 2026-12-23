package handler

import (
	"net/http"
	"strings"
)

func (rt *Router) apiCacheControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/mcp" {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&apiCacheControlResponseWriter{ResponseWriter: w, request: r}, r)
	})
}

type apiCacheControlResponseWriter struct {
	http.ResponseWriter
	request     *http.Request
	wroteHeader bool
}

func (w *apiCacheControlResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if !w.publicResponseIsCacheable(status) || !strings.EqualFold(strings.TrimSpace(w.Header().Get("Cache-Control")), "public, max-age=30") {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *apiCacheControlResponseWriter) publicResponseIsCacheable(status int) bool {
	if w.request == nil || status != http.StatusOK || w.request.Method != http.MethodGet && w.request.Method != http.MethodHead {
		return false
	}
	if strings.TrimSpace(w.request.Header.Get("Authorization")) != "" || len(w.request.Cookies()) != 0 {
		return false
	}
	return len(w.Header().Values("Set-Cookie")) == 0
}

func (w *apiCacheControlResponseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *apiCacheControlResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

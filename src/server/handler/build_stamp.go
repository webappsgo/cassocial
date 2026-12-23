package handler

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
)

const buildStampCookieName = "cassocial_build"

func buildStampMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stamp := assetStamp()
		w.Header().Set("X-Build", stamp)
		next.ServeHTTP(&buildStampResponseWriter{ResponseWriter: w, request: r, stamp: stamp}, r)
	})
}

type buildStampResponseWriter struct {
	http.ResponseWriter
	request     *http.Request
	stamp       string
	wroteHeader bool
}

func (w *buildStampResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	isHTML := strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html")
	if isHTML {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", `"`+w.stamp+`"`)
	}
	if status >= http.StatusOK && status < http.StatusMultipleChoices && isHTML && isTopLevelHTMLNavigation(w.request, w.Header().Get("Content-Type")) {
		if cookie, err := w.request.Cookie(buildStampCookieName); err == nil && cookie.Value != w.stamp {
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		}
		secure := server.IsSecureRequest(w.request) && !server.IsI2PRequest(w.request.Context())
		http.SetCookie(w.ResponseWriter, &http.Cookie{
			Name: buildStampCookieName, Value: w.stamp, Path: "/", MaxAge: 31536000,
			Secure: secure, SameSite: http.SameSiteLaxMode,
		})
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *buildStampResponseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		if w.Header().Get("Content-Type") == "" && len(body) > 0 {
			w.Header().Set("Content-Type", http.DetectContentType(body))
		}
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *buildStampResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *buildStampResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *buildStampResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func isTopLevelHTMLNavigation(r *http.Request, contentType string) bool {
	if r == nil || r.Method != http.MethodGet || !strings.HasPrefix(strings.ToLower(contentType), "text/html") {
		return false
	}
	destination := r.Header.Get("Sec-Fetch-Dest")
	mode := r.Header.Get("Sec-Fetch-Mode")
	if destination == "" && mode == "" {
		// Older browsers omit Fetch Metadata headers.
	} else if destination != "document" || mode != "navigate" {
		return false
	}
	path := r.URL.Path
	return !strings.HasPrefix(path, "/static/") && !strings.HasPrefix(path, "/api/") && path != "/sw.js" && path != "/manifest.json"
}

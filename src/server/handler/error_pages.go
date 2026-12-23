package handler

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"

	commonhttputil "github.com/webappsgo/cassocial/src/common/httputil"
)

type errorPageData struct {
	BaseTemplateData
	StatusCode int
	Title      string
	Message    string
	HomeLabel  string
}

func (rt *Router) renderHTTPError(w http.ResponseWriter, r *http.Request, status int) {
	keys := map[int]string{
		http.StatusBadRequest:          "errors.page.400",
		http.StatusUnauthorized:        "errors.page.401",
		http.StatusForbidden:           "errors.page.403",
		http.StatusNotFound:            "errors.page.404",
		http.StatusInternalServerError: "errors.page.500",
		http.StatusBadGateway:          "errors.page.502",
		http.StatusServiceUnavailable:  "errors.page.503",
	}
	key, ok := keys[status]
	if !ok {
		status = http.StatusInternalServerError
		key = keys[status]
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.i18n.Translate(key, base.Lang)
	base.MetaRobots = "noindex, nofollow"
	renderTemplateStatusRequest(w, r, "error", errorPageData{
		BaseTemplateData: base,
		StatusCode:       status,
		Title:            base.MetaTitle,
		Message:          rt.i18n.Translate("errors.page.message", base.Lang),
		HomeLabel:        rt.i18n.Translate("errors.page.home", base.Lang),
	}, status)
}

// RecoverMiddleware is the outermost request boundary and guarantees a response
// if a handler panics before it has written to the client.
func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic recovered: %v\n%s", recovered, debug.Stack())
				renderFallbackError(w, r, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// renderFallbackError is deliberately independent of templates, themes, and
// translations so it remains usable when those systems have failed.
func renderFallbackError(w http.ResponseWriter, r *http.Request, status int) {
	apiRequest := r != nil && (strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp")
	jsonRequested := r != nil && commonhttputil.AcceptsExplicit(strings.Join(r.Header.Values("Accept"), ","), "application/json")
	if apiRequest || jsonRequested {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"SERVER_ERROR\",\"message\":%q}\n", http.StatusText(status))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%d %s</title></head><body><main><h1>%d %s</h1><p><a href=\"/\">Home</a></p></main></body></html>", status, http.StatusText(status), status, http.StatusText(status))
}

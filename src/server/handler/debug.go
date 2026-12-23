package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"expvar"
	"fmt"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// registerDebugRoutes registers /debug/* endpoints (pprof, expvar, and
// custom diagnostics). Gated on cfg.Server.Debug, which already encodes the
// full --debug/DEBUG/MODE=debug precedence chain (AI.md PART 6). When debug
// mode is off, none of these patterns are registered and the mux returns
// its normal 404 for any /debug/* request.
func (rt *Router) registerDebugRoutes() {
	if !rt.cfg.Server.Debug {
		return
	}

	// pprof endpoints
	rt.hf("GET /debug/pprof", rt.handleDebugPprofIndex)
	rt.hf("GET /debug/pprof/cmdline", rt.handleDebugCmdline)
	rt.hf("GET /debug/pprof/profile", pprof.Profile)
	rt.hf("GET /debug/pprof/symbol", pprof.Symbol)
	rt.hf("GET /debug/pprof/trace", pprof.Trace)
	rt.h("GET /debug/pprof/heap", pprof.Handler("heap"))
	rt.h("GET /debug/pprof/goroutine", pprof.Handler("goroutine"))
	rt.h("GET /debug/pprof/allocs", pprof.Handler("allocs"))
	rt.h("GET /debug/pprof/block", pprof.Handler("block"))
	rt.h("GET /debug/pprof/mutex", pprof.Handler("mutex"))
	rt.h("GET /debug/pprof/threadcreate", pprof.Handler("threadcreate"))

	// expvar
	rt.hf("GET /debug/vars", rt.handleDebugVars)

	// Custom debug endpoints
	rt.hf("GET /debug/config", rt.handleDebugConfig)
	rt.hf("GET /debug/routes", rt.handleDebugRoutes)
	rt.hf("GET /debug/cache", rt.handleDebugCache)
	rt.hf("GET /debug/db", rt.handleDebugDB)
	rt.hf("GET /debug/scheduler", rt.handleDebugScheduler)
	rt.hf("GET /debug/memory", rt.handleDebugMemory)
	rt.hf("GET /debug/goroutines", rt.handleDebugGoroutines)
	rt.hf("GET /debug/error500", rt.handleDebugError500)
	rt.hf("GET /debug/components", rt.serveComponentGallery)
}

func (rt *Router) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
		token = strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Operator token required", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(token, "own_") || strings.HasPrefix(token, "usr_") {
			http.Error(w, "This token cannot access operator diagnostics", http.StatusForbidden)
			return
		}
		got := sha256.Sum256([]byte(token))
		if rt.cfg.Server.OperatorTokenInvalid || rt.cfg.Server.OperatorToken == "" || subtle.ConstantTimeCompare(got[:], rt.operatorTokenHash[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Operator token required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) debugAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/debug" || strings.HasPrefix(r.URL.Path, "/debug/") {
			rt.requireOperatorToken(next).ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) handleDebugPprofIndex(w http.ResponseWriter, r *http.Request) {
	request := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = "/debug/pprof/"
	request.URL = &urlCopy
	pprof.Index(w, request)
}

func (rt *Router) handleDebugCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, filepath.Base(os.Args[0]))
}

func (rt *Router) handleDebugVars(w http.ResponseWriter, _ *http.Request) {
	variables := make(map[string]string)
	expvar.Do(func(value expvar.KeyValue) {
		if value.Key == "cmdline" {
			variables[value.Key] = filepath.Base(os.Args[0])
			return
		}
		variables[value.Key] = value.Value.String()
	})
	respondJSON(w, http.StatusOK, variables)
}

func (rt *Router) handleDebugError500(w http.ResponseWriter, r *http.Request) {
	rt.renderHTTPError(w, r, http.StatusInternalServerError)
}

// handleDebugConfig returns the current configuration with sensitive values
// redacted (AI.md PART 6, Debug API Endpoints).
func (rt *Router) handleDebugConfig(w http.ResponseWriter, r *http.Request) {
	cfg := rt.cfg
	respondJSON(w, http.StatusOK, map[string]any{
		"server": map[string]any{
			"address":     cfg.Server.Address,
			"port":        cfg.Server.Port,
			"fqdn":        cfg.Server.FQDN,
			"mode":        cfg.Server.Mode,
			"debug":       cfg.Server.Debug,
			"admin_path":  cfg.Server.AdminPath,
			"api_version": cfg.Server.APIVersion,
		},
		"database": map[string]any{
			"driver": cfg.Database.Driver,
			"host":   cfg.Database.Host,
			"port":   cfg.Database.Port,
			"name":   cfg.Database.Name,
			"user":   cfg.Database.User,
			// password redacted
		},
		"email": map[string]any{
			"enabled":   cfg.Email.Enabled,
			"host":      cfg.Email.Host,
			"port":      cfg.Email.Port,
			"username":  cfg.Email.Username,
			"from":      cfg.Email.From,
			"from_name": cfg.Email.FromName,
			"tls":       cfg.Email.TLS,
			"tls_mode":  cfg.Email.TLSMode,
			// password redacted
		},
		"logging": map[string]any{
			"level":  cfg.Logging.Level,
			"format": cfg.Logging.Format,
		},
	})
}

// handleDebugRoutes returns every route pattern registered on this router
// (AI.md PART 6, Debug API Endpoints).
func (rt *Router) handleDebugRoutes(w http.ResponseWriter, r *http.Request) {
	registered := rt.routeRegistry.List()
	routes := make([]map[string]string, 0, len(registered))
	for _, route := range registered {
		routes = append(routes, map[string]string{
			"method": route.Method,
			"route":  route.Path,
		})
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"count":  len(routes),
		"routes": routes,
	})
}

// handleDebugCache returns cache statistics. This project has no in-process
// cache layer yet, so this reports that explicitly rather than fabricating
// values (AI.md PART 6, Debug API Endpoints).
func (rt *Router) handleDebugCache(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"available": false,
		"message":   "no in-process cache layer is configured",
	})
}

// handleDebugDB returns database connection pool statistics (AI.md PART 6,
// Debug API Endpoints).
func (rt *Router) handleDebugDB(w http.ResponseWriter, r *http.Request) {
	if rt.db == nil {
		respondJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}

	stats := rt.db.Stats()
	respondJSON(w, http.StatusOK, map[string]any{
		"open_connections":    stats.OpenConnections,
		"in_use":              stats.InUse,
		"idle":                stats.Idle,
		"wait_count":          stats.WaitCount,
		"wait_duration_ms":    stats.WaitDuration.Milliseconds(),
		"max_idle_closed":     stats.MaxIdleClosed,
		"max_lifetime_closed": stats.MaxLifetimeClosed,
	})
}

// handleDebugScheduler returns background task status. The scheduler is not
// currently instantiated in the running process, so this reports that
// explicitly rather than fabricating task state (AI.md PART 6, Debug API
// Endpoints).
func (rt *Router) handleDebugScheduler(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"available": false,
		"message":   "no scheduler is running in this process",
	})
}

// handleDebugMemory returns runtime memory statistics (AI.md PART 6, Debug
// Implementation).
func (rt *Router) handleDebugMemory(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	respondJSON(w, http.StatusOK, map[string]any{
		"alloc_mb":       m.Alloc / 1024 / 1024,
		"total_alloc_mb": m.TotalAlloc / 1024 / 1024,
		"sys_mb":         m.Sys / 1024 / 1024,
		"num_gc":         m.NumGC,
		"heap_objects":   m.HeapObjects,
		"goroutines":     runtime.NumGoroutine(),
	})
}

// handleDebugGoroutines returns goroutine stack traces (AI.md PART 6, Debug
// Implementation).
func (rt *Router) handleDebugGoroutines(w http.ResponseWriter, r *http.Request) {
	buf := make([]byte, 1024*1024)
	n := runtime.Stack(buf, true)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf[:n])
}

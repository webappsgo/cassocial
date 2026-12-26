package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/cassocial/src/common/format"
	commonhttputil "github.com/webappsgo/cassocial/src/common/httputil"
	"github.com/webappsgo/cassocial/src/config"
	graphqlapi "github.com/webappsgo/cassocial/src/graphql"
	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server"
	backupservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
	swaggerdoc "github.com/webappsgo/cassocial/src/swagger"
)

// Router handles HTTP routing for the application
type Router struct {
	mux                              *chi.Mux
	middleware                       *Middleware
	db                               *store.DB
	sessions                         *server.SessionManager
	cfg                              *config.Config
	authHandlers                     *AuthHandlers
	profileHandlers                  *ProfileHandlers
	linkHandlers                     *LinkHandlers
	importExportHandlers             *ImportExportHandler
	serviceHandlers                  *ServiceHandlers
	analyticsHandlers                *AnalyticsHandlers
	adminHandlers                    *AdminHandlers
	publicHandlers                   *PublicHandlers
	setupHandler                     *SetupHandler
	shortlinkHandler                 *ShortlinkHandler
	i18n                             *server.I18N
	startTime                        time.Time
	routes                           []string
	routeRegistry                    RouteRegistry
	routeMatcherOnce                 sync.Once
	routeMatcher                     *chi.Mux
	routeInventoryMu                 sync.RWMutex
	routeInventory                   []Route
	routeInventoryAdminPath          string
	routeInventoryAPIVersion         string
	configured                       bool
	registeredAdminPath              string
	csrfMiddleware                   func(http.Handler) http.Handler
	setCSRFAdminPath                 func(string)
	rotateCSRFSecret                 func() error
	submissionReplay                 *submissionReplayStore
	publicContact                    *PublicContact
	geoip                            *server.GeoIP
	geoIPCountryCode                 func(string) (string, error)
	logger                           *server.Logger
	allowlist                        *server.AllowlistLookup
	ipBlocks                         *server.IPBlockManager
	blocklists                       *server.BlocklistService
	healthStats                      *server.HealthStats
	healthProbe                      *server.HealthProbe
	i2pManager                       *server.I2PManager
	torService                       *server.TorService
	limitersMu                       sync.Mutex
	limiters                         map[string]*server.RateLimiter
	persistedRateLimits              map[string]store.RateLimitCounter
	rateLimitWorkerStart             sync.Once
	rateLimitWorkerStopOnce          sync.Once
	rateLimitWorkerStartErr          error
	rateLimitWorkerStop              chan struct{}
	rateLimitWorkerDone              chan error
	loginDetectionMu                 sync.Mutex
	loginFailures                    map[string][]time.Time
	loginDetections                  map[string]time.Time
	loginDetectionSweptAt            time.Time
	credentialStuffing               credentialStuffingTracker
	credentialStuffingKeyErrorLogged bool
	cacheMu                          sync.RWMutex
	cache                            server.Cache
	cacheFallbackWarned              atomic.Bool
	runtimeTorConfig                 atomic.Pointer[config.TorConfig]
	runtimeURLConfig                 atomic.Pointer[urlRuntimeConfig]
	publicOriginWarned               atomic.Bool
	clusterNodeURLValidator          func(context.Context, string) (string, error)
	rateLimitConfigMu                sync.RWMutex
	taskScheduler                    *scheduler.Scheduler
	openAPISpec                      *swaggerdoc.OpenAPISpec
	graphqlHandler                   *graphqlapi.Handler
	backupService                    *backupservice.BackupService
	customDomainSSLService           *backupservice.CustomDomainSSLService
	customDomainAPI                  *customDomainAPI
	customDomainAdminAPI             *customDomainAdminAPI
	operatorTokenHash                [32]byte
	requestRestore                   func(filename, password, scheduledPassword string) error
	requestRestart                   func() error
	restartSupported                 bool
	restartStatusProvider            func() (bool, []string)
	sslRenewer                       func(context.Context) error
	keyserverPublisher               *server.KeyserverPublisher
	keyserverPublisherErr            error
	tokenRevealMu                    sync.Mutex
	tokenReveals                     map[string]userTokenReveal
	maintenanceActive                atomic.Bool
	databaseAnomaly                  atomic.Pointer[databaseAnomalyMaintenance]
	activeRequests                   atomic.Int64
	runtimeLimits                    atomic.Pointer[config.LimitConfig]
	learnedURLMu                     sync.RWMutex
	learnedURLLoaded                 bool
	learnedURLHosts                  []string
	learnedURLSamples                []store.LearnedOriginSample
}

type databaseAnomalyMaintenance struct {
	database string
	since    time.Time
}

// StopWorkers stops router-owned background workers before their dependencies close.
func (rt *Router) StopWorkers() error {
	if rt == nil {
		return nil
	}
	var closeErr error
	if rt.rateLimitWorkerStop != nil {
		rt.rateLimitWorkerStopOnce.Do(func() { close(rt.rateLimitWorkerStop) })
		if err := <-rt.rateLimitWorkerDone; err != nil {
			closeErr = err
		}
	}
	rt.limitersMu.Lock()
	limiters := make([]*server.RateLimiter, 0, len(rt.limiters))
	for _, limiter := range rt.limiters {
		limiters = append(limiters, limiter)
	}
	rt.limitersMu.Unlock()
	for _, limiter := range limiters {
		limiter.Close()
	}
	if rt.sessions != nil {
		if err := rt.sessions.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

// Close stops router-owned workers and releases its logger.
func (rt *Router) Close() error {
	if rt == nil {
		return nil
	}
	closeErr := rt.StopWorkers()
	if rt.logger != nil {
		if err := rt.logger.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

type urlRuntimeConfig struct {
	publicOrigin string
	detection    config.URLDetectionConfig
}

func (rt *Router) SetRuntimeURLConfig(origin string, detection config.URLDetectionConfig) {
	if rt == nil {
		return
	}
	snapshot := &urlRuntimeConfig{publicOrigin: origin, detection: detection}
	previous := rt.runtimeURLConfig.Swap(snapshot)
	if previous != nil && !previous.detection.LiveReload && detection.LiveReload {
		rt.learnedURLMu.Lock()
		rt.learnedURLLoaded = false
		rt.learnedURLMu.Unlock()
		rt.learnedURLData(time.Now())
	}
}

func (rt *Router) urlConfig() urlRuntimeConfig {
	if rt != nil {
		if snapshot := rt.runtimeURLConfig.Load(); snapshot != nil {
			return *snapshot
		}
		if rt.cfg != nil {
			return urlRuntimeConfig{publicOrigin: rt.cfg.Server.PublicOrigin, detection: rt.cfg.Server.URLDetection}
		}
	}
	return urlRuntimeConfig{}
}

// SetRuntimeLimits publishes a complete request-limit snapshot for live requests.
func (rt *Router) SetRuntimeLimits(limits config.LimitConfig) {
	if rt == nil {
		return
	}
	snapshot := limits.Clone()
	rt.runtimeLimits.Store(&snapshot)
}

func (rt *Router) requestLimitSnapshot() config.LimitConfig {
	if rt != nil {
		if limits := rt.runtimeLimits.Load(); limits != nil {
			return limits.Clone()
		}
		if rt.cfg != nil {
			return rt.cfg.Limit.Clone()
		}
	}
	return config.LimitConfig{}
}

// Translate returns a localized application string for startup and external integrations.
func (rt *Router) Translate(key, lang string) string {
	if rt == nil || rt.i18n == nil {
		return key
	}
	return rt.i18n.Translate(key, lang)
}

// GraphQLSchemaSDL returns the deterministic schema assembled after route setup.
func (rt *Router) GraphQLSchemaSDL() (string, error) {
	if rt == nil || rt.graphqlHandler == nil {
		return "", errors.New("GraphQL schema is unavailable")
	}
	return rt.graphqlHandler.SchemaSDL()
}

// OpenAPISpecForGeneration creates the full registered-route superset from the
// source OpenAPI model and the router's canonical declarations.
func (rt *Router) OpenAPISpecForGeneration() *swaggerdoc.OpenAPISpec {
	api := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
	handler := swaggerdoc.NewSourceHandlerWithServerURL(api)
	routes := rt.activeRouteList()
	patterns := make([]string, 0, len(routes))
	for _, route := range routes {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	handler.AddRouterRoutes(patterns, api, adminPath)
	rt.routeRegistry.EnrichFromOpenAPI(handler.Spec(), api)
	return handler.Spec()
}

func (rt *Router) activeRouteList() []Route {
	if rt == nil {
		return nil
	}
	registered := routeSegment(rt.registeredAdminPath, "administration")
	active := registered
	apiVersion := "v1"
	if rt.cfg != nil {
		active = routeSegment(rt.cfg.Server.AdminPath, "administration")
		apiVersion = routeSegment(rt.cfg.Server.APIVersion, "v1")
	}
	if rt.configured {
		rt.routeInventoryMu.RLock()
		if rt.routeInventory != nil && rt.routeInventoryAdminPath == active && rt.routeInventoryAPIVersion == apiVersion {
			routes := rt.routeInventory
			rt.routeInventoryMu.RUnlock()
			return routes
		}
		rt.routeInventoryMu.RUnlock()
	}
	routes := rt.routeRegistry.List()
	if registered != active {
		for index := range routes {
			path := routes[index].Path
			for _, prefix := range []string{
				"/server/" + registered,
				"/api/" + apiVersion + "/server/" + registered,
			} {
				if path == prefix || strings.HasPrefix(path, prefix+"/") {
					routes[index].Path = "/server/" + active + strings.TrimPrefix(path, prefix)
					if strings.HasPrefix(prefix, "/api/") {
						routes[index].Path = "/api/" + apiVersion + routes[index].Path
					}
					break
				}
			}
		}
	}
	if rt.configured {
		rt.routeInventoryMu.Lock()
		rt.routeInventory = routes
		rt.routeInventoryAdminPath = active
		rt.routeInventoryAPIVersion = apiVersion
		rt.routeInventoryMu.Unlock()
	}
	return routes
}

func (rt *Router) activeRoutePatterns() []string {
	routes := rt.activeRouteList()
	patterns := make([]string, 0, len(routes))
	for _, route := range routes {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	return patterns
}

type healthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type healthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type healthCluster struct {
	Enabled bool `json:"enabled"`
}

type healthTorFeature = server.TorHealthFeature

type healthI2PFeature struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type healthFeatures struct {
	Tor           healthTorFeature   `json:"tor"`
	I2P           healthI2PFeature   `json:"i2p"`
	GeoIP         string             `json:"geoip"`
	MultiUser     bool               `json:"multi_user"`
	Organizations bool               `json:"organizations"`
	Cache         healthCacheFeature `json:"cache"`
}

type healthCacheFeature struct {
	Fallback bool `json:"fallback"`
}

type healthChecks struct {
	Database  string            `json:"database"`
	Cache     string            `json:"cache"`
	Disk      string            `json:"disk"`
	Scheduler string            `json:"scheduler"`
	Cluster   string            `json:"cluster,omitempty"`
	Tor       string            `json:"tor,omitempty"`
	I2P       string            `json:"i2p,omitempty"`
	Extra     map[string]string `json:"-"`
}

type healthStatValues struct {
	RequestsTotal     int64 `json:"requests_total"`
	Requests24h       int64 `json:"requests_24h"`
	ActiveConnections int64 `json:"active_connections"`
}

type healthDocument struct {
	Project         healthProject      `json:"project"`
	Status          string             `json:"status"`
	DegradedReasons []string           `json:"degraded_reasons,omitempty"`
	Version         string             `json:"version"`
	GoVersion       string             `json:"go_version"`
	Build           healthBuild        `json:"build"`
	Uptime          string             `json:"uptime"`
	Mode            string             `json:"mode"`
	Timestamp       string             `json:"timestamp"`
	Cluster         healthCluster      `json:"cluster"`
	Features        healthFeatures     `json:"features"`
	Checks          healthChecks       `json:"checks"`
	Stats           healthStatValues   `json:"stats"`
	Maintenance     *healthMaintenance `json:"maintenance,omitempty"`
}

type healthMaintenance struct {
	Reason      string `json:"reason"`
	Message     string `json:"message"`
	Since       string `json:"since"`
	SelfHealing struct {
		Enabled     bool       `json:"enabled"`
		Exhausted   bool       `json:"exhausted"`
		Attempts    int        `json:"attempts"`
		LastAttempt *time.Time `json:"last_attempt"`
		NextAttempt *time.Time `json:"next_attempt"`
	} `json:"self_healing"`
}

func (checks healthChecks) MarshalJSON() ([]byte, error) {
	var builder strings.Builder
	builder.WriteByte('{')
	fields := []struct{ key, value string }{{"database", checks.Database}, {"cache", checks.Cache}, {"disk", checks.Disk}, {"scheduler", checks.Scheduler}, {"cluster", checks.Cluster}, {"tor", checks.Tor}, {"i2p", checks.I2P}}
	first := true
	write := func(key, value string) error {
		if value == "" {
			return nil
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return err
		}
		encodedValue, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if !first {
			builder.WriteByte(',')
		}
		first = false
		builder.Write(encodedKey)
		builder.WriteByte(':')
		builder.Write(encodedValue)
		return nil
	}
	for _, field := range fields {
		if err := write(field.key, field.value); err != nil {
			return nil, err
		}
	}
	extraKeys := make([]string, 0, len(checks.Extra))
	for key := range checks.Extra {
		extraKeys = append(extraKeys, key)
	}
	sort.Strings(extraKeys)
	for _, key := range extraKeys {
		if err := write(key, checks.Extra[key]); err != nil {
			return nil, err
		}
	}
	builder.WriteByte('}')
	return []byte(builder.String()), nil
}

type healthCheckField struct{ key, value string }

func (checks healthChecks) Fields() []healthCheckField {
	fields := make([]healthCheckField, 0, 7+len(checks.Extra))
	for _, field := range []healthCheckField{{"database", checks.Database}, {"cache", checks.Cache}, {"disk", checks.Disk}, {"scheduler", checks.Scheduler}, {"cluster", checks.Cluster}, {"tor", checks.Tor}, {"i2p", checks.I2P}} {
		if field.value != "" {
			fields = append(fields, field)
		}
	}
	keys := make([]string, 0, len(checks.Extra))
	for key := range checks.Extra {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fields = append(fields, healthCheckField{key: key, value: checks.Extra[key]})
	}
	return fields
}

// hf registers a method-qualified route and records it for route introspection.
func (rt *Router) hf(pattern string, handler http.HandlerFunc) {
	rt.h(pattern, handler)
}

func (rt *Router) SetI2PManager(manager *server.I2PManager) {
	rt.i2pManager = manager
}

// SetIPBlockManager supplies the server-owned persistent IP block manager.
func (rt *Router) SetIPBlockManager(manager *server.IPBlockManager) {
	rt.ipBlocks = manager
	if manager != nil {
		manager.Allowlisted = func(address netip.Addr) bool { return rt.isIPAllowlisted(address.String()) }
	}
}

// IPAllowlisted reports whether an address is trusted for network enforcement.
func (rt *Router) IPAllowlisted(address netip.Addr) bool {
	return rt.isIPAllowlisted(address.String())
}

func (rt *Router) SetTorService(service *server.TorService) {
	rt.torService = service
	if service != nil {
		service.SetVanityNotifier(rt.notifyTorVanityReady)
	}
}

func (rt *Router) notifyTorVanityReady(address string) {
	if rt.db == nil {
		return
	}
	admins, err := rt.db.ListServerAdmins()
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("tor", "could not list administrators for vanity notification", err)
		}
		return
	}
	for _, admin := range admins {
		id := "tor-vanity-ready-" + admin.ID + "-" + address
		found, err := rt.db.HasAdminNotification(admin.ID, id)
		if err != nil {
			if rt.logger != nil {
				rt.logger.LogError("tor", "could not check vanity notification history", err)
			}
			continue
		}
		if found {
			continue
		}
		language := "en"
		adminPath := "administration"
		if rt.cfg != nil && rt.cfg.Server.I18N.DefaultLanguage != "" {
			language = rt.cfg.Server.I18N.DefaultLanguage
		}
		if rt.cfg != nil {
			adminPath = routeSegment(rt.cfg.Server.AdminPath, "administration")
		}
		title, message := "Tor vanity address is ready", "A Tor vanity address is ready to apply: "+address
		if rt.i18n != nil {
			if translated := rt.i18n.Translate("admin.tor.vanity_ready.title", language); translated != "" {
				title = translated
			}
			if translated := rt.i18n.Translate("admin.tor.vanity_ready.message", language); translated != "" {
				message = translated + " " + address
			}
		}
		link := "/server/" + adminPath + "/network/tor"
		if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{ID: id, Type: "info", Title: title, Message: message, Link: link}); err != nil && rt.logger != nil {
			rt.logger.LogError("tor", "could not store vanity notification", err)
		}
	}
}

func (rt *Router) SetRuntimeTorConfig(cfg config.TorConfig) {
	snapshot := cfg
	rt.runtimeTorConfig.Store(&snapshot)
}

func (rt *Router) torConfig() config.TorConfig {
	if rt == nil || rt.cfg == nil {
		return config.TorConfig{}
	}
	if snapshot := rt.runtimeTorConfig.Load(); snapshot != nil {
		return *snapshot
	}
	return rt.cfg.Tor
}

func (rt *Router) SetSSLRenewer(renewer func(context.Context) error) {
	rt.sslRenewer = renewer
}

func (rt *Router) SetCustomDomainSSLService(service *backupservice.CustomDomainSSLService) {
	rt.customDomainSSLService = service
	if rt.customDomainAPI != nil {
		rt.customDomainAPI.SetSSLService(service)
	}
	if rt.customDomainAdminAPI != nil {
		rt.customDomainAdminAPI.ssl = service
	}
}

// SetRestartRequester connects the admin restart action to the supervised server lifecycle.
func (rt *Router) SetRestartRequester(requester func() error, supported bool) {
	rt.requestRestart = requester
	rt.restartSupported = supported
}

func (rt *Router) SetRestartStatusProvider(provider func() (bool, []string)) {
	rt.restartStatusProvider = provider
}

// h registers a method-qualified route and records it for route introspection.
func (rt *Router) h(pattern string, handler http.Handler) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || method == "" || path == "" {
		panic("route must include an HTTP method and path: " + pattern)
	}
	rt.registerRoute(Route{Method: method, Path: path, Handler: handler})
}

func (rt *Router) registerRoute(declaration Route) {
	method, path, handler := declaration.Method, declaration.Path, declaration.Handler
	pattern := method + " " + path
	if rt.routeRegistry.adminPath == "" {
		rt.routeRegistry.adminPath = routeSegment(rt.cfg.Server.AdminPath, "administration")
	}
	route, err := rt.routeRegistry.Register(declaration)
	if err != nil {
		panic("register route: " + err.Error())
	}
	rt.routes = append(rt.routes, route.Method+" "+route.Path)
	mcpRoute := path == "/mcp" || path == "/api/mcp" || path == "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1")+"/server/mcp"
	adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
	for _, prefix := range []string{"/server/" + adminPath, "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1") + "/server/" + adminPath} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			relativePath := strings.TrimPrefix(path, prefix)
			if err := validateAdminRoute(relativePath); err != nil {
				panic("invalid admin route " + pattern + ": " + err.Error())
			}
			break
		}
	}
	rt.mux.Method(route.Method, route.Path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routeContext := chi.RouteContext(r.Context())
		for index, name := range routeContext.URLParams.Keys {
			if index < len(routeContext.URLParams.Values) {
				r.SetPathValue(name, routeContext.URLParams.Values[index])
			}
		}
		if profileID := r.PathValue("profile_id"); profileID != "" {
			r.SetPathValue("id", profileID)
			query := r.URL.Query()
			query.Set("profile_id", profileID)
			r.URL.RawQuery = query.Encode()
		}
		if slug := r.PathValue("slug"); slug != "" {
			r.SetPathValue("username", slug)
		}
		if jobID := r.PathValue("job_id"); jobID != "" {
			query := r.URL.Query()
			query.Set("job_id", jobID)
			r.URL.RawQuery = query.Encode()
		}
		if code := r.PathValue("code"); code != "" {
			query := r.URL.Query()
			query.Set("code", code)
			r.URL.RawQuery = query.Encode()
		}
		clientIP := server.ClientIP(r)
		rateIdentity, ownerIdentity := rt.rateLimitIdentity(r, clientIP, method, path)
		allowlisted := rt.isIPAllowlisted(clientIP)
		if allowlisted {
			r = r.WithContext(server.WithAllowlisted(r.Context()))
		}
		if !allowlisted && rt.ipBlocks != nil {
			blocked, blockErr := rt.ipBlocks.IsBlocked(clientIP)
			if blockErr != nil {
				if strings.HasPrefix(path, "/api/") {
					respondError(w, http.StatusServiceUnavailable, "network security checks are unavailable")
				} else {
					http.Error(w, "Network security checks are unavailable", http.StatusServiceUnavailable)
				}
				return
			}
			if blocked {
				if strings.HasPrefix(path, "/api/") {
					respondError(w, http.StatusTooManyRequests, "request denied by network security policy")
				} else {
					http.Error(w, "Forbidden", http.StatusForbidden)
				}
				return
			}
		}
		networkHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rateLimits := rt.rateLimitConfig()
			if !server.IsAllowlisted(r.Context()) {
				if lockedOut, resetAt := rt.authFailureLockedOut(clientIP); lockedOut {
					if isLoginSubmission(method, path) {
						if stuffingResetAt := rt.recordFailedLogin(r, loginIdentifierFromRequest(r)); stuffingResetAt.After(resetAt) {
							resetAt = stuffingResetAt
						}
					}
					writeRateLimitResponse(w, resetAt)
					return
				}
			}
			if !server.IsAllowlisted(r.Context()) {
				if allowed, resetAt, bucket := rt.allowRequestWithConfigSource(rateLimits, method, path, rateIdentity, clientIP, ownerIdentity); !allowed {
					if bucket != nil && strings.HasPrefix(path, "/api/") {
						rt.detectAPIAbuse(r, *bucket)
					} else {
						_ = rt.applyAutomaticIPBlock(r, clientIP, "rate_limit")
					}
					writeRateLimitResponse(w, resetAt)
					return
				}
			}
			allowIP := rt.isIPAllowlisted
			geoIPHandler := server.GeoIPPolicyMiddleware(rt.geoip, rt.cfg.Server.GeoIP.DenyCountries, rt.cfg.Server.GeoIP.AllowCountries, allowIP)(handler)
			geoIPHandler.ServeHTTP(w, r)
		})
		blocklistConfig := rt.cfg.Server.Security.Blocklists
		if blocklistConfig.RejectMessage == "" {
			blocklistConfig.RejectMessage = rt.i18n.Translate("error.forbidden", rt.i18n.DetectLanguage(r))
		}
		blocklistHandler := server.BlocklistMiddleware(rt.blocklists.Lookup(), blocklistConfig, func(ip, requestPath, source string) {
			rt.logBlocklistEvent(ip, requestPath, source)
		})(networkHandler)
		if mcpRoute {
			mcpWriter := newMCPRouteResponseWriter(w, r)
			defer mcpWriter.finish()
			blocklistHandler.ServeHTTP(mcpWriter, r)
			return
		}
		blocklistHandler.ServeHTTP(w, r)
	}))
}

// NewRouter creates a new Router instance with all handlers wired up. lang
// is the resolved --lang/LANG preference (AI.md PART 8, PART 31); pass ""
// to fall back to the server's configured default language.
// Templates are parsed at startup; any failure is fatal.
func NewRouter(db *store.DB, authService *Auth, cfg *config.Config, lang string) *Router {
	return NewRouterWithSetupToken(db, authService, cfg, lang, nil)
}

// SetBackupAppVersion supplies the running build version for backup manifests.
func (rt *Router) SetBackupAppVersion(version string) {
	rt.backupService.AppVersion = version
}

// NewRouterWithSetupToken wires the first-run setup token into the API and
// server-rendered setup flow.
func NewRouterWithSetupToken(db *store.DB, authService *Auth, cfg *config.Config, lang string, setupToken *server.SetupTokenStore) *Router {
	if authService != nil {
		if err := cfg.Server.Security.AccountLockout.Normalize(); err == nil {
			authService.ConfigureAccountLockout(cfg.Server.Security.AccountLockout)
		}
	}
	if scheme, err := db.LatestLearnedOriginScheme(); err == nil {
		config.SetRememberedProxyScheme(scheme)
	} else if scheme, err := db.GetSetting("trusted_proxy_scheme"); err == nil {
		config.SetRememberedProxyScheme(scheme)
	} else {
		config.SetRememberedProxyScheme("")
	}
	if setupToken == nil && cfg.ConfigDir != "" {
		if existing, err := server.OpenSetupTokenStore(cfg.ConfigDir); err == nil {
			setupToken = existing
		}
	}
	server.ConfigureTrustedProxies(cfg.Server.TrustedProxies, cfg.Server.Address)
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		panic("initialize public security store: " + err.Error())
	}
	if err := db.EnsureContactWebhookSchema(); err != nil {
		panic("initialize contact webhook outbox: " + err.Error())
	}
	bindLegacyPasskeysToStartupRP(db, startupPasskeyRPIDForConfig(cfg))
	if err := db.EnsureUserRoleAssignments(cfg.Server.Users.Roles.Permissions); err != nil {
		panic("initialize regular-user role assignments: " + err.Error())
	}
	authService.SetDefaultUserRole(cfg.Server.Users.Roles.Default)
	authService.SetEncryptionKey(cfg.Server.Security.EncryptionKey)
	if err := db.MigrateLegacyMFACredentials(cfg.Server.Security.EncryptionKey); err != nil {
		log.Printf("ERROR: migrate legacy MFA credentials: %v", err)
	}
	resetTTL := time.Hour
	if configuredTTL, err := time.ParseDuration(cfg.Server.Auth.PasswordResetTTL); err == nil && configuredTTL > 0 {
		resetTTL = configuredTTL
	}
	authService.SetPasswordResetTTL(resetTTL)
	partialSessionTTL := 5 * time.Minute
	if configuredTTL, err := time.ParseDuration(cfg.Server.Auth.PartialSessionTTL); err == nil && configuredTTL >= time.Minute && configuredTTL <= 15*time.Minute {
		partialSessionTTL = configuredTTL
	}
	healthStats, err := server.NewHealthStats(db)
	if err != nil {
		panic("initialize public health statistics: " + err.Error())
	}
	mux := chi.NewRouter()
	middleware := server.NewMiddleware(authService)
	middleware.SetSecurityHeaderConfig(func() config.WebConfig { return cfg.Web })
	middleware.SetAdminMFAPolicy(
		func() bool { return cfg.Server.Security.MFA.Enabled },
		func() []string {
			if len(cfg.Server.Security.MFA.Methods) == 0 {
				return []string{"totp", "passkey"}
			}
			return cfg.Server.Security.MFA.Methods
		},
		func(username string) string {
			return "/server/" + routeSegment(cfg.Server.AdminPath, "administration") + "/" + url.PathEscape(username) + "/profile/security"
		},
	)
	middleware.SetUserMFAPolicy(
		func() bool { return cfg.Server.Auth.Require2FA },
		func() []string {
			if len(cfg.Server.Security.MFA.Methods) == 0 {
				return []string{"totp", "passkey"}
			}
			return cfg.Server.Security.MFA.Methods
		},
	)
	logger, err := server.NewLogger(cfg.LogDir, cfg.Logging.Format)
	if err != nil {
		panic("initialize application logger: " + err.Error())
	}
	middleware.SetLogger(logger)
	sessions, err := server.NewPersistentSessionManager(0, db)
	if err != nil {
		panic("initialize persistent browser session store: " + err.Error())
	}
	if err := migrateAdminSectionUsernameConflicts(db); err != nil {
		panic("migrate admin usernames that conflict with admin sections: " + err.Error())
	}
	middleware.SetSessionManager(sessions)
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		if cfg.Server.Auth.OIDC.Enabled && provider.Enabled && provider.BackchannelLogout {
			cfg.Web.CSRF.ExemptPaths = append(cfg.Web.CSRF.ExemptPaths, "/server/auth/oidc/"+url.PathEscape(provider.Name)+"/backchannel-logout")
		}
	}
	csrf, err := server.NewCSRFProtection(db, cfg.Web.CSRF, cfg.Server.AdminPath, cfg.LogDir)
	if err != nil {
		panic("initialize frontend CSRF protection: " + err.Error())
	}
	if lang == "" {
		lang = cfg.Server.I18N.DefaultLanguage
	}
	i18n := server.NewI18N(cfg.ConfigDir, lang)
	i18n.SetAvailableLanguages(cfg.Server.I18N.AvailableLanguages)
	trustedProxyEntries := make([]string, 0)
	for _, prefix := range server.TrustedProxyPrefixes() {
		trustedProxyEntries = append(trustedProxyEntries, prefix.String())
	}

	siteURL, _ := config.BuildStartupURL(cfg, "")
	siteURL = strings.TrimRight(siteURL, "/")
	mailer := server.NewMailerFromConfig(cfg, cfg.Cassocial.SiteName, siteURL)

	rt := &Router{
		mux:                  mux,
		middleware:           middleware,
		logger:               logger,
		db:                   db,
		sessions:             sessions,
		cfg:                  cfg,
		authHandlers:         NewAuthHandlers(authService, db, mailer, siteURL),
		profileHandlers:      NewProfileHandlers(db, cfg.Server.BaseURL),
		linkHandlers:         NewLinkHandlers(db),
		importExportHandlers: NewImportExportHandler(cfg, db),
		serviceHandlers:      NewServiceHandlers(db),
		analyticsHandlers:    NewAnalyticsHandlers(db),
		adminHandlers:        NewAdminHandlers(db, authService),
		backupService:        backupservice.NewBackupService(cfg, db),
		publicHandlers:       NewPublicHandlers(db, cfg.Server.BaseURL),
		setupHandler:         NewSetupHandlerWithToken(cfg, db, setupToken, authService, logger),
		shortlinkHandler:     NewShortlinkHandler(cfg, db),
		i18n:                 i18n,
		startTime:            time.Now(),
		operatorTokenHash:    sha256.Sum256([]byte(cfg.Server.OperatorToken)),
		geoip:                server.NewGeoIP(cfg.DataDir),
		blocklists:           server.NewBlocklistService(cfg.Server.Security.Blocklists, cfg.DataDir, trustedProxyEntries),
		healthStats:          healthStats,
		limiters:             make(map[string]*server.RateLimiter),
		csrfMiddleware:       csrf.Middleware,
		setCSRFAdminPath:     csrf.SetAdminPath,
		rotateCSRFSecret:     csrf.RotateSecret,
		submissionReplay:     newSubmissionReplayStore(),
		tokenReveals:         make(map[string]userTokenReveal),
	}
	rt.geoIPCountryCode = rt.geoip.LookupCountry
	rt.SetRuntimeURLConfig(cfg.Server.PublicOrigin, cfg.Server.URLDetection)
	rt.authHandlers.primaryRecoveryPending = rt.setupHandler.primaryRecoveryPending
	middleware.SetPrimaryRecoveryCheck(rt.setupHandler.primaryRecoveryPending)
	rt.setupHandler.recoveryResult = func(w http.ResponseWriter, r *http.Request, token, message string) {
		base := newBaseData(rt, r)
		base.SetupVerified = true
		base.SetupToken = setupTokenFromRequest(r)
		base.SetupRecoveryMode = token == ""
		base.SetupRecoveryComplete = token != ""
		base.SetupRecoveryToken = token
		base.FlashError = message
		base.MetaRobots = "noindex, nofollow"
		renderTemplate(w, "setup", base)
	}
	rt.authHandlers.ConfigurePartialSessionTTL(partialSessionTTL)
	if !cfg.Server.URLDetection.LiveReload {
		rt.learnedURLData(time.Now())
	}
	learnedOrigins := func() []string {
		hosts, _ := rt.learnedURLData(time.Now())
		return hosts
	}
	rt.profileHandlers.learnedOrigins = learnedOrigins
	rt.publicHandlers.learnedOrigins = learnedOrigins
	rt.geoip.SetLogger(logger)
	rt.blocklists.SetLogger(logger)
	rt.publicHandlers.setGeoIP(rt.geoip)
	rt.authHandlers.ConfigureUserAccounts(cfg.Server.Users.Enabled, cfg.Server.Users.Registration.Mode)
	authService.SetUsernameBlocklistExtra(cfg.Server.Users.UsernameBlocklistExtra)
	rt.authHandlers.ConfigureEmailVerification(cfg.Server.Users.Registration.RequireEmailVerification)
	rt.authHandlers.ConfigureOIDC(cfg.Server.Auth.OIDC)
	rt.authHandlers.ConfigureLDAP(cfg.Server.Auth.LDAP)
	rt.authHandlers.configDir = cfg.ConfigDir
	rt.authHandlers.templateData = func(r *http.Request) BaseTemplateData { return newBaseData(rt, r) }
	rt.authHandlers.customEmailTemplate = rt.customEmailTemplateText
	rt.authHandlers.publicURL = func(r *http.Request, route string) string { return rt.buildURL(r, route) }
	rt.authHandlers.samlHostAllowed = func(r *http.Request) bool { return samlRequestHostAllowed(r, rt.authHandlers.siteURL) }
	rt.authHandlers.logger = logger
	rt.authHandlers.recordFailedLogin = rt.recordFailedLogin
	rt.authHandlers.isIPAllowlisted = rt.isIPAllowlisted
	if !cfg.SecretsUnreadable {
		if rt.authHandlers.ConfigureSAML(cfg.Server.Auth.SAML) {
			if err := cfg.SaveAccountsArea(); err != nil {
				panic("persist generated SAML service-provider credentials: " + err.Error())
			}
			rt.authHandlers.ConfigureSAML(cfg.Server.Auth.SAML)
		}
	}
	middleware.SetAuthFailureRecorder(rt.recordAuthFailure)
	middleware.SetTokenFailureRecorder(rt.recordTokenAuthFailure)
	middleware.SetPrivilegeEscalationRecorder(rt.recordPrivilegeEscalation)
	middleware.SetSessionAnomalyRecorder(rt.recordSessionAnomaly)
	rt.allowlist = server.NewAllowlistLookup()
	if err := rt.loadAllowlist(); err != nil {
		panic("initialize IP allowlist: " + err.Error())
	}
	ipBlockManager := server.NewIPBlockManager(db)
	firstBlockDuration, _ := time.ParseDuration(cfg.Server.Security.IPBlock.FirstDuration)
	maximumBlockDuration, _ := time.ParseDuration(cfg.Server.Security.IPBlock.MaxDuration)
	ipBlockManager.Configure(cfg.Server.Security.IPBlock.Enabled, cfg.Server.Security.IPBlock.Escalation, firstBlockDuration, maximumBlockDuration)
	rt.SetIPBlockManager(ipBlockManager)
	rt.authHandlers.adminBase = "/server/" + routeSegment(cfg.Server.AdminPath, "administration")
	if err := rt.blocklists.LoadExisting(); err != nil {
		log.Printf("Warning: could not load stored blocklists: %v", err)
	}
	publicContact, err := NewPublicContact(db, cfg, mailer)
	if err != nil {
		panic("initialize public contact security: " + err.Error())
	}
	rt.publicContact = publicContact
	rt.publicContact.requestHosts = rt.contactRequestHosts
	rt.authHandlers.adminBase = "/server/" + routeSegment(cfg.Server.AdminPath, "administration")
	rt.authHandlers.apiBase = "/api/" + routeSegment(cfg.Server.APIVersion, "v1")
	rt.authHandlers.sessions = sessions
	rt.adminHandlers.SetSMTPRuntime(cfg, func(mailer *service.Mailer) { rt.authHandlers.mailer = mailer })

	if err := initTemplates(); err != nil {
		log.Printf("Warning: failed to parse templates: %v", err)
	}

	return rt
}

// GeoIPService returns the router's dataset reader so the server scheduler can refresh it in place.
func (rt *Router) GeoIPService() *server.GeoIP { return rt.geoip }

// BlocklistService returns the active blocklists for scheduled refreshes.
func (rt *Router) BlocklistService() *server.BlocklistService { return rt.blocklists }

func (rt *Router) HealthStats() *server.HealthStats { return rt.healthStats }

func (rt *Router) SetHealthProbe(probe *server.HealthProbe) {
	rt.healthProbe = probe
	if probe == nil {
		return
	}
	rt.cacheMu.RLock()
	cache := rt.cache
	rt.cacheMu.RUnlock()
	if cache != nil {
		probe.SetCacheHealthProvider(cache)
	}
	if err := probe.ReplaceDatasetChecks(rt.datasetHealthChecks()); err != nil {
		log.Printf("ERROR: register health dataset checks: %v", err)
	}
	probe.Refresh(context.Background())
}

// SetDatabaseAnomaly enters read-only maintenance without writing to the failed database.
func (rt *Router) SetDatabaseAnomaly(anomaly store.DatabaseAnomaly) {
	state := &databaseAnomalyMaintenance{database: anomaly.Database, since: time.Now().UTC()}
	rt.databaseAnomaly.CompareAndSwap(nil, state)
}

// SetCacheBackend installs the shared cache for request handling and health checks.
func (rt *Router) SetCacheBackend(cache server.Cache) {
	rt.cacheMu.Lock()
	rt.cache = cache
	probe := rt.healthProbe
	rt.cacheMu.Unlock()
	if probe != nil {
		probe.SetCacheHealthProvider(cache)
	}
}

func (rt *Router) datasetHealthChecks() []server.DatasetHealthCheck {
	checks := make([]server.DatasetHealthCheck, 0)
	appendSource := func(source func() map[string]string) {
		values := source()
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			checkKey := key
			checks = append(checks, server.DatasetHealthCheck{
				Key: checkKey,
				Probe: func() string {
					return source()[checkKey]
				},
			})
		}
	}
	if rt.geoip != nil {
		appendSource(rt.geoip.HealthChecks)
	}
	if rt.blocklists != nil {
		appendSource(rt.blocklists.HealthChecks)
	}
	checks = append(checks, server.DatasetHealthCheck{
		Key: "cve_nvd",
		Probe: func() string {
			return server.NVDHealthCheck(rt.cfg.DataDir, time.Now().UTC())
		},
	})
	if rt.cfg.Data.Trivy.Enabled {
		checks = append(checks, server.DatasetHealthCheck{
			Key: "trivy_db",
			Probe: func() string {
				return server.TrivyHealthCheck(rt.cfg.DataDir, time.Now().UTC())
			},
		})
	}
	sort.Slice(checks, func(left, right int) bool {
		return checks[left].Key < checks[right].Key
	})
	return checks
}

// RotateLogs runs the logger's built-in scheduled rotation policy.
func (rt *Router) RotateLogs(now time.Time) error {
	if rt.logger == nil {
		return errors.New("application logger is unavailable")
	}
	return rt.logger.RotateLogs(now)
}

func (rt *Router) LogWarn(component, message string) {
	if rt.logger != nil {
		rt.logger.LogWarn(component, message)
	}
}

func (rt *Router) SetScheduler(taskScheduler *scheduler.Scheduler) {
	rt.taskScheduler = taskScheduler
	if taskScheduler != nil && rt.logger != nil {
		taskScheduler.SetLogger(func(level, message string) {
			switch strings.ToLower(level) {
			case "info":
				rt.logger.LogInfo("scheduler", message)
			case "debug":
				rt.logger.LogDebug("scheduler", message, nil)
			case "warn", "warning":
				rt.logger.LogWarn("scheduler", message)
			default:
				rt.logger.LogError("scheduler", message, nil)
			}
		})
	}
}

func (rt *Router) SetKeyserverPublisher(publisher *server.KeyserverPublisher, publisherErr error) {
	rt.keyserverPublisher = publisher
	rt.keyserverPublisherErr = publisherErr
	if publisherErr != nil && rt.logger != nil {
		rt.logger.LogError("security", "PGP keyserver publication state is unavailable", publisherErr)
	}
	if publisherErr == nil && publisher != nil {
		rt.publishCurrentPGPKey()
	}
}

func (rt *Router) logBlocklistEvent(ip, path, source string) {
	rt.blocklists.RecordBlocked()
	if rt.cfg.Server.Security.Blocklists.LogBlocked && rt.publicContact != nil {
		rt.publicContact.securityEvent(`{"event":"security.blocklist_rejected","ip":%q,"path":%q,"source":%q}`, ip, path, source)
	}
}

func (rt *Router) loadAllowlist() error {
	entries := make([]server.AllowlistEntry, 0, len(rt.cfg.Server.Security.Allowlist))
	for _, entry := range rt.cfg.Server.Security.Allowlist {
		entries = append(entries, server.AllowlistEntry{CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"})
	}
	dynamic, err := rt.db.ListIPAllowlistEntries()
	if err != nil {
		return err
	}
	for _, entry := range dynamic {
		entries = append(entries, server.AllowlistEntry{ID: entry.ID, CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: entry.AddedBy})
	}
	return rt.allowlist.Load(entries)
}

func (rt *Router) isIPAllowlisted(value string) bool {
	if rt.cfg.Server.Security.IsIPAllowlisted(value) {
		return true
	}
	address, err := netip.ParseAddr(value)
	return err == nil && rt.allowlist != nil && rt.allowlist.Contains(address)
}

// SetupRoutes configures all routes and returns the final http.Handler.
func (rt *Router) SetupRoutes() http.Handler {
	if rt.submissionReplay == nil {
		rt.submissionReplay = newSubmissionReplayStore()
	}
	if rt.configured {
		return rt.requestLimitsMiddleware(buildStampMiddleware(RecoverMiddleware(rt.guestLanguagePinMiddleware(rt.learnedOriginsMiddleware(rt.middleware.SecurityHeadersWithPolicy(
			rt.corsMiddleware(rt.baseURLMiddleware(rt.apiCacheControlMiddleware(rt.healthStats.Middleware(rt.maintenanceMiddleware(rt.limitFormBodyMiddleware(rt.csrfMiddleware(rt.submissionReplay.Middleware(frontendContentNegotiationMiddlewareFrom(rt.activeRouteList, rt.cfg.Server.APIVersion, rt.apiContentNegotiationMiddleware(RecoverMiddleware(rt.mux))), rt.isFormSubmissionRoute)))))))),
			rt.contentSecurityPolicy,
		))))))
	}
	rt.registeredAdminPath = routeSegment(rt.cfg.Server.AdminPath, "administration")
	rt.mux.Use(rt.adminPathRewriteMiddleware)
	if rt.cfg.Server.Debug {
		rt.mux.Use(rt.debugAuthMiddleware)
	}
	rt.mux.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusNotFound, rt.i18n.Translate("errors.page.404", rt.i18n.DetectLanguage(r)))
			return
		}
		rt.renderHTTPError(w, r, http.StatusNotFound)
	})
	api := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	adminPath := routeSegment(rt.cfg.Server.AdminPath, "administration")
	adminWeb := "/server/" + adminPath
	adminAPI := api + "/server/" + adminPath
	nodeListPath := adminAPI + "/nodes"
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindAPI, Path: nodeListPath,
		OperationID: "getServerNodes", Summary: "List cluster nodes",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: nil, Response: clusterNodeListResponse{}, Primary: "data", Message: "Cluster nodes retrieved", Binary: "",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.listClusterNodesAPI)),
	})
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindAPI, Path: nodeListPath + "/{node}",
		OperationID: "getServerNode", Summary: "Get cluster node details",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Response: clusterNodeDetailResponse{}, Primary: "data", Message: "Cluster node retrieved", Binary: "",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.getClusterNodeAPI)),
	})
	nodeTokenPath := adminAPI + "/nodes/tokens"
	rt.registerRoute(Route{
		Method: http.MethodPost, Kind: routeKindAPI, Path: nodeTokenPath,
		OperationID: "createServerNodeJoinToken", Summary: "Generate a one-time cluster join token",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: createClusterJoinTokenRequest{}, Response: clusterJoinTokenResponse{}, Primary: "data", Message: "Cluster join token created", Binary: "",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.createClusterJoinTokenAPI)),
	})
	nodeSettingsPath := adminAPI + "/nodes/settings"
	nodeListWebPath := adminWeb + "/nodes"
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindPage, Path: nodeListWebPath,
		OperationID: "serveAdminClusterNodes", Summary: "View cluster nodes",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminClusterNodesPage)),
	})
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindPage, Path: nodeListWebPath + "/add",
		OperationID: "serveAdminClusterAddNode", Summary: "Add a cluster node",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminClusterAddNodePage)),
	})
	rt.registerRoute(Route{
		Method: http.MethodPost, Kind: routeKindPage, Path: nodeListWebPath + "/add",
		OperationID: "createAdminClusterAddNodeToken", Summary: "Create a cluster node join token",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminClusterAddNodeToken)),
	})
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindPage, Path: nodeListWebPath + "/{node}",
		OperationID: "serveAdminClusterNode", Summary: "View cluster node details",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminClusterNodePage)),
	})
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindAPI, Path: nodeSettingsPath,
		OperationID: "getServerNodeIdentitySettings", Summary: "Get this node's identity settings",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: nil, Response: clusterNodeIdentityResponse{}, Primary: "data", Message: "Node identity settings retrieved", Binary: "",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.getClusterNodeIdentity)),
	})
	rt.registerRoute(Route{
		Method: http.MethodPatch, Kind: routeKindAPI, Path: nodeSettingsPath,
		OperationID: "patchServerNodeIdentitySettings", Summary: "Update this node's identity settings",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: updateClusterNodeIdentityRequest{}, Response: clusterNodeIdentityResponse{}, Primary: "data", Message: "Node identity settings updated", Binary: "",
		Handler: rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchClusterNodeIdentity)),
	})
	nodeSettingsWebPath := adminWeb + "/nodes/settings"
	rt.registerRoute(Route{
		Method: http.MethodGet, Kind: routeKindPage, Path: nodeSettingsWebPath,
		OperationID: "serveServerNodeIdentitySettings", Summary: "View this node's identity settings",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: nil, Response: nil, Primary: "", Message: "", Binary: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminNodeSettings)),
	})
	rt.registerRoute(Route{
		Method: http.MethodPost, Kind: routeKindPage, Path: nodeSettingsWebPath,
		OperationID: "saveServerNodeIdentitySettings", Summary: "Save this node's identity settings",
		Auth: "operator", Listed: false, Internal: false, MountedWhen: "",
		Request: updateClusterNodeIdentityRequest{}, Response: nil, Primary: "", Message: "", Binary: "",
		Handler: rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminNodeSettingsForm)),
	})
	serverAuth := "/server/auth"
	swaggerHandler := swaggerdoc.NewHandlerWithServerURL(api)
	swaggerHandler.SetServerURLBuilder(func(r *http.Request) string { return rt.buildURL(r, "") })
	graphqlHandler := graphqlapi.NewHandler()
	rt.graphqlHandler = graphqlHandler
	// ── Static assets ──────────────────────────────────────────────────────────
	rt.h("GET /static/css/runtime.css", http.HandlerFunc(rt.serveRuntimeStylesheet))
	rt.h("GET /static/css/swagger-theme.css", http.HandlerFunc(swaggerHandler.ServeThemeCSS))
	rt.h("GET /static/css/graphql-theme.css", http.HandlerFunc(graphqlapi.ServeThemeCSS))
	rt.h("GET /static/*", staticHandler())

	// ── Infrastructure endpoints ───────────────────────────────────────────────
	// Health checks use the configured API version.
	rt.hf("GET /api/autodiscover", rt.autodiscover)
	rt.hf("GET "+api, rt.autodiscover)
	rt.hf("GET "+api+"/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, api, http.StatusMovedPermanently)
	})
	cliBinaryHandler := http.Handler(http.HandlerFunc(rt.serveCLIBinary))
	if rt.cfg.CLI.BinaryDownload.RequireAuth {
		cliBinaryHandler = rt.middleware.RequireAuth(cliBinaryHandler)
	}
	rt.h("GET /cli/binaries/{filename}", cliBinaryHandler)
	rt.hf("GET /server/healthz", rt.healthzHTML)
	rt.hf("GET "+api+"/server/healthz", rt.healthzJSON)
	rt.hf("GET "+api+"/server/healthz.txt", rt.healthzText)
	rt.h("POST "+api+"/server/reports/{name}", http.HandlerFunc(rt.handleBrowserReport))
	rt.hf("GET /api/healthz", rt.healthzJSON)
	rt.hf("GET /api/healthz.txt", rt.healthzText)
	if rt.cfg.Server.Healthz.Root.Enabled {
		rt.hf("GET /healthz", rt.healthzHTML)
	}
	rt.hf("GET "+api+"/server/swagger", swaggerHandler.ServeSpec)
	rt.hf("GET /api/swagger", swaggerHandler.ServeSpec)
	rt.hf("GET /server/docs/graphql", rt.serveGraphQLDocsPage)
	rt.h("POST "+api+"/server/graphql", http.HandlerFunc(graphqlHandler.ServeGraphQL))
	rt.h("GET "+api+"/server/graphql", http.HandlerFunc(graphqlHandler.ServeGraphQL))
	rt.h("POST /api/graphql", http.HandlerFunc(graphqlHandler.ServeGraphQL))
	rt.h("GET /api/graphql", http.HandlerFunc(graphqlHandler.ServeGraphQL))

	// Prometheus metrics (internal only — no public exposure)
	rt.hf("GET /metrics", rt.metrics)

	// PWA
	rt.hf("GET /manifest.json", func(w http.ResponseWriter, r *http.Request) {
		etag := `"` + assetStamp() + `"`
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		rt.pwaInstance(r).ServeManifest(w, r)
	})
	rt.hf("GET /sw.js", func(w http.ResponseWriter, r *http.Request) {
		rt.pwaInstance(r).ServeServiceWorker(w, r)
	})

	// Crawlers / discovery
	rt.hf("GET /robots.txt", rt.robotsTxt)
	rt.hf("GET /sitemap.xml", rt.sitemapXML)
	rt.hf("GET /.well-known/security.txt", rt.securityTxt)
	rt.hf("HEAD /.well-known/security.txt", rt.securityTxt)
	rt.hf("GET /.well-known/llms.txt", rt.serveLLMSText)
	rt.hf("HEAD /.well-known/llms.txt", rt.serveLLMSText)
	rt.hf("GET /.well-known/pgp-key.asc", rt.exportWellKnownPGPKey)
	rt.hf("HEAD /.well-known/pgp-key.asc", rt.exportWellKnownPGPKey)
	rt.registerRoute(Route{Method: http.MethodGet, Kind: routeKindPage, Path: "/.well-known/openpgpkey/hu/{hash}", OperationID: "getOpenPGPWKDKey", Summary: "Serve the security contact's public key through Web Key Directory", Auth: "none", Listed: true, Internal: false, MountedWhen: "security key exists and its contact domain matches the request host", Response: "OpenPGP public key", Binary: "application/octet-stream", Handler: http.HandlerFunc(rt.exportWellKnownPGPWKDKey)})
	rt.registerRoute(Route{Method: http.MethodHead, Kind: routeKindPage, Path: "/.well-known/openpgpkey/hu/{hash}", OperationID: "headOpenPGPWKDKey", Summary: "Report Web Key Directory key metadata", Auth: "none", Listed: true, Internal: false, MountedWhen: "security key exists and its contact domain matches the request host", Response: "OpenPGP public key metadata", Binary: "application/octet-stream", Handler: http.HandlerFunc(rt.exportWellKnownPGPWKDKey)})
	rt.registerRoute(Route{Method: http.MethodGet, Kind: routeKindPage, Path: "/.well-known/openpgpkey/policy", OperationID: "getOpenPGPWKDPolicy", Summary: "Serve the Web Key Directory policy", Auth: "none", Listed: true, Internal: false, MountedWhen: "security key exists and its contact domain matches the request host", Response: "Empty Web Key Directory policy", Binary: "text/plain; charset=utf-8", Handler: http.HandlerFunc(rt.exportWellKnownPGPWKDPolicy)})
	rt.registerRoute(Route{Method: http.MethodHead, Kind: routeKindPage, Path: "/.well-known/openpgpkey/policy", OperationID: "headOpenPGPWKDPolicy", Summary: "Report Web Key Directory policy metadata", Auth: "none", Listed: true, Internal: false, MountedWhen: "security key exists and its contact domain matches the request host", Response: "Empty Web Key Directory policy metadata", Binary: "text/plain; charset=utf-8", Handler: http.HandlerFunc(rt.exportWellKnownPGPWKDPolicy)})
	rt.registerClusterLeaveRoutes()
	rt.hf("GET /llms.txt", rt.serveLLMSText)
	rt.hf("HEAD /llms.txt", rt.serveLLMSText)
	rt.hf("GET /.well-known/acme-challenge/{token}", rt.serveACMEChallenge)

	// ── Setup API ───────────────────────────────────────────────────────────────
	rt.hf("POST "+adminAPI+"/setup/verify", rt.setupHandler.HandleSetupVerify)
	rt.hf("POST "+adminAPI+"/setup/recovery", rt.setupHandler.HandlePrimaryAdminRecovery)
	rt.hf("POST "+adminWeb+"/setup/recovery", rt.setupHandler.HandlePrimaryAdminRecovery)
	rt.hf("POST "+adminWeb+"/setup", func(w http.ResponseWriter, r *http.Request) {
		if !rt.setupHandler.validSetupToken(setupTokenFromRequest(r)) {
			rt.renderSetupError(w, r, http.StatusUnauthorized, "Invalid setup token")
			return
		}
		if initialized, _ := rt.db.GetSetting("initialized"); config.IsTruthy(initialized) {
			scope, _, _, recoveryPending := rt.setupHandler.recoveryState()
			if recoveryPending && scope == "restore" {
				rt.setupHandler.HandleSetupVerify(w, r)
				return
			}
		}
		rt.serveSetupPage(w, r)
	})
	setupOnly := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if initialized, err := rt.db.GetSetting("initialized"); err == nil && config.IsTruthy(initialized) {
				http.NotFound(w, r)
				return
			}
			if !rt.setupHandler.HasValidSetupToken(r) {
				if strings.HasPrefix(r.URL.Path, "/server/") {
					rt.renderSetupError(w, r, http.StatusUnauthorized, "Setup token verification required")
				} else {
					rt.setupHandler.renderError(w, http.StatusUnauthorized, "Setup token verification required")
				}
				return
			}
			next(w, r)
		}
	}
	rt.hf("GET "+adminAPI+"/setup", setupOnly(rt.setupHandler.HandleSetupStatus))
	setupServices := func(w http.ResponseWriter, r *http.Request) {
		rt.setupHandler.HandleSetupServices(w, r)
		rt.authHandlers.ConfigureUserAccounts(rt.cfg.Server.Users.Enabled, rt.cfg.Server.Users.Registration.Mode)
		rt.authHandlers.auth.SetUsernameBlocklistExtra(rt.cfg.Server.Users.UsernameBlocklistExtra)
	}
	rt.hf("POST "+adminAPI+"/setup/complete", setupOnly(rt.setupHandler.HandleSetupComplete))
	rt.hf("POST "+adminAPI+"/setup/account", setupOnly(rt.setupHandler.HandleSetupAccount))
	rt.hf("POST "+adminAPI+"/setup/token", setupOnly(rt.setupHandler.HandleSetupToken))
	rt.hf("POST "+adminAPI+"/setup/config", setupOnly(rt.setupHandler.HandleSetupConfig))
	rt.hf("POST "+adminAPI+"/setup/security", setupOnly(rt.setupHandler.HandleSetupSecurity))
	rt.hf("POST "+adminAPI+"/setup/totp/setup", setupOnly(rt.setupHandler.HandleSetupTOTPStart))
	rt.hf("POST "+adminAPI+"/setup/totp/verify", setupOnly(rt.setupHandler.HandleSetupTOTPVerify))
	rt.hf("POST "+adminAPI+"/setup/totp/recovery-keys/ack", setupOnly(rt.setupHandler.HandleSetupTOTPAcknowledge))
	rt.hf("POST "+adminAPI+"/setup/services", setupOnly(setupServices))
	rt.hf("POST "+adminWeb+"/setup/account", setupOnly(rt.setupHandler.SetupForm(2, rt.setupHandler.HandleSetupAccount, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/token", setupOnly(rt.setupHandler.SetupForm(3, rt.setupHandler.HandleSetupToken, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/config", setupOnly(rt.setupHandler.SetupForm(4, rt.setupHandler.HandleSetupConfig, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/security", setupOnly(rt.setupHandler.SetupForm(5, rt.setupHandler.HandleSetupSecurity, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/totp/setup", setupOnly(rt.setupHandler.SetupForm(4, rt.setupHandler.HandleSetupTOTPStart, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/totp/verify", setupOnly(rt.setupHandler.SetupForm(4, rt.setupHandler.HandleSetupTOTPVerify, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/totp/recovery-keys/ack", setupOnly(rt.setupHandler.SetupForm(4, rt.setupHandler.HandleSetupTOTPAcknowledge, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/services", setupOnly(rt.setupHandler.SetupForm(6, setupServices, rt.serveSetupPage)))
	rt.hf("POST "+adminWeb+"/setup/complete", setupOnly(rt.setupHandler.HandleSetupComplete))

	// ── Shared browser and versioned authentication APIs ────────────────────────
	rt.hf("GET "+serverAuth+"/login", rt.serveLoginPage)
	rt.hf("GET "+serverAuth+"/passkey", rt.serveLoginPage)
	rt.hf("POST "+serverAuth+"/login", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.Login)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/2fa", rt.authHandlers.TwoFactorPage)
	rt.hf("POST "+serverAuth+"/2fa", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.LoginWith2FA)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/recovery/use", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.RecoveryUse)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/passkey/challenge", withResponseTimeFloor(http.HandlerFunc(rt.beginUserPasskeyLogin)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/passkey/verify", withResponseTimeFloor(http.HandlerFunc(rt.finishUserPasskeyLogin)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/ldap", rt.serveLoginPage)
	rt.h("POST "+serverAuth+"/ldap/{provider}", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ldapLogin)))
	rt.hf("GET "+serverAuth+"/saml/{provider}", http.HandlerFunc(rt.authHandlers.samlBegin))
	rt.hf("POST "+serverAuth+"/saml/{provider}/acs", http.HandlerFunc(rt.authHandlers.samlACS))
	rt.hf("GET "+serverAuth+"/saml/{provider}/metadata", http.HandlerFunc(rt.authHandlers.samlMetadata))
	rt.hf("GET "+serverAuth+"/saml/{provider}/slo", http.HandlerFunc(rt.authHandlers.samlBrowserInitiateLogout))
	rt.hf("GET "+serverAuth+"/saml/{provider}/slo/callback", http.HandlerFunc(rt.authHandlers.samlSLO))
	rt.hf("POST "+serverAuth+"/saml/{provider}/slo/callback", http.HandlerFunc(rt.authHandlers.samlSLO))
	rt.hf("GET "+serverAuth+"/oidc/{provider}", rt.authHandlers.oidcBegin)
	rt.hf("GET "+serverAuth+"/oidc/{provider}/callback", rt.authHandlers.oidcCallback)
	rt.hf("POST "+serverAuth+"/oidc/{provider}/backchannel-logout", rt.authHandlers.oidcBackchannelLogout)
	rt.hf("GET "+serverAuth+"/external/username", rt.authHandlers.oidcUsernameConfirmation)
	rt.hf("POST "+serverAuth+"/external/username", rt.authHandlers.oidcUsernameConfirmation)
	rt.hf("GET "+serverAuth+"/register", rt.serveRegisterPage)
	rt.hf("POST "+serverAuth+"/register", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.Register)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/invite/server/{code}", withResponseTimeFloor(http.HandlerFunc(rt.serveServerInviteAcceptance)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/invite/server/{code}", withResponseTimeFloor(http.HandlerFunc(rt.acceptServerInviteForm)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/invite/user/{code}", withResponseTimeFloor(http.HandlerFunc(rt.serveUserInviteAcceptance)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/invite/user/{code}", withResponseTimeFloor(http.HandlerFunc(rt.acceptUserInviteForm)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/activate/{token}", withResponseTimeFloor(http.HandlerFunc(rt.serveUserActivationPage)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/activate/{token}", withResponseTimeFloor(http.HandlerFunc(rt.activateUserForm)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/verify/{code}", withResponseTimeFloor(http.HandlerFunc(rt.verifyUserEmailChange)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/verify-admin/{code}", withResponseTimeFloor(http.HandlerFunc(rt.verifyAdminEmailChange)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/verify", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.VerifyEmail)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/verify/{code}", withResponseTimeFloor(http.HandlerFunc(rt.confirmUserEmailChange)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/verify-admin/{code}", withResponseTimeFloor(http.HandlerFunc(rt.confirmAdminEmailChange)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/password/forgot", rt.serveForgotPasswordPage)
	rt.hf("POST "+serverAuth+"/password/forgot", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ForgotPassword)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/username/forgot", rt.serveForgotUsernamePage)
	rt.hf("POST "+serverAuth+"/username/forgot", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ForgotUsername)).ServeHTTP)
	rt.hf("GET "+serverAuth+"/password/reset/{token}", withResponseTimeFloor(http.HandlerFunc(rt.serveResetPasswordPage)).ServeHTTP)
	rt.hf("POST "+serverAuth+"/password/reset/{token}", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ResetPassword)).ServeHTTP)
	rt.h("GET "+serverAuth+"/password/change-required", rt.middleware.RequirePasswordChangeSession(http.HandlerFunc(rt.authHandlers.ChangeRequiredPage)))
	rt.h("POST "+serverAuth+"/password/change-required", rt.middleware.RequirePasswordChangeSession(http.HandlerFunc(rt.authHandlers.ChangeRequired)))
	rt.hf("POST "+serverAuth+"/logout", rt.authHandlers.Logout)
	for _, prefix := range []string{api + "/server/auth"} {
		rt.h("GET "+prefix+"/ldap", http.HandlerFunc(rt.authHandlers.ldapProvidersAPI))
		rt.h("POST "+prefix+"/ldap/{provider}", http.HandlerFunc(rt.authHandlers.ldapLogin))
		rt.h("POST "+prefix+"/ldap/{provider}/exchange", http.HandlerFunc(rt.authHandlers.oidcAPIExchange))
		rt.h("GET "+prefix+"/saml", http.HandlerFunc(rt.authHandlers.samlListProviders))
		rt.h("GET "+prefix+"/saml/{provider}", http.HandlerFunc(rt.authHandlers.samlBegin))
		rt.h("GET "+prefix+"/saml/{provider}/metadata", http.HandlerFunc(rt.authHandlers.samlMetadata))
		rt.h("POST "+prefix+"/saml/{provider}/exchange", http.HandlerFunc(rt.authHandlers.samlAPIExchange))
		rt.h("POST "+prefix+"/saml/{provider}/slo", rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.samlAPIInitiateLogout)))
		rt.hf("GET "+prefix+"/oidc/{provider}", rt.authHandlers.oidcAPIBegin)
		rt.hf("POST "+prefix+"/oidc/{provider}/callback", rt.authHandlers.oidcAPIExchange)
		rt.hf("POST "+prefix+"/register", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.Register)).ServeHTTP)
		rt.h("GET "+prefix+"/invite/server/{code}", withResponseTimeFloor(http.HandlerFunc(rt.validateServerInviteAPI)))
		rt.h("POST "+prefix+"/invite/server/{code}", withResponseTimeFloor(http.HandlerFunc(rt.acceptServerInviteAPI)))
		rt.h("GET "+prefix+"/invite/user/{code}", withResponseTimeFloor(http.HandlerFunc(rt.validateUserInviteAPI)))
		rt.h("POST "+prefix+"/invite/user/{code}", withResponseTimeFloor(http.HandlerFunc(rt.acceptUserInviteAPI)))
		rt.hf("POST "+prefix+"/login", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.Login)).ServeHTTP)
		rt.hf("POST "+prefix+"/2fa", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.LoginWith2FA)).ServeHTTP)
		rt.hf("POST "+prefix+"/recovery/use", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.RecoveryUse)).ServeHTTP)
		rt.hf("POST "+prefix+"/passkey/challenge", withResponseTimeFloor(http.HandlerFunc(rt.beginUserPasskeyLogin)).ServeHTTP)
		rt.hf("POST "+prefix+"/passkey/verify", withResponseTimeFloor(http.HandlerFunc(rt.finishUserPasskeyLogin)).ServeHTTP)
		rt.hf("POST "+prefix+"/password/forgot", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ForgotPassword)).ServeHTTP)
		rt.hf("POST "+prefix+"/username/forgot", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ForgotUsername)).ServeHTTP)
		rt.hf("POST "+prefix+"/password/reset", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.ResetPassword)).ServeHTTP)
		rt.hf("POST "+prefix+"/verify", withResponseTimeFloor(http.HandlerFunc(rt.authHandlers.VerifyEmail)).ServeHTTP)
		rt.h("POST "+prefix+"/logout",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.Logout)))
		rt.h("POST "+prefix+"/refresh",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.RefreshToken)))
		rt.h("POST "+prefix+"/password/change-required",
			rt.middleware.RequirePasswordChangeAuth(http.HandlerFunc(rt.authHandlers.ChangeRequired)))
		rt.h("POST "+prefix+"/2fa/enable",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.Enable2FA)))
		rt.h("POST "+prefix+"/2fa/verify",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.Verify2FA)))
		rt.h("POST "+prefix+"/2fa/disable",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.authHandlers.Disable2FA)))
	}

	// ── Profiles and links ─────────────────────────────────────────────────────
	rt.h("GET "+api+"/server/preferences", http.HandlerFunc(rt.apiGuestPreferences))
	rt.h("POST "+api+"/server/preferences", http.HandlerFunc(rt.saveGuestPreferences))
	rt.h("GET "+api+"/server/preferences/sync", http.HandlerFunc(rt.apiGuestPreferenceSync))
	rt.h("GET "+api+"/server/preferences/sync/import", http.HandlerFunc(rt.importGuestPreferences))
	rt.h("GET "+api+"/users", rt.middleware.RequireAuth(http.HandlerFunc(rt.getCurrentUserAPI)))
	rt.h("GET /users/domains", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomains)))
	rt.h("GET /users/domains/add", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomainAdd)))
	rt.h("POST /users/domains/add", rt.middleware.RequireAuth(http.HandlerFunc(rt.addUserDomain)))
	rt.h("GET /users/domains/{domain}", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomain)))
	rt.h("GET /users/domains/{domain}/dns", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomainDNS)))
	rt.h("GET /users/domains/{domain}/ssl", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomainSSL)))
	rt.h("POST /users/domains/{domain}/ssl", rt.middleware.RequireAuth(http.HandlerFunc(rt.configureUserDomainSSLPage)))
	rt.h("POST /users/domains/{domain}/ssl/renew", rt.middleware.RequireAuth(http.HandlerFunc(rt.renewUserDomainSSLPage)))
	rt.h("POST /users/domains/{domain}/verify", rt.middleware.RequireAuth(http.HandlerFunc(rt.verifyUserDomainPage)))
	rt.h("GET /users/domains/{domain}/delete", rt.middleware.RequireAuth(http.HandlerFunc(rt.serveUserDomainDelete)))
	rt.h("POST /users/domains/{domain}/delete", rt.middleware.RequireAuth(http.HandlerFunc(rt.deleteUserDomainPage)))
	adminDomainAPI := &customDomainAdminAPI{db: rt.db, ssl: rt.customDomainSSLService}
	rt.customDomainAdminAPI = adminDomainAPI
	for _, route := range []Route{
		{Method: http.MethodGet, Kind: routeKindAPI, Path: adminAPI + "/domains", OperationID: "listAdminCustomDomains", Summary: "List custom domains", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: nil, Response: customDomainAdminListData{}, Primary: "data", Message: "Custom domains retrieved", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.List))},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: adminAPI + "/domains/{domain}", OperationID: "getAdminCustomDomain", Summary: "Get a custom domain", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: nil, Response: customDomainAdminItem{}, Primary: "data", Message: "Custom domain retrieved", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.Get))},
		{Method: http.MethodDelete, Kind: routeKindAPI, Path: adminAPI + "/domains/{domain}", OperationID: "deleteAdminCustomDomain", Summary: "Force delete a custom domain", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: nil, Response: customDomainDeleteData{}, Primary: "data", Message: "Custom domain deleted", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.Delete))},
		{Method: http.MethodPost, Kind: routeKindAPI, Path: adminAPI + "/domains/{domain}/suspend", OperationID: "suspendAdminCustomDomain", Summary: "Suspend a custom domain", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: customDomainAdminStatusRequest{}, Response: customDomainAdminItem{}, Primary: "data", Message: "Custom domain suspended", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.Suspend))},
		{Method: http.MethodPost, Kind: routeKindAPI, Path: adminAPI + "/domains/{domain}/unsuspend", OperationID: "unsuspendAdminCustomDomain", Summary: "Unsuspend a custom domain", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: nil, Response: customDomainAdminItem{}, Primary: "data", Message: "Custom domain unsuspended", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.Unsuspend))},
		{Method: http.MethodPost, Kind: routeKindAPI, Path: adminAPI + "/domains/{domain}/ssl/renew", OperationID: "renewAdminCustomDomainSSL", Summary: "Force SSL renewal for a custom domain", Auth: "operator", Listed: false, Internal: false, MountedWhen: "", Request: nil, Response: customDomainSSLStatusData{}, Primary: "data", Message: "Custom domain SSL renewed", Binary: "", Handler: rt.middleware.RequireAdmin(http.HandlerFunc(adminDomainAPI.RenewSSL))},
	} {
		rt.registerRoute(route)
	}
	rt.h("GET "+api+"/users/{username}.txt", rt.middleware.OptionalAuth(http.HandlerFunc(rt.getPublicUserProfileText)))
	rt.h("GET "+api+"/users/{username}", rt.middleware.OptionalAuth(http.HandlerFunc(rt.getPublicUserProfile)))
	rt.h("PATCH "+api+"/users", rt.middleware.RequireAuth(http.HandlerFunc(rt.saveUserSettings)))
	rt.h("GET "+api+"/users/settings", rt.middleware.RequireAuth(http.HandlerFunc(rt.getUserSettingsAPI)))
	rt.h("PATCH "+api+"/users/settings", rt.middleware.RequireAuth(http.HandlerFunc(rt.saveUserSettings)))
	for _, path := range []string{api + "/users/settings/privacy", api + "/users/settings/appearance", api + "/users/notifications/preferences"} {
		rt.h("GET "+path, rt.middleware.RequireAuth(http.HandlerFunc(rt.getUserSettingsAPI)))
		rt.h("PATCH "+path, rt.middleware.RequireAuth(http.HandlerFunc(rt.saveUserSettings)))
	}
	consentPolicyVersion := rt.cfg.Server.Privacy.Consent.Policy.Version
	rt.h("GET "+api+"/users/consents", rt.middleware.RequireAuth(http.HandlerFunc(rt.getUserConsentsAPI)))
	rt.h("PATCH "+api+"/users/consents", rt.middleware.RequireAuth(rt.updateUserConsentsAPI(consentPolicyVersion)))
	rt.h("POST "+api+"/users/consents/import", rt.middleware.RequireAuth(rt.importUserConsentsAPI(consentPolicyVersion)))
	rt.h("GET "+api+"/users/notifications", rt.middleware.RequireAuth(http.HandlerFunc(rt.listUserNotificationHistory)))
	rt.h("POST "+api+"/users/notifications/read-all", rt.middleware.RequireAuth(http.HandlerFunc(rt.markAllUserNotificationsRead)))
	rt.h("POST "+api+"/users/notifications/{id}/read", rt.middleware.RequireAuth(http.HandlerFunc(rt.markUserNotificationRead)))
	rt.h("GET "+api+"/users/tokens", rt.middleware.RequireAuth(http.HandlerFunc(rt.listUserTokensAPI)))
	rt.h("POST "+api+"/users/tokens", rt.middleware.RequireAuth(http.HandlerFunc(rt.createUserToken)))
	rt.h("GET "+api+"/users/tokens/{token_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.getUserTokenAPI)))
	rt.h("DELETE "+api+"/users/tokens/{token_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.revokeUserToken)))
	rt.h("POST "+api+"/users/tokens/{token_id}/rotate", rt.middleware.RequireAuth(http.HandlerFunc(rt.rotateUserToken)))
	rt.h("GET "+api+"/users/security/passkeys", rt.middleware.RequireAuth(http.HandlerFunc(rt.listUserPasskeysAPI)))
	rt.h("GET "+api+"/users/security/2fa", rt.middleware.RequireAuth(http.HandlerFunc(rt.userMFAStatus)))
	rt.h("POST "+api+"/users/security/2fa/start", rt.middleware.RequireAuth(http.HandlerFunc(rt.startUserTOTP)))
	rt.h("POST "+api+"/users/security/2fa/verify", rt.middleware.RequireAuth(http.HandlerFunc(rt.verifyUserTOTP)))
	rt.h("POST "+api+"/users/security/2fa/disable", rt.middleware.RequireAuth(http.HandlerFunc(rt.disableUserTOTP)))
	rt.h("GET "+api+"/users/security/recovery", rt.middleware.RequireAuth(http.HandlerFunc(rt.userRecoveryStatus)))
	rt.h("POST "+api+"/users/security/recovery/regenerate", rt.middleware.RequireAuth(http.HandlerFunc(rt.regenerateUserRecoveryKeys)))
	rt.h("POST "+api+"/users/security/passkeys/registration/start", rt.middleware.RequireAuth(http.HandlerFunc(rt.startUserPasskeyRegistration)))
	rt.h("POST "+api+"/users/security/passkeys/registration/complete", rt.middleware.RequireAuth(http.HandlerFunc(rt.completeUserPasskeyRegistration)))
	rt.h("POST "+api+"/users/security/recovery-keys/ack", rt.middleware.RequireAuth(http.HandlerFunc(rt.acknowledgeUserMFARecovery)))
	rt.h("POST "+api+"/users/reauthenticate", rt.middleware.RequireAuth(http.HandlerFunc(rt.verifyUserReauthentication)))
	rt.h("POST "+api+"/users/reauthenticate/passkey/challenge", rt.middleware.RequireAuth(http.HandlerFunc(rt.beginUserPasskeyReauthentication)))
	domainAPI := newCustomDomainAPI(rt.db, rt.cfg)
	domainAPI.SetSSLService(rt.customDomainSSLService)
	rt.customDomainAPI = domainAPI
	for _, route := range []Route{
		{
			Method: http.MethodGet, Kind: routeKindAPI, Path: api + "/users/security/sessions",
			OperationID: "listUserSecuritySessions", Summary: "List the authenticated user's active browser sessions",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: userSessionAPIList{}, Primary: "data", Message: "Sessions retrieved", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(rt.listUserSessionsAPI)),
		},
		{
			Method: http.MethodDelete, Kind: routeKindAPI, Path: api + "/users/security/sessions/{session_id}",
			OperationID: "revokeUserSecuritySession", Summary: "Revoke one of the authenticated user's browser sessions",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: nil, Primary: "", Message: "Session revoked", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(rt.revokeUserSessionAPI)),
		},
		{
			Method: http.MethodGet, Kind: routeKindAPI, Path: api + "/users/domains",
			OperationID: "listUserCustomDomains", Summary: "List the authenticated user's custom domains",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainListData{}, Primary: "data", Message: "Custom domains retrieved", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.List)),
		},
		{
			Method: http.MethodPost, Kind: routeKindAPI, Path: api + "/users/domains",
			OperationID: "createUserCustomDomain", Summary: "Add a custom domain to the authenticated account",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: customDomainCreateRequest{}, Response: customDomainCreateData{}, Primary: "data", Message: "Custom domain created", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.Create)),
		},
		{
			Method: http.MethodGet, Kind: routeKindAPI, Path: api + "/users/domains/{domain}",
			OperationID: "getUserCustomDomain", Summary: "Get an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainResponse{}, Primary: "data", Message: "Custom domain retrieved", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.Get)),
		},
		{
			Method: http.MethodDelete, Kind: routeKindAPI, Path: api + "/users/domains/{domain}",
			OperationID: "deleteUserCustomDomain", Summary: "Delete an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainDeleteData{}, Primary: "data", Message: "Custom domain deleted", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.Delete)),
		},
		{
			Method: http.MethodPost, Kind: routeKindAPI, Path: api + "/users/domains/{domain}/verify",
			OperationID: "verifyUserCustomDomain", Summary: "Verify ownership of an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainVerificationData{}, Primary: "data", Message: "Custom domain verification checked", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.Verify)),
		},
		{
			Method: http.MethodGet, Kind: routeKindAPI, Path: api + "/users/domains/{domain}/dns",
			OperationID: "getUserCustomDomainDNSInstructions", Summary: "Get DNS records for an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainDNSInstructions{}, Primary: "data", Message: "Custom domain DNS instructions retrieved", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.DNS)),
		},
		{
			Method: http.MethodGet, Kind: routeKindAPI, Path: api + "/users/domains/{domain}/ssl",
			OperationID: "getUserCustomDomainSSLStatus", Summary: "Get SSL status for an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainSSLStatusData{}, Primary: "data", Message: "Custom domain SSL status retrieved", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.SSLStatus)),
		},
		{
			Method: http.MethodPost, Kind: routeKindAPI, Path: api + "/users/domains/{domain}/ssl",
			OperationID: "configureUserCustomDomainSSL", Summary: "Configure and issue SSL for an owned custom domain",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: customDomainSSLRequest{}, Response: customDomainSSLStatusData{}, Primary: "data", Message: "Custom domain SSL configured", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.ConfigureSSL)),
		},
		{
			Method: http.MethodPost, Kind: routeKindAPI, Path: api + "/users/domains/{domain}/ssl/renew",
			OperationID: "renewUserCustomDomainSSL", Summary: "Force renewal of an owned custom-domain certificate",
			Auth: "owner", Listed: true, Internal: false, MountedWhen: "",
			Request: nil, Response: customDomainSSLStatusData{}, Primary: "data", Message: "Custom domain SSL renewed", Binary: "",
			Handler: rt.middleware.RequireAuth(http.HandlerFunc(domainAPI.RenewSSL)),
		},
	} {
		rt.registerRoute(route)
	}
	rt.h("POST "+api+"/users/data/export", rt.middleware.RequireAuth(http.HandlerFunc(rt.createUserDataExportAPI)))
	rt.h("GET "+api+"/users/data/export/{export_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.downloadUserDataExport)))
	rt.h("HEAD "+api+"/users/data/export/{export_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.downloadUserDataExport)))
	rt.h("GET "+api+"/users/data/requests/{request_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.getUserDataRequestAPI)))
	rt.h("POST "+api+"/users/data/delete", rt.middleware.RequireAuth(http.HandlerFunc(rt.createUserDataDeletionAPI)))
	rt.h("POST "+api+"/users/data/delete/{request_id}/cancel", rt.middleware.RequireAuth(http.HandlerFunc(rt.cancelUserDataDeletionAPI)))
	rt.h("DELETE "+api+"/users/security/passkeys/{passkey_id}", rt.middleware.RequireAuth(http.HandlerFunc(rt.revokeUserPasskey)))
	for _, prefix := range []string{api + "/users/profiles"} {
		rt.h("GET "+prefix+"/new", rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.CreateProfileFormDescriptor)))
		rt.h("GET "+prefix,
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.ListProfiles)))
		rt.h("POST "+prefix,
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.CreateProfile)))
		rt.h("GET "+prefix+"/{id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.GetProfile)))
		rt.h("PATCH "+prefix+"/{id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.UpdateProfile)))
		rt.h("DELETE "+prefix+"/{id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.DeleteProfile)))
		rt.h("POST "+prefix+"/{id}/duplicate",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.DuplicateProfile)))
		rt.h("GET "+prefix+"/{id}/qr",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.GenerateQRCode)))
		rt.h("POST "+prefix+"/{id}/verify-domain",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.profileHandlers.VerifyDomain)))
		rt.h("GET "+prefix+"/{id}/links",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.ListLinks)))
		rt.h("POST "+prefix+"/{id}/links",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.CreateLink)))
		rt.h("POST "+prefix+"/{id}/links/order",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.ReorderLinks)))
		rt.h("POST "+prefix+"/import",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.importExportHandlers.HandleImport)))
		rt.h("GET "+prefix+"/import/{job_id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.importExportHandlers.HandleImportStatus)))
		rt.h("GET "+api+"/users/profiles/export/{profile_id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.importExportHandlers.HandleExport)))
	}

	for _, prefix := range []string{api + "/users/links"} {
		rt.h("PUT "+prefix+"/{id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.UpdateLink)))
		rt.h("DELETE "+prefix+"/{id}",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.DeleteLink)))
		rt.h("POST "+prefix+"/{id}/toggle",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.linkHandlers.ToggleLink)))
	}

	// ── Service catalog ────────────────────────────────────────────────────────
	for _, prefix := range []string{api + "/services"} {
		rt.hf("GET "+prefix, rt.serviceHandlers.ListServices)
		rt.hf("GET "+prefix+"/search", rt.serviceHandlers.SearchServices)
		rt.hf("GET "+prefix+"/categories", rt.serviceHandlers.ListCategories)
		rt.hf("GET "+prefix+"/popular", rt.serviceHandlers.ListPopularServices)
		rt.hf("GET "+prefix+"/{id}", rt.serviceHandlers.GetService)
	}

	for _, prefix := range []string{api + "/users/profiles/{profile_id}/analytics"} {
		rt.h("GET "+prefix,
			rt.middleware.RequireAuth(http.HandlerFunc(rt.analyticsHandlers.GetProfileAnalytics)))
		rt.h("GET "+prefix+"/links",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.analyticsHandlers.GetLinkAnalytics)))
		rt.h("GET "+prefix+"/export",
			rt.middleware.RequireAuth(http.HandlerFunc(rt.analyticsHandlers.ExportAnalytics)))
	}

	// ── Shortlinks ─────────────────────────────────────────────────────────────
	rt.h("GET "+api+"/users/shortlinks",
		rt.middleware.RequireAuth(http.HandlerFunc(rt.shortlinkHandler.HandleListShortlinks)))
	rt.h("POST "+api+"/users/shortlinks",
		rt.middleware.RequireAuth(http.HandlerFunc(rt.shortlinkHandler.HandleCreateShortlink)))
	rt.h("DELETE "+api+"/users/shortlinks/{code}",
		rt.middleware.RequireAuth(http.HandlerFunc(rt.shortlinkHandler.HandleDeleteShortlink)))
	rt.hf("GET "+api+"/shortlinks/{code}", rt.shortlinkHandler.HandleGetShortlink)

	// Shortlink public redirect: /s/{code}
	rt.hf("GET /s/{code}", rt.shortlinkHandler.HandleRedirectShortlink)

	// Public profile APIs; analytics reads are authenticated under the user scope.
	rt.h("GET "+api+"/profiles/{username}", rt.middleware.OptionalAuth(http.HandlerFunc(rt.publicHandlers.GetPublicProfile)))
	rt.h("GET "+api+"/profiles/{username}/links", rt.middleware.OptionalAuth(http.HandlerFunc(rt.publicHandlers.GetPublicProfileLinks)))
	rt.h("GET "+api+"/profiles/{username}/qr", rt.middleware.OptionalAuth(http.HandlerFunc(rt.publicHandlers.GetPublicProfileQR)))
	rt.h("GET "+api+"/links/{id}/click", rt.middleware.OptionalAuth(http.HandlerFunc(rt.publicHandlers.TrackLinkClick)))

	for _, prefix := range []string{adminAPI} {
		profileSecurity := prefix + "/{admin_username}/profile/security"
		rt.h("GET "+profileSecurity, rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminProfileSecurityAPI)))
		rt.h("POST "+profileSecurity+"/totp/setup", rt.middleware.RequireAdmin(http.HandlerFunc(rt.startAdminProfileTOTP)))
		rt.h("POST "+profileSecurity+"/totp/verify", rt.middleware.RequireAdmin(http.HandlerFunc(rt.verifyAdminProfileTOTPSetup)))
		rt.h("POST "+profileSecurity+"/totp/disable", rt.middleware.RequireAdmin(http.HandlerFunc(rt.disableAdminProfileTOTP)))
		rt.h("POST "+profileSecurity+"/totp/recovery-keys", rt.middleware.RequireAdmin(http.HandlerFunc(rt.regenerateAdminRecoveryKeys)))
		rt.h("POST "+profileSecurity+"/passkey/reauth/challenge", rt.middleware.RequireAdmin(http.HandlerFunc(rt.beginAdminPasskeyReauthentication)))
		rt.h("POST "+profileSecurity+"/passkey/setup", rt.middleware.RequireAdmin(http.HandlerFunc(rt.setupAdminProfilePasskey)))
		rt.h("POST "+profileSecurity+"/passkey/register", rt.middleware.RequireAdmin(http.HandlerFunc(rt.registerAdminProfilePasskey)))
		rt.h("POST "+profileSecurity+"/recovery-keys/ack", rt.middleware.RequireAdmin(http.HandlerFunc(rt.acknowledgeAdminProfilePasskey)))
		rt.h("PATCH "+profileSecurity+"/passkey/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.renameAdminProfilePasskey)))
		rt.h("DELETE "+profileSecurity+"/passkey/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.revokeAdminProfilePasskey)))
		rt.h("GET "+prefix+"/{admin_username}/profile", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminProfileAPI)))
		rt.h("PATCH "+prefix+"/{admin_username}/profile", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminProfileAPI)))
		rt.h("POST "+prefix+"/{admin_username}/profile/password", rt.middleware.RequireAdmin(http.HandlerFunc(rt.changeAdminProfilePasswordAPI)))
		rt.h("GET "+prefix+"/{admin_username}/profile/token", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminProfileTokenAPI)))
		rt.h("POST "+prefix+"/{admin_username}/profile/token", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createAdminProfileTokenAPI)))
		rt.h("GET "+prefix+"/roles", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listServerRolesAPI)))
		rt.h("POST "+prefix+"/roles", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createServerRoleAPI)))
		rt.h("GET "+prefix+"/roles/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getServerRoleAPI)))
		rt.h("PATCH "+prefix+"/roles/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateServerRoleAPI)))
		rt.h("DELETE "+prefix+"/roles/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteServerRoleAPI)))
		rt.h("GET "+prefix+"/pages", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminPagesAPI)))
		rt.h("GET "+prefix+"/pages/contact", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminContactSettingsAPI)))
		rt.h("PATCH "+prefix+"/pages/contact", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminContactSettingsAPI)))
		rt.h("GET "+prefix+"/pages/{page}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminPageContentAPI)))
		rt.h("PATCH "+prefix+"/pages/{page}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminPageContentAPI)))
		rt.h("DELETE "+prefix+"/pages/{page}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteAdminPageContentAPI)))
		rt.h("POST "+prefix+"/pages/{page}/preview", rt.middleware.RequireAdmin(http.HandlerFunc(rt.previewAdminPageContentAPI)))
		rt.h("POST "+prefix+"/restart", rt.middleware.RequireAdmin(http.HandlerFunc(rt.restartServerAPI)))
		rt.h("GET "+prefix+"/privacy", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminPrivacyAPI)))
		rt.h("PATCH "+prefix+"/privacy", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminPrivacy)))
		rt.h("GET "+prefix+"/url/settings", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminURLSettingsAPI)))
		rt.h("PATCH "+prefix+"/url/settings", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminURLSettingsAPI)))
		rt.h("GET "+prefix+"/footer", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminFooterAPI)))
		rt.h("PATCH "+prefix+"/footer", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminFooterAPI)))
		rt.h("POST "+prefix+"/security/auth/saml/providers/{provider}/certificate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminSAMLSPCertificateAPI)))
		rt.h("GET "+prefix+"/announcements", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminAnnouncementsAPI)))
		rt.h("PATCH "+prefix+"/announcements", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminAnnouncements)))
		rt.h("GET "+prefix+"/ssl", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminSSLSettingsAPI)))
		rt.h("PATCH "+prefix+"/ssl", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminSSLSettingsAPI)))
		rt.h("POST "+prefix+"/ssl/renew", rt.middleware.RequireAdmin(http.HandlerFunc(rt.renewAdminSSLCertificateAPI)))
		rt.h("GET "+prefix+"/ssl/dns-credentials", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminDNSCredentialsAPI)))
		rt.h("PATCH "+prefix+"/ssl/dns-credentials", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminDNSCredentialsAPI)))
		rt.h("GET "+prefix+"/security/auth", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("GET "+prefix+"/security/auth/mfa", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminMFAPolicyAPI)))
		rt.h("PATCH "+prefix+"/security/auth/mfa", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminMFAPolicyAPI)))
		rt.h("GET "+prefix+"/security/auth/user-mfa", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getUserMFAPolicyAPI)))
		rt.h("PATCH "+prefix+"/security/auth/user-mfa", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchUserMFAPolicyAPI)))
		rt.h("GET "+prefix+"/security/auth/{family}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("GET "+prefix+"/security/auth/{family}/{provider}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("POST "+prefix+"/security/auth/{family}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("PATCH "+prefix+"/security/auth/{family}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("POST "+prefix+"/security/auth/{family}/{provider}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("PUT "+prefix+"/security/auth/{family}/{provider}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("PATCH "+prefix+"/security/auth/{family}/{provider}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("DELETE "+prefix+"/security/auth/{family}/{provider}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.authProvidersAPI)))
		rt.h("POST "+prefix+"/security/auth/{family}/{provider}/test", rt.middleware.RequireAdmin(http.HandlerFunc(rt.testAdminAuthProvider)))
		rt.h("POST "+prefix+"/security/auth/{family}/{provider}/groups/test", rt.middleware.RequireAdmin(http.HandlerFunc(rt.testAuthGroupMapping)))
		rt.h("GET "+prefix+"/{admin_username}/preferences", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminPreferencesAPI)))
		rt.h("PATCH "+prefix+"/{admin_username}/preferences", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminPreferencesAPI)))
		rt.h("GET "+prefix+"/{admin_username}/notifications", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listAdminNotificationHistory)))
		rt.h("POST "+prefix+"/{admin_username}/notifications/read-all", rt.middleware.RequireAdmin(http.HandlerFunc(rt.markAllAdminNotificationsRead)))
		rt.h("POST "+prefix+"/{admin_username}/notifications/{id}/read", rt.middleware.RequireAdmin(http.HandlerFunc(rt.markAdminNotificationRead)))
		rt.h("GET "+prefix+"/{admin_username}/notifications/preferences", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminNotificationsAPI)))
		rt.h("PATCH "+prefix+"/{admin_username}/notifications/preferences", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminNotificationsAPI)))
		rt.h("GET "+prefix+"/network/i2p", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getI2PConfig)))
		rt.h("PATCH "+prefix+"/network/i2p", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateI2PConfig)))
		rt.h("POST "+prefix+"/network/i2p/validate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.validateI2PConfig)))
		rt.h("POST "+prefix+"/network/i2p/regenerate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.regenerateI2PAddress)))
		rt.h("POST "+prefix+"/network/i2p/restart", rt.middleware.RequireAdmin(http.HandlerFunc(rt.restartI2P)))
		rt.h("GET "+prefix+"/network/tor", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getTorConfig)))
		rt.h("PATCH "+prefix+"/network/tor", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateTorConfig)))
		rt.h("POST "+prefix+"/network/tor/validate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.validateTorConfig)))
		rt.h("POST "+prefix+"/network/tor/restart", rt.middleware.RequireAdmin(http.HandlerFunc(rt.restartTor)))
		rt.h("POST "+prefix+"/network/tor/regenerate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.regenerateTorAddress)))
		rt.h("GET "+prefix+"/network/tor/vanity", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getTorVanity)))
		rt.h("POST "+prefix+"/network/tor/vanity", rt.middleware.RequireAdmin(http.HandlerFunc(rt.startTorVanity)))
		rt.h("DELETE "+prefix+"/network/tor/vanity", rt.middleware.RequireAdmin(http.HandlerFunc(rt.cancelTorVanity)))
		rt.h("POST "+prefix+"/network/tor/vanity/apply", rt.middleware.RequireAdmin(http.HandlerFunc(rt.applyTorVanity)))
		rt.h("POST "+prefix+"/network/tor/import", rt.middleware.RequireAdmin(http.HandlerFunc(rt.importTorKeys)))
		rt.h("GET "+prefix+"/network/blocklists", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getBlocklists)))
		rt.h("GET "+prefix+"/network/blocklists/stats", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getBlocklistStats)))
		rt.h("PATCH "+prefix+"/network/blocklists", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchBlocklistSettings)))
		rt.h("POST "+prefix+"/network/blocklists/sources", rt.middleware.RequireAdmin(http.HandlerFunc(rt.addBlocklistSource)))
		rt.h("PATCH "+prefix+"/network/blocklists/sources/{name}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchBlocklistSource)))
		rt.h("DELETE "+prefix+"/network/blocklists/sources/{name}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteBlocklistSource)))
		rt.h("POST "+prefix+"/network/blocklists/update", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateBlocklists)))
		rt.h("POST "+prefix+"/network/blocklists/update/{name}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateBlocklists)))
		rt.h("GET "+prefix+"/network/blocklists/check/{ip}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.checkBlocklistIP)))
		rt.h("GET "+prefix+"/security/allowlist", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listIPAllowlist)))
		rt.h("POST "+prefix+"/security/allowlist", rt.middleware.RequireAdmin(http.HandlerFunc(rt.addIPAllowlist)))
		rt.h("DELETE "+prefix+"/security/allowlist/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteIPAllowlist)))
		rt.h("GET "+prefix+"/security/allowlist/check/{ip}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.checkIPAllowlist)))
		rt.h("GET "+prefix+"/security/reports", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listAdminSecurityReportsAPI)))
		rt.h("GET "+prefix+"/security/reports/{tracking_id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminSecurityReportAPI)))
		rt.h("PATCH "+prefix+"/security/reports/{tracking_id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminSecurityReportAPI)))
		rt.h("GET "+prefix+"/security/policy", rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminSecurityPolicyAPI)))
		rt.h("PUT "+prefix+"/security/policy", rt.middleware.RequireAdmin(http.HandlerFunc(rt.updateAdminSecurityPolicyAPI)))
		rt.h("DELETE "+prefix+"/security/policy", rt.middleware.RequireAdmin(http.HandlerFunc(rt.resetAdminSecurityPolicyAPI)))
		rt.h("GET "+prefix+"/security/blocked-ips", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listBlockedIPs)))
		rt.h("GET "+prefix+"/security/locked-accounts", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listLockedAccounts)))
		rt.h("DELETE "+prefix+"/security/locked-accounts/{kind}/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.unlockAccount)))
		rt.h("POST "+prefix+"/security/blocked-ips", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createBlockedIP)))
		rt.h("DELETE "+prefix+"/security/blocked-ips/expired", rt.middleware.RequireAdmin(http.HandlerFunc(rt.purgeExpiredIPBlocks)))
		rt.h("GET "+prefix+"/security/blocked-ips/{ip}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getBlockedIP)))
		rt.h("DELETE "+prefix+"/security/blocked-ips/{ip}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteBlockedIP)))
		rt.h("GET "+prefix+"/security/ratelimit", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminRateLimitAPI)))
		rt.h("PATCH "+prefix+"/security/ratelimit", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminRateLimitAPI)))
		rt.h("GET "+prefix+"/security/settings", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getAdminSecuritySettingsAPI)))
		rt.h("PATCH "+prefix+"/security/settings", rt.middleware.RequireAdmin(http.HandlerFunc(rt.patchAdminSecuritySettingsAPI)))
		rt.h("GET "+prefix+"/security/tokens", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listAdminTokensAPI)))
		rt.h("DELETE "+prefix+"/security/tokens/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.revokeAdminTokenAPI)))
		rt.h("POST "+prefix+"/security/tokens/{id}/rotate", rt.middleware.RequireAdmin(http.HandlerFunc(rt.rotateAdminTokenAPI)))
		rt.h("GET "+prefix+"/users",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.ListUsers)))
		rt.h("POST "+prefix+"/users", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createAdminUserAPI)))
		rt.h("POST "+prefix+"/admins/invite", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createServerInviteAPI)))
		rt.h("GET "+prefix+"/admins/invites", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listServerInvitesAPI)))
		rt.h("DELETE "+prefix+"/admins/invites/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.revokeServerInviteAPI)))
		rt.h("GET "+prefix+"/users/invites", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listUserInvitesAPI)))
		rt.h("POST "+prefix+"/users/invites", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createUserInviteAPI)))
		rt.h("GET "+prefix+"/users/invites/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getUserInviteAPI)))
		rt.h("DELETE "+prefix+"/users/invites/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.revokeUserInviteAPI)))
		rt.h("GET "+prefix+"/moderation/users", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getModerationUsersAPI)))
		rt.h("GET "+prefix+"/moderation/users/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getModerationUserAPI)))
		rt.h("DELETE "+prefix+"/moderation/users/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteModerationUserAPI)))
		rt.h("POST "+prefix+"/moderation/users/{id}/disable", rt.middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderationAction(w, r, "disable") })))
		rt.h("POST "+prefix+"/moderation/users/{id}/enable", rt.middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderationAction(w, r, "enable") })))
		rt.h("POST "+prefix+"/moderation/users/{id}/sessions/revoke", rt.middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderationAction(w, r, "sessions/revoke") })))
		rt.h("PUT "+prefix+"/moderation/users/{id}/role", rt.middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderateUser(w, r, "role") })))
		rt.h("POST "+prefix+"/moderation/users/{id}/password-reset", rt.middleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderationAction(w, r, "password-reset") })))
		rt.h("GET "+prefix+"/stats",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.GetSystemStats)))
		rt.h("GET "+prefix+"/backup", rt.middleware.RequireAdmin(http.HandlerFunc(rt.listBackupsAPI)))
		rt.h("POST "+prefix+"/backup", rt.middleware.RequireAdmin(http.HandlerFunc(rt.createBackupAPI)))
		rt.h("POST "+prefix+"/backup/test", rt.middleware.RequireAdmin(http.HandlerFunc(rt.testBackupAPI)))
		rt.h("GET "+prefix+"/backup/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.getBackupAPI)))
		rt.h("DELETE "+prefix+"/backup/{id}", rt.middleware.RequireAdmin(http.HandlerFunc(rt.deleteBackupAPI)))
		rt.h("GET "+prefix+"/backup/{id}/download", rt.protectBackupDownload(http.HandlerFunc(rt.downloadBackupAPI)))
		rt.h("POST "+prefix+"/backup/restore", rt.middleware.RequireAdmin(http.HandlerFunc(rt.restoreBackupAPI)))
		rt.h("GET "+prefix+"/settings",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.GetSettings)))
		rt.h("PUT "+prefix+"/settings",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.UpdateSettings)))
		rt.h("POST "+prefix+"/services/import",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.ImportServices)))
		rt.h("POST "+prefix+"/cache/clear",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.ClearCache)))
		rt.h("GET "+prefix+"/email/config",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.GetSMTPConfig)))
		rt.h("PUT "+prefix+"/email/config",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.UpdateSMTPConfig)))
		rt.h("POST "+prefix+"/email/test",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.TestSMTPConnection)))
		for _, route := range adminEmailTemplateRoutes {
			if !route.API {
				continue
			}
			rt.h(route.Method+" "+prefix+route.Path, rt.middleware.RequireAdmin(rt.adminEmailTemplateAPIHandler(route.Action)))
		}
		rt.h("GET "+prefix+"/notifications/preferences",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.GetNotificationPreferences)))
		rt.h("PUT "+prefix+"/notifications/preferences",
			rt.middleware.RequireAdmin(http.HandlerFunc(rt.adminHandlers.UpdateNotificationPreferences)))
	}
	rt.registerComplianceReportAPIRoutes(adminAPI + "/compliance/report")
	rt.registerBreachAPIRoutes(adminAPI + "/compliance/breaches")

	// ── Link click redirect ────────────────────────────────────────────────────
	rt.h("GET /links/{id}/click", rt.middleware.OptionalAuth(http.HandlerFunc(rt.publicHandlers.TrackLinkClick)))
	rt.h("GET /{slug}/qr", rt.middleware.OptionalUserSession(http.HandlerFunc(rt.publicHandlers.GetPublicProfileQR)))

	// ── HTML pages (server-side rendered templates) ────────────────────────────
	rt.hf("GET "+adminWeb+"/setup", rt.serveSetupPage)
	rt.h("GET "+adminWeb+"/{admin_username}/profile", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminProfile)))
	rt.h("GET "+adminWeb+"/{admin_username}/profile/security", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminProfileSecurity)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/totp/setup", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.startAdminProfileTOTP)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/totp/verify", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.verifyAdminProfileTOTPSetup)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/totp/disable", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.disableAdminProfileTOTP)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/totp/recovery-keys", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.regenerateAdminRecoveryKeys)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/passkey/reauth/challenge", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.beginAdminPasskeyReauthentication)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/passkey/setup", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.setupAdminProfilePasskey)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/passkey/register", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.registerAdminProfilePasskey)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/recovery-keys/ack", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.acknowledgeAdminProfilePasskey)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/security/passkey/{id}/revoke", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.revokeAdminProfilePasskey)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminProfileForm)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/password", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.changeAdminProfilePasswordForm)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/token", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminProfileTokenForm)))
	rt.h("POST "+adminWeb+"/{admin_username}/profile/token/existing", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.adoptAdminProfileTokenForm)))
	rt.h("GET "+adminWeb+"/domains", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminCustomDomains)))
	rt.h("GET "+adminWeb+"/domains/{domain}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminCustomDomain)))
	rt.h("POST "+adminWeb+"/domains/{domain}/suspend", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.suspendAdminCustomDomain)))
	rt.h("POST "+adminWeb+"/domains/{domain}/unsuspend", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.unsuspendAdminCustomDomain)))
	rt.h("POST "+adminWeb+"/domains/{domain}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteAdminCustomDomain)))
	rt.h("POST "+adminWeb+"/domains/{domain}/ssl/renew", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.renewAdminCustomDomainSSL)))
	rt.h("GET "+adminWeb+"/network/geoip", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminGeoIP)))
	rt.h("POST "+adminWeb+"/network/geoip", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminGeoIP)))
	rt.h("GET "+adminWeb+"/network/i2p", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminI2P)))
	rt.h("POST "+adminWeb+"/network/i2p", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminI2P)))
	rt.h("POST "+adminWeb+"/network/i2p/regenerate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.regenerateAdminI2PAddress)))
	rt.h("POST "+adminWeb+"/network/i2p/restart", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.restartAdminI2P)))
	rt.h("GET "+adminWeb+"/network/tor", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminTor)))
	rt.h("POST "+adminWeb+"/network/tor", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminTor)))
	rt.h("POST "+adminWeb+"/network/tor/restart", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.restartAdminTor)))
	rt.h("POST "+adminWeb+"/network/tor/regenerate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.regenerateAdminTorAddress)))
	rt.h("POST "+adminWeb+"/network/tor/vanity", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.startAdminTorVanity)))
	rt.h("POST "+adminWeb+"/network/tor/vanity/cancel", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.cancelAdminTorVanity)))
	rt.h("POST "+adminWeb+"/network/tor/vanity/apply", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.applyAdminTorVanity)))
	rt.h("POST "+adminWeb+"/network/tor/import", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.importAdminTorKeys)))
	rt.h("GET "+adminWeb+"/network/blocklists", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminBlocklists)))
	rt.h("POST "+adminWeb+"/network/blocklists", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminBlocklistSettings)))
	rt.h("POST "+adminWeb+"/network/blocklists/sources", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.addAdminBlocklistSource)))
	rt.h("POST "+adminWeb+"/network/blocklists/sources/{name}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteAdminBlocklistSource)))
	rt.h("POST "+adminWeb+"/network/blocklists/sources/{name}/toggle", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.toggleAdminBlocklistSource)))
	rt.h("POST "+adminWeb+"/network/blocklists/update", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminBlocklists)))
	rt.h("GET "+adminWeb+"/security/allowlist", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminIPAllowlist)))
	rt.h("POST "+adminWeb+"/security/allowlist", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.addAdminIPAllowlist)))
	rt.h("POST "+adminWeb+"/security/allowlist/{id}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteAdminIPAllowlist)))
	rt.h("GET "+adminWeb+"/security/blocked-ips", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminIPBlocks)))
	rt.h("GET "+adminWeb+"/security/locked-accounts", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminLockedAccounts)))
	rt.h("POST "+adminWeb+"/security/locked-accounts/{kind}/{id}/unlock", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.unlockAdminAccount)))
	rt.h("GET "+adminWeb+"/security/blocked-ips/export", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.exportAdminIPBlocks)))
	rt.h("GET "+adminWeb+"/security/blocked-ips/{ip}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminIPBlocks)))
	rt.h("POST "+adminWeb+"/security/blocked-ips", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.addAdminIPBlock)))
	rt.h("POST "+adminWeb+"/security/blocked-ips/bulk-unblock", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.bulkUnblockAdminIPs)))
	rt.h("POST "+adminWeb+"/security/blocked-ips/expired", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.purgeExpiredAdminIPBlocks)))
	rt.h("POST "+adminWeb+"/security/blocked-ips/{ip}/update", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminIPBlock)))
	rt.h("POST "+adminWeb+"/security/blocked-ips/{ip}/unblock", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.unblockAdminIP)))
	rt.h("GET "+adminWeb+"/security/ratelimit", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminRateLimit)))
	rt.h("POST "+adminWeb+"/security/ratelimit", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminRateLimit)))
	rt.h("GET "+adminWeb+"/security/settings", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSecuritySettings)))
	rt.h("POST "+adminWeb+"/security/settings", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminSecuritySettings)))
	authAdminWeb := adminWeb + "/security/auth"
	rt.h("GET "+authAdminWeb, rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminAuthProviders)))
	rt.h("GET "+authAdminWeb+"/{family}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminAuthProviders)))
	rt.h("GET "+authAdminWeb+"/{family}/new", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminAuthProviders)))
	rt.h("GET "+authAdminWeb+"/{family}/{provider}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminAuthProviders)))
	rt.h("POST "+authAdminWeb+"/family", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminAuthFamily)))
	rt.h("POST "+authAdminWeb+"/mfa", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminMFAPolicy)))
	rt.h("POST "+authAdminWeb+"/user-mfa", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveUserMFAPolicy)))
	rt.h("POST "+authAdminWeb+"/{family}/new", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminAuthProvider)))
	rt.h("POST "+authAdminWeb+"/{family}/{provider}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminAuthProvider)))
	rt.h("POST "+authAdminWeb+"/{family}/{provider}/test", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.testAdminAuthProvider)))
	rt.h("POST "+authAdminWeb+"/{family}/{provider}/groups/test", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.testAuthGroupMapping)))
	rt.h("GET "+authAdminWeb+"/saml/{provider}/certificate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.downloadAdminSAMLSPCertificate)))
	rt.h("GET "+authAdminWeb+"/saml/{provider}/metadata", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.downloadAdminSAMLMetadata)))
	rt.h("POST "+authAdminWeb+"/saml/{provider}/certificate/regenerate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.regenerateAdminSAMLSPCertificate)))
	rt.h("POST "+authAdminWeb+"/saml/{provider}/certificate/upload", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.uploadAdminSAMLSPCertificate)))
	rt.h("POST "+authAdminWeb+"/{family}/{provider}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteAdminAuthProvider)))
	rt.h("GET "+adminWeb+"/security/tokens", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminTokens)))
	rt.h("POST "+adminWeb+"/security/tokens", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminToken)))
	rt.h("POST "+adminWeb+"/security/tokens/{id}/rotate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.rotateAdminToken)))
	rt.h("POST "+adminWeb+"/security/tokens/{id}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.revokeAdminToken)))
	rt.h("GET "+adminWeb+"/security/policy", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSecurityPolicy)))
	rt.h("POST "+adminWeb+"/security/policy", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminSecurityPolicy)))
	rt.h("POST "+adminWeb+"/security/policy/reset", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.resetAdminSecurityPolicy)))
	rt.hf("GET /server/about", rt.serveAboutPage)
	rt.hf("GET /server/privacy", rt.servePrivacyPage)
	rt.h("POST /server/ccpa", http.HandlerFunc(rt.saveCCPAOptOut))
	rt.hf("GET /server/contact", rt.serveContactPage)
	rt.hf("POST /server/contact", rt.submitContactPage)
	rt.hf("GET /server/help", rt.serveHelpPage)
	rt.hf("GET /server/terms", rt.serveTermsPage)
	rt.hf("GET /server/security", rt.serveSecurityPage)
	rt.hf("GET /server/security/policy", rt.serveSecurityPolicyPage)
	rt.hf("GET /server/security/thanks", rt.serveSecurityThanksPage)
	rt.hf("GET /server/security/report/{tracking_id}", rt.serveSecurityReportStatus)
	rt.hf("GET /server/tracking.js", rt.serveTrackingJavaScript)
	rt.hf("GET /server/docs/swagger", rt.serveSwaggerDocsPage)
	rt.hf("GET "+api+"/server/contact", rt.getContactAPI)
	rt.hf("POST "+api+"/server/contact", rt.postContactAPI)
	rt.hf("GET "+api+"/server/about", rt.aboutAPI)
	rt.hf("GET "+api+"/server/help", rt.helpAPI)
	rt.hf("GET /server/help/mcp", rt.serveMCPHelpPage)
	rt.hf("GET "+api+"/server/help/mcp", rt.serveMCPHelpAPI)
	mcp := newMCPHandler(rt, func(w http.ResponseWriter, r *http.Request) {
		rt.mux.ServeHTTP(w, r)
	})
	for _, path := range []string{api + "/server/mcp", "/api/mcp", "/mcp"} {
		rt.h(http.MethodPost+" "+path, mcp)
		for _, method := range []string{http.MethodDelete, http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPatch, http.MethodPut} {
			rt.mux.Method(method, path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Allow", http.MethodPost)
				respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}))
		}
	}
	rt.hf("GET "+api+"/server/privacy", rt.privacyAPI)
	rt.hf("GET "+api+"/server/terms", rt.termsAPI)
	rt.hf("GET "+api+"/server/security", rt.securityAPI)
	rt.hf("GET "+api+"/server/security/policy", rt.securityPolicyAPI)
	rt.hf("GET "+api+"/server/security/thanks", rt.securityThanksAPI)
	rt.h("POST /users/logout", rt.middleware.RequireUserSession(http.HandlerFunc(rt.authHandlers.Logout)))
	rt.h("GET /server/preferences", rt.middleware.OptionalAuth(http.HandlerFunc(rt.serveGuestPreferences)))
	rt.h("POST /server/preferences", rt.middleware.OptionalAuth(http.HandlerFunc(rt.serveGuestPreferences)))
	rt.h("GET /server/preferences/sync", rt.middleware.OptionalAuth(http.HandlerFunc(rt.serveGuestPreferenceSync)))
	rt.h("POST /server/preferences/sync", rt.middleware.OptionalAuth(http.HandlerFunc(rt.saveGuestPreferences)))
	rt.h("GET /server/preferences/sync/import", rt.middleware.OptionalAuth(http.HandlerFunc(rt.importGuestPreferences)))
	rt.h("POST /server/consent", rt.middleware.OptionalAuth(http.HandlerFunc(rt.saveGuestPreferences)))
	adminLogout := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, ok := server.GetUsernameFromContext(r.Context())
		if !ok || username != r.PathValue("admin_username") {
			http.NotFound(w, r)
			return
		}
		rt.authHandlers.Logout(w, r)
	})
	rt.h("POST "+adminWeb+"/{admin_username}/logout", rt.middleware.RequireAdminSession(adminLogout))
	rt.hf("GET /users", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/users/", http.StatusSeeOther) })
	rt.h("GET /users/",
		rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveDashboardPage)))
	userWeb := "/users"
	rt.h("GET "+userWeb+"/settings/email", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserEmailSettingsPage)))
	rt.h("POST "+userWeb+"/settings/email/account", rt.middleware.RequireUserSession(http.HandlerFunc(rt.changeUserAccountEmail)))
	rt.h("POST "+userWeb+"/settings/email/notification", rt.middleware.RequireUserSession(http.HandlerFunc(rt.changeUserNotificationEmail)))
	rt.h("POST "+userWeb+"/settings/email/notification/remove", rt.middleware.RequireUserSession(http.HandlerFunc(rt.removeUserNotificationEmail)))
	rt.h("POST "+userWeb+"/settings/email/use-account", rt.middleware.RequireUserSession(http.HandlerFunc(rt.useAccountEmailForNotifications)))
	for _, path := range []string{"/settings", "/settings/privacy", "/settings/notifications", "/settings/appearance"} {
		rt.h("GET "+userWeb+path, rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserSettingsPage)))
		rt.h("POST "+userWeb+path, rt.middleware.RequireUserSession(http.HandlerFunc(rt.saveUserSettings)))
	}
	rt.h("GET "+userWeb+"/notifications", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserNotificationCenter)))
	rt.h("POST "+userWeb+"/notifications/read-all", rt.middleware.RequireUserSession(http.HandlerFunc(rt.markAllUserNotificationsRead)))
	rt.h("POST "+userWeb+"/notifications/{id}/read", rt.middleware.RequireUserSession(http.HandlerFunc(rt.markUserNotificationRead)))
	rt.h("GET "+userWeb+"/tokens", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserTokensPage)))
	rt.h("GET "+userWeb+"/consents", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserConsentsPage)))
	rt.h("POST "+userWeb+"/consents", rt.middleware.RequireUserSession(http.HandlerFunc(rt.saveUserConsentsPage)))
	rt.h("GET "+userWeb+"/data/export", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserDataRequestsPage)))
	rt.h("GET "+userWeb+"/data/export/{id}", rt.middleware.RequireUserSession(http.HandlerFunc(rt.downloadUserDataExport)))
	rt.h("HEAD "+userWeb+"/data/export/{id}", rt.middleware.RequireUserSession(http.HandlerFunc(rt.downloadUserDataExport)))
	rt.h("POST "+userWeb+"/data/export", rt.middleware.RequireUserSession(http.HandlerFunc(rt.requestUserDataExportPage)))
	rt.h("POST "+userWeb+"/data/delete", rt.middleware.RequireUserSession(http.HandlerFunc(rt.requestUserDataDeletionPage)))
	rt.h("POST "+userWeb+"/data/delete/{request_id}/cancel", rt.middleware.RequireUserSession(http.HandlerFunc(rt.cancelUserDataDeletionPage)))
	rt.h("GET "+userWeb+"/data/requests/{request_id}/status", http.HandlerFunc(rt.serveUserDataDeletionStatusPage))
	rt.h("POST "+userWeb+"/data/requests/{request_id}/status", http.HandlerFunc(rt.consumeUserDataDeletionStatusPage))
	rt.h("POST "+userWeb+"/tokens", rt.middleware.RequireUserSession(http.HandlerFunc(rt.createUserToken)))
	rt.h("POST "+userWeb+"/tokens/{token_id}/delete", rt.middleware.RequireUserSession(http.HandlerFunc(rt.revokeUserToken)))
	rt.h("POST "+userWeb+"/tokens/{token_id}/rotate", rt.middleware.RequireUserSession(http.HandlerFunc(rt.rotateUserToken)))
	rt.h("GET "+userWeb+"/security/sessions", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserSessionsPage)))
	rt.h("POST "+userWeb+"/security/sessions/{id}/revoke", rt.middleware.RequireUserSession(http.HandlerFunc(rt.revokeUserSession)))
	rt.h("GET "+userWeb+"/security", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserPasskeysPage)))
	rt.h("GET "+userWeb+"/security/recovery", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserPasskeysPage)))
	rt.h("POST "+userWeb+"/security/2fa/start", rt.middleware.RequireUserSession(http.HandlerFunc(rt.startUserTOTP)))
	rt.h("POST "+userWeb+"/security/2fa/verify", rt.middleware.RequireUserSession(http.HandlerFunc(rt.verifyUserTOTP)))
	rt.h("POST "+userWeb+"/security/2fa/disable", rt.middleware.RequireUserSession(http.HandlerFunc(rt.disableUserTOTP)))
	rt.h("POST "+userWeb+"/security/recovery/regenerate", rt.middleware.RequireUserSession(http.HandlerFunc(rt.regenerateUserRecoveryKeys)))
	rt.h("POST "+userWeb+"/security/reauth/passkey/challenge", rt.middleware.RequireUserSession(http.HandlerFunc(rt.beginUserPasskeyReauthentication)))
	rt.h("GET "+userWeb+"/security/passkeys", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveUserPasskeysPage)))
	rt.h("POST "+userWeb+"/security/passkeys/registration/start", rt.middleware.RequireUserSession(http.HandlerFunc(rt.startUserPasskeyRegistration)))
	rt.h("POST "+userWeb+"/security/passkeys/registration/complete", rt.middleware.RequireUserSession(http.HandlerFunc(rt.completeUserPasskeyRegistration)))
	rt.h("POST "+userWeb+"/security/recovery-keys/ack", rt.middleware.RequireUserSession(http.HandlerFunc(rt.acknowledgeUserMFARecovery)))
	rt.h("POST "+userWeb+"/security/passkeys/{passkey_id}/revoke", rt.middleware.RequireUserSession(http.HandlerFunc(rt.revokeUserPasskey)))
	rt.h("GET "+userWeb+"/profiles/new", rt.middleware.RequireUserSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("id", "new"); rt.serveProfileForm(w, r) })))
	rt.h("POST "+userWeb+"/profiles/new", rt.middleware.RequireUserSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("id", "new"); rt.saveProfileForm(w, r) })))
	rt.h("GET "+userWeb+"/profiles/{id}", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveProfileForm)))
	rt.h("POST "+userWeb+"/profiles/{id}", rt.middleware.RequireUserSession(http.HandlerFunc(rt.saveProfileForm)))
	rt.h("POST "+userWeb+"/profiles/{id}/delete", rt.middleware.RequireUserSession(http.HandlerFunc(rt.deleteProfileForm)))
	rt.h("GET "+userWeb+"/profiles/{id}/links", rt.middleware.RequireUserSession(http.HandlerFunc(rt.serveProfileLinksPage)))
	rt.h("POST "+userWeb+"/profiles/{id}/links", rt.middleware.RequireUserSession(http.HandlerFunc(rt.createProfileLinkForm)))
	rt.h("POST "+userWeb+"/links/{id}", rt.middleware.RequireUserSession(http.HandlerFunc(rt.updateProfileLinkForm)))
	rt.h("POST "+userWeb+"/links/{id}/delete", rt.middleware.RequireUserSession(http.HandlerFunc(rt.deleteProfileLinkForm)))
	rt.h("GET "+userWeb+"/{username}.txt", rt.middleware.OptionalUserSession(http.HandlerFunc(rt.servePublicUserProfile)))
	rt.h("GET "+userWeb+"/{username}", rt.middleware.OptionalUserSession(http.HandlerFunc(rt.servePublicUserProfile)))
	rt.hf("GET "+adminWeb, rt.serveAdminEntry)
	rt.hf("GET "+adminWeb+"/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, adminWeb, http.StatusSeeOther) })
	rt.h("GET "+adminWeb+"/settings", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSettingsPage)))
	rt.h("POST "+adminWeb+"/settings", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminSettingsPage)))
	rt.h("GET "+adminWeb+"/status", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminStatus)))
	rt.h("GET "+adminWeb+"/url", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminURLSettings)))
	rt.h("POST "+adminWeb+"/url", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminURLSettings)))
	rt.h("POST "+adminWeb+"/restart", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.restartServerPage)))
	rt.h("GET "+adminWeb+"/pages", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminPages)))
	rt.h("GET "+adminWeb+"/pages/contact", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminContactSettings)))
	rt.h("POST "+adminWeb+"/pages/contact", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminContactSettings)))
	rt.h("GET "+adminWeb+"/pages/{page}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminPageContent)))
	rt.h("POST "+adminWeb+"/pages/{page}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminPageContent)))
	rt.h("GET "+adminWeb+"/announcements", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminAnnouncements)))
	rt.h("POST "+adminWeb+"/announcements", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminAnnouncements)))
	rt.hf("POST /server/announcements/dismiss", rt.dismissAnnouncement)
	rt.h("GET "+adminWeb+"/pages/help/mcp", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminMCPHelp)))
	rt.h("POST "+adminWeb+"/pages/help/mcp", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminMCPHelp)))
	rt.h("GET "+adminWeb+"/tracking", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminTracking)))
	rt.h("POST "+adminWeb+"/tracking", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminTracking)))
	rt.h("GET "+adminWeb+"/privacy", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminPrivacy)))
	rt.h("POST "+adminWeb+"/privacy", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminPrivacy)))
	rt.h("GET "+adminWeb+"/footer", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminFooter)))
	rt.h("POST "+adminWeb+"/footer", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminFooter)))
	rt.h("GET "+adminWeb+"/info", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminInfo)))
	rt.h("GET "+adminWeb+"/logs", rt.middleware.RequireAdminSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NewAdminOperationalPages(rt, rt.taskScheduler).Logs(w, r)
	})))
	rt.h("GET "+adminWeb+"/scheduler", rt.middleware.RequireAdminSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NewAdminOperationalPages(rt, rt.taskScheduler).Scheduler(w, r)
	})))
	rt.h("POST "+adminWeb+"/scheduler/{name}", rt.middleware.RequireAdminSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NewAdminOperationalPages(rt, rt.taskScheduler).UpdateScheduler(w, r)
	})))
	rt.h("GET "+adminWeb+"/{admin_username}/preferences", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminPreferences)))
	rt.h("POST "+adminWeb+"/{admin_username}/preferences", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminPreferences)))
	rt.h("GET "+adminWeb+"/{admin_username}/notifications", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminNotificationCenter)))
	rt.h("POST "+adminWeb+"/{admin_username}/notifications/read-all", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.markAllAdminNotificationsRead)))
	rt.h("POST "+adminWeb+"/{admin_username}/notifications/{id}/read", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.markAdminNotificationRead)))
	rt.h("GET "+adminWeb+"/{admin_username}/notifications/preferences", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminNotifications)))
	rt.h("POST "+adminWeb+"/{admin_username}/notifications/preferences", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminNotifications)))
	rt.h("GET "+adminWeb+"/email", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSMTPPage)))
	for _, route := range adminEmailTemplateRoutes {
		if route.API {
			continue
		}
		rt.h(route.Method+" "+adminWeb+route.Path, rt.middleware.RequireAdminSession(rt.adminEmailTemplatePageHandler(route.Action)))
	}
	rt.h("GET "+adminWeb+"/ssl", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSSL)))
	rt.h("POST "+adminWeb+"/ssl", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminSSLSettings)))
	rt.h("POST "+adminWeb+"/ssl/renew", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.renewAdminSSLCertificateWeb)))
	rt.h("POST "+adminWeb+"/ssl/dns-credentials", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.saveAdminDNSCredentials)))
	rt.h("GET "+adminWeb+"/security/encryption", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminEncryption)))
	rt.h("POST "+adminWeb+"/security/encryption", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.rotateAdminEncryptionKey)))
	rt.h("GET "+adminWeb+"/security/keypair", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminKeypair)))
	rt.h("POST "+adminWeb+"/security/keypair/generate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.generateAdminKeypair)))
	rt.h("POST "+adminWeb+"/security/keypair/rotate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.rotateAdminKeypair)))
	rt.h("POST "+adminWeb+"/security/keypair/republish", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.republishAdminKeypair)))
	rt.h("POST "+adminWeb+"/security/keypair/installation-secret/rotate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.rotateAdminInstallationSecret)))
	rt.h("GET "+adminWeb+"/security/keypair/public", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.exportAdminPublicKey)))
	rt.h("POST "+adminWeb+"/security/keypair/export", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.exportAdminPrivateKey)))
	rt.h("POST "+adminWeb+"/security/keypair/import", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.importAdminPrivateKey)))
	rt.h("POST "+adminWeb+"/security/keypair/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteAdminKeypair)))
	rt.h("POST "+adminWeb+"/email", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.adminHandlers.UpdateSMTPConfig)))
	rt.h("POST "+adminWeb+"/email/test", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.adminHandlers.TestSMTPConnection)))
	rt.h("GET "+adminWeb+"/backup", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminBackup)))
	rt.h("POST "+adminWeb+"/backup", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminBackup)))
	rt.h("POST "+adminWeb+"/backup/test", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.verifyAdminBackup)))
	rt.h("POST "+adminWeb+"/backup/restore", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.restoreBackupWeb)))
	rt.h("GET "+adminWeb+"/users", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.redirectAdminUsersToModeration)))
	rt.h("GET "+adminWeb+"/moderation/users", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveModerationUsers)))
	rt.h("GET "+adminWeb+"/moderation/users/{id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveModerationUser)))
	for _, action := range []string{"disable", "enable", "delete", "sessions/revoke", "role", "password-reset"} {
		action := action
		rt.h("POST "+adminWeb+"/moderation/users/{id}/"+action, rt.middleware.RequireAdminSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rt.moderationAction(w, r, action) })))
	}
	rt.h("GET "+adminWeb+"/users/roles", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminRolesPage)))
	rt.h("POST "+adminWeb+"/users/roles", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createServerRoleForm)))
	rt.h("POST "+adminWeb+"/users/roles/{id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateServerRoleForm)))
	rt.h("POST "+adminWeb+"/users/roles/{id}/delete", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.deleteServerRoleForm)))
	rt.h("GET "+adminWeb+"/users/invites", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminUserInvitesPage)))
	rt.h("POST "+adminWeb+"/users/invites", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createUserInviteForm)))
	rt.h("POST "+adminWeb+"/users/invites/{id}/revoke", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.revokeUserInviteForm)))
	rt.h("GET "+adminWeb+"/admins/invite", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminInvitesPage)))
	rt.h("POST "+adminWeb+"/admins/invite", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createServerInviteForm)))
	rt.h("POST "+adminWeb+"/admins/invites/{id}/revoke", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.revokeServerInviteForm)))
	rt.h("GET "+adminWeb+"/security/reports", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSecurityReports)))
	rt.h("GET "+adminWeb+"/security/reports/{tracking_id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminSecurityReport)))
	rt.h("POST "+adminWeb+"/security/reports/{tracking_id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminSecurityReport)))
	rt.h("GET "+adminWeb+"/compliance", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminComplianceDashboard)))
	rt.h("POST "+adminWeb+"/compliance/standards", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminComplianceStandardForm)))
	rt.h("POST "+adminWeb+"/compliance/report", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminComplianceReportForm)))
	rt.h("GET "+adminWeb+"/compliance/report/{report_id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.downloadAdminComplianceReport)))
	rt.h("GET "+adminWeb+"/compliance/breaches/{breach_id}/report", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.breachAuthorityReportAPI)))
	rt.h("GET "+adminWeb+"/compliance/breaches", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminBreaches)))
	rt.h("POST "+adminWeb+"/compliance/breaches", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.createAdminBreachForm)))
	rt.h("GET "+adminWeb+"/compliance/breaches/{breach_id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminBreach)))
	rt.h("POST "+adminWeb+"/compliance/breaches/{breach_id}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.updateAdminBreachForm)))
	rt.h("GET "+adminWeb+"/compliance/breaches/{breach_id}/investigate", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminBreach)))
	rt.h("POST "+adminWeb+"/compliance/breaches/{breach_id}/{action}", rt.middleware.RequireAdminSession(http.HandlerFunc(rt.transitionAdminBreachForm)))

	// Single-segment profile URLs are the public canonical profile pages.
	rt.h("GET /{slug}", rt.middleware.OptionalUserSession(http.HandlerFunc(rt.serveProfilePage)))
	rt.h("GET /", rt.middleware.OptionalAuth(http.HandlerFunc(rt.serveHomePage)))

	// ── Debug endpoints (--debug/DEBUG=true only; 404 otherwise) ──────────────
	rt.registerDebugRoutes()
	registeredRoutes := rt.activeRouteList()
	routeInventory := make([]string, 0, len(registeredRoutes))
	for _, route := range registeredRoutes {
		routeInventory = append(routeInventory, route.Method+" "+route.Path)
	}
	swaggerHandler.AddRouterRoutes(routeInventory, api, adminPath)
	rt.routeRegistry.EnrichFromOpenAPI(swaggerHandler.Spec(), api)
	if spec := swaggerHandler.Spec(); spec != nil {
		rt.openAPISpec = spec
		if err := graphqlHandler.SetAPIHandler(rt.mux, api, graphqlReadOperations(spec)); err != nil {
			panic("initialize GraphQL schema: " + err.Error())
		}
		graphqlHandler.RequireEmbeddedSchema()
		mcp.openAPI = *spec
	}

	// Apply security headers to all routes
	rt.configured = true
	return rt.requestLimitsMiddleware(buildStampMiddleware(RecoverMiddleware(rt.guestLanguagePinMiddleware(rt.learnedOriginsMiddleware(rt.middleware.SecurityHeadersWithPolicy(
		rt.corsMiddleware(rt.baseURLMiddleware(rt.apiCacheControlMiddleware(rt.healthStats.Middleware(rt.maintenanceMiddleware(rt.limitFormBodyMiddleware(rt.csrfMiddleware(rt.submissionReplay.Middleware(frontendContentNegotiationMiddlewareFrom(rt.activeRouteList, rt.cfg.Server.APIVersion, rt.apiContentNegotiationMiddleware(RecoverMiddleware(rt.mux))), rt.isFormSubmissionRoute)))))))),
		rt.contentSecurityPolicy,
	))))))
}

func graphqlReadOperations(spec *swaggerdoc.OpenAPISpec) []graphqlapi.Operation {
	if spec == nil {
		return nil
	}
	healthPath := canonicalGraphQLHealthPath(spec.Paths)
	operations := make([]graphqlapi.Operation, 0, len(spec.Paths))
	for path, item := range spec.Paths {
		if item.Get == nil || path == "/server/graphql" || strings.HasPrefix(path, "/agents/") || strings.HasSuffix(path, "/click") || isPreferenceCookieWrite(path) || isPersonalizedGraphQLRead(path) || isGraphQLStateChangingRead(path) || isGraphQLStatefulRead(path) || isGraphQLDocumentRead(path) || isGraphQLHealthRead(path) && path != healthPath || hasOnlyRedirectResponses(item.Get.Responses) {
			continue
		}
		if !graphqlAllowsAnonymous(item.Get.Security) {
			continue
		}
		internal := path == "/metrics" || strings.HasPrefix(path, "/metrics/") || path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") || path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/") || path == "/debug" || strings.HasPrefix(path, "/debug/")
		if internal {
			continue
		}
		binary := false
		plainText := strings.HasSuffix(path, ".txt") || strings.HasSuffix(path, "/metadata")
		for _, response := range item.Get.Responses {
			for contentType, media := range response.Content {
				if contentType == "text/plain" {
					plainText = true
				}
				if strings.HasPrefix(contentType, "image/") || contentType == "application/octet-stream" || contentType == "application/pdf" || contentType == "text/csv" || contentType == "text/vcard" || media.Schema.Format == "binary" || media.Schema.Format == "byte" {
					binary = true
				}
			}
		}
		parameters := make([]graphqlapi.OperationParameter, 0, len(item.Get.Parameters))
		for _, parameter := range item.Get.Parameters {
			if parameter.In != "path" && parameter.In != "query" {
				continue
			}
			parameters = append(parameters, graphqlapi.OperationParameter{
				Name:     parameter.Name,
				Location: parameter.In,
				Required: parameter.Required,
				Type:     parameter.Schema.Type,
			})
		}
		operationID := item.Get.OperationID
		if isGraphQLHealthRead(path) {
			operationID = "healthCheck"
		}
		graphqlPath := path
		absolutePath := strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/cli/")
		if path == "/" && operationID == "apiRoot" {
			graphqlPath = "/api/autodiscover"
			absolutePath = true
		}
		outputType := graphqlapi.PublicOutputType(operationID)
		outputSchema := graphqlOutputSchema(item.Get.Responses)
		if outputType != nil || plainText {
			outputSchema = nil
		}
		operations = append(operations, graphqlapi.Operation{
			ID:           operationID,
			Path:         graphqlPath,
			AbsolutePath: absolutePath,
			Parameters:   parameters,
			Binary:       binary,
			Internal:     internal,
			ServiceAuth:  strings.HasPrefix(path, "/agents/"),
			OutputType:   outputType,
			OutputSchema: outputSchema,
			PlainText:    plainText,
		})
	}
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].ID == operations[j].ID {
			return operations[i].Path < operations[j].Path
		}
		return operations[i].ID < operations[j].ID
	})
	return operations
}

func graphqlOutputSchema(responses map[string]swaggerdoc.Response) *graphqlapi.OutputSchema {
	response, ok := responses["200"]
	if !ok {
		return nil
	}
	media, ok := response.Content["application/json"]
	if !ok {
		for contentType, candidate := range response.Content {
			if strings.HasPrefix(contentType, "application/") && strings.HasSuffix(contentType, "+json") {
				media, ok = candidate, true
				break
			}
		}
	}
	if !ok {
		return nil
	}
	converted := convertGraphQLOutputSchema(media.Schema)
	if data, ok := converted.Properties["data"]; ok && converted.Properties["ok"].Type == "boolean" {
		return &data
	}
	return &converted
}

func convertGraphQLOutputSchema(schema swaggerdoc.Schema) graphqlapi.OutputSchema {
	converted := graphqlapi.OutputSchema{
		Type:     schema.Type,
		Format:   schema.Format,
		Required: append([]string(nil), schema.Required...),
	}
	if schema.Items != nil {
		item := convertGraphQLOutputSchema(*schema.Items)
		converted.Items = &item
	}
	if schema.AdditionalProperties != nil {
		value := convertGraphQLOutputSchema(*schema.AdditionalProperties)
		converted.AdditionalProperties = &value
	}
	if len(schema.Properties) != 0 {
		converted.Properties = make(map[string]graphqlapi.OutputSchema, len(schema.Properties))
		for name, property := range schema.Properties {
			converted.Properties[name] = convertGraphQLOutputSchema(property)
		}
	}
	return converted
}

func isPersonalizedGraphQLRead(path string) bool {
	return path == "/server/preferences" || path == "/server/preferences/sync" ||
		strings.HasSuffix(path, "/server/preferences") || strings.HasSuffix(path, "/server/preferences/sync")
}

func isPreferenceCookieWrite(path string) bool {
	return path == "/server/preferences/sync/import" || strings.HasSuffix(path, "/server/preferences/sync/import")
}

func isGraphQLStateChangingRead(path string) bool {
	return strings.HasSuffix(path, "/server/auth/oidc/{provider}") ||
		strings.HasSuffix(path, "/server/auth/saml/{provider}")
}

func isGraphQLStatefulRead(path string) bool {
	return path == "/server/contact" || strings.HasSuffix(path, "/server/contact") || strings.Contains(path, "/server/auth/invite/")
}

func isGraphQLDocumentRead(path string) bool {
	return path == "/server/swagger" || strings.HasSuffix(path, "/server/swagger")
}

func isGraphQLHealthRead(path string) bool {
	return path == "/healthz" || path == "/api/healthz" || path == "/server/healthz" ||
		strings.HasSuffix(path, "/server/healthz")
}

func canonicalGraphQLHealthPath(paths map[string]swaggerdoc.PathItem) string {
	for path, item := range paths {
		if item.Get != nil && strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz") {
			return path
		}
	}
	if _, ok := paths["/server/healthz"]; ok {
		return "/server/healthz"
	}
	return ""
}

func hasOnlyRedirectResponses(responses map[string]swaggerdoc.Response) bool {
	hasRedirect, hasSuccess := false, false
	for status := range responses {
		if len(status) != 3 {
			continue
		}
		if status[0] == '3' {
			hasRedirect = true
		}
		if status[0] == '2' {
			hasSuccess = true
		}
	}
	return hasRedirect && !hasSuccess
}

func graphqlAllowsAnonymous(security []map[string][]string) bool {
	if len(security) == 0 {
		return true
	}
	for _, alternative := range security {
		if len(alternative) == 0 {
			return true
		}
	}
	return false
}

func (rt *Router) serveAdminEntry(w http.ResponseWriter, r *http.Request) {
	if initialized, err := rt.db.GetSetting("initialized"); err != nil || !config.IsTruthy(initialized) {
		http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/setup", http.StatusSeeOther)
		return
	}
	rt.middleware.RequireAdminSession(http.HandlerFunc(rt.serveAdminPage)).ServeHTTP(w, r)
}

func routeSegment(value, fallback string) string {
	value = strings.Trim(value, "/")
	if value == "" {
		return fallback
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return fallback
		}
	}
	return value
}

// Handler returns the configured http.Handler (calls SetupRoutes).
func (rt *Router) Handler() http.Handler {
	return rt.SetupRoutes()
}

func (rt *Router) adminPathRewriteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, allowed := rt.resolveAdminRoutePath(r.URL.Path)
		if !allowed {
			rt.renderHTTPError(w, r, http.StatusNotFound)
			return
		}
		if path == r.URL.Path {
			next.ServeHTTP(w, r)
			return
		}
		cloned := r.Clone(r.Context())
		cloned.URL = new(url.URL)
		*cloned.URL = *r.URL
		cloned.URL.Path = path
		cloned.URL.RawPath = ""
		next.ServeHTTP(w, cloned)
	})
}

func (rt *Router) resolveAdminRoutePath(path string) (string, bool) {
	active := routeSegment(rt.cfg.Server.AdminPath, "administration")
	registered := rt.registeredAdminPath
	if active == registered {
		return path, true
	}
	apiVersion := routeSegment(rt.cfg.Server.APIVersion, "v1")
	oldPrefixes := []string{"/server/" + registered, "/api/" + apiVersion + "/server/" + registered}
	newPrefixes := []string{"/server/" + active, "/api/" + apiVersion + "/server/" + active}
	for _, prefix := range oldPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return "", false
		}
	}
	for index, prefix := range newPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return oldPrefixes[index] + strings.TrimPrefix(path, prefix), true
		}
	}
	return path, true
}

// ServeHTTP implements http.Handler.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt.Handler().ServeHTTP(w, r)
}

func (rt *Router) requestLimitsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limits := rt.requestLimitSnapshot()
		bodyLimit := limits.BodySizeBytes()
		if r.ContentLength > bodyLimit {
			http.Error(w, "request body exceeds the size limit", http.StatusRequestEntityTooLarge)
			return
		}
		activeLimit := limits.ActiveRequestsLimit()
		if rt.activeRequests.Add(1) > int64(activeLimit) {
			rt.activeRequests.Add(-1)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "server is handling its maximum number of requests", http.StatusServiceUnavailable)
			return
		}
		defer rt.activeRequests.Add(-1)
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Router) maintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHealthRoute(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		anomaly := rt.databaseAnomaly.Load()
		enabled := rt.maintenanceActive.Load() || anomaly != nil
		databaseUnavailable := false
		if value, err := rt.db.GetSetting("maintenance_mode"); err == nil {
			enabled = enabled || config.IsTruthy(value)
		} else {
			enabled = true
			databaseUnavailable = true
		}
		if !enabled {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "30")
		w.Header().Set("X-Maintenance-Mode", "true")
		reason, _ := rt.db.GetSetting("maintenance_reason")
		if anomaly != nil {
			reason = "database_anomaly"
		} else if databaseUnavailable {
			reason = "database_connection"
		}
		if reason == "" {
			reason = "maintenance"
		}
		w.Header().Set("X-Maintenance-Reason", reason)
		if !databaseUnavailable && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			respondError(w, http.StatusServiceUnavailable, rt.i18n.Translate("errors.page.503", rt.i18n.DetectLanguage(r)))
			return
		}
		rt.renderHTTPError(w, r, http.StatusServiceUnavailable)
	})
}

func isHealthRoute(path string) bool {
	return path == "/healthz" || path == "/healthz.txt" || path == "/server/healthz" ||
		path == "/server/healthz.txt" || path == "/api/healthz" || path == "/api/healthz.txt" ||
		strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt")
}

// pwaInstance builds a server.PWA from current DB settings (re-reads on each
// call so settings changes take effect without restart).
func (rt *Router) pwaInstance(r *http.Request) *server.PWA {
	siteName := "Cassocial"
	siteDesc := "Self-hosted link aggregator"
	if v, err := rt.db.GetSetting("site_name"); err == nil && v != "" {
		siteName = v
	}
	if v, err := rt.db.GetSetting("site_description"); err == nil && v != "" {
		siteDesc = v
	}
	if description := rt.brandingTextForRequest(rt.cfg.Server.Branding.Description, r); strings.TrimSpace(description) != "" {
		siteDesc = description
	}
	pwa := server.NewPWA(siteName, siteDesc)
	pwa.SetBuildStamp(assetStamp())
	return pwa
}

// ── Infrastructure handlers ────────────────────────────────────────────────

func (rt *Router) healthzHTML(w http.ResponseWriter, r *http.Request) {
	switch commonhttputil.FrontendResponseFormat(r) {
	case "text":
		rt.writeHealthText(w, r, true)
		return
	case "json":
		rt.healthzJSON(w, r)
		return
	}
	_, code, body := rt.healthDocumentForLanguage(rt.i18n.DetectLanguage(r))
	rt.healthPage(w, r, code, body)
}

func (rt *Router) healthzJSON(w http.ResponseWriter, r *http.Request) {
	if commonhttputil.APIResponseFormat(r) == "text" {
		rt.writeHealthText(w, r, false)
		return
	}
	_, code, body := rt.healthDocumentForLanguage(rt.i18n.DetectLanguage(r))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (rt *Router) healthzText(w http.ResponseWriter, r *http.Request) {
	rt.writeHealthText(w, r, false)
}

func (rt *Router) writeHealthText(w http.ResponseWriter, r *http.Request, frontend bool) {
	status, code, body := rt.healthDocumentForLanguage(rt.i18n.DetectLanguage(r))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	if frontend {
		base := rt.healthPageBase(r, body.Project)
		translate := base.T
		_, _, statusKey := healthStatusPresentation(status)
		_, _ = fmt.Fprintf(w, "%s - %s\n\n%s: %s\n", body.Project.Name, translate("health.title"), translate("health.label.status"), translate(statusKey))
		if len(body.DegradedReasons) > 0 {
			_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(body.DegradedReasons, ", "))
		}
		_, _ = fmt.Fprintf(w, "%s: %s\n%s: %s (%s)\n%s: %s\n%s: %s\n%s: %s\n%s: %s\n\n", translate("health.label.version"), body.Version, translate("health.label.build_commit"), body.Build.Commit, formatHealthTimestamp(body.Build.Date, base), translate("health.label.go_version"), body.GoVersion, translate("health.label.uptime"), formatHealthDuration(time.Since(rt.startTime), base.Lang, translate), translate("health.label.mode"), healthModeLabel(body.Mode, translate), translate("health.label.checked"), formatHealthTimestamp(body.Timestamp, base))
		clusterStatus := translate("health.cluster.disabled")
		if body.Cluster.Enabled {
			clusterStatus = translate("health.cluster.enabled")
		}
		_, _ = fmt.Fprintf(w, "%s: %s\n\n%s\n", translate("health.section.cluster"), clusterStatus, translate("health.section.features"))
		for _, feature := range healthPageFeatures(body.Features, translate) {
			_, _ = fmt.Fprintf(w, "  %s: %s", feature.Name, feature.Status)
			if feature.Hostname != "" {
				_, _ = fmt.Fprintf(w, " (%s)", feature.Hostname)
			}
			_, _ = fmt.Fprintln(w)
		}
		_, _ = fmt.Fprintf(w, "\n%s\n", translate("health.section.checks"))
		for _, check := range healthPageChecks(body.Checks, translate) {
			_, _ = fmt.Fprintf(w, "  %s: %s\n", check.Name, check.Status)
		}
		_, _ = fmt.Fprintf(w, "\n%s\n  %s: %s\n  %s: %s\n  %s: %s\n", translate("health.section.stats"), translate("health.stat.total_requests"), formatHealthCount(body.Stats.RequestsTotal, base.Lang), translate("health.stat.requests_24h"), formatHealthCount(body.Stats.Requests24h, base.Lang), translate("health.stat.active_connections"), formatHealthCount(body.Stats.ActiveConnections, base.Lang))
		if body.Maintenance != nil {
			_, _ = fmt.Fprintf(w, "\n%s\n  %s\n", translate("health.section.maintenance"), translate("health.maintenance.notice"))
		}
		return
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return
	}
	fields := make(map[string]string)
	flattenHealthText("", document, fields)
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		_, _ = fmt.Fprintf(w, "%s: %s\n", key, fields[key])
	}
}

func flattenHealthText(prefix string, value any, fields map[string]string) {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			flattenHealthText(path, nested, fields)
		}
	case string:
		fields[prefix] = typed
	case json.Number:
		fields[prefix] = typed.String()
	case bool:
		fields[prefix] = strconv.FormatBool(typed)
	case nil:
		fields[prefix] = "null"
	default:
		encoded, err := json.Marshal(typed)
		if err == nil {
			fields[prefix] = string(encoded)
		}
	}
}

func (rt *Router) healthDocument() (string, int, healthDocument) {
	return rt.healthDocumentForLanguage(rt.cfg.Server.I18N.DefaultLanguage)
}

func (rt *Router) healthDocumentForLanguage(language string) (string, int, healthDocument) {
	checks := server.HealthChecks{"cache": "ok", "database": "ok", "disk": "ok", "scheduler": "ok"}
	if rt.healthProbe != nil {
		cached, _ := rt.healthProbe.Snapshot()
		for _, key := range []string{"database", "cache", "disk", "scheduler"} {
			if value := cached[key]; value != "" {
				checks[key] = value
			}
		}
	}
	tor := healthTorFeature{State: "disabled", Status: "disabled"}
	if rt.torService != nil {
		tor = rt.torService.HealthFeature()
		if tor.Enabled {
			checks["tor"] = "degraded"
			if tor.Status == "starting" || tor.Status == "healthy" {
				checks["tor"] = "ok"
			}
		}
	}
	i2p := healthI2PFeature{State: "disabled", Status: "disabled", Provider: "none"}
	if rt.i2pManager != nil {
		state := rt.i2pManager.HealthFeature()
		i2p = healthI2PFeature{Enabled: boolValue(state["enabled"]), Running: boolValue(state["running"]), State: stringValue(state["state"]), Status: stringValue(state["status"]), Hostname: stringValue(state["hostname"]), Provider: stringValue(state["provider"])}
		switch i2p.Status {
		case "starting", "healthy":
			checks["i2p"] = "ok"
		case "unavailable":
			checks["i2p"] = "degraded"
		}
	}
	if rt.healthProbe != nil {
		cached, _ := rt.healthProbe.Snapshot()
		for key, value := range cached {
			if key != "database" && key != "cache" && key != "disk" && key != "scheduler" {
				checks[key] = value
			}
		}
	}
	status, code := "healthy", http.StatusOK
	if checks["database"] == "error" || checks["disk"] == "error" {
		status, code = "unhealthy", http.StatusServiceUnavailable
	}
	if status == "healthy" {
		for _, check := range checks {
			if check != "ok" {
				status = "degraded"
				break
			}
		}
	}
	if status == "healthy" && rt.cfg.Server.OperatorTokenInvalid {
		status = "degraded"
	}
	if status == "healthy" && rt.cfg.SecretsUnreadable {
		status = "degraded"
	}
	if rt.healthProbe != nil && rt.healthProbe.CriticalDatasetFailure() {
		status, code = "unhealthy", http.StatusServiceUnavailable
	}
	var degradedReasons []string
	if status == "degraded" && rt.cfg.Server.OperatorTokenInvalid {
		degradedReasons = append(degradedReasons, "server_token_invalid")
	}
	if status == "degraded" && rt.cfg.SecretsUnreadable {
		degradedReasons = append(degradedReasons, "secrets_unreadable")
	}
	maintenance := rt.currentMaintenanceHealth(language)
	if maintenance != nil {
		status, code = "maintenance", http.StatusServiceUnavailable
		degradedReasons = nil
	}
	if rt.healthProbe != nil && rt.healthProbe.ShuttingDown() {
		status, code = "shutting_down", http.StatusServiceUnavailable
		degradedReasons = nil
	}
	commit := server.BuildCommitID
	if commit == "" || commit == "unknown" {
		commit = ""
	}
	buildDate := server.BuildDate
	if parsed, err := time.Parse(time.RFC3339, buildDate); err == nil {
		buildDate = parsed.UTC().Truncate(time.Second).Format(time.RFC3339)
	} else {
		buildDate = time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	name := rt.cfg.Server.Branding.Title
	tagline := rt.brandingText(rt.cfg.Server.Branding.Tagline, language)
	description := rt.brandingText(rt.cfg.Server.Branding.Description, language)
	if name == "" {
		name = "Cassocial"
	}
	if tagline == "" {
		tagline = rt.cfg.Cassocial.SiteDescription
	}
	var stats healthStatValues
	if rt.healthStats != nil {
		stats.RequestsTotal, stats.Requests24h, stats.ActiveConnections = rt.healthStats.Snapshot()
	}
	if stats.ActiveConnections < 1 {
		stats.ActiveConnections = 1
	}
	cacheFallback := rt.healthProbe != nil && rt.healthProbe.CacheFallback()
	doc := healthDocument{Project: healthProject{Name: name, Tagline: tagline, Description: description}, Status: status, DegradedReasons: degradedReasons, Version: appVersionString, GoVersion: runtime.Version(), Build: healthBuild{Commit: commit, Date: buildDate}, Uptime: formatUptime(time.Since(rt.startTime)), Mode: rt.cfg.Server.Mode, Timestamp: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339), Cluster: healthCluster{Enabled: false}, Features: healthFeatures{Tor: tor, I2P: i2p, GeoIP: "active", MultiUser: rt.cfg.Server.Users.Enabled, Organizations: false, Cache: healthCacheFeature{Fallback: cacheFallback}}, Checks: newHealthChecks(checks), Stats: stats, Maintenance: maintenance}
	return status, code, doc
}

func (rt *Router) currentMaintenanceHealth(language string) *healthMaintenance {
	state := server.HealthMaintenanceSnapshot{}
	if rt.healthProbe != nil {
		state = rt.healthProbe.MaintenanceSnapshot()
	}
	if rt.maintenanceActive.Load() {
		state.Enabled = true
	}
	if anomaly := rt.databaseAnomaly.Load(); anomaly != nil {
		state.Enabled = true
		state.Reason = "database_anomaly"
		state.Message = "A database integrity or schema check failed."
		if rt.i18n != nil {
			state.Message = rt.i18n.Translate("health.maintenance.database_anomaly", language)
		}
		state.Since = anomaly.since.Format(time.RFC3339)
	}
	if !state.Enabled {
		return nil
	}
	if state.DatabaseUnavailable {
		state.Reason = "database_connection"
	}
	if state.Reason == "" {
		state.Reason = "maintenance"
	}
	if state.Message == "" {
		state.Message = "The server is temporarily unavailable during maintenance."
	}
	if _, err := time.Parse(time.RFC3339, state.Since); err != nil {
		state.Since = rt.startTime.UTC().Format(time.RFC3339)
	}
	return &healthMaintenance{Reason: state.Reason, Message: state.Message, Since: state.Since}
}

func stringValue(value interface{}) string { result, _ := value.(string); return result }
func boolValue(value interface{}) bool     { result, _ := value.(bool); return result }

func newHealthChecks(source server.HealthChecks) healthChecks {
	checks := healthChecks{Database: source["database"], Cache: source["cache"], Disk: source["disk"], Scheduler: source["scheduler"], Cluster: source["cluster"], Tor: source["tor"], I2P: source["i2p"], Extra: make(map[string]string)}
	for key, value := range source {
		switch key {
		case "database", "cache", "disk", "scheduler", "cluster", "tor", "i2p":
			continue
		}
		checks.Extra[key] = value
	}
	return checks
}

func (rt *Router) readinessCheck(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ready",
		"time":   getCurrentTimestamp(),
	})
}

func (rt *Router) livenessCheck(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": "alive",
		"time":   getCurrentTimestamp(),
	})
}

func (rt *Router) metrics(w http.ResponseWriter, r *http.Request) {
	// Only accept connections from localhost to keep metrics internal
	ip := r.RemoteAddr
	if idx := strings.LastIndex(ip, ":"); idx != -1 {
		ip = ip[:idx]
	}
	if ip != "127.0.0.1" && ip != "::1" && ip != "localhost" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = fmt.Fprintf(w, "# HELP cassocial_up Whether the server is up\n")
	_, _ = fmt.Fprintf(w, "# TYPE cassocial_up gauge\n")
	_, _ = fmt.Fprintf(w, "cassocial_up 1\n")
	_, _ = fmt.Fprintf(w, "# HELP cassocial_uptime_seconds Server uptime in seconds\n")
	_, _ = fmt.Fprintf(w, "# TYPE cassocial_uptime_seconds gauge\n")
	_, _ = fmt.Fprintf(w, "cassocial_uptime_seconds %d\n", int(time.Since(rt.startTime).Seconds()))
}

func (rt *Router) robotsTxt(w http.ResponseWriter, r *http.Request) {
	sitemapURL := rt.buildURL(r, "/sitemap.xml")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /server/%s\n", routeSegment(rt.cfg.Server.AdminPath, "administration"))
	if sitemapURL != "" {
		_, _ = fmt.Fprintf(w, "\nSitemap: %s\n", sitemapURL)
	}
}

func (rt *Router) sitemapXML(w http.ResponseWriter, r *http.Request) {
	siteURL := rt.buildURL(r, "")
	if siteURL == "" {
		if rt.publicOriginWarned.CompareAndSwap(false, true) {
			if rt.logger != nil {
				rt.logger.LogWarn("url", "sitemap unavailable because no safe public origin resolves")
			} else {
				log.Printf("WARN: sitemap unavailable because no safe public origin resolves")
			}
		}
		http.Error(w, "public origin unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	registeredPaths := rt.registeredPagePaths()
	publicPaths := []string{"/", "/server/about", "/server/privacy", "/server/help", "/server/terms", "/server/security", "/server/security/policy", "/server/docs/swagger"}
	urls := make([]string, 0, len(publicPaths))
	for _, path := range publicPaths {
		if _, excluded := registeredPaths[path]; excluded {
			continue
		}
		urls = append(urls, "  <url><loc>"+html.EscapeString(siteURL+path)+"</loc></url>")
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
%s
</urlset>`, strings.Join(urls, "\n"))
}

func (rt *Router) securityTxt(w http.ResponseWriter, r *http.Request) {
	siteURL := rt.buildURL(r, "")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var body strings.Builder
	_, _ = fmt.Fprintf(&body, "Contact: https://github.com/webappsgo/cassocial/security\n")
	if siteURL != "" && rt.cfg.Server.Pages.Contact.Enabled {
		_, _ = fmt.Fprintf(&body, "Contact: %s%s\n", siteURL, rt.publicContact.securityURL())
	}
	if email := rt.publicContact.securityEmail(); email != "" {
		_, _ = fmt.Fprintf(&body, "Contact: mailto:%s\n", email)
	}
	_, _ = fmt.Fprintf(&body, "Expires: %s\n", time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339))
	if siteURL != "" {
		_, _ = fmt.Fprintf(&body, "Policy: %s/server/security/policy\n", siteURL)
	}
	if languages := preferredSecurityLanguages(rt.cfg.Server.I18N.AvailableLanguages, rt.cfg.Server.I18N.DefaultLanguage, r.Host); languages != "" {
		_, _ = fmt.Fprintf(&body, "Preferred-Languages: %s\n", languages)
	}
	if siteURL != "" {
		_, _ = fmt.Fprintf(&body, "Canonical: %s/.well-known/security.txt\n", siteURL)
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body.String()))
	}
}

func preferredSecurityLanguages(available []string, defaultLanguage, host string) string {
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return ""
	}

	languages := make([]string, 0, len(available))
	seen := make(map[string]struct{}, len(available))
	add := func(language string) {
		language = strings.TrimSpace(language)
		if language == "" {
			return
		}
		key := strings.ToLower(language)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		languages = append(languages, language)
	}
	defaultKey := strings.ToLower(strings.TrimSpace(defaultLanguage))
	for _, language := range available {
		if strings.EqualFold(strings.TrimSpace(language), defaultKey) && defaultKey != "" {
			add(language)
			break
		}
	}
	for _, language := range available {
		add(language)
	}
	if len(languages) <= 1 {
		return ""
	}
	return strings.Join(languages, ", ")
}

// ── HTML page handlers ─────────────────────────────────────────────────────

// serveSetupPage redirects to home if already initialized, otherwise renders setup wizard.
func (rt *Router) serveSetupPage(w http.ResponseWriter, r *http.Request) {
	scope, _, _, recoveryPending := rt.setupHandler.recoveryState()
	if v, err := rt.db.GetSetting("initialized"); err == nil && config.IsTruthy(v) && !recoveryPending {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("setup.meta_title")
	base.MetaRobots = "noindex, nofollow"
	base.SetupToken = setupTokenFromRequest(r)
	base.SetupVerified = rt.setupHandler.validSetupToken(base.SetupToken)
	base.SetupRecoveryMode = recoveryPending && scope == "credentials" && base.SetupVerified
	if message, ok := r.Context().Value(setupFlashErrorContextKey{}).(string); ok {
		base.FlashError = message
	}
	base.Settings["server_timezone"] = serverTimezoneName()
	base.TotalSteps = 6
	base.Step, _ = strconv.Atoi(r.URL.Query().Get("step"))
	if base.SetupVerified && r.URL.Query().Get("step") == "" {
		if _, err := rt.db.GetPrimaryAdmin(); err == nil {
			base.Step = 2
		}
	}
	if base.Step < 1 || base.Step > base.TotalSteps {
		base.Step = 1
	}
	base.StepTitle = []string{"", base.T("setup.step.account"), base.T("setup.step.token"), base.T("setup.step.config"), base.T("setup.step.security"), base.T("setup.step.services"), base.T("setup.step.complete")}[base.Step]
	if base.SetupVerified {
		if base.Step == 1 {
			base.SetupGeneratedPassword = rt.setupHandler.SetupAdminPassword(r)
		}
		base.SetupAPIToken = rt.setupHandler.TakeSetupAPIToken(r)
		base.SetupRecoveryCodes = rt.setupHandler.TakeSetupRecoveryCodes(r)
		if base.Step == 4 {
			if setup := rt.setupHandler.SetupTOTP(r); setup != nil {
				base.SetupTOTPSecret, base.SetupTOTPQRCode = setup.Secret, setup.QRCodeURL
			}
			base.SetupAcknowledgementID = rt.setupHandler.SetupTOTPRecoveryAcknowledgement(r)
		}
	}
	renderTemplate(w, "setup", base)
}

func (rt *Router) renderSetupError(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.WriteHeader(status)
	request := r.Clone(context.WithValue(r.Context(), setupFlashErrorContextKey{}, message))
	rt.serveSetupPage(w, request)
}

// serveLoginPage renders the login page.
func (rt *Router) serveLoginPage(w http.ResponseWriter, r *http.Request) {
	// Already logged in → the account's own area.
	if tok := rt.middleware.ExtractToken(r); tok != "" {
		if claims, err := rt.authHandlers.auth.ValidateToken(tok); err == nil {
			destination := "/users"
			if claims.AccountKind() == "admin" {
				destination = "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
			}
			http.Redirect(w, r, destination, http.StatusSeeOther)
			return
		}
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Login"
	base.AdminBase = "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
	base.ExtraScripts = append(base.ExtraScripts, "/static/js/passkeys.js?v="+assetStamp())
	for _, provider := range rt.authHandlers.oidcLoginProviders() {
		base.OIDCProviders = append(base.OIDCProviders, OIDCProviderLink{Name: provider.Name, DisplayName: provider.DisplayName})
	}
	ldapNames := make([]string, 0, len(rt.authHandlers.ldapProviders))
	for name := range rt.authHandlers.ldapProviders {
		ldapNames = append(ldapNames, name)
	}
	sort.Strings(ldapNames)
	for _, name := range ldapNames {
		provider := rt.authHandlers.ldapProviders[name]
		base.LDAPProviders = append(base.LDAPProviders, LDAPProviderLink{Name: name, DisplayName: provider.DisplayName})
	}
	samlNames := make([]string, 0, len(rt.authHandlers.samlProviders))
	for name := range rt.authHandlers.samlProviders {
		samlNames = append(samlNames, name)
	}
	sort.Strings(samlNames)
	for _, name := range samlNames {
		provider := rt.authHandlers.samlProviders[name]
		base.SAMLProviders = append(base.SAMLProviders, OIDCProviderLink{Name: name, DisplayName: provider.DisplayName})
	}
	if r.URL.Query().Get("registered") == "1" {
		base.FlashSuccess = "Your account was created. Sign in after verifying your email or once approval is complete."
	}
	if r.URL.Query().Get("verified") == "1" {
		base.FlashSuccess = "Email verified. You can sign in now."
	}
	if r.URL.Query().Get("password_reset") == "1" {
		base.FlashSuccess = "Your password has been reset. Sign in with your new password."
	}
	renderTemplate(w, "login", base)
}

// serveRegisterPage renders the registration page.
func (rt *Router) serveRegisterPage(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Users.Enabled || rt.cfg.Server.Users.Registration.Mode != "open" {
		http.NotFound(w, r)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Create Account"
	base.AdminBase = "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
	renderTemplate(w, "register", base)
}

func (rt *Router) serveForgotPasswordPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Reset Password"
	renderTemplate(w, "forgot_password", base)
}

func (rt *Router) serveForgotUsernamePage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("auth.username_reminder.title")
	renderTemplate(w, "forgot_username", base)
}

func (rt *Router) serveResetPasswordPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	base := newBaseData(rt, r)
	base.MetaTitle = "Choose a New Password"
	base.Token = r.PathValue("token")
	if _, err := rt.authHandlers.auth.ValidatePasswordResetToken(base.Token); err != nil {
		http.NotFound(w, r)
		return
	}
	renderTemplate(w, "reset_password", base)
}

// serveDashboardPage renders the authenticated dashboard.
func (rt *Router) serveDashboardPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Dashboard"
	if userID, ok := server.GetUserIDFromContext(r.Context()); ok {
		profiles, err := rt.db.GetProfilesByUserID(userID)
		if err == nil {
			base.Profiles = profiles
			base.Stats["TotalProfiles"] = len(profiles)
			for _, profile := range profiles {
				base.Stats["TotalViews"] += profile.ViewCount
				if count, err := rt.db.CountLinksByProfileID(profile.ID); err == nil {
					base.Stats["TotalLinks"] += count
				}
			}
		}
	}
	if r.URL.Query().Get("deleted") == "1" {
		base.FlashSuccess = "Profile deleted."
	}
	renderTemplate(w, "dashboard", base)
}

// serveAdminPage renders the admin panel.
func (rt *Router) serveAdminPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Admin"
	base.ActiveNav = strings.Trim(strings.TrimPrefix(r.URL.Path, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")), "/")
	base.ServerStatus = "Healthy"
	if err := rt.db.Ping(); err != nil {
		base.ServerStatus = "Unhealthy"
	}
	if value, err := rt.db.CountUsers(); err == nil {
		base.Stats["TotalUsers"] = value
	}
	for _, item := range []struct{ key, query string }{
		{"TotalProfiles", "SELECT COUNT(*) FROM profiles"},
		{"TotalLinks", "SELECT COUNT(*) FROM links"},
		{"TotalRequests", "SELECT COUNT(*) FROM analytics"},
	} {
		var count int
		if err := rt.db.QueryRowR(item.query).Scan(&count); err == nil {
			base.Stats[item.key] = count
		}
	}
	if users, err := rt.db.ListUsers(5, 0); err == nil {
		for _, user := range users {
			base.RecentUsers = append(base.RecentUsers, &AdminUserSummary{ID: user.ID, Username: user.Username, Email: maskModerationEmail(user.Email), Role: user.Role, Status: user.Status, CreatedAt: user.CreatedAt})
		}
	}
	renderTemplate(w, "admin", base)
}

func (rt *Router) serveAdminSettingsPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "Server Settings"
	base.ActiveNav = "settings"
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = "Settings saved."
	}
	switch r.URL.Query().Get("restart") {
	case "queued":
		base.FlashSuccess = base.T("admin.settings.restart_queued")
	case "unavailable":
		base.FlashError = base.T("admin.settings.restart_unavailable")
	case "invalid":
		base.FlashError = base.T("admin.settings.restart_confirm_error")
	}
	for _, key := range []string{"site_name", "site_description", "maintenance_mode"} {
		if value, err := rt.db.GetSetting(key); err == nil {
			base.Settings[key] = value
		}
	}
	base.Settings["users_enabled"] = strconv.FormatBool(rt.cfg.Server.Users.Enabled)
	base.Settings["restart_supported"] = strconv.FormatBool(rt.restartSupported)
	base.Settings["registration_mode"] = rt.cfg.Server.Users.Registration.Mode
	base.Settings["email_verification_enabled"] = strconv.FormatBool(rt.cfg.Server.Users.Registration.RequireEmailVerification)
	base.Settings["password_reset_ttl"] = rt.cfg.Server.Auth.PasswordResetTTL
	modeOwner, modeErr := rt.cfg.UserRegistrationModeOwner()
	enabledOwner, enabledErr := rt.cfg.UsersEnabledOwner()
	verificationOwner, verificationErr := rt.cfg.UserEmailVerificationOwner()
	resetTTLOwner, resetTTLErr := rt.cfg.ConfigPathOwner([]string{"user", "password_reset_ttl"})
	if modeErr != nil || enabledErr != nil || verificationErr != nil || resetTTLErr != nil {
		http.Error(w, "Could not read account settings ownership", http.StatusInternalServerError)
		return
	}
	if modeOwner != "server.yml" || enabledOwner != "server.yml" || verificationOwner != "server.yml" || resetTTLOwner != "server.yml" {
		owner := modeOwner
		if owner == "server.yml" {
			owner = enabledOwner
		}
		if owner == "server.yml" {
			owner = verificationOwner
		}
		if owner == "server.yml" {
			owner = resetTTLOwner
		}
		base.Settings["accounts_read_only"] = "true"
		base.Settings["accounts_owner"] = owner
	}
	renderTemplate(w, "admin_settings", base)
}

func (rt *Router) saveAdminSettingsPage(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	modeOwner, modeErr := rt.cfg.UserRegistrationModeOwner()
	enabledOwner, enabledErr := rt.cfg.UsersEnabledOwner()
	verificationOwner, verificationErr := rt.cfg.UserEmailVerificationOwner()
	resetTTLOwner, resetTTLErr := rt.cfg.ConfigPathOwner([]string{"user", "password_reset_ttl"})
	if modeErr != nil || enabledErr != nil || verificationErr != nil || resetTTLErr != nil {
		http.Error(w, "Could not read account settings ownership", http.StatusInternalServerError)
		return
	}
	if modeOwner != "server.yml" || enabledOwner != "server.yml" || verificationOwner != "server.yml" || resetTTLOwner != "server.yml" {
		owner := modeOwner
		if owner == "server.yml" {
			owner = enabledOwner
		}
		if owner == "server.yml" {
			owner = verificationOwner
		}
		if owner == "server.yml" {
			owner = resetTTLOwner
		}
		http.Error(w, "Account settings are controlled by "+owner, http.StatusForbidden)
		return
	}
	passwordResetTTL := strings.TrimSpace(r.FormValue("password_reset_ttl"))
	resetDuration, err := time.ParseDuration(passwordResetTTL)
	if err != nil || resetDuration <= 0 {
		http.Error(w, rt.i18n.Translate("admin.settings.password_reset_ttl_invalid", rt.i18n.DetectLanguage(r)), http.StatusBadRequest)
		return
	}
	maintenanceMode, err := config.ParseBool(r.FormValue("maintenance_mode"), false)
	if err != nil {
		http.Error(w, "Maintenance mode must be a boolean", http.StatusBadRequest)
		return
	}
	usersEnabled, err := config.ParseBool(r.FormValue("users_enabled"), false)
	if err != nil {
		http.Error(w, "User accounts enabled must be a boolean", http.StatusBadRequest)
		return
	}
	emailVerificationEnabled, err := config.ParseBool(r.FormValue("email_verification_enabled"), false)
	if err != nil {
		http.Error(w, "Email verification enabled must be a boolean", http.StatusBadRequest)
		return
	}
	values := map[string]string{
		"site_name":        strings.TrimSpace(r.FormValue("site_name")),
		"site_description": strings.TrimSpace(r.FormValue("site_description")),
		"maintenance_mode": strconv.FormatBool(maintenanceMode),
	}
	if len(values["site_name"]) == 0 || len(values["site_name"]) > 80 || len(values["site_description"]) > 300 {
		http.Error(w, "Site name or description exceeds the allowed length", http.StatusBadRequest)
		return
	}
	oldEnabled := rt.cfg.Server.Users.Enabled
	oldMode := rt.cfg.Server.Users.Registration.Mode
	oldVerification := rt.cfg.Server.Users.Registration.RequireEmailVerification
	oldPasswordResetTTL := rt.cfg.Server.Auth.PasswordResetTTL
	rt.cfg.Server.Users.Enabled = usersEnabled
	rt.cfg.Server.Users.Registration.RequireEmailVerification = emailVerificationEnabled
	if r.FormValue("registration_mode") == "private" {
		rt.cfg.Server.Users.Registration.Mode = "private"
	} else if r.FormValue("registration_mode") == "open" {
		rt.cfg.Server.Users.Registration.Mode = "open"
	} else {
		rt.cfg.Server.Users.Enabled = oldEnabled
		rt.cfg.Server.Users.Registration.Mode = oldMode
		rt.cfg.Server.Users.Registration.RequireEmailVerification = oldVerification
		http.Error(w, "Registration mode must be open or private", http.StatusBadRequest)
		return
	}
	rt.cfg.Server.Auth.PasswordResetTTL = passwordResetTTL
	if err := rt.cfg.SaveAccountsArea(); err != nil {
		rt.cfg.Server.Users.Enabled = oldEnabled
		rt.cfg.Server.Users.Registration.Mode = oldMode
		rt.cfg.Server.Users.Registration.RequireEmailVerification = oldVerification
		rt.cfg.Server.Auth.PasswordResetTTL = oldPasswordResetTTL
		http.Error(w, "Could not save account settings", http.StatusInternalServerError)
		return
	}
	rt.authHandlers.ConfigureUserAccounts(rt.cfg.Server.Users.Enabled, rt.cfg.Server.Users.Registration.Mode)
	rt.authHandlers.auth.SetUsernameBlocklistExtra(rt.cfg.Server.Users.UsernameBlocklistExtra)
	rt.authHandlers.ConfigureEmailVerification(rt.cfg.Server.Users.Registration.RequireEmailVerification)
	rt.authHandlers.auth.SetPasswordResetTTL(resetDuration)
	for key, value := range values {
		if err := rt.db.SetSetting(key, value); err != nil {
			http.Error(w, "Could not save server settings", http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/settings?saved=1", http.StatusSeeOther)
}

func (rt *Router) serveAdminSMTPPage(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle = "SMTP Settings"
	base.ActiveNav = "email"
	base.Settings["smtp_host"] = rt.cfg.Server.Notifications.Email.SMTP.Host
	base.Settings["smtp_port"] = fmt.Sprint(rt.cfg.Server.Notifications.Email.SMTP.Port)
	base.Settings["smtp_security"] = rt.cfg.Server.Notifications.Email.SMTP.TLS
	base.Settings["smtp_user"] = rt.cfg.Server.Notifications.Email.SMTP.Username
	base.Settings["smtp_from_name"] = rt.cfg.Server.Notifications.Email.From.Name
	base.Settings["smtp_from_address"] = rt.cfg.Server.Notifications.Email.From.Email
	if rt.cfg.Server.Notifications.Email.SMTP.Password != "" {
		base.FlashSuccess = "A password is configured; leave the password field empty to keep it."
	}
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = "SMTP settings saved."
	}
	switch r.URL.Query().Get("test") {
	case "ok":
		base.FlashSuccess = "SMTP connection succeeded."
	case "failed":
		base.FlashError = "SMTP connection failed. Review the configuration and server logs."
	}
	renderTemplate(w, "admin_smtp", base)
}

// ProfilePageData is the template data for the public profile page.
type ProfilePageData struct {
	BaseTemplateData
	Profile       *store.Profile
	Links         []*store.Link
	ShowUsernames bool
}

// serveHomePage serves GET /. If the path is "/" it shows the home page;
// any other path is treated as a profile slug and routed to serveProfilePage.
func (rt *Router) serveHomePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		// Check if setup is needed and redirect
		if v, err := rt.db.GetSetting("initialized"); err != nil || !config.IsTruthy(v) {
			http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/setup", http.StatusSeeOther)
			return
		}
		base := newBaseData(rt, r)
		base.HomePage = true
		if tagline := strings.TrimSpace(rt.brandingTextForRequest(rt.cfg.Server.Branding.Tagline, r)); tagline != "" {
			base.SiteDescription = tagline
		} else {
			base.SiteDescription = config.ProjectDescription
		}
		base.MetaTitle = base.SiteName
		base.MetaDescription = base.SiteDescription
		renderTemplate(w, "home", base)
		return
	}

}

// serveProfilePage fetches a profile by slug and renders the HTML profile page.
func (rt *Router) serveProfilePage(w http.ResponseWriter, r *http.Request) {
	// Extract slug: strip leading "/" and any trailing path segments
	slug := r.PathValue("slug")
	if slug == "" {
		slug = strings.TrimPrefix(r.URL.Path, "/")
	}
	slug = strings.ToLower(strings.TrimSpace(slug))

	// Guard: reject slugs that collide with reserved paths
	reserved := map[string]bool{
		"api": true, "admin": true, "auth": true, "setup": true,
		"dashboard": true, "static": true, "health": true,
		"metrics": true, "manifest.json": true, "sw.js": true, "service-worker.js": true,
		"robots.txt": true, "sitemap.xml": true, "s": true, "l": true,
		".well-known": true, "server": true,
		routeSegment(rt.cfg.Server.AdminPath, "administration"): true,
	}
	if slug == "" || reserved[slug] {
		http.NotFound(w, r)
		return
	}

	profile, err := rt.db.GetProfileBySlug(slug)
	if err != nil || profile == nil {
		http.NotFound(w, r)
		return
	}

	userID, authenticated := server.GetUserIDFromContext(r.Context())
	visibility, err := rt.db.GetUserVisibility(profile.UserID)
	if err != nil {
		http.Error(w, "Could not load profile", http.StatusInternalServerError)
		return
	}
	if visibility == "private" && (!authenticated || userID != profile.UserID) {
		http.NotFound(w, r)
		return
	}
	if !profile.IsPublic && (!authenticated || userID != profile.UserID) {
		http.NotFound(w, r)
		return
	}

	// Complete analytics writes before reading links so SQLite does not report
	// SQLITE_BUSY when the same profile request reads from the database.
	if err := rt.db.IncrementProfileViewCount(profile.ID); err != nil {
		log.Printf("failed to increment public profile view count for %s: %v", profile.ID, err)
	}
	rt.trackProfileView(r, profile.ID)

	// Fetch active links ordered by position
	links, err := rt.db.GetLinksByProfileID(profile.ID)
	if err != nil {
		log.Printf("failed to load links for public profile %s: %v", profile.ID, err)
		links = nil
	}

	// Filter to active links only
	activeLinks := make([]*store.Link, 0, len(links))
	for _, l := range links {
		if l.IsActive {
			activeLinks = append(activeLinks, l)
		}
	}

	base := newBaseData(rt, r)
	if profile.MetaTitle != "" {
		base.MetaTitle = profile.MetaTitle
	} else if profile.DisplayName != "" {
		base.MetaTitle = profile.DisplayName
	} else {
		base.MetaTitle = "@" + profile.Slug
	}
	base.MetaDescription = profile.MetaDescription
	base.OgImageURL = profile.OgImageURL

	data := ProfilePageData{
		BaseTemplateData: base,
		Profile:          profile,
		Links:            activeLinks,
		ShowUsernames:    profile.ShowUsernames,
	}

	renderTemplate(w, "profile", data)
}

// trackProfileView records a profile view in the analytics table.
func (rt *Router) trackProfileView(r *http.Request, profileID string) {
	ip := getIPAddress(r)
	ipHash := hashIP(ip)
	deviceType := detectDeviceType(r.UserAgent())
	country := rt.publicHandlers.analyticsCountry(ip)

	query := `INSERT INTO analytics (id, profile_id, event_type, ip_hash, user_agent, referrer, country, device_type, created_at)
			  VALUES (?, ?, 'view', ?, ?, ?, ?, ?, ?)`
	if rt.db.Driver == "postgres" {
		query = `INSERT INTO analytics (id, profile_id, event_type, ip_hash, user_agent, referrer, country, device_type, created_at)
				 VALUES ($1, $2, 'view', $3, $4, $5, $6, $7, $8)`
	}
	if _, err := rt.db.ExecR(query, generateUUID(), profileID, ipHash, r.UserAgent(), r.Referer(), country, deviceType, rt.db.BindTime(getCurrentTimestamp())); err != nil {
		log.Printf("failed to track profile view: %v", err)
	}
}

// ── Helpers ────────────────────────────────────────────────────────────────

func formatUptime(d time.Duration) string {
	return commonformat.CompactDuration(d)
}

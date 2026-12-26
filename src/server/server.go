package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	commonformat "github.com/webappsgo/cassocial/src/common/format"
	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/notify"
	"github.com/webappsgo/cassocial/src/scheduler"
	backupservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	appservice "github.com/webappsgo/cassocial/src/service"
	sslservice "github.com/webappsgo/cassocial/src/ssl"
)

var (
	ErrRestartRequired = errors.New("restore completed; restart required")
	ErrUpdateStaged    = errors.New("staged update requires service restart")
	ErrNoSupervisor    = errors.New("no supervising service manager is available")
)

type RestoreRequest struct {
	Filename                string
	Password                string
	ScheduledBackupPassword string
}

// Server represents the HTTP server
type Server struct {
	config                 *config.Config
	handlerCloser          interface{ Close() error }
	handlerWorkerStopper   interface{ StopWorkers() error }
	complianceReportWorker interface{ ProcessComplianceReports() error }
	databaseAnomalyApplier interface{ SetDatabaseAnomaly(store.DatabaseAnomaly) }
	runtimeLimits          atomic.Pointer[config.LimitConfig]
	runtimeLimitApplier    interface{ SetRuntimeLimits(config.LimitConfig) }
	runtimeTorApplier      interface{ SetRuntimeTorConfig(config.TorConfig) }
	runtimeURLApplier      interface {
		SetRuntimeURLConfig(string, config.URLDetectionConfig)
	}
	runtimeConfigManager     *runtimeLimitConfigManager
	runtimeConfigCancel      context.CancelFunc
	runtimeConfigDone        <-chan struct{}
	db                       *store.DB
	cache                    *CacheBackend
	httpServer               *http.Server
	httpsServer              *http.Server
	tlsConfig                *tls.Config
	HTTPSPort                int
	TLSOnly                  bool
	alpnChallenge            *sslservice.ALPNChallengeProvider
	customDomainSSL          *backupservice.CustomDomainSSLService
	customDomainVerification *backupservice.CustomDomainVerificationService
	isShuttingDown           bool
	startTime                time.Time
	scheduler                *scheduler.Scheduler
	clusterAssetSyncer       *ClusterAssetSyncer
	tor                      *TorService
	i2p                      *I2PManager
	geoip                    *GeoIP
	blocklists               *BlocklistService
	ipBlocks                 *IPBlockManager
	keyserverPublisher       *KeyserverPublisher
	keyserverPublisherErr    error
	webhookFailureGate       *notify.FailureLogGate
	logRotationHandler       func() error
	healthStats              *HealthStats
	healthProbe              *HealthProbe
	healthCancel             context.CancelFunc
	clusterAssetCancel       context.CancelFunc
	clusterAssetDone         chan struct{}
	torCancel                context.CancelFunc
	torDone                  chan struct{}
	version                  string
	remoteSourceLogger       interface{ LogWarn(string, string) }
	restoreRequests          chan RestoreRequest
	startupBannerHook        func()
	startupReadyHook         func() error
	autoInstallAllowed       bool
	stagedUpdateRestart      bool
	updateRestartRequests    chan struct{}
	restartRequests          chan struct{}
	restartSupported         bool
	degradedMaintenance      bool
	startupRecovery          func(context.Context) error
	startupDashboard         StartupMaintenanceDashboard
	startupMaintenance       *startupMaintenanceState
	startupMaintenanceSend   func([]string, string, string) error
	startupRecovered         bool
	clusterRemoved           atomic.Bool
}

type startupMaintenanceState struct {
	mu         sync.RWMutex
	reason     string
	since      time.Time
	interval   time.Duration
	maxAttempt int
	attempts   int
	last       *time.Time
	next       *time.Time
	exhausted  bool
	entered    bool
	exited     bool
}

type StartupMaintenanceDashboardData struct {
	Reason         string
	Message        string
	Since          time.Time
	Attempts       int
	Retrying       bool
	Exhausted      bool
	ContactMissing bool
}

type StartupMaintenanceDashboard func(http.ResponseWriter, *http.Request, StartupMaintenanceDashboardData)

// New creates a new server instance. The caller is responsible for building the
// http.Handler (e.g. via handler.NewRouter) and passing it in. version is the
// canonical build-info Version declared once in src/main.go (AI.md PART 26 —
// build info is embedded via -ldflags in main.go, never redeclared elsewhere).
func New(cfg *config.Config, db *store.DB, h http.Handler, version string) (*Server, error) {
	certFile, keyFile, _ := sslservice.ResolveCertificatePaths(cfg.ConfigDir, cfg.Server.FQDN, cfg.Server.SSL.Domains, cfg.Server.SSL.CertFile, cfg.Server.SSL.KeyFile, cfg.Server.SSL.LetsEncrypt.Enabled)
	cacheBackend, err := NewCacheBackend(cfg.Server.Cache, cfg.ConfigDir)
	if err != nil {
		return nil, fmt.Errorf("initialize cache backend: %w", err)
	}
	s := &Server{
		config:                cfg,
		db:                    db,
		cache:                 cacheBackend,
		startTime:             time.Now(),
		scheduler:             scheduler.New(),
		tor:                   NewTorServiceWithPaths(cfg.ConfigDir, cfg.DataDir, cfg.LogDir, cfg.Server.Port),
		i2p:                   NewI2PManager(cfg.Server.I2P, cfg.ConfigDir, cfg.DataDir, cfg.LogDir, h),
		geoip:                 NewGeoIP(cfg.DataDir),
		webhookFailureGate:    &notify.FailureLogGate{},
		version:               version,
		restoreRequests:       make(chan RestoreRequest, 1),
		updateRestartRequests: make(chan struct{}, 1),
		restartRequests:       make(chan struct{}, 1),
	}
	if limitAware, ok := h.(interface{ SetRuntimeLimits(config.LimitConfig) }); ok {
		s.runtimeLimitApplier = limitAware
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		s.handlerCloser = closer
	}
	if workerStopper, ok := h.(interface{ StopWorkers() error }); ok {
		s.handlerWorkerStopper = workerStopper
	}
	if reportWorker, ok := h.(interface{ ProcessComplianceReports() error }); ok {
		s.complianceReportWorker = reportWorker
	}
	if anomalyApplier, ok := h.(interface{ SetDatabaseAnomaly(store.DatabaseAnomaly) }); ok {
		s.databaseAnomalyApplier = anomalyApplier
	}
	if db != nil {
		db.SetDatabaseAnomalyHandler(s.handleDatabaseAnomaly)
	}
	if torAware, ok := h.(interface{ SetRuntimeTorConfig(config.TorConfig) }); ok {
		s.runtimeTorApplier = torAware
		s.runtimeTorApplier.SetRuntimeTorConfig(cfg.Tor)
	}
	if urlAware, ok := h.(interface {
		SetRuntimeURLConfig(string, config.URLDetectionConfig)
	}); ok {
		s.runtimeURLApplier = urlAware
		urlAware.SetRuntimeURLConfig(cfg.Server.PublicOrigin, cfg.Server.URLDetection)
	}
	if torServiceAware, ok := h.(interface{ SetTorService(*TorService) }); ok {
		torServiceAware.SetTorService(s.tor)
	}
	s.tor.Configure(cfg.Tor)
	s.ApplyRuntimeLimits(cfg.Limit)
	if cfg.ConfigDir != "" {
		s.runtimeConfigManager, err = newRuntimeLimitConfigManager(cfg, db, s.ApplyRuntimeLimits, s.ApplyRuntimeTorConfig)
		if err != nil {
			return nil, fmt.Errorf("initialize runtime configuration reload: %w", err)
		}
		if s.runtimeURLApplier != nil {
			s.runtimeConfigManager.applyURL = s.runtimeURLApplier.SetRuntimeURLConfig
		}
		if restartStatusAware, ok := h.(interface{ SetRestartStatusProvider(func() (bool, []string)) }); ok {
			restartStatusAware.SetRestartStatusProvider(s.runtimeConfigManager.PendingRestart)
		}
	}
	if sourceLogger, ok := h.(interface{ LogWarn(string, string) }); ok {
		s.remoteSourceLogger = sourceLogger
	}
	s.healthProbe = NewHealthProbe(db, cfg.DataDir, s.scheduler)
	s.customDomainVerification, err = backupservice.NewCustomDomainVerificationService(cfg, db)
	if err != nil {
		return nil, fmt.Errorf("initialize custom-domain verification: %w", err)
	}
	s.healthProbe.SetCacheHealthProvider(cacheBackend)
	if cacheAware, ok := h.(interface{ SetCacheBackend(Cache) }); ok {
		cacheAware.SetCacheBackend(cacheBackend)
	}
	s.healthProbe.Refresh(context.Background())
	if healthProbeAware, ok := h.(interface{ SetHealthProbe(*HealthProbe) }); ok {
		healthProbeAware.SetHealthProbe(s.healthProbe)
	}
	s.customDomainSSL = backupservice.NewCustomDomainSSLService(cfg, db, nil)
	if cfg.Server.SSL.Enabled {
		s.alpnChallenge = sslservice.NewALPNChallengeProvider()
		s.customDomainSSL = backupservice.NewCustomDomainSSLService(cfg, db, s.alpnChallenge)
		s.tlsConfig = sslservice.ServerTLSConfigWithSelector(cfg.Server.SSL.MinVersion, certFile, keyFile, s.alpnChallenge, s.customDomainSSL.SelectCertificate)
		if cfg.Server.PortPair {
			s.HTTPSPort = cfg.Server.HTTPSPort
		} else {
			s.HTTPSPort = cfg.Server.Port
			s.TLSOnly = true
		}
	}
	if s.customDomainSSL != nil {
		if setter, ok := h.(interface {
			SetCustomDomainSSLService(*backupservice.CustomDomainSSLService)
		}); ok {
			setter.SetCustomDomainSSLService(s.customDomainSSL)
		}
	}
	s.ipBlocks = NewIPBlockManager(db)
	firstBlockDuration, _ := time.ParseDuration(cfg.Server.Security.IPBlock.FirstDuration)
	maximumBlockDuration, _ := time.ParseDuration(cfg.Server.Security.IPBlock.MaxDuration)
	s.ipBlocks.Configure(cfg.Server.Security.IPBlock.Enabled, cfg.Server.Security.IPBlock.Escalation, firstBlockDuration, maximumBlockDuration)
	s.keyserverPublisher, s.keyserverPublisherErr = NewKeyserverPublisher(cfg.ConfigDir, nil)
	if s.keyserverPublisher != nil {
		s.keyserverPublisher.client = s.tor.NewOutboundHTTPClient(20*time.Second, nil)
	}
	if checker, ok := h.(interface{ IPAllowlisted(netip.Addr) bool }); ok {
		s.ipBlocks.Allowlisted = checker.IPAllowlisted
	}
	if setter, ok := h.(interface{ SetIPBlockManager(*IPBlockManager) }); ok {
		setter.SetIPBlockManager(s.ipBlocks)
	}
	if schedulerAware, ok := h.(interface{ SetScheduler(*scheduler.Scheduler) }); ok {
		schedulerAware.SetScheduler(s.scheduler)
	}
	if keyserverAware, ok := h.(interface {
		SetKeyserverPublisher(*KeyserverPublisher, error)
	}); ok {
		keyserverAware.SetKeyserverPublisher(s.keyserverPublisher, s.keyserverPublisherErr)
	}

	addr := fmt.Sprintf("%s:%d", cfg.Server.Address, cfg.Server.Port)
	s.httpServer = &http.Server{
		Addr:         addr,
		Handler:      h,
		ReadTimeout:  configuredLimitDuration(cfg.Limit.ReadTimeout, 30*time.Second),
		WriteTimeout: configuredLimitDuration(cfg.Limit.WriteTimeout, 30*time.Second),
		IdleTimeout:  configuredLimitDuration(cfg.Limit.IdleTimeout, 120*time.Second),
	}
	if cfg.Server.SSL.Enabled && !s.TLSOnly {
		s.httpsServer = &http.Server{
			Addr:         fmt.Sprintf("%s:%d", cfg.Server.Address, s.HTTPSPort),
			Handler:      h,
			ReadTimeout:  configuredLimitDuration(cfg.Limit.ReadTimeout, 30*time.Second),
			WriteTimeout: configuredLimitDuration(cfg.Limit.WriteTimeout, 30*time.Second),
			IdleTimeout:  configuredLimitDuration(cfg.Limit.IdleTimeout, 120*time.Second),
			TLSConfig:    s.tlsConfig,
		}
	}
	if s.httpsServer != nil {
		if redirector, ok := h.(interface{ HTTPRedirectHandler(int) http.Handler }); ok {
			s.httpServer.Handler = redirector.HTTPRedirectHandler(s.HTTPSPort)
		}
	}
	baseHandler := s.httpServer.Handler
	if baseHandler == nil {
		baseHandler = http.DefaultServeMux
	}
	guardClusterRemoval := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.clusterRemoved.Load() {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "60")
				http.Error(w, commonI18n.Translate(startupMaintenanceLanguage(s.config, r), "cluster.node_removed"), http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	s.httpServer.Handler = guardClusterRemoval(baseHandler)
	s.tor.SetBackendHandler(s.httpServer.Handler)
	if s.httpsServer != nil {
		httpsBaseHandler := s.httpsServer.Handler
		if httpsBaseHandler == nil {
			httpsBaseHandler = http.DefaultServeMux
		}
		s.httpsServer.Handler = guardClusterRemoval(httpsBaseHandler)
	}
	if previous, err := loadStartupMaintenanceState(cfg); err != nil {
		log.Printf("ERROR: could not load persisted maintenance state: %v", err)
	} else if previous != nil && previous.entered && !previous.exited {
		s.startupMaintenance = previous
		s.recordStartupMaintenanceExited("operator_restart", "healthy")
	}

	BindClusterConfigWriter(cfg, db)
	if workerStarter, ok := h.(interface{ StartWorkers() error }); ok {
		if err := workerStarter.StartWorkers(); err != nil {
			if closer, ok := h.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
			if cacheBackend != nil {
				_ = cacheBackend.Close()
			}
			return nil, fmt.Errorf("start HTTP handler workers: %w", err)
		}
	}
	return s, nil
}

// ApplyRuntimeLimits atomically publishes body-size and concurrency limits to
// handlers for requests that begin after this call.
func (s *Server) ApplyRuntimeLimits(limits config.LimitConfig) {
	if s == nil {
		return
	}
	snapshot := limits.Clone()
	s.runtimeLimits.Store(&snapshot)
	if s.runtimeLimitApplier != nil {
		s.runtimeLimitApplier.SetRuntimeLimits(snapshot)
	}
}

func (s *Server) ApplyRuntimeTorConfig(torConfig config.TorConfig) error {
	if s == nil {
		return fmt.Errorf("server is required to apply Tor configuration")
	}
	if s.tor != nil {
		s.tor.Configure(torConfig)
	}
	if s.runtimeTorApplier != nil {
		s.runtimeTorApplier.SetRuntimeTorConfig(torConfig)
	}
	return nil
}

// NewStartupMaintenanceServer creates the listener used while the database or
// its schema is unavailable. It intentionally needs no database-backed services.
func NewStartupMaintenanceServer(cfg *config.Config, version, reason string) (*Server, error) {
	interval, err := time.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval)
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	if reason == "" {
		reason = "database_connection"
	}
	now := time.Now().UTC()
	if previous, loadErr := loadStartupMaintenanceState(cfg); loadErr == nil && previous != nil && previous.entered && !previous.exited {
		now = previous.since
		if reason == "database_connection" || reason == "" {
			reason = previous.reason
		}
	}
	next := now.Add(interval)
	state := &startupMaintenanceState{
		reason: reason, since: now, interval: interval,
		maxAttempt: cfg.Server.Maintenance.SelfHealing.MaxAttempts, next: &next,
	}
	if state.maxAttempt < 0 {
		state.maxAttempt = 0
	}
	s := &Server{
		config: cfg, version: version, startTime: now, startupMaintenance: state,
		degradedMaintenance: true,
	}
	handler := http.HandlerFunc(s.serveStartupMaintenance)
	s.httpServer = &http.Server{
		Addr: fmt.Sprintf("%s:%d", cfg.Server.Address, cfg.Server.Port), Handler: handler,
		ReadTimeout:  configuredLimitDuration(cfg.Limit.ReadTimeout, 30*time.Second),
		WriteTimeout: configuredLimitDuration(cfg.Limit.WriteTimeout, 30*time.Second),
		IdleTimeout:  configuredLimitDuration(cfg.Limit.IdleTimeout, 120*time.Second),
	}
	if cfg.Server.SSL.Enabled {
		certFile, keyFile, _ := sslservice.ResolveCertificatePaths(cfg.ConfigDir, cfg.Server.FQDN, cfg.Server.SSL.Domains, cfg.Server.SSL.CertFile, cfg.Server.SSL.KeyFile, cfg.Server.SSL.LetsEncrypt.Enabled)
		s.tlsConfig = sslservice.ServerTLSConfig(cfg.Server.SSL.MinVersion, certFile, keyFile, nil)
		s.HTTPSPort = cfg.Server.HTTPSPort
		if !cfg.Server.PortPair {
			s.HTTPSPort = cfg.Server.Port
			s.TLSOnly = true
		}
		if !s.TLSOnly {
			s.httpsServer = &http.Server{
				Addr: fmt.Sprintf("%s:%d", cfg.Server.Address, s.HTTPSPort), Handler: handler,
				ReadTimeout:  configuredLimitDuration(cfg.Limit.ReadTimeout, 30*time.Second),
				WriteTimeout: configuredLimitDuration(cfg.Limit.WriteTimeout, 30*time.Second),
				IdleTimeout:  configuredLimitDuration(cfg.Limit.IdleTimeout, 120*time.Second),
				TLSConfig:    s.tlsConfig,
			}
		}
	}
	return s, nil
}

func configuredLimitDuration(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

// SetGeoIPService shares the router's reader with scheduled database refreshes.
func (s *Server) SetGeoIPService(geoip *GeoIP) {
	if geoip != nil {
		geoip.SetHTTPClient(s.tor.NewOutboundHTTPClient(10*time.Minute, nil))
		s.geoip = geoip
	}
}

// SetBlocklistService shares the router's lookup with scheduled source refreshes.
func (s *Server) SetBlocklistService(blocklists *BlocklistService) {
	if blocklists != nil {
		blocklists.SetOutboundTransport(s.tor.NewOutboundHTTPClient(2*time.Minute, nil).Transport)
		s.blocklists = blocklists
	}
}

func (s *Server) SetHealthStats(stats *HealthStats) {
	s.healthStats = stats
}

func (s *Server) I2PManager() *I2PManager { return s.i2p }

func (s *Server) TorService() *TorService { return s.tor }

func (s *Server) IPBlockManager() *IPBlockManager { return s.ipBlocks }

// SetLogRotationHandler connects the router-owned logger to the built-in scheduler.
func (s *Server) SetLogRotationHandler(handler func() error) {
	s.logRotationHandler = handler
}

// RequestRestore queues one verified live restore for shutdown and restart.
func (s *Server) RequestRestore(request RestoreRequest) error {
	select {
	case s.restoreRequests <- request:
		return nil
	default:
		return fmt.Errorf("a restore is already in progress")
	}
}

// SetStartupReadyHook runs once after the listeners and local health checks are ready.
func (s *Server) SetStartupReadyHook(hook func() error) {
	s.startupReadyHook = hook
}

// SetStartupBannerHook runs once after the server listeners are launched.
func (s *Server) SetStartupBannerHook(hook func()) {
	s.startupBannerHook = hook
}

func (s *Server) SetAutoInstallPolicy(allowed, restartAfterStage bool) {
	s.autoInstallAllowed = allowed
	s.stagedUpdateRestart = restartAfterStage
}

func (s *Server) SetRestartSupported(supported bool) {
	s.restartSupported = supported
}

// RequestRestart queues a supervised restart after the active request returns.
func (s *Server) RequestRestart() error {
	if !s.restartSupported {
		return ErrNoSupervisor
	}
	select {
	case s.restartRequests <- struct{}{}:
		return nil
	default:
		return errors.New("a server restart is already pending")
	}
}

// Start starts the HTTP server with graceful shutdown
func (s *Server) Start() error {
	return s.StartWithListener(nil)
}

func (s *Server) StartDegradedMaintenance() error {
	s.degradedMaintenance = true
	return s.Start()
}

// StartStartupMaintenance keeps the health listener available while retrying
// database connection and schema initialization in the current process.
func (s *Server) StartStartupMaintenance(listener, httpsListener net.Listener, serviceSignals <-chan os.Signal, recover func(context.Context) error) (bool, error) {
	if s.startupMaintenance == nil || recover == nil {
		return false, errors.New("startup maintenance recovery is not configured")
	}
	s.startupRecovery = recover
	s.recordStartupMaintenanceEntered()
	err := s.StartWithListenersAndSignals(listener, httpsListener, serviceSignals)
	return s.startupRecovered, err
}

func (s *Server) SetStartupMaintenanceDashboard(dashboard StartupMaintenanceDashboard) {
	s.startupDashboard = dashboard
}

// StartWithListener starts the server using a socket bound during privileged startup.
func (s *Server) StartWithListener(listener net.Listener) error {
	return s.StartWithListenerAndSignals(listener, nil)
}

// StartWithListenerAndSignals starts the server with optional platform service stop signals.
func (s *Server) StartWithListenerAndSignals(listener net.Listener, serviceSignals <-chan os.Signal) error {
	return s.StartWithListenersAndSignals(listener, nil, serviceSignals)
}

// StartWithListenersAndSignals starts the HTTP and optional HTTPS listeners.
func (s *Server) StartWithListenersAndSignals(listener, httpsListener net.Listener, serviceSignals <-chan os.Signal) error {
	log.Printf("Starting Cassocial on %s", s.httpServer.Addr)
	if listener == nil {
		var err error
		address := s.httpServer.Addr
		if s.TLSOnly {
			address = fmt.Sprintf("%s:%d", s.config.Server.Address, s.HTTPSPort)
		}
		listener, err = net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("server listen failed: %w", err)
		}
	}
	defer func() {
		if err := listener.Close(); err != nil {
			log.Printf("HTTP listener close error: %v", err)
		}
	}()
	if s.httpsServer != nil {
		if httpsListener == nil {
			var err error
			httpsListener, err = net.Listen("tcp", s.httpsServer.Addr)
			if err != nil {
				return fmt.Errorf("HTTPS listen failed: %w", err)
			}
		}
		defer func() {
			if err := httpsListener.Close(); err != nil {
				log.Printf("HTTPS listener close error: %v", err)
			}
		}()
	}
	if s.degradedMaintenance {
		return s.serveDegradedMaintenance(listener, httpsListener, serviceSignals)
	}

	// Register and start the built-in scheduler (AI.md PART 19 - the ONLY
	// mechanism for background tasks; no external cron under any circumstance).
	if err := s.configureSchedulerPersistence(); err != nil {
		return fmt.Errorf("configure scheduler persistence: %w", err)
	}
	tasks := scheduler.NewTasks(s.config, s.db)
	if s.complianceReportWorker != nil {
		tasks.SetTaskHandler("compliance_report_worker", s.complianceReportWorker.ProcessComplianceReports)
	}
	mailURL, _ := config.BuildStartupURL(s.config, "")
	breachMailer := NewMailerFromConfig(s.config, s.config.Cassocial.SiteName, strings.TrimRight(mailURL, "/"))
	tasks.SetTaskHandler("notification_queue", func() error {
		return s.deliverQueuedBreachNotifications(context.Background(), breachMailer, strings.TrimRight(mailURL, "/"))
	})
	if !strings.EqualFold(s.db.Driver, "sqlite") && !strings.EqualFold(s.db.Driver, "libsql") {
		assetSyncer, err := NewClusterAssetSyncer(s.db, s.config.DataDir, s.config.Cluster.NodeID)
		if err != nil {
			return fmt.Errorf("initialize cluster asset synchronization: %w", err)
		}
		s.clusterAssetSyncer = assetSyncer
		tasks.SetTaskHandler("cluster_config_sync", func() error {
			return SynchronizeClusterConfig(context.Background(), s.db, s.config)
		})
		systemCollector := NewClusterSystemCollector(s.config.DataDir)
		heartbeatCollector := &ClusterHeartbeatCollector{
			DB: s.db, Config: s.config, Version: s.version, CommitHash: BuildCommitID,
			StartedAt: s.startTime, CollectSystemInfo: systemCollector.Collect,
			Health: func() HealthChecks {
				checks, _ := s.healthProbe.Snapshot()
				return checks
			},
			Tor: s.tor.HealthFeature,
		}
		tasks.SetTaskHandler("cluster_heartbeat", func() error {
			err := heartbeatCollector.Publish(context.Background())
			if !errors.Is(err, ErrClusterHeartbeatNodeRemoved) {
				return err
			}
			if s.clusterRemoved.Swap(true) {
				return nil
			}
			go s.scheduler.Stop()
			if cleanupErr := backupservice.CompletePrunedClusterRemoval(s.config.ConfigDir, s.config.LogDir, s.config.Cluster.NodeID); cleanupErr != nil {
				return fmt.Errorf("cluster node was pruned and local cleanup failed: %w", cleanupErr)
			}
			return errors.New("cluster node was pruned; requests are blocked until it is rejoined or reverted by an operator")
		})
		tasks.SetTaskHandler("cluster_prune", func() error {
			threshold, err := config.ParseClusterPruneAfter(s.config.Cluster.PruneAfter)
			if err != nil {
				return fmt.Errorf("parse cluster prune threshold: %w", err)
			}
			pruned, err := s.db.PruneStaleClusterNodes(context.Background(), s.config.Cluster.NodeID, threshold, time.Now().UTC())
			if err != nil {
				return err
			}
			for _, node := range pruned {
				log.Printf("WARN: cluster node pruned node_id=%s last_heartbeat=%s threshold=%s", node.ID, node.LastHeartbeat.UTC().Format(time.RFC3339), threshold)
			}
			return nil
		})
	}
	tasks.SetTaskHandler("public_ip_refresh", s.refreshPublicIPs)
	tasks.SetTaskHandler("custom_domain_ssl_renewal", func() error {
		return s.customDomainSSL.RenewExpiring(context.Background(), 100)
	})
	tasks.SetTaskHandler("custom_domain_verification", func() error {
		return s.customDomainVerification.VerifyPending(context.Background(), 100)
	})
	tasks.SetTaskHandler("custom_domain_cleanup", func() error {
		return s.customDomainVerification.CleanupExpired(context.Background(), 500)
	})
	if auditHandler, ok := s.httpServer.Handler.(interface {
		AuditPrivacyRequest(store.UserDataRequest, string) error
	}); ok {
		tasks.SetPrivacyAudit(auditHandler.AuditPrivacyRequest)
	}
	if auditHandler, ok := s.httpServer.Handler.(interface{ AuditModeratedUserPurge(string) }); ok {
		tasks.SetModerationPurgeAudit(auditHandler.AuditModeratedUserPurge)
	}
	if s.config.Server.SSL.Enabled {
		tasks.SetSSLRenewer(s.CheckCertificateRenewal)
	}
	nvdUpdater := NewNVDUpdater(s.config.DataDir, s.config.Data.CVE.Source, nil)
	nvdUpdater.Client = s.tor.NewOutboundHTTPClient(5*time.Minute, nil)
	if sourceLogger, ok := s.httpServer.Handler.(interface{ LogWarn(string, string) }); ok {
		nvdUpdater.SetLogger(sourceLogger)
	}
	trivyUpdater := NewTrivyUpdater(s.config.DataDir, s.config.Data.Trivy.Source, nil)
	trivyUpdater.Client = s.tor.NewOutboundHTTPClient(5*time.Minute, nil)
	if sourceLogger, ok := s.httpServer.Handler.(interface{ LogWarn(string, string) }); ok {
		trivyUpdater.SetLogger(sourceLogger)
	}
	updateSecurityDatabases := func() error {
		defer s.healthProbe.Refresh(context.Background())
		var updateErrors []error
		if err := nvdUpdater.Update(context.Background()); err != nil {
			updateErrors = append(updateErrors, fmt.Errorf("update NVD CVE data: %w", err))
		}
		if s.config.Data.Trivy.Enabled {
			if err := trivyUpdater.Update(context.Background()); err != nil {
				updateErrors = append(updateErrors, fmt.Errorf("update Trivy database: %w", err))
			}
		}
		return errors.Join(updateErrors...)
	}
	tasks.SetTaskHandler("cve_update", updateSecurityDatabases)
	tasks.SetTaskHandler("update_check", func() error {
		return s.CheckForUpdates(context.Background())
	})
	if NVDHealthCheck(s.config.DataDir, time.Now().UTC()) != "ok" || s.config.Data.Trivy.Enabled && TrivyHealthCheck(s.config.DataDir, time.Now().UTC()) != "ok" {
		go func() {
			if err := updateSecurityDatabases(); err != nil {
				log.Printf("Warning: initial security database update failed; any last-good data remains in use: %v", err)
			}
		}()
	}
	tasks.SetGeoIPUpdater(func() error {
		err := s.geoip.DownloadDatabase()
		s.healthProbe.Refresh(context.Background())
		return err
	})
	if s.blocklists != nil {
		tasks.SetBlocklistUpdater(func() error {
			err := s.blocklists.Update(context.Background())
			s.healthProbe.Refresh(context.Background())
			return err
		})
	}
	tasks.SetTaskHandler("ip_block_cleanup", func() error {
		_, err := s.ipBlocks.CleanupExpired(context.Background())
		return err
	})
	tasks.SetTaskHandler("keyserver_retry", func() error {
		if s.keyserverPublisherErr != nil {
			return fmt.Errorf("load keyserver retry state: %w", s.keyserverPublisherErr)
		}
		retryErr := s.keyserverPublisher.RetryDue(context.Background())
		metadata, err := backupservice.LoadPGPKeypairMetadata(s.db)
		if errors.Is(err, sql.ErrNoRows) {
			return retryErr
		}
		if err != nil {
			return errors.Join(retryErr, fmt.Errorf("load PGP key metadata after keyserver retry: %w", err))
		}
		if err := s.db.SetSecurityPGPPublishedKeyservers(metadata.Fingerprint, s.keyserverPublisher.PublishedKeyserverRecords(metadata.Fingerprint)); err != nil {
			return errors.Join(retryErr, fmt.Errorf("synchronize PGP keyserver publication metadata: %w", err))
		}
		return retryErr
	})
	tasks.SetTaskHandler("contact_webhook_retry", s.retryContactWebhooks)
	tasks.SetTaskHandler("health_probe", func() error {
		s.healthProbe.Refresh(context.Background())
		return nil
	})
	tasks.SetTaskHandler("healthcheck_self", func() error {
		if err := s.db.Ping(); err != nil {
			return fmt.Errorf("database health check failed: %w", err)
		}
		if s.healthStats != nil {
			if err := s.healthStats.Refresh(); err != nil {
				return fmt.Errorf("refresh health statistics: %w", err)
			}
		}
		return nil
	})
	if s.logRotationHandler != nil {
		tasks.SetTaskHandler("log_rotation", s.logRotationHandler)
	}
	if s.config.Server.I2P.Enabled {
		tasks.SetTaskHandler("i2p_health", func() error {
			status := s.i2p.HealthFeature()
			state, _ := status["status"].(string)
			if state != "healthy" {
				s.i2p.Restart()
				return fmt.Errorf("I2P health is %s; restart requested", state)
			}
			return nil
		})
	}
	if s.tor.IsEnabled() {
		tasks.SetTaskHandler("tor_health", func() error {
			feature := s.tor.HealthFeature()
			if feature.Status != "healthy" {
				return fmt.Errorf("tor health is %s", feature.Status)
			}
			return nil
		})
	}
	if s.geoip.IsStale() {
		go func() {
			if err := s.geoip.DownloadDatabase(); err != nil {
				log.Printf("Warning: GeoIP database update failed; country lookups will fail open: %v", err)
			}
			s.healthProbe.Refresh(context.Background())
		}()
	}
	if s.blocklists != nil && s.config.Server.Security.Blocklists.Enabled && s.config.Server.Security.Blocklists.AutoUpdate {
		go func() {
			if err := s.blocklists.Update(context.Background()); err != nil {
				log.Printf("Warning: blocklist update failed; retaining last good lists: %v", err)
			}
			s.healthProbe.Refresh(context.Background())
		}()
	}
	if err := tasks.RegisterAllTasks(s.scheduler); err != nil {
		return fmt.Errorf("failed to register scheduled tasks: %w", err)
	}
	s.scheduler.Start()
	if s.runtimeConfigManager != nil {
		runtimeContext, cancelRuntime := context.WithCancel(context.Background())
		s.runtimeConfigCancel = cancelRuntime
		s.runtimeConfigDone = s.runtimeConfigManager.Start(runtimeContext)
	}
	s.startClusterAssetWatcher()
	s.healthProbe.Refresh(context.Background())
	if err := s.scheduler.RunTaskNow("public_ip_refresh"); err != nil {
		log.Printf("Warning: initial public IP refresh could not start: %v", err)
	}
	if s.healthStats != nil {
		statsContext, cancelStats := context.WithCancel(context.Background())
		s.healthCancel = cancelStats
		go s.healthStats.Run(statsContext)
	}

	// Auto-enable the Tor hidden service if the tor binary is present
	// (AI.md PART 32 - no enable/disable toggle, app owns the process lifecycle).
	torContext, cancelTor := context.WithCancel(context.Background())
	s.torCancel = cancelTor
	s.torDone = make(chan struct{})
	go func() { defer close(s.torDone); s.tor.Run(torContext) }()
	s.i2p.Start()

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)

	// Start server in goroutine
	errChan := make(chan error, 1)
	go func() {
		serveListener := listener
		if s.config.Server.SSL.Enabled {
			if s.TLSOnly {
				serveListener = tls.NewListener(listener, s.tlsConfig)
			}
		}
		serveListener = s.wrapRuntimeLimitListener(serveListener, s.httpServer)
		if err := s.httpServer.Serve(serveListener); err != nil && err != http.ErrServerClosed {
			errChan <- err
		}
	}()
	if s.httpsServer != nil {
		go func() {
			serveListener := s.wrapRuntimeLimitListener(tls.NewListener(httpsListener, s.tlsConfig), s.httpsServer)
			if err := s.httpsServer.Serve(serveListener); err != nil && err != http.ErrServerClosed {
				errChan <- err
			}
		}()
	}
	if s.config.Server.SSL.LetsEncrypt.Enabled {
		certFile, _, _ := sslservice.ResolveCertificatePaths(s.config.ConfigDir, s.config.Server.FQDN, s.config.Server.SSL.Domains, s.config.Server.SSL.CertFile, s.config.Server.SSL.KeyFile, true)
		if _, err := os.Stat(certFile); os.IsNotExist(err) {
			go func() {
				if err := s.RenewCertificate(); err != nil {
					log.Printf("ERROR: initial ACME certificate issuance failed (ACME_ERROR)")
				}
			}()
		}
	}
	if s.startupBannerHook != nil {
		s.startupBannerHook()
	}

	if s.startupReadyHook != nil {
		deadline := time.NewTimer(60 * time.Second)
		ticker := time.NewTicker(time.Second)
		for {
			if s.getHealthStatus().Status == "healthy" {
				if err := s.startupReadyHook(); err != nil {
					ticker.Stop()
					deadline.Stop()
					return fmt.Errorf("write update readiness marker: %w", err)
				}
				break
			}
			select {
			case <-deadline.C:
				ticker.Stop()
				return errors.New("server did not pass local readiness within 60 seconds")
			case <-ticker.C:
			}
		}
		ticker.Stop()
		deadline.Stop()
	}

	// Wait for shutdown signal or error
	select {
	case err := <-errChan:
		return fmt.Errorf("server error: %w", err)
	case sig := <-sigChan:
		log.Printf("Received signal %v, starting graceful shutdown...", sig)
		if request, ok := s.pendingRestore(); ok {
			return s.restoreAndRestart(request)
		}
		return s.Shutdown()
	case sig := <-serviceSignals:
		log.Printf("Received service stop signal %v, starting graceful shutdown...", sig)
		if request, ok := s.pendingRestore(); ok {
			return s.restoreAndRestart(request)
		}
		return s.Shutdown()
	case request := <-s.restoreRequests:
		return s.restoreAndRestart(request)
	case <-s.updateRestartRequests:
		log.Printf("A verified server update is staged; shutting down for the service restart")
		if err := s.Shutdown(); err != nil {
			return fmt.Errorf("shutdown for staged update: %w", err)
		}
		return ErrUpdateStaged
	case <-s.restartRequests:
		if err := s.Shutdown(); err != nil {
			return fmt.Errorf("shutdown for requested restart: %w", err)
		}
		return ErrRestartRequired
	}
}

func (s *Server) serveDegradedMaintenance(listener, httpsListener net.Listener, serviceSignals <-chan os.Signal) error {
	log.Printf("Starting in degraded maintenance mode")
	errChan := make(chan error, 2)
	go func() {
		if err := s.httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			errChan <- err
		}
	}()
	if s.httpsServer != nil {
		go func() {
			if err := s.httpsServer.Serve(tls.NewListener(httpsListener, s.tlsConfig)); err != nil && err != http.ErrServerClosed {
				errChan <- err
			}
		}()
	}
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigChan)
	if s.startupRecovery != nil {
		return s.serveStartupRecovery(serviceSignals, errChan, sigChan)
	}
	select {
	case err := <-errChan:
		return fmt.Errorf("degraded maintenance server error: %w", err)
	case sig := <-sigChan:
		log.Printf("Received signal %v, stopping degraded maintenance server", sig)
	case sig := <-serviceSignals:
		log.Printf("Received service stop signal %v, stopping degraded maintenance server", sig)
	}
	return s.shutdownDegradedMaintenance()
}

func (s *Server) serveStartupRecovery(serviceSignals <-chan os.Signal, errChan <-chan error, sigChan <-chan os.Signal) error {
	state := s.startupMaintenance
	state.mu.RLock()
	interval := state.interval
	state.mu.RUnlock()
	retryTimer := time.NewTimer(interval)
	defer retryTimer.Stop()
	recoveryCtx, cancelRecovery := context.WithCancel(context.Background())
	defer cancelRecovery()
	recoveryResults := make(chan error, 1)
	recovering := false
	for {
		select {
		case err := <-errChan:
			return fmt.Errorf("degraded maintenance server error: %w", err)
		case sig := <-sigChan:
			log.Printf("Received signal %v, stopping degraded maintenance server", sig)
			return s.shutdownDegradedMaintenance()
		case sig := <-serviceSignals:
			log.Printf("Received service stop signal %v, stopping degraded maintenance server", sig)
			return s.shutdownDegradedMaintenance()
		case <-retryTimer.C:
			if recovering || s.startupAttemptLimitReached() {
				continue
			}
			recovering = true
			s.recordStartupRecoveryAttempt()
			go func() { recoveryResults <- s.startupRecovery(recoveryCtx) }()
		case recoveryErr := <-recoveryResults:
			recovering = false
			if recoveryErr == nil {
				s.startupRecovered = true
				log.Printf("Database recovered and schema is ready; leaving startup maintenance")
				s.recordStartupMaintenanceExited("self_healing", "healthy")
				return s.shutdownDegradedMaintenance()
			}
			log.Printf("WARN: database startup self-healing attempt failed: %v", recoveryErr)
			s.recordStartupRecoveryFailure()
			if !s.startupAttemptLimitReached() {
				retryTimer.Reset(interval)
			}
		}
	}
}

func (s *Server) recordStartupMaintenanceEntered() {
	if s.config == nil || s.startupMaintenance == nil {
		return
	}
	state := s.startupMaintenance
	state.mu.Lock()
	if state.entered {
		state.mu.Unlock()
		return
	}
	state.entered = true
	reason, since := state.reason, state.since
	state.mu.Unlock()
	if err := persistStartupMaintenanceState(s.config, state); err != nil {
		log.Printf("ERROR: could not persist maintenance entry state: %v", err)
	}
	s.logStartupMaintenanceAudit("server.maintenance_entered", map[string]any{
		"reason": reason, "since": since.UTC().Format(time.RFC3339),
	})
	if !s.config.Server.Maintenance.Notify.OnEnter {
		return
	}
	siteName := startupMaintenanceSiteName(s.config)
	email := appservice.MaintenanceEnteredEmail(siteName, s.config.Server.I18N.DefaultLanguage, reason, since)
	formattedSince := startupMaintenanceTimestamp(since, s.config.Server.I18N.DefaultLanguage)
	email.TextBody = strings.ReplaceAll(email.TextBody, since.UTC().Format(time.RFC3339), formattedSince)
	values := map[string]string{"app_name": siteName, "reason": reason, "since": formattedSince}
	s.sendStartupMaintenanceEmail("maintenance_entered", email, values)
}

func (s *Server) recordStartupMaintenanceExited(cause, status string) {
	if s.config == nil {
		return
	}
	if state := s.startupMaintenance; state != nil {
		state.mu.Lock()
		if state.exited {
			state.mu.Unlock()
			return
		}
		state.exited = true
		reason, since := state.reason, state.since
		state.mu.Unlock()
		if err := persistStartupMaintenanceState(s.config, state); err != nil {
			log.Printf("ERROR: could not persist maintenance exit claim: %v", err)
		}
		s.finishStartupMaintenanceExit(cause, status, reason, since)
		return
	}
	s.finishStartupMaintenanceExit(cause, status, "", time.Time{})
}

func (s *Server) finishStartupMaintenanceExit(cause, status, reason string, since time.Time) {
	recoveredAt := time.Now().UTC()
	duration := time.Duration(0)
	if !since.IsZero() && recoveredAt.After(since) {
		duration = recoveredAt.Sub(since)
	}
	s.logStartupMaintenanceAudit("server.maintenance_exited", map[string]any{
		"cause": cause, "reason": reason, "since": since.UTC().Format(time.RFC3339),
		"duration": duration.String(), "recovered_at": recoveredAt.Format(time.RFC3339), "status": status,
	})
	if !s.config.Server.Maintenance.Notify.OnExit {
		return
	}
	siteName := startupMaintenanceSiteName(s.config)
	email := appservice.MaintenanceRecoveredEmail(siteName, s.config.Server.I18N.DefaultLanguage, cause, status, recoveredAt)
	formattedRecovery := startupMaintenanceTimestamp(recoveredAt, s.config.Server.I18N.DefaultLanguage)
	email.TextBody = strings.ReplaceAll(email.TextBody, recoveredAt.Format(time.RFC3339), formattedRecovery)
	values := map[string]string{
		"app_name": siteName, "cause": cause,
		"recovered_at": formattedRecovery, "status": status,
	}
	s.sendStartupMaintenanceEmail("maintenance_recovered", email, values)
}

func startupMaintenanceTimestamp(value time.Time, locale string) string {
	zone := strings.TrimSpace(os.Getenv("TZ"))
	if zone == "" {
		zone = "America/New_York"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	return commonI18n.FormatTimeInZone(value, locale, location)
}

func startupMaintenanceSiteName(cfg *config.Config) string {
	if cfg != nil {
		if siteName := strings.TrimSpace(cfg.Server.Branding.Title); siteName != "" {
			return siteName
		}
	}
	return "Cassocial"
}

func (s *Server) logStartupMaintenanceAudit(event string, details map[string]any) {
	if s.config == nil || strings.TrimSpace(s.config.LogDir) == "" {
		log.Printf("ERROR: %s audit event could not be persisted because the log directory is unavailable", event)
		return
	}
	logger, err := NewLogger(s.config.LogDir, s.config.Logging.Format)
	if err != nil {
		log.Printf("ERROR: %s audit event could not be persisted: %v", event, err)
		return
	}
	logger.LogAudit("", event, "server", details)
	if err := logger.Close(); err != nil {
		log.Printf("ERROR: could not close startup audit logger: %v", err)
	}
}

func (s *Server) sendStartupMaintenanceEmail(name string, email *appservice.EmailTemplate, values map[string]string) {
	recipient := strings.TrimSpace(s.config.Server.Contact.Admin.Email)
	if recipient == "" {
		log.Printf("ERROR: %s email not sent because contact.admin.email is empty", name)
		return
	}
	siteName := strings.TrimSpace(s.config.Server.Branding.Title)
	if siteName == "" {
		siteName = "Cassocial"
	}
	email.TextBody = startupMaintenanceEmailBody(s.config, name, email.TextBody, values)
	if s.startupMaintenanceSend != nil {
		if err := s.startupMaintenanceSend([]string{recipient}, email.Subject, email.TextBody); err != nil {
			log.Printf("ERROR: %s email delivery failed: %v", name, err)
		}
		return
	}
	mailer := NewStartupMailerFromConfig(s.config, siteName, "")
	if mailer == nil || !mailer.IsEnabled() {
		log.Printf("WARN: %s email not sent because SMTP is unavailable", name)
		return
	}
	if err := mailer.SendPlainText([]string{recipient}, email.Subject, email.TextBody); err != nil {
		log.Printf("ERROR: %s email delivery failed: %v", name, err)
	}
}

func (s *Server) recordStartupRecoveryAttempt() {
	state := s.startupMaintenance
	state.mu.Lock()
	now := time.Now().UTC()
	state.attempts++
	state.last = &now
	state.next = nil
	state.mu.Unlock()
}

func (s *Server) recordStartupRecoveryFailure() {
	state := s.startupMaintenance
	state.mu.Lock()
	if state.exhausted {
		state.mu.Unlock()
		return
	}
	if state.maxAttempt > 0 && state.attempts >= state.maxAttempt {
		state.exhausted = true
		state.next = nil
		reason, attempts, since := state.reason, state.attempts, state.since
		state.mu.Unlock()
		log.Printf("ERROR: server.self_healing_exhausted reason=%s attempts=%d; operator restart is required", reason, attempts)
		s.logStartupRecoveryExhausted(reason, attempts, since)
		return
	}
	next := time.Now().UTC().Add(state.interval)
	state.next = &next
	state.mu.Unlock()
}

func (s *Server) logStartupRecoveryExhausted(reason string, attempts int, since time.Time) {
	if s.config == nil || strings.TrimSpace(s.config.LogDir) == "" {
		log.Printf("ERROR: server.self_healing_exhausted audit event could not be persisted because the log directory is unavailable")
	} else if logger, err := NewLogger(s.config.LogDir, s.config.Logging.Format); err != nil {
		log.Printf("ERROR: server.self_healing_exhausted audit event could not be persisted: %v", err)
	} else {
		logger.LogAudit("", "server.self_healing_exhausted", "server", map[string]any{
			"reason": reason, "attempts": attempts,
		})
		if err := logger.Close(); err != nil {
			log.Printf("ERROR: could not close startup audit logger: %v", err)
		}
	}
	s.sendStartupRecoveryExhaustedEmail(reason, attempts, since)
}

func (s *Server) sendStartupRecoveryExhaustedEmail(reason string, attempts int, since time.Time) {
	if s.config == nil {
		log.Printf("ERROR: server.self_healing_exhausted email not sent because configuration is unavailable")
		return
	}
	recipient := strings.TrimSpace(s.config.Server.Contact.Admin.Email)
	if recipient == "" {
		log.Printf("ERROR: server.self_healing_exhausted email not sent because contact.admin.email is empty")
		return
	}
	siteName := strings.TrimSpace(s.config.Server.Branding.Title)
	if siteName == "" {
		siteName = "Cassocial"
	}
	email := appservice.SelfHealingExhaustedEmail(siteName, s.config.Server.I18N.DefaultLanguage, reason, attempts, since)
	formattedSince := startupMaintenanceTimestamp(since, s.config.Server.I18N.DefaultLanguage)
	email.TextBody = strings.ReplaceAll(email.TextBody, since.UTC().Format(time.RFC3339), formattedSince)
	email.TextBody = startupMaintenanceEmailBody(s.config, "self_healing_exhausted", email.TextBody, map[string]string{
		"app_name": siteName,
		"reason":   reason,
		"attempts": fmt.Sprint(attempts),
		"since":    formattedSince,
	})
	if s.startupMaintenanceSend != nil {
		if err := s.startupMaintenanceSend([]string{recipient}, email.Subject, email.TextBody); err != nil {
			log.Printf("ERROR: server.self_healing_exhausted email delivery failed: %v", err)
		}
		return
	}
	mailer := NewStartupMailerFromConfig(s.config, siteName, "")
	if mailer == nil || !mailer.IsEnabled() {
		log.Printf("WARN: server.self_healing_exhausted email not sent because SMTP is unavailable")
		return
	}
	if err := mailer.SendPlainText([]string{recipient}, email.Subject, email.TextBody); err != nil {
		log.Printf("ERROR: server.self_healing_exhausted email delivery failed: %v", err)
	}
}

func startupMaintenanceEmailBody(cfg *config.Config, name, fallback string, values map[string]string) string {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		return fallback
	}
	path := filepath.Join(cfg.ConfigDir, "template", "email", name+".txt")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return fallback
	}
	if err != nil || !info.Mode().IsRegular() {
		log.Printf("WARN: ignoring invalid startup email template %q", name)
		return fallback
	}
	content, err := os.ReadFile(path)
	if err != nil {
		log.Printf("WARN: could not read startup email template %q", name)
		return fallback
	}
	rendered, err := appservice.RenderEmailText(string(content), values)
	if err != nil {
		log.Printf("WARN: ignoring invalid startup email template %q: %v", name, err)
		return fallback
	}
	return rendered
}

func (s *Server) startupAttemptLimitReached() bool {
	state := s.startupMaintenance
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.exhausted
}

func (s *Server) shutdownDegradedMaintenance() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.httpServer.Shutdown(ctx); err != nil {
		return fmt.Errorf("degraded maintenance HTTP shutdown failed: %w", err)
	}
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(ctx); err != nil {
			return fmt.Errorf("degraded maintenance HTTPS shutdown failed: %w", err)
		}
	}
	if s.cache != nil {
		if err := s.cache.Close(); err != nil {
			log.Printf("Warning: error closing cache backend: %v", err)
		}
	}
	return nil
}

func (s *Server) serveStartupMaintenance(w http.ResponseWriter, r *http.Request) {
	state := s.startupMaintenance
	if state == nil {
		DegradedMaintenanceHandler().ServeHTTP(w, r)
		return
	}
	state.mu.RLock()
	interval, since, reason := state.interval, state.since, state.reason
	attempts, last, next, exhausted := state.attempts, state.last, state.next, state.exhausted
	state.mu.RUnlock()
	retryAfter := int64(interval.Seconds())
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", reason)
	message := commonI18n.Translate(startupMaintenanceLanguage(s.config, r), "health.maintenance.database_connection")
	if r.Method == http.MethodGet && startupMaintenanceAdminPath(s.config, r.URL.Path) && s.startupDashboard != nil {
		s.startupDashboard(w, r, StartupMaintenanceDashboardData{
			Reason: reason, Message: message, Since: since, Attempts: attempts,
			Retrying: !exhausted, Exhausted: exhausted,
			ContactMissing: exhausted && strings.TrimSpace(s.config.Server.Contact.Admin.Email) == "",
		})
		return
	}
	if !startupHealthPath(s.config, r.URL.Path) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Maintenance</title><main><h1>Service temporarily unavailable</h1><p>The database is temporarily unavailable.</p></main></html>\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	selfHealing := map[string]any{
		"enabled": !exhausted, "exhausted": exhausted, "attempts": attempts,
		"last_attempt": last, "next_attempt": next,
	}
	name := s.config.Server.Branding.Title
	if name == "" {
		name = "Cassocial"
	}
	tagline, description := s.config.Server.Branding.Tagline.Scalar, s.config.Server.Branding.Description.Scalar
	if s.config.Server.Branding.Tagline.Values != nil {
		tagline = ""
	}
	if s.config.Server.Branding.Description.Values != nil {
		description = ""
	}
	response := map[string]any{
		"project": map[string]any{"name": name, "tagline": tagline, "description": description},
		"status":  "maintenance", "version": s.version,
		"mode": s.config.Server.Mode, "uptime": formatUptime(time.Since(s.startTime)),
		"maintenance": map[string]any{
			"reason": reason, "message": message, "since": since.Format(time.RFC3339),
			"self_healing": selfHealing,
		},
		"checks": map[string]string{"database": "error", "disk": "ok", "config": "ok"},
	}
	_ = json.NewEncoder(w).Encode(response)
}

func startupHealthPath(cfg *config.Config, path string) bool {
	if path == "/server/healthz" || path == "/api/healthz" {
		return true
	}
	if cfg.Server.Healthz.Root.Enabled && path == "/healthz" {
		return true
	}
	apiVersion := strings.Trim(strings.TrimSpace(cfg.Server.APIVersion), "/")
	return apiVersion != "" && path == "/api/"+apiVersion+"/server/healthz"
}

func startupMaintenanceAdminPath(cfg *config.Config, path string) bool {
	adminPath := strings.Trim(strings.TrimSpace(cfg.Server.AdminPath), "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	return path == "/server/"+adminPath
}

func startupMaintenanceLanguage(cfg *config.Config, request *http.Request) string {
	if request != nil {
		for _, candidate := range strings.Split(request.Header.Get("Accept-Language"), ",") {
			code := strings.TrimSpace(strings.SplitN(candidate, ";", 2)[0])
			code = strings.ToLower(strings.SplitN(code, "-", 2)[0])
			if _, ok := commonI18n.LanguageFor(code); ok {
				return code
			}
		}
	}
	language := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	if _, ok := commonI18n.LanguageFor(language); ok {
		return language
	}
	return "en"
}

func (s *Server) configureSchedulerPersistence() error {
	nodeID := strings.TrimSpace(s.config.Cluster.NodeID)
	if nodeID == "" {
		return fmt.Errorf("cluster.node_id is required for scheduler persistence")
	}
	catchUpWindow := strings.TrimSpace(s.config.Server.Scheduler.CatchUpWindow)
	if catchUpWindow == "" {
		catchUpWindow = "1h"
	}
	catchUp, err := time.ParseDuration(catchUpWindow)
	if err != nil || catchUp <= 0 {
		return fmt.Errorf("server.scheduler.catch_up_window must be a positive duration")
	}
	timezone := strings.TrimSpace(s.config.Server.Scheduler.Timezone)
	if timezone == "" {
		timezone = "America/New_York"
	}
	location, err := time.LoadLocation(timezone)
	if err != nil {
		fallback := "America/New_York"
		location, err = time.LoadLocation(fallback)
		if err != nil {
			fallback = "UTC"
			location = time.UTC
		}
		log.Printf("WARN: invalid server.scheduler.timezone %q; using %s", timezone, fallback)
	}
	return s.scheduler.ConfigurePersistence(s.db, nodeID, catchUp, location)
}

// RenewCertificate obtains or renews the configured app-managed ACME
// certificate and records server-written renewal status.
func (s *Server) RenewCertificate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return s.RenewCertificateContext(ctx)
}

func (s *Server) CheckCertificateRenewal() error {
	sslConfig := s.config.Server.SSL
	if !sslConfig.LetsEncrypt.Enabled {
		return nil
	}
	certPath, keyPath, source := sslservice.ResolveCertificatePaths(s.config.ConfigDir, s.config.Server.FQDN, sslConfig.Domains, sslConfig.CertFile, sslConfig.KeyFile, true)
	if source != "app" {
		return nil
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil && len(certificate.Certificate) > 0 {
		if parsed, parseErr := x509.ParseCertificate(certificate.Certificate[0]); parseErr == nil && time.Until(parsed.NotAfter) > 30*24*time.Hour {
			return nil
		}
	}
	return s.RenewCertificate()
}

// RenewCertificateContext runs the app-managed ACME flow with a caller bound.
func (s *Server) RenewCertificateContext(ctx context.Context) error {
	sslConfig := s.config.Server.SSL
	if !sslConfig.LetsEncrypt.Enabled {
		return nil
	}
	_, _, source := sslservice.ResolveCertificatePaths(s.config.ConfigDir, s.config.Server.FQDN, sslConfig.Domains, sslConfig.CertFile, sslConfig.KeyFile, true)
	if source != "app" {
		return nil
	}
	attemptedAt := time.Now().UTC().Format(time.RFC3339)
	if err := s.db.SetAppSecret("ssl_last_attempt_at", attemptedAt); err != nil {
		log.Printf("ERROR: could not save SSL renewal attempt metadata")
	}
	_, err := sslservice.RenewAppCertificate(ctx, sslservice.ACMEConfig{
		ConfigDir:        s.config.ConfigDir,
		Email:            sslConfig.LetsEncrypt.Email,
		Domains:          append([]string(nil), sslConfig.Domains...),
		Challenge:        sslConfig.LetsEncrypt.Challenge,
		DNSProvider:      sslConfig.LetsEncrypt.DNSProvider,
		Credentials:      copyStringMap(sslConfig.LetsEncrypt.DNSCredentials),
		Staging:          sslConfig.LetsEncrypt.Staging,
		HTTPChallengeDir: filepath.Join(s.config.ConfigDir, "ssl", "challenges"),
		TLSALPNProvider:  s.alpnChallenge,
	})
	if err != nil {
		_ = s.db.SetAppSecret("ssl_last_error_code", "ACME_ERROR")
		return fmt.Errorf("ACME_ERROR")
	}
	_ = s.db.DeleteAppSecret("ssl_last_error_code")
	if sslConfig.LetsEncrypt.Challenge == "dns-01" {
		if err := s.db.SetAppSecret("dns_validated_at", attemptedAt); err != nil {
			return fmt.Errorf("certificate renewed but DNS validation metadata could not be saved")
		}
	}
	return nil
}

func copyStringMap(values map[string]string) map[string]string {
	copyOfValues := make(map[string]string, len(values))
	for name, value := range values {
		copyOfValues[name] = value
	}
	return copyOfValues
}

func (s *Server) pendingRestore() (RestoreRequest, bool) {
	select {
	case request := <-s.restoreRequests:
		return request, true
	default:
		return RestoreRequest{}, false
	}
}

func (s *Server) restoreAndRestart(request RestoreRequest) error {
	if err := s.shutdown(false); err != nil {
		return fmt.Errorf("shutdown before restore: %w", err)
	}
	databaseCloseErr := s.db.Close()
	if databaseCloseErr != nil {
		log.Printf("Warning: error closing database before restore: %v", databaseCloseErr)
	}
	log.Println("Server shutdown complete")
	var handlerCloseErr error
	if s.handlerCloser != nil {
		handlerCloseErr = s.handlerCloser.Close()
	}
	if databaseCloseErr != nil {
		return fmt.Errorf("close database before restore: %w", databaseCloseErr)
	}
	if handlerCloseErr != nil {
		return fmt.Errorf("close HTTP handler before restore: %w", handlerCloseErr)
	}
	service := backupservice.NewBackupService(s.config, s.db)
	service.AppVersion = s.version
	if err := service.RestoreBackupWithPasswords(request.Filename, request.Password, request.ScheduledBackupPassword); err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	return ErrRestartRequired
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown() error {
	return s.shutdown(true)
}

func (s *Server) shutdown(closeDatabase bool) error {
	s.isShuttingDown = true
	if s.runtimeConfigCancel != nil {
		s.runtimeConfigCancel()
		select {
		case <-s.runtimeConfigDone:
		case <-time.After(10 * time.Second):
			log.Printf("WARN: runtime configuration watcher did not stop within 10 seconds")
		}
	}
	s.healthProbe.SetShuttingDown()

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var shutdownErr error
	log.Println("Shutting down HTTP server...")
	if err := s.httpServer.Shutdown(ctx); err != nil {
		shutdownErr = errors.Join(shutdownErr, fmt.Errorf("server shutdown failed: %w", err))
		if closeErr := s.httpServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf("force close HTTP server: %w", closeErr))
		}
	}
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(ctx); err != nil {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf("HTTPS server shutdown failed: %w", err))
			if closeErr := s.httpsServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				shutdownErr = errors.Join(shutdownErr, fmt.Errorf("force close HTTPS server: %w", closeErr))
			}
		}
	}
	s.scheduler.Stop()
	if s.clusterAssetCancel != nil {
		s.clusterAssetCancel()
		select {
		case <-s.clusterAssetDone:
		case <-time.After(10 * time.Second):
			log.Printf("WARN: cluster asset synchronization did not stop within 10 seconds")
		}
	}
	if s.torCancel != nil {
		s.torCancel()
	}
	if s.torDone != nil {
		select {
		case <-s.torDone:
		case <-time.After(10 * time.Second):
			log.Printf("WARN: Tor service did not stop within 10 seconds")
		}
	}
	if err := s.i2p.Close(); err != nil {
		log.Printf("Warning: error stopping I2P eepsite: %v", err)
	}
	if s.handlerWorkerStopper != nil {
		if err := s.handlerWorkerStopper.StopWorkers(); err != nil {
			log.Printf("Warning: error stopping HTTP handler workers: %v", err)
		}
	}
	if s.cache != nil {
		cache := s.cache
		s.cache = nil
		if err := cache.Close(); err != nil {
			log.Printf("Warning: error closing cache backend: %v", err)
		}
	}
	if s.healthCancel != nil {
		s.healthCancel()
	}
	if s.healthStats != nil {
		if err := s.healthStats.Flush(); err != nil {
			log.Printf("Warning: could not persist health request counters: %v", err)
		}
	}
	if closeDatabase && s.db != nil {
		if err := s.db.Close(); err != nil {
			log.Printf("Warning: error closing database connections: %v", err)
		}
	}

	if closeDatabase {
		log.Println("Server shutdown complete")
	}
	if closeDatabase && s.handlerCloser != nil {
		if err := s.handlerCloser.Close(); err != nil {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf("close HTTP handler resources: %w", err))
		}
	}
	return shutdownErr
}

// HealthResponse represents the complete health check response (AI.md PART 16)
type HealthResponse struct {
	// healthy, degraded, unhealthy, restart_required, shutting_down
	Status         string   `json:"status"`
	PendingRestart bool     `json:"pending_restart,omitempty"`
	RestartReason  []string `json:"restart_reason,omitempty"`
	// Semantic version
	Version string `json:"version"`
	// production or development
	Mode string `json:"mode"`
	// Formatted: "2d 5h 30m"
	Uptime string `json:"uptime"`
	// ISO 8601: "2024-01-15T10:30:00Z"
	Timestamp string      `json:"timestamp"`
	Node      NodeInfo    `json:"node"`
	Cluster   ClusterInfo `json:"cluster"`
	PublicIPs []string    `json:"public_ips,omitempty"`
	// ok, degraded, error
	Checks HealthChecks `json:"checks"`
}

// NodeInfo contains information about this node
type NodeInfo struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
}

// ClusterInfo contains cluster status information
type ClusterInfo struct {
	Enabled bool `json:"enabled"`
	// connected, degraded, disconnected
	Status string `json:"status,omitempty"`
	Nodes  int    `json:"nodes,omitempty"`
	// member
	Role string `json:"role,omitempty"`
}

// handleHealthz handles the /healthz endpoint (HTML version)
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	health := s.getHealthStatus()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(HealthHTTPStatus(health.Status))

	// Simple HTML template for health status
	tmpl := `<!DOCTYPE html>
<html>
<head>
	<title>Cassocial Health Status</title>
	<style>
		body { font-family: sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
		.status { padding: 20px; border-radius: 5px; margin: 20px 0; }
		.healthy { background: #d4edda; color: #155724; }
		.unhealthy { background: #f8d7da; color: #721c24; }
		.shutting_down { background: #fff3cd; color: #856404; }
		table { width: 100%; border-collapse: collapse; margin: 20px 0; }
		th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }
		th { background: #f8f9fa; }
		.ok { color: #28a745; }
		.error { color: #dc3545; }
		.degraded { color: #ffc107; }
	</style>
</head>
<body>
	<h1>Cassocial Health Status</h1>
	<div class="status {{.Status}}">
		<h2>Status: {{.Status}}</h2>
	</div>
	<table>
		<tr><th>Version</th><td>{{.Version}}</td></tr>
		<tr><th>Mode</th><td>{{.Mode}}</td></tr>
		<tr><th>Uptime</th><td>{{.Uptime}}</td></tr>
		<tr><th>Node ID</th><td>{{.Node.ID}}</td></tr>
		<tr><th>Hostname</th><td>{{.Node.Hostname}}</td></tr>
		<tr><th>Cluster</th><td>{{if .Cluster.Enabled}}Enabled ({{.Cluster.Status}}){{else}}Disabled{{end}}</td></tr>
	</table>
	<h3>System Checks</h3>
	<table>
		{{range $key, $value := .Checks}}
		<tr><th>{{$key}}</th><td class="{{$value}}">{{$value}}</td></tr>
		{{end}}
	</table>
</body>
</html>`

	t := template.Must(template.New("health").Parse(tmpl))
	if err := t.Execute(w, health); err != nil {
		log.Printf("render health page: %v", err)
	}
}

// handleAPIHealthz handles the /api/v1/healthz endpoint (JSON version)
func (s *Server) handleAPIHealthz(w http.ResponseWriter, r *http.Request) {
	health := s.getHealthStatus()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(HealthHTTPStatus(health.Status))
	if err := json.NewEncoder(w).Encode(health); err != nil {
		log.Printf("encode health response: %v", err)
	}
}

// getHealthStatus returns the current health status matching AI.md PART 16 spec
func (s *Server) getHealthStatus() HealthResponse {
	hostname, _ := os.Hostname()

	// Calculate uptime
	uptime := formatUptime(time.Since(s.startTime))

	// Determine status
	status := "healthy"
	if s.isShuttingDown {
		status = "shutting_down"
	}

	checks := HealthChecks{"database": "error", "cache": "ok", "disk": "error", "scheduler": "error"}
	if s.healthProbe != nil {
		checks, _ = s.healthProbe.Snapshot()
	}
	for sourceID, sourceStatus := range remoteSourceHealthChecks(s.config.DataDir) {
		checks[sourceID] = sourceStatus
	}
	if checks["database"] == "error" || checks["disk"] == "error" || s.healthProbe.CriticalDatasetFailure() {
		status = "unhealthy"
	} else {
		for _, value := range checks {
			if value != "ok" {
				status = "degraded"
				break
			}
		}
	}
	if s.isShuttingDown {
		status = "shutting_down"
	} else if s.runtimeConfigManager != nil {
		pending, reasons := s.runtimeConfigManager.PendingRestart()
		if pending && status == "healthy" {
			status = "restart_required"
		}
		return s.healthResponse(status, uptime, hostname, checks, pending, reasons)
	}
	return s.healthResponse(status, uptime, hostname, checks, false, nil)
}

func (s *Server) healthResponse(status, uptime, hostname string, checks HealthChecks, pending bool, reasons []string) HealthResponse {
	return HealthResponse{
		Status:         status,
		PendingRestart: pending,
		RestartReason:  reasons,
		Version:        s.getVersion(),
		Mode:           s.config.Server.Mode,
		Uptime:         uptime,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Node: NodeInfo{
			ID:       "standalone",
			Hostname: hostname,
		},
		Cluster: ClusterInfo{
			Enabled: false,
		},
		PublicIPs: discoveredPublicIPStrings(),
		Checks:    checks,
	}
}

// formatUptime formats duration as "2d 5h 30m"
func formatUptime(d time.Duration) string {
	return commonformat.CompactDuration(d)
}

// isDiskHealthy checks if the data directory is writable
func isDiskHealthy(dataDir string) bool {
	return probeHealthDisk(dataDir) == nil
}

// getVersion returns the version string embedded in main.Version at build
// time and threaded through New() — never redeclared here (AI.md PART 26).
func (s *Server) getVersion() string {
	if s.version == "" {
		return "dev"
	}
	return s.version
}

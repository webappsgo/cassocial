package server

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"github.com/webappsgo/cassocial/src/config"
	"golang.org/x/net/proxy"
)

// torOnionWaitInterval is the sleep duration between hostname file poll attempts.
// It defaults to 1 second but can be overridden in tests for fast execution.
var torOnionWaitInterval = time.Second

// torStopTimeout is the duration Stop() waits before force-killing the process.
// It defaults to 10 seconds but can be overridden in tests for fast execution.
var torStopTimeout = 10 * time.Second

const (
	torControlPortPollInterval = 250 * time.Millisecond
	torControlPortTimeout      = 60 * time.Second
	torControlDialTimeout      = 10 * time.Second
	torDescriptorTimeout       = 60 * time.Second
)

var torBootstrapTimeout = 180 * time.Second

var torControlPortLine = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)

const (
	torMaxCircuits              = 32
	torCircuitTimeout           = 60
	torMaxStreamsPerCircuit     = 100
	torNumIntroPoints           = 3
	torBandwidthRate            = "1 MB"
	torBandwidthBurst           = "2 MB"
	torMaxMonthlyBandwidth      = "100 GB"
	torMaxStreamsCloseCircuit   = 1
	torHiddenServiceVirtualPort = 80
)

// TorService manages Tor hidden service
type TorService struct {
	mu            sync.RWMutex
	stopMu        sync.Mutex
	configDir     string
	dataDir       string
	logDir        string
	torDataDir    string
	torrcPath     string
	siteDir       string
	backendPort   int
	binary        string
	settings      config.TorConfig
	configured    bool
	reconfigure   chan struct{}
	cmd           *exec.Cmd
	onionAddr     string
	startedAt     time.Time
	version       string
	circuits      int
	enabled       bool
	done          chan struct{}
	processErr    error
	control       *control.Conn
	controlConn   net.Conn
	dialer        proxy.ContextDialer
	backend       net.Listener
	backendHTTP   *http.Server
	backendDone   chan struct{}
	handler       http.Handler
	vanity        *torVanityJob
	vanityNotify  func(string)
	addressLogger func(string)
}

type torCircuitIDContextKey struct{}

type torBackendListener struct {
	*proxyproto.Listener
}

func (l *torBackendListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err == nil || errors.Is(err, net.ErrClosed) {
			return conn, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TorCircuitID returns the opaque rendezvous circuit ID attached to a hidden-service request.
func TorCircuitID(ctx context.Context) (uint32, bool) {
	id, ok := ctx.Value(torCircuitIDContextKey{}).(uint32)
	return id, ok
}

// SetBackendHandler configures the handler served only by Tor's PROXY-protocol listener.
func (t *TorService) SetBackendHandler(handler http.Handler) {
	t.mu.Lock()
	t.handler = handler
	t.mu.Unlock()
}

// TorHealthFeature is the public-safe, stable overlay shape used by health APIs.
type TorHealthFeature struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

// NewTorService creates a new Tor service
func NewTorService(dataDir string) *TorService {
	return NewTorServiceWithPaths(dataDir, dataDir, dataDir, 80)
}

// NewTorServiceWithPaths places Tor configuration, persistent data, logs, and
// the local HTTP target in their configured application directories.
func NewTorServiceWithPaths(configDir, dataDir, logDir string, backendPort int) *TorService {
	torDataDir := filepath.Join(dataDir, "tor")
	torrcPath := filepath.Join(configDir, "tor", "torrc")

	// Check if tor binary is installed
	enabled := false
	if _, err := exec.LookPath("tor"); err == nil {
		enabled = true
	}

	return &TorService{
		configDir:   configDir,
		dataDir:     dataDir,
		logDir:      logDir,
		torDataDir:  torDataDir,
		torrcPath:   torrcPath,
		siteDir:     filepath.Join(torDataDir, "site"),
		backendPort: backendPort,
		binary:      "tor",
		reconfigure: make(chan struct{}, 1),
		enabled:     enabled,
	}
}

func (t *TorService) Configure(cfg config.TorConfig) {
	requestedBinary := strings.TrimSpace(cfg.Binary)
	if requestedBinary == "" {
		requestedBinary = "tor"
	}
	resolved, err := resolveTorBinary(strings.TrimSpace(cfg.Binary))
	binary := requestedBinary
	if err == nil {
		binary = resolved
	}
	t.mu.Lock()
	changed := t.configured && (t.settings != cfg || t.binary != binary)
	t.binary = binary
	t.enabled = cfg.Enabled && err == nil
	t.settings = cfg
	t.configured = true
	if changed {
		select {
		case t.reconfigure <- struct{}{}:
		default:
		}
	}
	t.mu.Unlock()
	if cfg.Enabled && err != nil {
		log.Printf("Tor is enabled but its binary is unavailable")
	}
}

// BinaryAvailable reports whether the configured Tor executable can be started.
func (t *TorService) BinaryAvailable() bool {
	t.mu.RLock()
	binary := t.binary
	t.mu.RUnlock()
	_, err := resolveTorBinary(binary)
	return err == nil
}

func resolveTorBinary(configured string) (string, error) {
	if strings.TrimSpace(configured) == "" {
		configured = "tor"
	}
	return exec.LookPath(configured)
}

// Restart requests a supervised stop and start using the current settings.
func (t *TorService) Restart() {
	select {
	case t.reconfigure <- struct{}{}:
	default:
	}
}

// Start starts the Tor hidden service
func (t *TorService) Start(contexts ...context.Context) error {
	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t.mu.RLock()
	enabled := t.enabled
	binary := t.binary
	active := t.cmd != nil && t.cmd.Process != nil && !torProcessDone(t.done)
	t.mu.RUnlock()
	if !enabled {
		log.Println("Tor not installed, skipping hidden service")
		return nil
	}
	if active {
		return nil
	}

	log.Println("Starting Tor hidden service...")
	if err := t.startBackend(); err != nil {
		return fmt.Errorf("start Tor backend listener: %w", err)
	}

	// Ensure directory exists
	for _, dir := range []string{filepath.Join(t.configDir, "tor"), t.torDataDir, t.siteDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.stopBackend()
			return fmt.Errorf("failed to create Tor directory: %w", err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.stopBackend()
			return fmt.Errorf("secure Tor directory: %w", err)
		}
	}

	// Regenerate the torrc because its control settings and listener targets are
	// derived from the current runtime configuration.
	if err := t.createTorrc(); err != nil {
		t.stopBackend()
		return fmt.Errorf("failed to create torrc: %w", err)
	}
	if err := ctx.Err(); err != nil {
		t.stopBackend()
		return err
	}
	controlPortPath := filepath.Join(t.torDataDir, "control_port")
	if err := os.Remove(controlPortPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.stopBackend()
		return fmt.Errorf("remove stale Tor control port file: %w", err)
	}

	// Start Tor process
	cmd := exec.Command(binary, "-f", t.torrcPath)
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		t.stopBackend()
		return fmt.Errorf("failed to start tor: %w", err)
	}
	done := make(chan struct{})
	t.mu.Lock()
	t.cmd = cmd
	t.done = done
	t.processErr = nil
	t.onionAddr = ""
	t.startedAt = time.Now()
	t.version = ""
	t.circuits = 0
	t.mu.Unlock()
	go func() {
		err := cmd.Wait()
		t.mu.Lock()
		t.processErr = err
		t.onionAddr = ""
		t.startedAt = time.Time{}
		t.version = ""
		t.circuits = 0
		close(done)
		t.mu.Unlock()
		if err != nil {
			log.Printf("Tor process exited: %v", err)
		}
	}()

	log.Printf("Tor started (PID: %d)", cmd.Process.Pid)
	controlAddress, err := waitForTorControlPort(ctx, controlPortPath, done)
	if err != nil {
		_ = t.Stop()
		return fmt.Errorf("wait for Tor control port: %w", err)
	}
	ctrl, controlConnection, err := dialTorControl(ctx, controlAddress)
	if err != nil {
		_ = t.Stop()
		return fmt.Errorf("connect to Tor control port: %w", err)
	}
	t.mu.Lock()
	t.control = ctrl
	t.controlConn = controlConnection
	t.mu.Unlock()
	events := make(chan control.Event, 64)
	if err := withTorControlDeadline(controlConnection, func() error {
		return ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc)
	}); err != nil {
		_ = t.Stop()
		return fmt.Errorf("subscribe to Tor control events: %w", err)
	}
	bootstrapContext, cancelBootstrap := context.WithTimeout(ctx, torBootstrapTimeout)
	defer cancelBootstrap()
	if err := withTorControlDeadline(controlConnection, func() error {
		return ctrl.SetConf(control.NewKeyVal("DisableNetwork", "0"))
	}); err != nil {
		_ = t.Stop()
		return fmt.Errorf("enable Tor network: %w", err)
	}
	if err := waitForTorBootstrap(bootstrapContext, ctrl, controlConnection, events); err != nil {
		_ = t.Stop()
		return fmt.Errorf("wait for Tor bootstrap: %w", err)
	}

	// Wait for .onion address to be generated
	if err := t.waitForOnionAddressContext(bootstrapContext); err != nil {
		_ = t.Stop()
		return fmt.Errorf("failed to get .onion address: %w", err)
	}
	if !t.GetStatus()["running"].(bool) || t.GetOnionAddress() == "" {
		return fmt.Errorf("tor stopped before its hidden service became available")
	}
	t.updateMetrics(ctrl, controlConnection)
	if settings := t.torSettings(); settings.UseNetwork || settings.AllowUserPreference {
		if err := t.configureOutboundDialer(ctrl, controlConnection); err != nil {
			log.Printf("Warning: Tor outbound network is unavailable: %v", err)
		}
	}

	t.announceAddress(t.GetOnionAddress())
	if !waitForTorDescriptor(bootstrapContext, ctrl, controlConnection, events) {
		log.Printf("Warning: Tor hidden-service descriptor was not uploaded before timeout")
	}

	return nil
}

// Stop stops the Tor service
func (t *TorService) Stop() error {
	t.stopMu.Lock()
	defer t.stopMu.Unlock()
	t.mu.Lock()
	cmd, done, ctrl, controlConnection := t.cmd, t.done, t.control, t.controlConn
	if cmd == nil || cmd.Process == nil || torProcessDone(done) {
		t.onionAddr = ""
		t.control = nil
		t.controlConn = nil
		t.dialer = nil
		t.startedAt = time.Time{}
		t.version = ""
		t.circuits = 0
		t.mu.Unlock()
		t.stopBackend()
		if ctrl != nil {
			_ = ctrl.Close()
		}
		return nil
	}
	if done == nil {
		done = make(chan struct{})
		t.done = done
		go func() {
			err := cmd.Wait()
			t.mu.Lock()
			t.processErr = err
			close(done)
			t.mu.Unlock()
		}()
	}
	t.mu.Unlock()

	log.Println("Stopping Tor service...")
	if ctrl != nil {
		if controlConnection != nil {
			_ = controlConnection.SetDeadline(time.Now().Add(5 * time.Second))
		}
		_ = ctrl.Signal("SHUTDOWN")
		_ = ctrl.Close()
	} else if err := cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
		if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return fmt.Errorf("signal Tor shutdown: %v; force kill failed: %w", err, killErr)
		}
	}

	// Wait for Tor to finish clean shutdown before escalating to a process signal.
	select {
	case <-done:
		t.mu.Lock()
		waitErr := t.processErr
		t.onionAddr = ""
		t.control = nil
		t.controlConn = nil
		t.dialer = nil
		t.startedAt = time.Time{}
		t.version = ""
		t.circuits = 0
		t.mu.Unlock()
		if waitErr != nil {
			log.Printf("Tor process exited during shutdown: %v", waitErr)
		}
		log.Println("Tor stopped")
	case <-time.After(torStopTimeout):
		log.Println("Tor shutdown timeout, force killing")
		if err := cmd.Process.Kill(); err != nil {
			if !errors.Is(err, os.ErrProcessDone) {
				return fmt.Errorf("force kill Tor process: %w", err)
			}
		}
		<-done
		t.mu.Lock()
		waitErr := t.processErr
		t.onionAddr = ""
		t.control = nil
		t.controlConn = nil
		t.dialer = nil
		t.startedAt = time.Time{}
		t.version = ""
		t.circuits = 0
		t.mu.Unlock()
		if waitErr != nil {
			log.Printf("Tor process exited after force kill: %v", waitErr)
		}
	}

	t.stopBackend()
	return nil
}

func (t *TorService) startBackend() error {
	t.mu.RLock()
	handler := t.handler
	active := t.backend != nil
	t.mu.RUnlock()
	if handler == nil {
		return errors.New("tor backend handler is not configured")
	}
	if active {
		return errors.New("tor backend listener is already running")
	}
	listener, err := listenTorBackend()
	if err != nil {
		return err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	proxyListener := &proxyproto.Listener{
		Listener: listener,
		Policy:   func(net.Addr) (proxyproto.Policy, error) { return proxyproto.REQUIRE, nil },
		ValidateHeader: func(header *proxyproto.Header) error {
			if header.Version != 1 || header.TransportProtocol != proxyproto.TCPv6 {
				return errors.New("tor backend requires a PROXY protocol v1 TCP6 header")
			}
			if source, ok := header.SourceAddr.(*net.TCPAddr); !ok || source.IP.To4() != nil || source.IP.To16() == nil {
				return errors.New("tor backend requires an IPv6 source address")
			}
			return nil
		},
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			circuitID, ok := torCircuitIDFromRemoteAddr(r.RemoteAddr)
			if !ok {
				http.Error(w, "invalid Tor circuit header", http.StatusBadRequest)
				return
			}
			handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), torCircuitIDContextKey{}, circuitID)))
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	done := make(chan struct{})
	t.mu.Lock()
	if t.backend != nil {
		t.mu.Unlock()
		_ = listener.Close()
		return errors.New("tor backend listener is already running")
	}
	t.backendPort = port
	t.backend = listener
	t.backendHTTP = server
	t.backendDone = done
	backendListener := &torBackendListener{Listener: proxyListener}
	go func() {
		defer close(done)
		if err := server.Serve(backendListener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("Tor backend listener stopped: %v", err)
		}
	}()
	t.mu.Unlock()
	return nil
}

func listenTorBackend() (net.Listener, error) {
	const firstPort, portCount = 64000, 1000
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("choose Tor backend port: %w", err)
	}
	first := int(binary.LittleEndian.Uint64(seed[:]) % portCount)
	for offset := 0; offset < portCount; offset++ {
		port := firstPort + (first+offset)%portCount
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return listener, nil
		}
	}
	return nil, fmt.Errorf("no available Tor backend port in %d-%d", firstPort, firstPort+portCount-1)
}

func torCircuitIDFromRemoteAddr(remote string) (uint32, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return 0, false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is6() {
		return 0, false
	}
	bytes := address.As16()
	return binary.BigEndian.Uint32(bytes[12:]), true
}

func (t *TorService) stopBackend() {
	t.mu.Lock()
	server, listener, done := t.backendHTTP, t.backend, t.backendDone
	t.backendHTTP = nil
	t.backend = nil
	t.backendDone = nil
	t.mu.Unlock()
	if server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("Tor backend graceful shutdown failed: %v", err)
			_ = server.Close()
		}
		cancel()
	}
	if listener != nil {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("close Tor backend listener: %v", err)
		}
	}
	if done != nil {
		<-done
	}
}

// Run continuously supervises the Tor child process and restarts it after failures.
func (t *TorService) Run(ctx context.Context) {
	backoff := time.Second
	for {
		if err := ctx.Err(); err != nil {
			_ = t.Stop()
			return
		}
		t.mu.RLock()
		enabled := t.enabled
		t.mu.RUnlock()
		if !enabled {
			select {
			case <-ctx.Done():
				return
			case <-t.reconfigure:
				continue
			}
		}
		startContext, cancelStart := context.WithCancel(ctx)
		startResult := make(chan error, 1)
		go func() { startResult <- t.Start(startContext) }()
		var startErr error
		select {
		case <-ctx.Done():
			cancelStart()
			_ = t.Stop()
			if startErr := <-startResult; startErr != nil && !errors.Is(startErr, ctx.Err()) {
				log.Printf("Warning: Tor start ended during shutdown: %v", startErr)
			}
			return
		case <-t.reconfigure:
			cancelStart()
			if startErr := <-startResult; startErr != nil && !errors.Is(startErr, context.Canceled) {
				log.Printf("Warning: Tor start ended during configuration change: %v", startErr)
			}
			_ = t.Stop()
			continue
		case startErr = <-startResult:
			cancelStart()
		}
		if startErr != nil {
			log.Printf("Warning: failed to start Tor hidden service: %v", startErr)
			if errors.Is(startErr, context.DeadlineExceeded) {
				if ctx.Err() != nil {
					_ = t.Stop()
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-t.reconfigure:
					continue
				}
			}
		} else {
			backoff = time.Second
		}
		t.mu.RLock()
		done := t.done
		t.mu.RUnlock()
		if done == nil {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-t.reconfigure:
				if !timer.Stop() {
					<-timer.C
				}
				continue
			case <-timer.C:
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		metricsTicker := time.NewTicker(30 * time.Second)
	waitForTorExit:
		for {
			select {
			case <-ctx.Done():
				metricsTicker.Stop()
				_ = t.Stop()
				return
			case <-done:
				log.Printf("Tor process stopped; retrying in %s", backoff)
				break waitForTorExit
			case <-t.reconfigure:
				metricsTicker.Stop()
				_ = t.Stop()
				continue
			case <-metricsTicker.C:
				t.mu.RLock()
				ctrl, connection := t.control, t.controlConn
				t.mu.RUnlock()
				if ctrl != nil && connection != nil {
					t.updateMetrics(ctrl, connection)
				}
			}
		}
		metricsTicker.Stop()
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			_ = t.Stop()
			return
		case <-t.reconfigure:
			if !timer.Stop() {
				<-timer.C
			}
			_ = t.Stop()
			continue
		case <-timer.C:
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (t *TorService) updateMetrics(ctrl *control.Conn, connection net.Conn) {
	var values []*control.KeyVal
	if err := withTorControlDeadline(connection, func() error {
		var getInfoErr error
		values, getInfoErr = ctrl.GetInfo("version", "circuit-status")
		return getInfoErr
	}); err != nil {
		return
	}
	version := ""
	circuits := 0
	for _, value := range values {
		switch value.Key {
		case "version":
			version = value.Val
		case "circuit-status":
			for _, line := range strings.Split(strings.TrimSpace(value.Val), "\n") {
				if strings.TrimSpace(line) != "" {
					circuits++
				}
			}
		}
	}
	t.mu.Lock()
	t.version = version
	t.circuits = circuits
	t.mu.Unlock()
}

// GetOnionAddress returns the .onion address
func (t *TorService) GetOnionAddress() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.onionAddr
}

// WaitForOnionAddress waits only for the hostname file, never for Tor bootstrap.
func (t *TorService) WaitForOnionAddress(timeout time.Duration) string {
	if address := t.GetOnionAddress(); address != "" || timeout <= 0 {
		return address
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = t.waitForOnionAddressContext(ctx)
	return t.GetOnionAddress()
}

// SetAddressLogger installs the startup output owner and reports an address that already exists.
func (t *TorService) SetAddressLogger(logger func(string)) {
	t.mu.Lock()
	t.addressLogger = logger
	address := t.onionAddr
	t.mu.Unlock()
	if logger != nil && address != "" {
		logger(address)
	}
}

func (t *TorService) announceAddress(address string) {
	t.mu.RLock()
	logger := t.addressLogger
	t.mu.RUnlock()
	if logger != nil && address != "" {
		logger(address)
	}
}

// IsEnabled returns whether Tor is enabled
func (t *TorService) IsEnabled() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.enabled && t.onionAddr != ""
}

func (t *TorService) torSettings() config.TorConfig {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.settings
}

func (t *TorService) configureOutboundDialer(ctrl *control.Conn, connection net.Conn) error {
	var values []*control.KeyVal
	if err := withTorControlDeadline(connection, func() error {
		var err error
		values, err = ctrl.GetInfo("net/listeners/socks")
		return err
	}); err != nil {
		return err
	}
	var socksAddress string
	for _, value := range values {
		if value.Key == "net/listeners/socks" {
			socksAddress = strings.Trim(strings.TrimSpace(value.Val), "[]\"")
			break
		}
	}
	host, _, err := net.SplitHostPort(socksAddress)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("tor reported an invalid localhost SOCKS listener")
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddress, nil, proxy.Direct)
	if err != nil {
		return err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return fmt.Errorf("tor SOCKS dialer does not support request cancellation")
	}
	t.mu.Lock()
	t.dialer = contextDialer
	t.mu.Unlock()
	return nil
}

// OutboundEnabled reports whether the authenticated Tor SOCKS listener is ready.
func (t *TorService) OutboundEnabled() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.dialer != nil
}

// GetHTTPClient returns an HTTP client routed through Tor when requested and available.
func (t *TorService) GetHTTPClient(useTor bool) *http.Client {
	client := &http.Client{Timeout: 30 * time.Second}
	if !useTor {
		return client
	}
	t.mu.RLock()
	dialer := t.dialer
	t.mu.RUnlock()
	if dialer == nil {
		return client
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			DialContext: dialer.DialContext,
		},
	}
}

// NewOutboundHTTPClient follows the current server Tor setting on every connection.
// A user override is copied so later callers cannot mutate the routing choice.
func (t *TorService) NewOutboundHTTPClient(timeout time.Duration, userPreference *bool) *http.Client {
	var preference *bool
	if userPreference != nil {
		value := *userPreference
		preference = &value
	}
	defaultTransport, _ := http.DefaultTransport.(*http.Transport)
	transport := defaultTransport.Clone()
	transport.Proxy = func(request *http.Request) (*url.URL, error) {
		if ShouldUseTor(t.torSettings(), preference) {
			return nil, nil
		}
		return http.ProxyFromEnvironment(request)
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if ShouldUseTor(t.torSettings(), preference) {
			t.mu.RLock()
			dialer := t.dialer
			t.mu.RUnlock()
			if dialer != nil {
				return dialer.DialContext(ctx, network, address)
			}
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// ShouldUseTor applies the server default unless an allowed per-user choice overrides it.
func ShouldUseTor(settings config.TorConfig, userPreference *bool) bool {
	if !settings.AllowUserPreference || userPreference == nil {
		return settings.UseNetwork
	}
	return *userPreference
}

// createTorrc creates the torrc configuration file
func (t *TorService) createTorrc() error {
	t.mu.RLock()
	backendPort := t.backendPort
	settings := t.settings
	torDataDir := t.torDataDir
	siteDir := t.siteDir
	torrcPath := t.torrcPath
	logDir := t.logDir
	t.mu.RUnlock()
	if backendPort < 1 || backendPort > 65535 {
		backendPort = 80
	}
	logFile := filepath.Join(logDir, "tor.log")
	socksPort := "0"
	if settings.UseNetwork || settings.AllowUserPreference {
		socksPort = "127.0.0.1:auto"
	}
	accounting := ""
	if torMaxMonthlyBandwidth != "" && torMaxMonthlyBandwidth != "unlimited" {
		accounting = fmt.Sprintf("AccountingStart month 1 00:00\nAccountingMax %s\n", torMaxMonthlyBandwidth)
	}

	torrc := fmt.Sprintf(`# Tor configuration for Cassocial
DataDirectory %s
ControlPort 127.0.0.1:auto
ControlPortWriteToFile %s
CookieAuthentication 1
DisableNetwork 1
__OwningControllerProcess %d
SocksPort %s
SafeLogging 1
MaxCircuitDirtiness 600
MaxClientCircuitsPending %d
LearnCircuitBuildTimeout 0
CircuitBuildTimeout %d
BandwidthRate %s
BandwidthBurst %s
%sExitRelay 0
ExitPolicy reject *:*
ORPort 0
DirPort 0
VanguardsLiteEnabled 1
HiddenServiceDir %s
HiddenServiceVersion 3
HiddenServiceNumIntroductionPoints %d
HiddenServiceMaxStreams %d
HiddenServiceMaxStreamsCloseCircuit %d
HiddenServicePort %d 127.0.0.1:%d
HiddenServiceExportCircuitID haproxy
Log notice file %s
`, torPath(torDataDir), torPath(filepath.Join(torDataDir, "control_port")), os.Getpid(), socksPort, torMaxCircuits, torCircuitTimeout, torBandwidthRate, torBandwidthBurst, accounting, torPath(siteDir), torNumIntroPoints, torMaxStreamsPerCircuit, torMaxStreamsCloseCircuit, torHiddenServiceVirtualPort, backendPort, torPath(logFile))

	if err := os.MkdirAll(filepath.Dir(torrcPath), 0700); err != nil {
		return fmt.Errorf("create Tor config directory: %w", err)
	}
	if err := os.MkdirAll(t.logDir, 0700); err != nil {
		return fmt.Errorf("create Tor log directory: %w", err)
	}
	if err := os.WriteFile(torrcPath, []byte(torrc), 0600); err != nil {
		return err
	}
	return os.Chmod(torrcPath, 0600)
}

func torPath(path string) string {
	return strconv.Quote(path)
}

func waitForTorControlPort(ctx context.Context, path string, done <-chan struct{}) (string, error) {
	timer := time.NewTimer(torControlPortTimeout)
	defer timer.Stop()
	ticker := time.NewTicker(torControlPortPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return "", fmt.Errorf("tor exited before opening its control port")
		default:
		}
		if content, err := os.ReadFile(path); err == nil {
			if match := torControlPortLine.FindSubmatch(content); match != nil {
				address := string(match[1])
				_, portText, err := net.SplitHostPort(address)
				port, parseErr := strconv.Atoi(portText)
				if err == nil && parseErr == nil && port > 0 && port <= 65535 {
					return address, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-done:
			return "", fmt.Errorf("tor exited before opening its control port")
		case <-timer.C:
			return "", fmt.Errorf("control port file was not ready after %s", torControlPortTimeout)
		case <-ticker.C:
		}
	}
}

func dialTorControl(ctx context.Context, address string) (*control.Conn, net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, torControlDialTimeout)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		if err := connection.SetDeadline(deadline); err != nil {
			_ = connection.Close()
			return nil, nil, err
		}
	}
	ctrl := control.NewConn(textproto.NewConn(connection))
	if err := ctrl.Authenticate(""); err != nil {
		_ = connection.Close()
		return nil, nil, err
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = connection.Close()
		return nil, nil, err
	}
	return ctrl, connection, nil
}

func waitForTorBootstrap(ctx context.Context, ctrl *control.Conn, controlConnection net.Conn, events chan control.Event) error {
	complete, err := torBootstrapComplete(ctrl, controlConnection, events)
	if err != nil {
		return err
	}
	if complete {
		return nil
	}
	ticker := time.NewTicker(torControlPortPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			complete, err := torBootstrapComplete(ctrl, controlConnection, events)
			if err != nil {
				return err
			}
			if complete {
				return nil
			}
		}
	}
}

func torBootstrapComplete(ctrl *control.Conn, controlConnection net.Conn, events chan control.Event) (bool, error) {
	complete := false
	retained := make([]control.Event, 0)
drainEvents:
	for {
		select {
		case event := <-events:
			if status, ok := event.(*control.StatusEvent); ok && status.Type == control.EventCodeStatusClient && status.Arguments["PROGRESS"] == "100" {
				complete = true
			} else {
				retained = append(retained, event)
			}
		default:
			break drainEvents
		}
	}
	for _, event := range retained {
		events <- event
	}
	if complete {
		return true, nil
	}

	var values []*control.KeyVal
	err := withTorControlDeadline(controlConnection, func() error {
		var getInfoErr error
		values, getInfoErr = ctrl.GetInfo("status/bootstrap-phase")
		return getInfoErr
	})
	if err != nil {
		return false, err
	}
	for _, value := range values {
		if value.Key == "status/bootstrap-phase" && strings.Contains(value.Val, "PROGRESS=100") {
			return true, nil
		}
	}
	return false, nil
}

func waitForTorDescriptor(ctx context.Context, ctrl *control.Conn, controlConnection net.Conn, events chan control.Event) bool {
	timer := time.NewTimer(torDescriptorTimeout)
	defer timer.Stop()
	ticker := time.NewTicker(torControlPortPollInterval)
	defer ticker.Stop()
	for {
		select {
		case event := <-events:
			if descriptor, ok := event.(*control.HSDescEvent); ok && descriptor.Action == "UPLOADED" {
				return true
			}
		default:
		}
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		case <-ticker.C:
			if err := withTorControlDeadline(controlConnection, func() error {
				_, getInfoErr := ctrl.GetInfo("status/bootstrap-phase")
				return getInfoErr
			}); err != nil {
				return false
			}
		}
	}
}

func withTorControlDeadline(connection net.Conn, operation func() error) error {
	if err := connection.SetDeadline(time.Now().Add(torControlDialTimeout)); err != nil {
		return err
	}
	defer func() { _ = connection.SetDeadline(time.Time{}) }()
	return operation()
}

// waitForOnionAddress waits for Tor to generate .onion address
func (t *TorService) waitForOnionAddress() error {
	return t.waitForOnionAddressContext(context.Background())
}

func (t *TorService) waitForOnionAddressContext(ctx context.Context) error {
	hostnameFile := filepath.Join(t.siteDir, "hostname")

	// Poll up to 60 times using torOnionWaitInterval between attempts.
	for i := 0; i < 60; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if data, err := os.ReadFile(hostnameFile); err == nil {
			hostname := filepath.Base(strings.TrimSpace(string(data)))
			if strings.HasSuffix(hostname, ".onion") {
				t.mu.Lock()
				t.onionAddr = hostname
				t.mu.Unlock()
				t.announceAddress(hostname)
			}
			if hostname == "" || !strings.HasSuffix(hostname, ".onion") {
				return fmt.Errorf("tor hostname file contains an invalid address")
			}
			return nil
		}
		t.mu.RLock()
		done := t.done
		t.mu.RUnlock()
		if done != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
				t.mu.RLock()
				err := t.processErr
				t.mu.RUnlock()
				if err != nil {
					return fmt.Errorf("tor exited before creating its hostname: %w", err)
				}
				return fmt.Errorf("tor exited before creating its hostname")
			case <-time.After(torOnionWaitInterval):
			}
		} else {
			timer := time.NewTimer(torOnionWaitInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	return fmt.Errorf("timeout waiting for .onion address")
}

// GetStatus returns Tor service status
func (t *TorService) GetStatus() map[string]interface{} {
	t.mu.RLock()
	defer t.mu.RUnlock()
	running := t.cmd != nil && t.cmd.Process != nil && !torProcessDone(t.done)
	enabled := t.enabled
	status := map[string]interface{}{
		"enabled":         enabled,
		"running":         running,
		"onion_address":   t.onionAddr,
		"binary_path":     t.binary,
		"binary_version":  t.version,
		"circuits_active": t.circuits,
		"state":           "disabled",
	}
	if running && !t.startedAt.IsZero() {
		status["uptime_seconds"] = int64(time.Since(t.startedAt).Seconds())
	} else {
		status["uptime_seconds"] = int64(0)
	}
	if t.configured && t.settings.Enabled && !t.enabled {
		status["state"] = "no_provider"
	} else if t.enabled {
		status["state"] = "error"
		if t.configured {
			status["state"] = "starting"
		}
		if running {
			status["state"] = "building"
		}
		if torProcessDone(t.done) {
			status["state"] = "error"
		}
		if running && t.onionAddr != "" {
			status["state"] = "running"
		}
	}

	if running {
		status["pid"] = t.cmd.Process.Pid
	}

	return status
}

// HealthFeature returns Tor lifecycle state without exposing paths or errors.
func (t *TorService) HealthFeature() TorHealthFeature {
	status := t.GetStatus()
	enabled, _ := status["enabled"].(bool)
	running, _ := status["running"].(bool)
	state, _ := status["state"].(string)
	if !enabled {
		return TorHealthFeature{State: "disabled", Status: "disabled"}
	}
	hostname := ""
	if running {
		hostname = t.GetOnionAddress()
	}
	feature := TorHealthFeature{Enabled: enabled, Running: running, State: state, Status: "disabled"}
	switch state {
	case "error":
		feature.Status = "unavailable"
	case "starting", "building":
		feature.Status = "starting"
	case "running":
		feature.Status = "healthy"
		feature.Hostname = hostname
	}
	return feature
}

func torProcessDone(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}

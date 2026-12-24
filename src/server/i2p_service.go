package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type i2pProvider uint8

const (
	i2pProviderNone i2pProvider = iota
	i2pProviderManaged
	i2pProviderSAM
)

var ErrI2PDisabled = errors.New("i2p disabled")

type I2PService struct {
	provider      i2pProvider
	address       string
	backendPort   int
	backend       net.Listener
	backendServer *http.Server
	backendClosed chan error
	i2pd          *exec.Cmd
	i2pdExited    chan struct{}
	samConn       net.Conn
	forwardConn   net.Conn
}

type I2PManager struct {
	mu            sync.RWMutex
	config        config.I2PConfig
	configDir     string
	dataDir       string
	logDir        string
	handler       http.Handler
	service       *I2PService
	cancel        context.CancelFunc
	state         string
	provider      string
	address       string
	startedAt     time.Time
	addressLogger func(string)
}

func NewI2PManager(cfg config.I2PConfig, configDir, dataDir, logDir string, handler http.Handler) *I2PManager {
	state := "disabled"
	if cfg.Enabled {
		state = "starting"
	}
	return &I2PManager{config: cfg, configDir: configDir, dataDir: dataDir, logDir: logDir, handler: handler, state: state, provider: "none"}
}

func (m *I2PManager) Start() {
	m.mu.Lock()
	if !m.config.Enabled || m.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.state = "starting"
	m.mu.Unlock()
	go m.run(ctx)
}

func (m *I2PManager) run(ctx context.Context) {
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		cfg := m.configSnapshot()
		_, binaryErr := resolveI2PDBinary(cfg)
		provider := "i2pd"
		if binaryErr != nil {
			provider = "sam"
			if !samReachableContext(ctx, cfg.SAMAddress) {
				m.setState("no_provider", "none", "")
				log.Printf("WARN: I2P enabled without an available provider")
				return
			}
		}
		m.setState("starting", provider, "")
		service, err := startDedicatedI2P(ctx, cfg, m.configDir, m.dataDir, m.logDir, m.handler, func() {
			m.setState("building", provider, "")
		})
		if ctx.Err() != nil {
			if service != nil {
				_ = service.Close()
			}
			return
		}
		if err != nil {
			m.setState("error", provider, "")
			log.Printf("WARN: I2P eepsite failed to start: %v", err)
			if strings.Contains(err.Error(), "DUPLICATED_DEST") {
				backoff = time.Minute
			}
			if !waitI2P(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 5*time.Minute)
			continue
		}
		backoff = 5 * time.Second
		m.mu.Lock()
		if ctx.Err() != nil {
			m.mu.Unlock()
			_ = service.Close()
			return
		}
		m.service = service
		m.state = "running"
		m.address = service.Address()
		m.startedAt = time.Now()
		if service.provider == i2pProviderManaged {
			m.provider = "i2pd"
		} else {
			m.provider = "sam"
		}
		activeProvider := m.provider
		address := m.address
		m.mu.Unlock()
		m.announceAddress(address)
		log.Printf("I2P eepsite started (%s)", activeProvider)
		err = service.monitor(ctx)
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		if m.service == service {
			m.service = nil
			m.state, m.address = "error", ""
			m.startedAt = time.Time{}
		}
		m.mu.Unlock()
		_ = service.Close()
		log.Printf("WARN: I2P eepsite stopped: %v", err)
		if !waitI2P(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

func (m *I2PManager) configSnapshot() config.I2PConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

func (m *I2PManager) setState(state, provider, address string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config.Enabled {
		m.state, m.provider, m.address = state, provider, address
	}
}

func waitI2P(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (m *I2PManager) State() (string, string, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state, m.provider, m.address
}

// WaitForAddress waits for an in-progress eepsite to expose its public address.
func (m *I2PManager) WaitForAddress(timeout time.Duration) string {
	if timeout <= 0 {
		return ""
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, _, address := m.State()
		if state == "running" && address != "" {
			return address
		}
		if state != "starting" && state != "building" {
			return ""
		}
		select {
		case <-deadline.C:
			return ""
		case <-ticker.C:
		}
	}
}

// SetAddressLogger installs the startup output owner and reports an address that already exists.
func (m *I2PManager) SetAddressLogger(logger func(string)) {
	m.mu.Lock()
	m.addressLogger = logger
	address := m.address
	m.mu.Unlock()
	if logger != nil && address != "" {
		logger(address)
	}
}

func (m *I2PManager) announceAddress(address string) {
	m.mu.RLock()
	logger := m.addressLogger
	m.mu.RUnlock()
	if logger != nil && address != "" {
		logger(address)
	}
}

func (m *I2PManager) HealthFeature() map[string]interface{} {
	m.mu.RLock()
	state, provider, address := m.state, m.provider, m.address
	enabled := m.config.Enabled && (provider == "i2pd" || provider == "sam")
	m.mu.RUnlock()
	status := "disabled"
	running := state == "running"
	if state == "starting" || state == "building" {
		status = "starting"
	} else if running {
		status = "healthy"
	} else if state == "error" {
		status = "unavailable"
	}
	if !enabled {
		status, provider, address = "disabled", "none", ""
	}
	return map[string]interface{}{
		"enabled": enabled, "running": running, "status": status,
		"state": state, "hostname": address, "provider": provider,
	}
}

func (m *I2PManager) Status() map[string]interface{} {
	m.mu.RLock()
	state, provider, address := m.state, m.provider, m.address
	cfg, service, startedAt := m.config, m.service, m.startedAt
	m.mu.RUnlock()
	status := map[string]interface{}{
		"enabled":         cfg.Enabled && provider != "none",
		"state":           state,
		"provider":        provider,
		"eepsite_address": address,
		"binary_path":     "",
		"sam_address":     m.config.SAMAddress,
		"uptime_seconds":  int64(0),
	}
	if provider == "i2pd" {
		binary, err := resolveI2PDBinary(cfg)
		if err == nil {
			status["binary_path"] = binary
		}
	}
	if service != nil && !startedAt.IsZero() {
		status["uptime_seconds"] = int64(time.Since(startedAt).Seconds())
	}
	return status
}

func (m *I2PManager) UpdateConfig(cfg config.I2PConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	service := m.service
	m.service = nil
	m.config = cfg
	m.provider, m.address = "none", ""
	m.startedAt = time.Time{}
	m.state = "disabled"
	if cfg.Enabled {
		m.state = "starting"
	}
	m.mu.Unlock()
	if service != nil {
		if err := service.Close(); err != nil {
			return err
		}
	}
	m.Start()
	return nil
}

func (m *I2PManager) Restart() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	service := m.service
	m.service = nil
	m.provider, m.address = "none", ""
	m.startedAt = time.Time{}
	if m.config.Enabled {
		m.state = "starting"
	} else {
		m.state = "disabled"
	}
	m.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	m.Start()
}

func (m *I2PManager) RegenerateAddress() error {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	service := m.service
	m.service = nil
	m.provider, m.address = "none", ""
	m.startedAt = time.Time{}
	m.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	if err := os.RemoveAll(filepath.Join(m.dataDir, "i2p", "site")); err != nil {
		return err
	}
	m.mu.Lock()
	if m.config.Enabled {
		m.state = "starting"
	} else {
		m.state = "disabled"
	}
	m.mu.Unlock()
	m.Start()
	return nil
}

func (m *I2PManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.service != nil {
		err := m.service.Close()
		m.service = nil
		return err
	}
	return nil
}

func resolveI2PDBinary(cfg config.I2PConfig) (string, error) {
	if cfg.Binary != "" {
		if info, err := os.Stat(cfg.Binary); err == nil && !info.IsDir() {
			return cfg.Binary, nil
		}
		return "", fmt.Errorf("configured i2pd binary not found")
	}
	for _, candidate := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	if candidate, err := exec.LookPath("i2pd"); err == nil {
		return candidate, nil
	}
	return "", fmt.Errorf("i2pd binary not found")
}

func samReachableContext(ctx context.Context, address string) bool {
	conn, _, err := samDial(ctx, address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func randomI2PPort() (int, error) {
	const start, count = 64000, 1000
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return 0, err
	}
	first := int(binary.LittleEndian.Uint64(seed[:]) % count)
	for offset := 0; offset < count; offset++ {
		port := start + (first+offset)%count
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			return 0, err
		}
		return port, nil
	}
	return 0, fmt.Errorf("no available loopback port in %d-%d", start, start+count-1)
}

func ensureI2PDirs(configDir, dataDir string) error {
	for _, dir := range []string{
		filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "i2p"),
		filepath.Join(dataDir, "i2p", "site"),
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create I2P directory: %w", err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return fmt.Errorf("protect I2P directory: %w", err)
		}
	}
	return nil
}

func writeI2PConfig(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".i2p-*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func getI2PDConf(samPort int, logPath string) string {
	return fmt.Sprintf(`daemon = false
ipv4 = true
ipv6 = false
notransit = true
floodfill = false
log = file
logfile = %s
loglevel = warn

[http]
enabled = false
[httpproxy]
enabled = false
[socksproxy]
enabled = false
[sam]
enabled = true
address = 127.0.0.1
port = %d
[bob]
enabled = false
[i2cp]
enabled = false
[i2pcontrol]
enabled = false
[upnp]
enabled = false
`, logPath, samPort)
}

func startI2PD(ctx context.Context, cfg config.I2PConfig, binary, configDir, dataDir, logDir string, service *I2PService) (string, error) {
	configRoot := filepath.Join(configDir, "i2p")
	dataRoot := filepath.Join(dataDir, "i2p")
	confPath := filepath.Join(configRoot, "i2pd.conf")
	tunConf := filepath.Join(configRoot, "tunnels.conf")
	tunDir := filepath.Join(configRoot, "tunnels.d")
	pidPath := filepath.Join(dataRoot, "i2pd.pid")
	samPort, err := randomI2PPort()
	if err != nil {
		return "", err
	}
	if err := writeI2PConfig(confPath, []byte(getI2PDConf(samPort, filepath.Join(logDir, "i2pd.log")))); err != nil {
		return "", fmt.Errorf("write i2pd.conf: %w", err)
	}
	if err := writeI2PConfig(tunConf, nil); err != nil {
		return "", err
	}
	if err := os.MkdirAll(tunDir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(tunDir, 0700); err != nil {
		return "", err
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunConf, "--tunnelsdir", tunDir, "--datadir", dataRoot, "--pidfile", pidPath)
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start dedicated i2pd: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	service.i2pd, service.i2pdExited = cmd, exited
	address := fmt.Sprintf("127.0.0.1:%d", samPort)
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if conn, _, err := samDial(ctx, address); err == nil {
			_ = conn.Close()
			return address, nil
		}
		select {
		case <-exited:
			return "", fmt.Errorf("i2pd exited before SAM became ready")
		case <-ctx.Done():
			stopI2PD(cmd, exited)
			return "", ctx.Err()
		case <-deadline.C:
			stopI2PD(cmd, exited)
			return "", fmt.Errorf("i2pd SAM port did not become ready; see i2pd.log")
		case <-ticker.C:
		}
	}
}

func loadOrCreateI2PKey(conn net.Conn, reader *bufio.Reader, path string, signatureType int) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if _, err := destinationBytes(key); err != nil {
			return "", fmt.Errorf("invalid destination key in %s", path)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	reply, err := samCmd(conn, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", signatureType)
	if err != nil {
		return "", err
	}
	key := reply.kv["PRIV"]
	if _, err := destinationBytes(key); err != nil {
		return "", fmt.Errorf("SAM DEST GENERATE returned an invalid key")
	}
	if err := writeI2PConfig(path, []byte(key+"\n")); err != nil {
		return "", err
	}
	return key, nil
}

func startSAMEepsite(ctx context.Context, cfg config.I2PConfig, address, keyPath string, service *I2PService, onBuilding ...func()) (string, error) {
	conn, reader, err := samDial(ctx, address)
	if err != nil {
		return "", fmt.Errorf("connect to SAM bridge: %w", err)
	}
	key, err := loadOrCreateI2PKey(conn, reader, keyPath, cfg.SignatureType)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	destination, err := destinationBytes(key)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	command := "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d"
	var reply *samReply
	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 0 && len(onBuilding) > 0 && onBuilding[0] != nil {
			onBuilding[0]()
		}
		sessionID := id
		if attempt == 1 {
			sessionID += "-retry"
		}
		reply, err = samCmdContext(ctx, conn, reader, time.Duration(cfg.BootstrapTimeout)*time.Second, command, sessionID, key, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
		if err != nil {
			_ = conn.Close()
			return "", fmt.Errorf("SESSION CREATE: %w", err)
		}
		if reply.kv["RESULT"] == "OK" {
			id = sessionID
			break
		}
		if reply.kv["RESULT"] != "DUPLICATED_ID" || attempt == 1 {
			_ = conn.Close()
			return "", fmt.Errorf("SESSION CREATE rejected: %s", reply.kv["RESULT"])
		}
	}
	forwardConn, forwardReader, err := samDial(ctx, address)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	reply, err = samCmdContext(ctx, forwardConn, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, service.backendPort)
	if err != nil || reply.kv["RESULT"] != "OK" {
		_ = forwardConn.Close()
		_ = conn.Close()
		return "", fmt.Errorf("STREAM FORWARD failed")
	}
	service.samConn, service.forwardConn = conn, forwardConn
	return b32Address(destination), nil
}

func startDedicatedI2P(ctx context.Context, cfg config.I2PConfig, configDir, dataDir, logDir string, handler http.Handler, onBuilding ...func()) (*I2PService, error) {
	if !cfg.Enabled {
		return nil, ErrI2PDisabled
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	provider := i2pProviderSAM
	binary, err := resolveI2PDBinary(cfg)
	if err == nil {
		provider = i2pProviderManaged
	} else if !samReachableContext(ctx, cfg.SAMAddress) {
		return nil, fmt.Errorf("I2P enabled without an i2pd binary or reachable SAM bridge")
	}
	if err := ensureI2PDirs(configDir, dataDir); err != nil {
		return nil, err
	}
	port, err := randomI2PPort()
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("listen on I2P backend: %w", err)
	}
	service := &I2PService{provider: provider, backendPort: port, backend: listener, backendClosed: make(chan error, 1)}
	service.backendServer = &http.Server{Handler: stripI2PHeaders(handler), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := service.backendServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			service.backendClosed <- err
		}
	}()
	samAddress := cfg.SAMAddress
	if provider == i2pProviderManaged {
		samAddress, err = startI2PD(ctx, cfg, binary, configDir, dataDir, logDir, service)
		if err != nil {
			_ = service.Close()
			return nil, err
		}
	}
	keyPath := filepath.Join(dataDir, "i2p", "site", "site-keys.dat")
	service.address, err = startSAMEepsite(ctx, cfg, samAddress, keyPath, service, onBuilding...)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	return service, nil
}

func stripI2PHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-i2p-") {
				r.Header.Del(name)
			}
		}
		r = r.WithContext(WithI2PRequest(r.Context()))
		next.ServeHTTP(w, r)
	})
}

func (s *I2PService) Address() string { return s.address }

func (s *I2PService) monitor(ctx context.Context) error {
	errorsFound := make(chan error, 3)
	go monitorI2PConnection(ctx, s.samConn, "session control", errorsFound)
	go monitorI2PConnection(ctx, s.forwardConn, "stream forward", errorsFound)
	if s.provider == i2pProviderManaged && s.i2pdExited != nil {
		go func() {
			select {
			case <-ctx.Done():
			case <-s.i2pdExited:
				reportI2PFailure(errorsFound, fmt.Errorf("managed i2pd process exited"))
			}
		}()
	}
	if s.backendClosed != nil {
		go func() {
			select {
			case <-ctx.Done():
			case err := <-s.backendClosed:
				reportI2PFailure(errorsFound, fmt.Errorf("I2P backend stopped: %w", err))
			}
		}()
	}
	var probes <-chan time.Time
	if s.provider == i2pProviderSAM {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		probes = ticker.C
	}
	probeFailures := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errorsFound:
			return err
		case <-probes:
			if probeI2PSAM(ctx, s.samConn.RemoteAddr().String()) {
				probeFailures = 0
				continue
			}
			probeFailures++
			if probeFailures >= 3 {
				return fmt.Errorf("three consecutive SAM liveness probes failed")
			}
		}
	}
}

func monitorI2PConnection(ctx context.Context, conn net.Conn, name string, failures chan<- error) {
	if conn == nil {
		reportI2PFailure(failures, fmt.Errorf("%s connection is missing", name))
		return
	}
	buffer := make([]byte, 1)
	for ctx.Err() == nil {
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			reportI2PFailure(failures, fmt.Errorf("%s connection failed", name))
			return
		}
		if _, err := conn.Read(buffer); err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			if ctx.Err() == nil {
				reportI2PFailure(failures, fmt.Errorf("%s connection closed", name))
			}
			return
		}
		reportI2PFailure(failures, fmt.Errorf("%s connection received unexpected data", name))
		return
	}
}

func reportI2PFailure(failures chan<- error, err error) {
	select {
	case failures <- err:
	default:
	}
}

func probeI2PSAM(ctx context.Context, address string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := samDial(probeCtx, address)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false
	}
	_, err = fmt.Fprintln(conn, "QUIT")
	return err == nil
}

func (s *I2PService) Close() error {
	if s.forwardConn != nil {
		_ = s.forwardConn.Close()
		s.forwardConn = nil
	}
	if s.samConn != nil {
		_ = s.samConn.Close()
		s.samConn = nil
	}
	if s.backendServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.backendServer.Shutdown(ctx)
		cancel()
	}
	if s.backend != nil {
		_ = s.backend.Close()
		s.backend = nil
	}
	if s.i2pd != nil {
		stopI2PD(s.i2pd, s.i2pdExited)
		s.i2pd = nil
	}
	return nil
}

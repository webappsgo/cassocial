package ssl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// Config represents SSL/TLS configuration
type Config struct {
	Enabled     bool
	CertFile    string
	KeyFile     string
	LetsEncrypt bool
	Domain      string
	Email       string
	DataDir     string
}

// Manager handles SSL/TLS certificates
type Manager struct {
	config *Config
}

// ResolveCertificatePaths selects a certificate using the configured manual
// override, then system-managed, app-managed, and local certificate locations.
func ResolveCertificatePaths(configDir, fqdn string, domains []string, certFile, keyFile string, letsEncrypt bool) (string, string, string) {
	if certFile != "" || keyFile != "" {
		return certFile, keyFile, "user"
	}
	if len(domains) > 0 && domains[0] != "" {
		fqdn = domains[0]
	}
	if fqdn == "" {
		return "", "", "none"
	}
	for _, domain := range uniqueDomains(fqdn, domains) {
		base := filepath.Join("/etc/letsencrypt/live", domain)
		cert, key := filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem")
		if fileExists(cert) && fileExists(key) {
			return cert, key, "system"
		}
	}
	for _, domain := range uniqueDomains(fqdn, domains) {
		base := filepath.Join(configDir, "ssl", "letsencrypt", domain)
		cert, key := filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem")
		if fileExists(cert) && fileExists(key) {
			return cert, key, "app"
		}
	}
	for _, domain := range uniqueDomains(fqdn, domains) {
		base := filepath.Join(configDir, "ssl", "local", domain)
		cert, key := filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem")
		if fileExists(cert) && fileExists(key) {
			return cert, key, "user"
		}
	}
	if letsEncrypt {
		base := filepath.Join(configDir, "ssl", "letsencrypt", fqdn)
		return filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem"), "app"
	}
	return "", "", "none"
}

func uniqueDomains(fqdn string, domains []string) []string {
	result := make([]string, 0, len(domains)+1)
	seen := make(map[string]bool)
	for _, domain := range append([]string{fqdn}, domains...) {
		if domain != "" && !seen[domain] {
			seen[domain] = true
			result = append(result, domain)
		}
	}
	return result
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// ServerTLSConfig loads the selected certificate at handshake time so a
// successful ACME renewal becomes active without replacing the listener.
func ServerTLSConfig(minVersion, certFile, keyFile string, alpn *ALPNChallengeProvider) *tls.Config {
	return ServerTLSConfigWithSelector(minVersion, certFile, keyFile, alpn, nil)
}

// ServerTLSConfigWithSelector adds application-managed SNI certificates while
// retaining the configured certificate as the fallback.
func ServerTLSConfigWithSelector(minVersion, certFile, keyFile string, alpn *ALPNChallengeProvider, selectCertificate func(context.Context, string) (*tls.Certificate, bool, error)) *tls.Config {
	version := uint16(tls.VersionTLS12)
	if minVersion == "TLS1.3" {
		version = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion: version,
		NextProtos: []string{"h2", "http/1.1", "acme-tls/1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello != nil && containsProtocol(hello.SupportedProtos, "acme-tls/1") && alpn != nil {
				certificate, err := alpn.GetCertificate(hello)
				if err != nil || certificate != nil {
					return certificate, err
				}
			}
			if hello != nil && selectCertificate != nil {
				certificate, matched, err := selectCertificate(hello.Context(), hello.ServerName)
				if err != nil {
					return nil, err
				}
				if matched {
					return certificate, nil
				}
			}
			if certFile == "" || keyFile == "" {
				return nil, fmt.Errorf("TLS certificate is not available")
			}
			certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, fmt.Errorf("load TLS certificate")
			}
			return &certificate, nil
		},
	}
}

// NewManager creates a new SSL manager
func NewManager(config *Config) *Manager {
	return &Manager{
		config: config,
	}
}

// GetTLSConfig returns a TLS configuration
func (m *Manager) GetTLSConfig() (*tls.Config, error) {
	if !m.config.Enabled {
		return nil, nil
	}

	// Check if using Let's Encrypt
	if m.config.LetsEncrypt {
		return m.getLetsEncryptConfig()
	}

	// Use manual certificates
	return m.getManualCertConfig()
}

// getManualCertConfig loads manual SSL certificates
func (m *Manager) getManualCertConfig() (*tls.Config, error) {
	// Verify cert and key files exist
	if _, err := os.Stat(m.config.CertFile); err != nil {
		return nil, fmt.Errorf("certificate file not found: %s", m.config.CertFile)
	}

	if _, err := os.Stat(m.config.KeyFile); err != nil {
		return nil, fmt.Errorf("key file not found: %s", m.config.KeyFile)
	}

	// Load certificate and key
	cert, err := tls.LoadX509KeyPair(m.config.CertFile, m.config.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load certificate: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}, nil
}

// getLetsEncryptConfig sets up Let's Encrypt automatic certificates via ACME autocert.
// Certificates are cached in {DataDir}/ssl/letsencrypt/ and renewed automatically
// 30 days before expiry. The ACME HTTP-01 challenge handler must be mounted at
// "/.well-known/acme-challenge/" on port 80 by the caller (use m.ACMEHandler()).
func (m *Manager) getLetsEncryptConfig() (*tls.Config, error) {
	if m.config.Domain == "" {
		return nil, fmt.Errorf("let's Encrypt requires a domain name")
	}

	cacheDir := filepath.Join(m.config.DataDir, "ssl", "letsencrypt")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create ACME cache directory: %w", err)
	}

	mgr := &autocert.Manager{
		Cache:      autocert.DirCache(cacheDir),
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(m.config.Domain),
	}
	if m.config.Email != "" {
		mgr.Email = m.config.Email
	}

	log.Printf("Let's Encrypt enabled for domain %q; cache: %s", m.config.Domain, cacheDir)

	return mgr.TLSConfig(), nil
}

// NewACMEManager returns a configured *autocert.Manager for use when the caller
// needs to mount the HTTP-01 challenge handler on port 80. Call mgr.HTTPHandler(nil)
// to get the http.Handler and mount it at "/.well-known/acme-challenge/".
// Returns nil when Let's Encrypt is not configured.
func (m *Manager) NewACMEManager() *autocert.Manager {
	if !m.config.LetsEncrypt || m.config.Domain == "" {
		return nil
	}
	cacheDir := filepath.Join(m.config.DataDir, "ssl", "letsencrypt")
	mgr := &autocert.Manager{
		Cache:      autocert.DirCache(cacheDir),
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(m.config.Domain),
	}
	if m.config.Email != "" {
		mgr.Email = m.config.Email
	}
	return mgr
}

// CheckCertificateExpiry checks if certificates are expiring soon
func (m *Manager) CheckCertificateExpiry() (bool, time.Time, error) {
	if !m.config.Enabled || m.config.LetsEncrypt {
		return false, time.Time{}, nil
	}

	// Load certificate
	cert, err := tls.LoadX509KeyPair(m.config.CertFile, m.config.KeyFile)
	if err != nil {
		return false, time.Time{}, fmt.Errorf("failed to load certificate: %w", err)
	}

	// Parse certificate to get expiry
	x509Cert, err := parseX509Certificate(cert.Certificate[0])
	if err != nil {
		return false, time.Time{}, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Check if expiring within 30 days
	expiryTime := x509Cert.NotAfter
	daysUntilExpiry := time.Until(expiryTime).Hours() / 24

	return daysUntilExpiry < 30, expiryTime, nil
}

// parseX509CertificateFn is the function used to parse a DER-encoded certificate.
// Tests may replace it to inject a parse error.
var parseX509CertificateFn = x509.ParseCertificate

// parseX509Certificate parses DER-encoded certificate
func parseX509Certificate(der []byte) (*x509.Certificate, error) {
	return parseX509CertificateFn(der)
}

// GetCertPath returns the path to SSL certificates
func GetCertPath(configDir string) string {
	return filepath.Join(configDir, "ssl", "letsencrypt")
}

// GetLocalCertPath returns the path to manual certificates
func GetLocalCertPath(configDir string) string {
	return filepath.Join(configDir, "ssl", "local")
}

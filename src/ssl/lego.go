package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/providers/http/webroot"
	"github.com/go-acme/lego/v5/registration"
)

var legoEnvironmentMu sync.Mutex
var customDomainACMEMu sync.Mutex
var providerVariableName = regexp.MustCompile(`\b[A-Z][A-Z0-9_]{1,63}\b`)
var providerEnvironmentName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

type ACMEConfig struct {
	ConfigDir        string
	Email            string
	Domains          []string
	Challenge        string
	DNSProvider      string
	Credentials      map[string]string
	Staging          bool
	HTTPChallengeDir string
	TLSALPNProvider  *ALPNChallengeProvider
}

type ALPNChallengeProvider struct {
	mu           sync.RWMutex
	certificates map[string]*tls.Certificate
}

func NewALPNChallengeProvider() *ALPNChallengeProvider {
	return &ALPNChallengeProvider{certificates: make(map[string]*tls.Certificate)}
}

func (p *ALPNChallengeProvider) Present(_ context.Context, domain, _, keyAuth string) error {
	certificate, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.certificates[domain] = certificate
	p.mu.Unlock()
	return nil
}

func (p *ALPNChallengeProvider) CleanUp(_ context.Context, domain, _, _ string) error {
	p.mu.Lock()
	delete(p.certificates, domain)
	p.mu.Unlock()
	return nil
}

func (p *ALPNChallengeProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || !containsProtocol(hello.SupportedProtos, "acme-tls/1") {
		return nil, nil
	}
	p.mu.RLock()
	certificate := p.certificates[hello.ServerName]
	p.mu.RUnlock()
	if certificate == nil {
		return nil, fmt.Errorf("no active TLS-ALPN challenge")
	}
	return certificate, nil
}

func containsProtocol(protocols []string, expected string) bool {
	for _, protocol := range protocols {
		if protocol == expected {
			return true
		}
	}
	return false
}

type acmeUser struct {
	email        string
	key          crypto.Signer
	registration *acme.ExtendedAccount
}

func (u *acmeUser) GetEmail() string { return u.email }

func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }

func (u *acmeUser) GetPrivateKey() crypto.Signer { return u.key }

// RenewAppCertificate obtains or renews a certificate and writes it under the
// app-managed config directory with private files restricted to the owner.
func RenewAppCertificate(ctx context.Context, cfg ACMEConfig) (string, error) {
	if len(cfg.Domains) == 0 || strings.TrimSpace(cfg.Email) == "" {
		return "", fmt.Errorf("certificate domains and ACME email are required")
	}
	if cfg.Challenge != "http-01" && cfg.Challenge != "tls-alpn-01" && cfg.Challenge != "dns-01" {
		return "", fmt.Errorf("unsupported ACME challenge")
	}
	baseDir := filepath.Join(cfg.ConfigDir, "ssl", "letsencrypt", cfg.Domains[0])
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return "", fmt.Errorf("create certificate directory: %w", err)
	}
	if cfg.Challenge == "http-01" {
		if cfg.HTTPChallengeDir == "" {
			return "", fmt.Errorf("HTTP-01 challenge directory is required")
		}
		if err := os.MkdirAll(cfg.HTTPChallengeDir, 0700); err != nil {
			return "", fmt.Errorf("create HTTP-01 challenge directory: %w", err)
		}
	}
	user, err := loadACMEUser(baseDir, cfg.Email)
	if err != nil {
		return "", err
	}
	legoConfig := lego.NewConfig(user)
	if cfg.Staging {
		legoConfig.CADirURL, err = lego.GetDirectoryURL("letsencrypt-staging")
		if err != nil {
			return "", fmt.Errorf("select ACME staging directory: %w", err)
		}
	}
	legoConfig.Certificate.Timeout = 60 * time.Second
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return "", fmt.Errorf("create ACME client: %w", err)
	}
	if err := configureACMEChallenge(client, cfg); err != nil {
		return "", err
	}
	if user.registration == nil {
		user.registration, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return "", fmt.Errorf("register ACME account: %w", err)
		}
		if err := saveACMEUser(baseDir, user); err != nil {
			return "", err
		}
	}
	resource, err := renewOrObtain(ctx, client, baseDir, cfg)
	if err != nil {
		return "", err
	}
	if err := persistCertificate(baseDir, resource); err != nil {
		return "", err
	}
	return filepath.Join(baseDir, "fullchain.pem"), nil
}

// ObtainCustomDomainCertificate obtains certificate bytes without writing the
// certificate or private key to disk. Only the ACME account key and
// registration are persisted in the owner-only config directory.
func ObtainCustomDomainCertificate(ctx context.Context, cfg ACMEConfig) ([]byte, []byte, error) {
	if err := validateCustomDomainACMEConfig(cfg); err != nil {
		return nil, nil, err
	}
	customDomainACMEMu.Lock()
	defer customDomainACMEMu.Unlock()
	baseDir := filepath.Join(cfg.ConfigDir, "ssl", "custom-domain-acme")
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return nil, nil, fmt.Errorf("create custom-domain ACME account directory: %w", err)
	}
	if cfg.Challenge == "http-01" {
		if err := os.MkdirAll(cfg.HTTPChallengeDir, 0700); err != nil {
			return nil, nil, fmt.Errorf("create custom-domain HTTP-01 webroot: %w", err)
		}
	}
	user, err := loadACMEUser(baseDir, cfg.Email)
	if err != nil {
		return nil, nil, err
	}
	legoConfig := lego.NewConfig(user)
	if cfg.Staging {
		legoConfig.CADirURL, err = lego.GetDirectoryURL("letsencrypt-staging")
		if err != nil {
			return nil, nil, fmt.Errorf("select ACME staging directory: %w", err)
		}
	}
	legoConfig.Certificate.Timeout = 60 * time.Second
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("create custom-domain ACME client: %w", err)
	}
	if err := configureACMEChallenge(client, cfg); err != nil {
		return nil, nil, err
	}
	if user.registration == nil {
		user.registration, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("register custom-domain ACME account: %w", err)
		}
		if err := saveACMEUser(baseDir, user); err != nil {
			return nil, nil, err
		}
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: cfg.Domains, Bundle: true})
	if err != nil {
		return nil, nil, fmt.Errorf("obtain custom-domain certificate: %w", err)
	}
	if resource == nil || len(resource.Certificate) == 0 || len(resource.PrivateKey) == 0 {
		return nil, nil, fmt.Errorf("ACME provider returned an incomplete custom-domain certificate")
	}
	return append([]byte(nil), resource.Certificate...), append([]byte(nil), resource.PrivateKey...), nil
}

func validateCustomDomainACMEConfig(cfg ACMEConfig) error {
	if strings.TrimSpace(cfg.ConfigDir) == "" || strings.TrimSpace(cfg.Email) == "" || len(cfg.Domains) == 0 {
		return fmt.Errorf("custom-domain ACME config requires a config directory, email and domain")
	}
	for _, domain := range cfg.Domains {
		if strings.TrimSpace(domain) == "" || strings.ContainsAny(domain, "/:@?#") {
			return fmt.Errorf("custom-domain ACME config contains an invalid domain")
		}
	}
	if cfg.Challenge != "http-01" && cfg.Challenge != "tls-alpn-01" && cfg.Challenge != "dns-01" {
		return fmt.Errorf("unsupported custom-domain ACME challenge")
	}
	if cfg.Challenge == "http-01" && strings.TrimSpace(cfg.HTTPChallengeDir) == "" {
		return fmt.Errorf("custom-domain HTTP-01 challenge directory is required")
	}
	if cfg.Challenge == "tls-alpn-01" && cfg.TLSALPNProvider == nil {
		return fmt.Errorf("custom-domain TLS-ALPN challenge provider is unavailable")
	}
	if cfg.Challenge == "dns-01" && strings.TrimSpace(cfg.DNSProvider) == "" {
		return fmt.Errorf("custom-domain DNS provider is required")
	}
	return nil
}

func loadACMEUser(directory, email string) (*acmeUser, error) {
	user := &acmeUser{email: email}
	keyPath := filepath.Join(directory, "account.key")
	keyData, err := os.ReadFile(keyPath)
	if err == nil {
		var key ecdsa.PrivateKey
		block, _ := pem.Decode(keyData)
		if block == nil {
			return nil, fmt.Errorf("stored ACME account key is invalid")
		}
		parsed, parseErr := x509.ParseECPrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("stored ACME account key is invalid")
		}
		key = *parsed
		user.key = &key
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	} else {
		key, generateErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if generateErr != nil {
			return nil, fmt.Errorf("generate ACME account key: %w", generateErr)
		}
		user.key = key
	}
	accountPath := filepath.Join(directory, "account.json")
	if data, readErr := os.ReadFile(accountPath); readErr == nil {
		if err := json.Unmarshal(data, &user.registration); err != nil {
			return nil, fmt.Errorf("stored ACME account registration is invalid")
		}
	} else if !os.IsNotExist(readErr) {
		return nil, fmt.Errorf("read ACME account registration: %w", readErr)
	}
	return user, nil
}

func saveACMEUser(directory string, user *acmeUser) error {
	key, ok := user.key.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("unsupported ACME account key type")
	}
	keyData, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode ACME account key: %w", err)
	}
	if err := atomicPrivateFile(filepath.Join(directory, "account.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyData})); err != nil {
		return err
	}
	accountData, err := json.Marshal(user.registration)
	if err != nil {
		return fmt.Errorf("encode ACME account registration: %w", err)
	}
	return atomicPrivateFile(filepath.Join(directory, "account.json"), accountData)
}

func configureACMEChallenge(client *lego.Client, cfg ACMEConfig) error {
	switch cfg.Challenge {
	case "http-01":
		provider, err := webroot.NewHTTPProvider(cfg.HTTPChallengeDir)
		if err != nil {
			return fmt.Errorf("configure HTTP-01 webroot: %w", err)
		}
		return client.Challenge.SetHTTP01Provider(provider)
	case "tls-alpn-01":
		if cfg.TLSALPNProvider == nil {
			return fmt.Errorf("TLS-ALPN challenge provider is unavailable")
		}
		return client.Challenge.SetTLSALPN01Provider(cfg.TLSALPNProvider)
	case "dns-01":
		providerName := cfg.DNSProvider
		if providerName == "dnsupdate" {
			providerName = "rfc2136"
		}
		provider, err := newDNSProvider(providerName, cfg.Credentials)
		if err != nil {
			return err
		}
		return client.Challenge.SetDNS01Provider(provider)
	default:
		return fmt.Errorf("unsupported ACME challenge")
	}
}

func newDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	legoEnvironmentMu.Lock()
	defer legoEnvironmentMu.Unlock()
	previous := make(map[string]string)
	for _, entry := range os.Environ() {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) == 2 {
			previous[parts[0]] = parts[1]
		}
	}
	defer func() {
		os.Clearenv()
		for name, value := range previous {
			_ = os.Setenv(name, value)
		}
	}()
	os.Clearenv()
	names := make([]string, 0, len(credentials))
	for name := range credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	assigned := make(map[string]string, len(names))
	for _, name := range names {
		value := credentials[name]
		if strings.HasPrefix(name, "RFC2136_") && name != "RFC2136_" {
			name = "DNSUPDATE_" + strings.TrimPrefix(name, "RFC2136_")
		}
		if !providerEnvironmentName.MatchString(name) {
			return nil, fmt.Errorf("invalid DNS provider environment variable")
		}
		if _, exists := assigned[name]; exists {
			return nil, fmt.Errorf("ambiguous DNS provider environment aliases")
		}
		assigned[name] = name
		if err := os.Setenv(name, value); err != nil {
			return nil, fmt.Errorf("invalid DNS provider environment variable")
		}
	}
	return dns.NewDNSChallengeProviderByName(name)
}

// ValidateDNSProvider constructs a provider without issuing a DNS request and
// returns only variable names mentioned by lego's validation errors.
func ValidateDNSProvider(name string, credentials map[string]string) []string {
	if name == "" {
		return []string{}
	}
	if name == "dnsupdate" {
		name = "rfc2136"
	}
	_, err := newDNSProvider(name, credentials)
	if err == nil {
		return []string{}
	}
	message := err.Error()
	for _, value := range credentials {
		if value != "" {
			message = strings.ReplaceAll(message, value, "")
		}
	}
	matches := providerVariableName.FindAllString(message, -1)
	sort.Strings(matches)
	result := matches[:0]
	for _, match := range matches {
		if len(result) == 0 || result[len(result)-1] != match {
			result = append(result, match)
		}
	}
	return result
}

func renewOrObtain(ctx context.Context, client *lego.Client, directory string, cfg ACMEConfig) (*certificate.Resource, error) {
	resourcePath := filepath.Join(directory, "resource.json")
	if data, err := os.ReadFile(resourcePath); err == nil {
		var resource certificate.Resource
		if json.Unmarshal(data, &resource) == nil && resource.CertURL != "" {
			if privateKey, readErr := os.ReadFile(filepath.Join(directory, "privkey.pem")); readErr == nil {
				resource.PrivateKey = privateKey
				return client.Certificate.Renew(ctx, resource, nil)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read existing certificate metadata: %w", err)
	}
	return client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: cfg.Domains, Bundle: true})
}

func persistCertificate(directory string, resource *certificate.Resource) error {
	if resource == nil || len(resource.Certificate) == 0 || len(resource.PrivateKey) == 0 {
		return fmt.Errorf("ACME provider returned an incomplete certificate")
	}
	if err := atomicPrivateFile(filepath.Join(directory, "fullchain.pem"), resource.Certificate); err != nil {
		return err
	}
	if err := atomicPrivateFile(filepath.Join(directory, "privkey.pem"), resource.PrivateKey); err != nil {
		return err
	}
	metadata, err := json.Marshal(resource)
	if err != nil {
		return fmt.Errorf("encode certificate metadata: %w", err)
	}
	return atomicPrivateFile(filepath.Join(directory, "resource.json"), metadata)
}

func atomicPrivateFile(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".certificate-*.tmp")
	if err != nil {
		return fmt.Errorf("create private certificate file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return nil
}

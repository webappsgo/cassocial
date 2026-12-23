package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
	sslservice "github.com/webappsgo/cassocial/src/ssl"
)

var (
	ErrCustomDomainSSLNotReady               = errors.New("custom domain is not ready for SSL")
	ErrCustomDomainSSLChallenge              = errors.New("custom-domain SSL challenge is unavailable")
	ErrCustomDomainSSLProvider               = errors.New("custom-domain DNS provider credentials are invalid")
	ErrCustomDomainSSLIssuance               = errors.New("custom-domain certificate issuance failed")
	ErrCustomDomainSSLCertificateUnavailable = errors.New("matched custom domain has no usable certificate")
)

// CustomDomainSSLService obtains and renews user-domain certificates.
type CustomDomainSSLService struct {
	db                *store.DB
	configDir         string
	accountEmail      string
	staging           bool
	encryptionKey     []byte
	httpChallengeDir  string
	tlsALPNProvider   *sslservice.ALPNChallengeProvider
	now               func() time.Time
	obtainCertificate func(context.Context, sslservice.ACMEConfig) ([]byte, []byte, error)
}

// SelectCertificate returns a custom-domain certificate for SNI. The matched
// result is true when an active, verified exact or wildcard row owns the host,
// even if its certificate is unavailable; callers may fall back only when it
// is false.
func (service *CustomDomainSSLService) SelectCertificate(ctx context.Context, serverName string) (*tls.Certificate, bool, error) {
	_ = ctx
	host, err := normalizeCustomDomainTLSHost(serverName)
	if err != nil || service.db == nil {
		return nil, false, nil
	}
	domain, err := service.db.GetActiveCustomDomain(host)
	if err == nil && domain.VerificationStatus == "verified" && !domain.IsWildcard {
		return service.certificateForDomain(domain, host)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("look up custom domain for SNI: %w", err)
	}
	base, wildcardHost := singleLabelWildcardBase(host)
	if wildcardHost {
		wildcard, wildcardErr := service.db.GetActiveCustomDomain(base)
		if wildcardErr == nil && wildcard.IsWildcard && wildcard.VerificationStatus == "verified" {
			return service.certificateForDomain(wildcard, host)
		}
		if wildcardErr != nil && !errors.Is(wildcardErr, sql.ErrNoRows) {
			return nil, false, fmt.Errorf("look up wildcard custom domain for SNI: %w", wildcardErr)
		}
	}
	return nil, false, nil
}

func (service *CustomDomainSSLService) certificateForDomain(domain *store.CustomDomain, host string) (*tls.Certificate, bool, error) {
	if domain == nil || !domain.SSLEnabled || domain.SSLStatus != "active" || !domain.SSLCertPEM.Valid || !domain.SSLKeyPEM.Valid || len(service.encryptionKey) != 32 {
		return nil, true, ErrCustomDomainSSLCertificateUnavailable
	}
	certificatePEM, err := store.DecryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "certificate", domain.SSLCertPEM.String)
	if err != nil {
		return nil, true, ErrCustomDomainSSLCertificateUnavailable
	}
	defer wipeCustomDomainSSLBytes(certificatePEM)
	privateKeyPEM, err := store.DecryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "private-key", domain.SSLKeyPEM.String)
	if err != nil {
		return nil, true, ErrCustomDomainSSLCertificateUnavailable
	}
	defer wipeCustomDomainSSLBytes(privateKeyPEM)
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, true, ErrCustomDomainSSLCertificateUnavailable
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || service.currentTime().Before(leaf.NotBefore) || !service.currentTime().Before(leaf.NotAfter) || leaf.VerifyHostname(host) != nil {
		return nil, true, ErrCustomDomainSSLCertificateUnavailable
	}
	pair.Leaf = leaf
	return &pair, true, nil
}

func normalizeCustomDomainTLSHost(serverName string) (string, error) {
	host := strings.TrimSpace(serverName)
	if host == "" {
		return "", fmt.Errorf("empty SNI host")
	}
	if strings.Contains(host, ":") {
		parsedHost, port, err := net.SplitHostPort(host)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || portNumber < 1 || portNumber > 65535 || parsedHost == "" {
			return "", fmt.Errorf("invalid SNI host")
		}
		host = parsedHost
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || strings.ContainsAny(host, "/:@?#* \t\r\n") {
		return "", fmt.Errorf("invalid SNI host")
	}
	return host, nil
}

func singleLabelWildcardBase(host string) (string, bool) {
	firstDot := strings.IndexByte(host, '.')
	if firstDot <= 0 || firstDot == len(host)-1 || !strings.Contains(host[firstDot+1:], ".") {
		return "", false
	}
	return host[firstDot+1:], true
}

func wipeCustomDomainSSLBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// NewCustomDomainSSLService creates an SSL manager for custom-domain rows.
func NewCustomDomainSSLService(cfg *config.Config, db *store.DB, alpn *sslservice.ALPNChallengeProvider) *CustomDomainSSLService {
	return &CustomDomainSSLService{
		db:                db,
		configDir:         cfg.ConfigDir,
		accountEmail:      cfg.Server.SSL.LetsEncrypt.Email,
		staging:           cfg.Server.SSL.LetsEncrypt.Staging,
		encryptionKey:     append([]byte(nil), cfg.Server.Security.EncryptionKey...),
		httpChallengeDir:  filepath.Join(cfg.ConfigDir, "ssl", "custom-domain-challenges"),
		tlsALPNProvider:   alpn,
		now:               time.Now,
		obtainCertificate: sslservice.ObtainCustomDomainCertificate,
	}
}

// ConfigureAndIssue validates and persists the challenge configuration before issuing a certificate.
func (service *CustomDomainSSLService) ConfigureAndIssue(ctx context.Context, domainID int64, requestedChallenge, provider string, credentials map[string]string) (*store.CustomDomain, error) {
	domain, err := service.db.GetCustomDomainByID(domainID)
	if err != nil || domain.Status != "active" || domain.VerificationStatus != "verified" {
		return nil, ErrCustomDomainSSLNotReady
	}
	challenge, provider, err := service.selectChallenge(domain, requestedChallenge, provider)
	if err != nil {
		return nil, err
	}
	credentialsEnc := ""
	if challenge == "dns-01" {
		if len(service.encryptionKey) != 32 || provider == "" {
			return nil, ErrCustomDomainSSLProvider
		}
		if missing := sslservice.ValidateDNSProvider(provider, credentials); len(missing) != 0 {
			return nil, ErrCustomDomainSSLProvider
		}
		payload, err := json.Marshal(credentials)
		if err != nil {
			return nil, ErrCustomDomainSSLProvider
		}
		credentialsEnc, err = store.EncryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "dns-credentials", payload)
		if err != nil {
			return nil, ErrCustomDomainSSLProvider
		}
	}
	if err := service.db.SaveCustomDomainSSLConfig(ctx, domain.ID, challenge, provider, credentialsEnc, service.currentTime()); err != nil {
		return nil, fmt.Errorf("save custom-domain SSL configuration: %w", err)
	}
	domain.SSLChallenge = sqlNullString(challenge)
	if provider == "" {
		domain.SSLProvider = sqlNullString("")
		domain.SSLCredentials = sqlNullString("")
	} else {
		domain.SSLProvider = sqlNullString(provider)
		domain.SSLCredentials = sqlNullString(credentialsEnc)
	}
	if err := service.issue(ctx, domain); err != nil {
		return nil, err
	}
	return service.db.GetCustomDomainByID(domain.ID)
}

// Renew force-renews one verified custom-domain certificate.
func (service *CustomDomainSSLService) Renew(ctx context.Context, domainID int64) (*store.CustomDomain, error) {
	domain, err := service.db.GetCustomDomainByID(domainID)
	if err != nil || domain.Status != "active" || domain.VerificationStatus != "verified" || !domain.SSLEnabled {
		return nil, ErrCustomDomainSSLNotReady
	}
	if !domain.SSLChallenge.Valid {
		return nil, ErrCustomDomainSSLNotReady
	}
	if err := service.issue(ctx, domain); err != nil {
		return nil, err
	}
	return service.db.GetCustomDomainByID(domain.ID)
}

// RenewExpiring renews only active certificates with 30 days or fewer remaining.
func (service *CustomDomainSSLService) RenewExpiring(ctx context.Context, limit int) error {
	domains, err := service.db.ListCustomDomainsForSSLRenewal(ctx, service.currentTime(), 30*24*time.Hour, limit)
	if err != nil {
		return err
	}
	var firstErr error
	for _, domain := range domains {
		if _, err := service.Renew(ctx, domain.ID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (service *CustomDomainSSLService) issue(ctx context.Context, domain *store.CustomDomain) error {
	if service.db == nil || domain == nil || len(service.encryptionKey) != 32 || service.accountEmail == "" || service.obtainCertificate == nil {
		return ErrCustomDomainSSLIssuance
	}
	challenge := domain.SSLChallenge.String
	provider := ""
	credentials := map[string]string(nil)
	if challenge == "dns-01" {
		if !domain.SSLProvider.Valid || !domain.SSLCredentials.Valid {
			_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_CREDENTIALS_INVALID", service.currentTime())
			return ErrCustomDomainSSLProvider
		}
		provider = domain.SSLProvider.String
		plaintext, err := store.DecryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "dns-credentials", domain.SSLCredentials.String)
		if err != nil {
			_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_CREDENTIALS_INVALID", service.currentTime())
			return ErrCustomDomainSSLProvider
		}
		unmarshalErr := json.Unmarshal(plaintext, &credentials)
		for index := range plaintext {
			plaintext[index] = 0
		}
		if unmarshalErr != nil {
			_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_CREDENTIALS_INVALID", service.currentTime())
			return ErrCustomDomainSSLProvider
		}
	}
	requestDomain := domain.Domain
	if domain.IsWildcard {
		requestDomain = "*." + requestDomain
	}
	certificatePEM, privateKeyPEM, err := service.obtainCertificate(ctx, sslservice.ACMEConfig{
		ConfigDir:        service.configDir,
		Email:            service.accountEmail,
		Domains:          []string{requestDomain},
		Challenge:        challenge,
		DNSProvider:      provider,
		Credentials:      credentials,
		Staging:          service.staging,
		HTTPChallengeDir: service.httpChallengeDir,
		TLSALPNProvider:  service.tlsALPNProvider,
	})
	if err != nil {
		_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_ISSUANCE_FAILED", service.currentTime())
		return ErrCustomDomainSSLIssuance
	}
	defer func() {
		for index := range certificatePEM {
			certificatePEM[index] = 0
		}
		for index := range privateKeyPEM {
			privateKeyPEM[index] = 0
		}
	}()
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil {
		_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_ISSUANCE_FAILED", service.currentTime())
		return ErrCustomDomainSSLIssuance
	}
	parsedCertificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil || !parsedCertificate.NotAfter.After(service.currentTime()) {
		_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_ISSUANCE_FAILED", service.currentTime())
		return ErrCustomDomainSSLIssuance
	}
	certificateEnc, err := store.EncryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "certificate", certificatePEM)
	if err != nil {
		_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_ISSUANCE_FAILED", service.currentTime())
		return ErrCustomDomainSSLIssuance
	}
	privateKeyEnc, err := store.EncryptCustomDomainSSLMaterial(service.encryptionKey, domain.ID, "private-key", privateKeyPEM)
	if err != nil {
		_ = service.db.SetCustomDomainSSLError(ctx, domain.ID, "SSL_ISSUANCE_FAILED", service.currentTime())
		return ErrCustomDomainSSLIssuance
	}
	if err := service.db.SaveCustomDomainSSLCertificate(ctx, domain.ID, challenge, certificateEnc, privateKeyEnc, service.currentTime(), parsedCertificate.NotAfter); err != nil {
		return fmt.Errorf("persist custom-domain certificate: %w", err)
	}
	return nil
}

func (service *CustomDomainSSLService) selectChallenge(domain *store.CustomDomain, requested, provider string) (string, string, error) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	provider = strings.ToLower(strings.TrimSpace(provider))
	if requested == "auto" || requested == "" {
		if provider != "" || domain.IsWildcard {
			if provider == "" {
				return "", "", ErrCustomDomainSSLProvider
			}
			return "dns-01", provider, nil
		}
		if service.tlsALPNProvider != nil {
			return "tls-alpn-01", "", nil
		}
		if service.httpChallengeDir != "" {
			return "http-01", "", nil
		}
		return "", "", ErrCustomDomainSSLChallenge
	}
	if requested != "http-01" && requested != "tls-alpn-01" && requested != "dns-01" {
		return "", "", ErrCustomDomainSSLChallenge
	}
	if domain.IsWildcard && requested != "dns-01" {
		return "", "", ErrCustomDomainSSLChallenge
	}
	if requested == "dns-01" {
		if provider == "" {
			return "", "", ErrCustomDomainSSLProvider
		}
		return requested, provider, nil
	}
	if provider != "" {
		return "", "", ErrCustomDomainSSLProvider
	}
	if requested == "tls-alpn-01" && service.tlsALPNProvider == nil || requested == "http-01" && service.httpChallengeDir == "" {
		return "", "", ErrCustomDomainSSLChallenge
	}
	return requested, "", nil
}

func (service *CustomDomainSSLService) currentTime() time.Time {
	if service.now == nil {
		return time.Now().UTC()
	}
	return service.now().UTC()
}

func sqlNullString(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}

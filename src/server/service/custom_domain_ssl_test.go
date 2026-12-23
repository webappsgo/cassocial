package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
	sslservice "github.com/webappsgo/cassocial/src/ssl"
)

func TestCustomDomainSSLChallengeSelection(t *testing.T) {
	service := &CustomDomainSSLService{httpChallengeDir: "/private/challenges"}
	nonWildcard := &store.CustomDomain{}
	challenge, provider, err := service.selectChallenge(nonWildcard, "auto", "")
	if err != nil || challenge != "http-01" || provider != "" {
		t.Fatalf("auto HTTP selection = %q, %q, %v", challenge, provider, err)
	}
	service.tlsALPNProvider = sslservice.NewALPNChallengeProvider()
	challenge, provider, err = service.selectChallenge(nonWildcard, "auto", "")
	if err != nil || challenge != "tls-alpn-01" || provider != "" {
		t.Fatalf("auto TLS-ALPN selection = %q, %q, %v", challenge, provider, err)
	}
	wildcard := &store.CustomDomain{IsWildcard: true}
	if _, _, err := service.selectChallenge(wildcard, "auto", ""); !errors.Is(err, ErrCustomDomainSSLProvider) {
		t.Fatalf("wildcard auto selection error = %v, want DNS provider requirement", err)
	}
	challenge, provider, err = service.selectChallenge(wildcard, "auto", "cloudflare")
	if err != nil || challenge != "dns-01" || provider != "cloudflare" {
		t.Fatalf("wildcard DNS selection = %q, %q, %v", challenge, provider, err)
	}
	if _, _, err := service.selectChallenge(wildcard, "http-01", ""); !errors.Is(err, ErrCustomDomainSSLChallenge) {
		t.Fatalf("wildcard HTTP selection error = %v, want challenge error", err)
	}
}

func TestCustomDomainTLSHostNormalizationAndWildcardDepth(t *testing.T) {
	for input, want := range map[string]string{
		"API.Example.COM.":     "api.example.com",
		"API.Example.COM.:443": "api.example.com",
	} {
		got, err := normalizeCustomDomainTLSHost(input)
		if err != nil || got != want {
			t.Errorf("normalizeCustomDomainTLSHost(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, test := range []struct {
		host string
		base string
		ok   bool
	}{
		{host: "api.example.com", base: "example.com", ok: true},
		{host: "a.b.example.com", base: "b.example.com", ok: true},
		{host: "example.com", ok: false},
		{host: "localhost", ok: false},
	} {
		base, ok := singleLabelWildcardBase(test.host)
		if base != test.base || ok != test.ok {
			t.Errorf("singleLabelWildcardBase(%q) = %q, %t; want %q, %t", test.host, base, ok, test.base, test.ok)
		}
	}
}

func TestCustomDomainTLSHostNormalizationRejectsInvalidInput(t *testing.T) {
	for _, host := range []string{"", "example.com/path", "example.com:bad", "*.example.com"} {
		if normalized, err := normalizeCustomDomainTLSHost(host); err == nil {
			t.Errorf("normalizeCustomDomainTLSHost(%q) = %q, want error", host, normalized)
		}
	}
}

func TestCustomDomainCertificateValidation(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	service := &CustomDomainSSLService{encryptionKey: key, now: func() time.Time { return now }}
	for _, test := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		wantError bool
	}{
		{name: "valid", notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour)},
		{name: "expired", notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour), wantError: true},
		{name: "not yet valid", notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour), wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificatePEM, privateKeyPEM := makeCustomDomainTestCertificate(t, test.notBefore, test.notAfter)
			certificateEnc, err := store.EncryptCustomDomainSSLMaterial(key, 19, "certificate", certificatePEM)
			if err != nil {
				t.Fatal(err)
			}
			privateKeyEnc, err := store.EncryptCustomDomainSSLMaterial(key, 19, "private-key", privateKeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			domain := &store.CustomDomain{ID: 19, SSLEnabled: true, SSLStatus: "active", SSLCertPEM: sqlNullString(certificateEnc), SSLKeyPEM: sqlNullString(privateKeyEnc)}
			pair, matched, err := service.certificateForDomain(domain, "api.example.com")
			if !matched || (err != nil) != test.wantError || (!test.wantError && (pair == nil || pair.Leaf == nil)) {
				t.Fatalf("certificateForDomain() = pair=%t matched=%t err=%v", pair != nil, matched, err)
			}
		})
	}
}

func makeCustomDomainTestCertificate(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(19),
		Subject:      pkix.Name{CommonName: "api.example.com"},
		DNSNames:     []string{"api.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &x509.Certificate{
		SerialNumber: big.NewInt(19),
		Subject:      pkix.Name{CommonName: "api.example.com"},
		DNSNames:     []string{"api.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
}

func TestCustomDomainSSLChallengeSelectionRejectsUnavailableAndUnknown(t *testing.T) {
	service := &CustomDomainSSLService{}
	domain := &store.CustomDomain{}
	if _, _, err := service.selectChallenge(domain, "auto", ""); !errors.Is(err, ErrCustomDomainSSLChallenge) {
		t.Fatalf("auto selection without available challenge error = %v", err)
	}
	if _, _, err := service.selectChallenge(domain, "http-01", "unexpected-provider"); !errors.Is(err, ErrCustomDomainSSLProvider) {
		t.Fatalf("provider with HTTP challenge error = %v", err)
	}
	if _, _, err := service.selectChallenge(domain, "unsupported", ""); !errors.Is(err, ErrCustomDomainSSLChallenge) {
		t.Fatalf("unknown challenge error = %v", err)
	}
}

package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
)

func TestALPNChallengeProviderLifecycle(t *testing.T) {
	provider := NewALPNChallengeProvider()
	if cert, err := provider.GetCertificate(nil); cert != nil || err != nil {
		t.Fatalf("nil ClientHello result = %v, %v", cert, err)
	}
	if cert, err := provider.GetCertificate(&tls.ClientHelloInfo{SupportedProtos: []string{"h2"}}); cert != nil || err != nil {
		t.Fatalf("non-ACME protocol result = %v, %v", cert, err)
	}
	if _, err := provider.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.test", SupportedProtos: []string{"acme-tls/1"}}); err == nil {
		t.Fatal("missing challenge certificate was accepted")
	}
	if err := provider.Present(context.Background(), "example.test", "", "token.thumbprint"); err != nil {
		t.Fatalf("Present() = %v", err)
	}
	cert, err := provider.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.test", SupportedProtos: []string{"acme-tls/1"}})
	if err != nil || cert == nil || len(cert.Certificate) != 1 {
		t.Fatalf("active challenge certificate = %v, %v", cert, err)
	}
	if err := provider.CleanUp(context.Background(), "example.test", "", ""); err != nil {
		t.Fatalf("CleanUp() = %v", err)
	}
	if _, err := provider.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.test", SupportedProtos: []string{"acme-tls/1"}}); err == nil {
		t.Fatal("cleaned challenge certificate remained available")
	}
}

func TestValidateCustomDomainACMEConfig(t *testing.T) {
	validHTTP := ACMEConfig{ConfigDir: t.TempDir(), Email: "admin@example.invalid", Domains: []string{"profile.example.invalid"}, Challenge: "http-01", HTTPChallengeDir: filepath.Join(t.TempDir(), "challenge")}
	if err := validateCustomDomainACMEConfig(validHTTP); err != nil {
		t.Fatalf("valid HTTP-01 config rejected: %v", err)
	}
	for _, cfg := range []ACMEConfig{
		{ConfigDir: validHTTP.ConfigDir, Email: validHTTP.Email, Domains: validHTTP.Domains, Challenge: "tls-alpn-01"},
		{ConfigDir: validHTTP.ConfigDir, Email: validHTTP.Email, Domains: validHTTP.Domains, Challenge: "dns-01"},
		{ConfigDir: validHTTP.ConfigDir, Email: validHTTP.Email, Domains: []string{""}, Challenge: "http-01", HTTPChallengeDir: validHTTP.HTTPChallengeDir},
	} {
		if err := validateCustomDomainACMEConfig(cfg); err == nil {
			t.Errorf("invalid custom-domain ACME config accepted: %#v", cfg)
		}
	}
}

func TestACMEAccountPersistence(t *testing.T) {
	directory := t.TempDir()
	user, err := loadACMEUser(directory, "owner@example.test")
	if err != nil || user.key == nil || user.registration != nil {
		t.Fatalf("new ACME user = %#v, %v", user, err)
	}
	user.registration = &acme.ExtendedAccount{}
	if err := saveACMEUser(directory, user); err != nil {
		t.Fatalf("saveACMEUser() = %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(directory, "account.key"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("account key permissions = %v, %v", keyInfo, err)
	}
	loaded, err := loadACMEUser(directory, "owner@example.test")
	if err != nil || loaded.registration == nil {
		t.Fatalf("loaded ACME registration = %#v, %v", loaded, err)
	}

	badDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDirectory, "account.key"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadACMEUser(badDirectory, "owner@example.test"); err == nil {
		t.Fatal("invalid stored account key was accepted")
	}
	if err := os.WriteFile(filepath.Join(directory, "account.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadACMEUser(directory, "owner@example.test"); err == nil {
		t.Fatal("invalid stored account registration was accepted")
	}
	if err := saveACMEUser(t.TempDir(), &acmeUser{key: newTestECDSAKey(t), registration: &acme.ExtendedAccount{}}); err != nil {
		t.Fatalf("saveACMEUser() with fresh ECDSA key = %v", err)
	}
	if err := saveACMEUserForTestRSA(t); err == nil {
		t.Fatal("unsupported ACME account key type was accepted")
	}
}

func newTestECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func saveACMEUserForTestRSA(t *testing.T) error {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return saveACMEUser(t.TempDir(), &acmeUser{key: key})
}

func TestDNSProviderValidationRestoresEnvironment(t *testing.T) {
	t.Setenv("CASSOCIAL_DNS_TEST_KEEP", "preserved")
	if got := ValidateDNSProvider("", nil); len(got) != 0 {
		t.Fatalf("empty provider validation = %v, want no warnings", got)
	}
	if _, err := newDNSProvider("unknown-provider", map[string]string{"TEST_DNS_SECRET": "sensitive-value"}); err == nil {
		t.Fatal("unknown DNS provider was accepted")
	}
	if got := os.Getenv("CASSOCIAL_DNS_TEST_KEEP"); got != "preserved" {
		t.Errorf("environment was not restored: got %q", got)
	}
	if _, exists := os.LookupEnv("TEST_DNS_SECRET"); exists {
		t.Fatal("temporary DNS credential remained in the process environment")
	}
	if _, err := newDNSProvider("unknown-provider", map[string]string{"bad-name": "unused"}); err == nil {
		t.Fatal("invalid provider variable name was accepted")
	}
	if _, err := newDNSProvider("rfc2136", map[string]string{
		"RFC2136_NAMESERVER":   "one.example.test",
		"DNSUPDATE_NAMESERVER": "two.example.test",
	}); err == nil || !strings.Contains(err.Error(), "aliases") {
		t.Fatalf("conflicting RFC2136 aliases error = %v", err)
	}
	warnings := ValidateDNSProvider("unknown-provider", map[string]string{"TEST_DNS_SECRET": "sensitive-value"})
	if strings.Contains(strings.Join(warnings, " "), "sensitive-value") {
		t.Fatal("DNS provider validation exposed a credential value")
	}
}

func TestACMEChallengeConfigurationErrors(t *testing.T) {
	if err := configureACMEChallenge(nil, ACMEConfig{Challenge: "tls-alpn-01"}); err == nil {
		t.Fatal("missing TLS-ALPN provider was accepted")
	}
	if err := configureACMEChallenge(nil, ACMEConfig{Challenge: "unsupported"}); err == nil {
		t.Fatal("unsupported challenge type was accepted")
	}
	if _, err := RenewAppCertificate(context.Background(), ACMEConfig{}); err == nil {
		t.Fatal("empty certificate request was accepted")
	}
	if _, err := RenewAppCertificate(context.Background(), ACMEConfig{ConfigDir: t.TempDir(), Email: "owner@example.test", Domains: []string{"example.test"}, Challenge: "unsupported"}); err == nil {
		t.Fatal("unsupported certificate challenge was accepted")
	}
}

func TestPersistCertificateAndAtomicPrivateFile(t *testing.T) {
	directory := t.TempDir()
	if err := persistCertificate(directory, nil); err == nil {
		t.Fatal("nil certificate resource was accepted")
	}
	resource := &certificate.Resource{Certificate: []byte("certificate-data"), PrivateKey: []byte("private-key-data")}
	if err := persistCertificate(directory, resource); err != nil {
		t.Fatalf("persistCertificate() = %v", err)
	}
	for _, filename := range []string{"fullchain.pem", "privkey.pem", "resource.json"} {
		info, err := os.Stat(filepath.Join(directory, filename))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("%s permissions = %v, %v", filename, info, err)
		}
	}
	badPath := filepath.Join(directory, "file", "child")
	if err := os.WriteFile(filepath.Join(directory, "file"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicPrivateFile(badPath, []byte("data")); err == nil {
		t.Fatal("atomicPrivateFile() accepted a non-directory parent")
	}
}

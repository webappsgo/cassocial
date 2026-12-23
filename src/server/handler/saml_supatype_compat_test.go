package handler

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestSAMLLogoutRedirectSignatureRoundTrips(t *testing.T) {
	key, certificate, metadata := newSAMLTestSigningKey(t)
	serviceProvider := &saml.ServiceProvider{Key: key, SignatureMethod: dsig.RSASHA256SignatureMethod}
	request := &saml.LogoutRequest{
		ID:           "request-1",
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  "https://idp.example.test/slo",
		NameID:       &saml.NameID{Value: "user-1"},
	}
	redirectURL, err := samlLogoutRedirectURL(serviceProvider, request, "relay")
	if err != nil {
		t.Fatalf("samlLogoutRedirectURL() error = %v", err)
	}
	if err := verifySAMLRedirectQuery(redirectURL.RawQuery, "SAMLRequest", metadata); err != nil {
		t.Fatalf("verify generated Redirect signature: %v", err)
	}
	query := redirectURL.Query()
	signature, err := base64.StdEncoding.DecodeString(query.Get("Signature"))
	if err != nil {
		t.Fatalf("decode generated Redirect signature: %v", err)
	}
	signature[0] ^= 1
	query.Set("Signature", base64.StdEncoding.EncodeToString(signature))
	redirectURL.RawQuery = query.Encode()
	if err := verifySAMLRedirectQuery(redirectURL.RawQuery, "SAMLRequest", metadata); err == nil {
		t.Fatal("verifySAMLRedirectQuery() accepted a modified signature")
	}
	if len(certificate.Raw) == 0 {
		t.Fatal("test signing certificate is empty")
	}
}

func TestSAMLMetadataPublishesStagedCertificateIdempotently(t *testing.T) {
	_, certificate, _ := newSAMLTestSigningKey(t)
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	metadata := &saml.EntityDescriptor{SPSSODescriptors: []saml.SPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: "active-certificate"}}}}}}}}}}}
	if err := addSAMLMetadataCertificate(metadata, string(certificatePEM)); err != nil {
		t.Fatalf("add staged certificate: %v", err)
	}
	if err := addSAMLMetadataCertificate(metadata, string(certificatePEM)); err != nil {
		t.Fatalf("add staged certificate a second time: %v", err)
	}
	certificates := metadata.SPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates
	if len(certificates) != 2 || certificates[0].Data != "active-certificate" || certificates[1].Data != base64.StdEncoding.EncodeToString(certificate.Raw) {
		t.Fatalf("staged certificate metadata = %#v", certificates)
	}
	if err := addSAMLMetadataCertificate(metadata, "invalid"); err == nil {
		t.Fatal("invalid staged certificate was accepted")
	}
}

func TestConfigureSAMLDoesNotGenerateDisabledOrReplaceStoredKeys(t *testing.T) {
	handlers := &AuthHandlers{}
	disabled := config.SAMLFamilyConfig{Enabled: true, Providers: config.SAMLProviders{{Name: "disabled", AutoGenerateCert: true}}}
	if changed := handlers.ConfigureSAML(disabled); changed {
		t.Fatal("disabled provider unexpectedly generated an SP keypair")
	}
	if disabled.Providers[0].SPCertificatePEM != "" || disabled.Providers[0].SPPrivateKeyPEM != "" {
		t.Fatal("disabled provider received generated SP credentials")
	}

	stored := config.SAMLFamilyConfig{Enabled: true, Providers: config.SAMLProviders{{Name: "stored", Enabled: true, AutoGenerateCert: true, SPCertificatePEM: "stored-certificate", SPPrivateKeyPEM: "stored-private-key"}}}
	if changed := handlers.ConfigureSAML(stored); changed {
		t.Fatal("stored SP credentials were replaced during configuration")
	}
	if stored.Providers[0].SPCertificatePEM != "stored-certificate" || stored.Providers[0].SPPrivateKeyPEM != "stored-private-key" {
		t.Fatal("configuration changed an existing SP keypair")
	}
}

func TestSAMLSignInRequiresConfiguredPublicHost(t *testing.T) {
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest("GET", "https://identity.example.test/server/auth/saml/provider", nil)
	if !samlRequestHostAllowed(request, "https://identity.example.test") {
		t.Fatal("configured SAML host was rejected")
	}
	request.Host = "alias.example.test"
	if samlRequestHostAllowed(request, "https://identity.example.test") {
		t.Fatal("SAML alias host was accepted")
	}
	request.RemoteAddr = "203.0.113.10:12345"
	request.Header.Set("X-Forwarded-Host", "identity.example.test")
	if samlRequestHostAllowed(request, "https://identity.example.test") {
		t.Fatal("untrusted forwarded SAML host was accepted")
	}

	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"192.0.2.0/24"}}, "0.0.0.0")
	request.RemoteAddr = "192.0.2.10:12345"
	request.Host = "internal"
	if !samlRequestHostAllowed(request, "https://identity.example.test") {
		t.Fatal("trusted proxy's configured SAML host was rejected")
	}
	request.Header.Set("X-Forwarded-Host", "alias.example.test")
	if samlRequestHostAllowed(request, "https://identity.example.test") {
		t.Fatal("trusted proxy alias host was accepted")
	}
}

func TestSAMLLogoutRequestValidationBindsDestinationAndRejectsReplay(t *testing.T) {
	now := time.Now().UTC()
	runtime := &samlRuntime{
		provider:     configSAMLProviderForTest(),
		logoutReplay: make(map[string]time.Time),
		sp: &samlsp.Middleware{ServiceProvider: saml.ServiceProvider{
			SloURL:      url.URL{Scheme: "https", Host: "service.example.test", Path: "/slo"},
			IDPMetadata: &saml.EntityDescriptor{EntityID: "https://idp.example.test/metadata"},
		}},
	}
	request := &saml.LogoutRequest{
		ID:           "logout-1",
		Version:      "2.0",
		IssueInstant: now,
		Destination:  "https://service.example.test/slo",
		Issuer:       &saml.Issuer{Value: "https://idp.example.test/metadata"},
		NameID:       &saml.NameID{Value: "user-1"},
	}
	if err := validateSAMLLogoutRequestFields(runtime, request, now); err != nil {
		t.Fatalf("validateSAMLLogoutRequestFields() error = %v", err)
	}
	if err := validateSAMLLogoutRequestFields(runtime, request, now); err == nil {
		t.Fatal("validateSAMLLogoutRequestFields() accepted a replayed request")
	}
	request.ID = "logout-2"
	request.Destination = "https://attacker.example.test/slo"
	if err := validateSAMLLogoutRequestFields(runtime, request, now); err == nil {
		t.Fatal("validateSAMLLogoutRequestFields() accepted a foreign destination")
	}
}

func newSAMLTestSigningKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate, *saml.EntityDescriptor) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "IdP signing test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	metadata := &saml.EntityDescriptor{IDPSSODescriptors: []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{KeyDescriptors: []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(certificate.Raw)}}}}}}}}}}
	return key, certificate, metadata
}

func configSAMLProviderForTest() config.SAMLProvider {
	return config.SAMLProvider{Name: "test", ClockSkew: "2m"}
}

package handler

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestAdminSAMLSPCertificateAPIRequiresConfiguredProvider(t *testing.T) {
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"mode":"generate"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "missing")
	response := httptest.NewRecorder()
	router.updateAdminSAMLSPCertificateAPI(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing provider status = %d, want %d", response.Code, http.StatusNotFound)
	}
}

func TestAdminSAMLSPCertificateAPIRegeneratesCertificate(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Auth.SAML.Providers = config.SAMLProviders{{Name: "test-idp", CertExpiryDays: 365}}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"mode":"generate"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "test-idp")
	response := httptest.NewRecorder()
	router.updateAdminSAMLSPCertificateAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("generate status = %d, body=%s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Updated  bool   `json:"updated"`
			Provider string `json:"provider"`
			Mode     string `json:"mode"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	provider := router.cfg.Server.Auth.SAML.Providers[0]
	if !result.OK || !result.Data.Updated || result.Data.Provider != "test-idp" || result.Data.Mode != "generate" || !provider.AutoGenerateCert || provider.SPCertificatePEM == "" || provider.SPPrivateKeyPEM == "" {
		t.Fatalf("generate result=%+v provider=%+v", result, provider)
	}
}

func TestAdminSAMLSPCertificateAPIRejectsMismatchedUpload(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Auth.SAML.Providers = config.SAMLProviders{{Name: "test-idp", SPCertificatePEM: "old-cert", SPPrivateKeyPEM: "old-key"}}
	certificate, _, err := generateSAMLKeyPair("test-idp", 365)
	if err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := generateSAMLKeyPair("different-idp", 365)
	if err != nil {
		t.Fatal(err)
	}
	request := newSAMLSPCertificateMultipartRequest(t, "upload", []byte(certificate), []byte(privateKey))
	request.SetPathValue("provider", "test-idp")
	response := httptest.NewRecorder()
	router.updateAdminSAMLSPCertificateAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched upload status = %d, body=%s", response.Code, response.Body.String())
	}
	provider := router.cfg.Server.Auth.SAML.Providers[0]
	if provider.SPCertificatePEM != "old-cert" || provider.SPPrivateKeyPEM != "old-key" {
		t.Fatalf("mismatched upload changed provider: %+v", provider)
	}
}

func TestAdminSAMLSPCertificateAPIUploadsMatchingPair(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Auth.SAML.Providers = config.SAMLProviders{{Name: "test-idp", AutoGenerateCert: true, CertExpiryDays: 365}}
	certificate, privateKey, err := generateSAMLKeyPair("test-idp", 365)
	if err != nil {
		t.Fatal(err)
	}
	request := newSAMLSPCertificateMultipartRequest(t, "upload", []byte(certificate), []byte(privateKey))
	request.SetPathValue("provider", "test-idp")
	response := httptest.NewRecorder()
	router.updateAdminSAMLSPCertificateAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("matching upload status = %d, body=%s", response.Code, response.Body.String())
	}
	provider := router.cfg.Server.Auth.SAML.Providers[0]
	if provider.AutoGenerateCert || provider.SPCertificatePEM != string(certificate) || provider.SPPrivateKeyPEM != string(privateKey) || provider.SPCertPath != "" || provider.SPKeyPath != "" {
		t.Fatalf("uploaded provider = %+v", provider)
	}
}

func TestAdminSAMLSPCertificateAPIRejectsUnsupportedRequest(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Auth.SAML.Providers = config.SAMLProviders{{Name: "test-idp"}}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"mode":"upload"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "test-idp")
	response := httptest.NewRecorder()
	router.updateAdminSAMLSPCertificateAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsupported JSON upload status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func newSAMLSPCertificateMultipartRequest(t *testing.T, mode string, certificate, privateKey []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("mode", mode); err != nil {
		t.Fatal(err)
	}
	for _, part := range []struct {
		name string
		data []byte
	}{{"certificate", certificate}, {"private_key", privateKey}} {
		file, err := writer.CreateFormFile(part.name, part.name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(part.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	return request
}

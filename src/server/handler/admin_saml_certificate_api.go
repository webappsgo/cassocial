package handler

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

const maxSAMLSPCertificateBytes = 1 << 20

func (rt *Router) updateAdminSAMLSPCertificateAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxSAMLSPCertificateBytes+4096)
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		respondError(w, http.StatusBadRequest, "certificate mode is required")
		return
	}
	mode, certificate, privateKey, err := readSAMLSPCertificateRequest(r, mediaType)
	if err != nil {
		status := http.StatusBadRequest
		if err == errSAMLSPCertificateTooLarge {
			status = http.StatusRequestEntityTooLarge
		}
		respondError(w, status, "invalid SAML service-provider certificate request")
		return
	}

	provider := rt.cfg.Server.Auth.SAML.Providers[index]
	switch mode {
	case "generate":
		var certificatePEM, privateKeyPEM string
		certificatePEM, privateKeyPEM, err = generateSAMLKeyPair(name, provider.CertExpiryDays)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "could not generate SAML service-provider certificate")
			return
		}
		certificate, privateKey = []byte(certificatePEM), []byte(privateKeyPEM)
		provider.AutoGenerateCert = true
	case "upload":
		if err := validateSAMLSPCertificateMaterial(certificate, privateKey); err != nil {
			respondError(w, http.StatusUnprocessableEntity, "SAML service-provider certificate and private key are invalid or do not match")
			return
		}
		provider.AutoGenerateCert = false
	default:
		respondError(w, http.StatusBadRequest, "mode must be generate or upload")
		return
	}
	provider.SPCertPath, provider.SPKeyPath = "", ""
	provider.SPCertificatePEM, provider.SPPrivateKeyPEM = string(certificate), string(privateKey)
	if err := rt.replaceSAMLProvider(index, provider); err != nil {
		respondError(w, http.StatusInternalServerError, "could not save SAML service-provider certificate")
		return
	}
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "config.updated", "server.auth.saml", "api", map[string]any{"fields": []string{"provider." + name + ".sp_certificate"}})
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"updated": true, "provider": name, "mode": mode}})
}

var errSAMLSPCertificateTooLarge = &samlSPCertificateRequestError{message: "SAML service-provider certificate material exceeds the size limit"}

type samlSPCertificateRequestError struct {
	message string
}

func (e *samlSPCertificateRequestError) Error() string { return e.message }

func readSAMLSPCertificateRequest(r *http.Request, mediaType string) (string, []byte, []byte, error) {
	switch mediaType {
	case "application/json":
		var request struct {
			Mode string `json:"mode"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			return "", nil, nil, err
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return "", nil, nil, err
		}
		if request.Mode != "generate" {
			return "", nil, nil, &samlSPCertificateRequestError{message: "JSON SAML certificate requests support generate mode only"}
		}
		return request.Mode, nil, nil, nil
	case "multipart/form-data":
		if err := r.ParseMultipartForm(64 << 10); err != nil {
			if strings.Contains(err.Error(), "request body too large") {
				return "", nil, nil, errSAMLSPCertificateTooLarge
			}
			return "", nil, nil, err
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		if len(r.MultipartForm.Value) != 1 || len(r.MultipartForm.Value["mode"]) != 1 || len(r.MultipartForm.File) != 2 || len(r.MultipartForm.File["certificate"]) != 1 || len(r.MultipartForm.File["private_key"]) != 1 {
			return "", nil, nil, &samlSPCertificateRequestError{message: "multipart request must contain mode, certificate, and private_key only"}
		}
		mode := r.FormValue("mode")
		if mode != "upload" {
			return "", nil, nil, &samlSPCertificateRequestError{message: "multipart SAML certificate requests require upload mode"}
		}
		certificate, err := readSAMLSPCertificatePart(r.MultipartForm.File["certificate"][0])
		if err != nil {
			return "", nil, nil, err
		}
		privateKey, err := readSAMLSPCertificatePart(r.MultipartForm.File["private_key"][0])
		if err != nil {
			return "", nil, nil, err
		}
		return mode, certificate, privateKey, nil
	default:
		return "", nil, nil, &samlSPCertificateRequestError{message: "content type must be application/json or multipart/form-data"}
	}
}

func readSAMLSPCertificatePart(header *multipart.FileHeader) ([]byte, error) {
	file, err := header.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxSAMLSPCertificateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSAMLSPCertificateBytes {
		return nil, errSAMLSPCertificateTooLarge
	}
	return data, nil
}

func validateSAMLSPCertificateMaterial(certificatePEM, privateKeyPEM []byte) error {
	certificateBlock, certificateRest := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(certificateRest)) != 0 {
		return errInvalidSAMLSPCertificate
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil || time.Now().Before(certificate.NotBefore) || !time.Now().Before(certificate.NotAfter) {
		return errInvalidSAMLSPCertificate
	}
	keyBlock, keyRest := pem.Decode(privateKeyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(keyRest)) != 0 {
		return errInvalidSAMLSPCertificate
	}
	var key crypto.Signer
	if parsed, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); parseErr == nil {
		key, _ = parsed.(crypto.Signer)
	} else if parsed, parseErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); parseErr == nil {
		key = parsed
	}
	if key == nil {
		return errInvalidSAMLSPCertificate
	}
	certificateKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return errInvalidSAMLSPCertificate
	}
	privateKeyPublic, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(certificateKey, privateKeyPublic) {
		return errInvalidSAMLSPCertificate
	}
	return nil
}

var errInvalidSAMLSPCertificate = &samlSPCertificateRequestError{message: "SAML service-provider certificate material is invalid"}

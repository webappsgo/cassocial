package handler

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type samlRuntime struct {
	provider       config.SAMLProvider
	sp             *samlsp.Middleware
	mu             sync.Mutex
	requests       map[string]samlRequest
	logoutRequests map[string]time.Time
	logoutReplay   map[string]time.Time
	replay         *samlReplayCache
}

type samlReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func (cache *samlReplayCache) Consume(id string, expiry time.Time) error {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	for key, expires := range cache.entries {
		if !now.Before(expires) {
			delete(cache.entries, key)
		}
	}
	if _, exists := cache.entries[id]; exists {
		return saml.ErrAssertionReplayed
	}
	cache.entries[id] = expiry
	return nil
}

type samlRequest struct {
	id           string
	requestID    string
	apiRequestID string
	expires      time.Time
	apiMode      bool
}

func (h *AuthHandlers) ConfigureSAML(family config.SAMLFamilyConfig) bool {
	h.samlEnabled = family.Enabled
	h.samlProviders = make(map[string]config.SAMLProvider)
	h.samlRuntimes = make(map[string]*samlRuntime)
	changed := false
	for index := range family.Providers {
		provider := &family.Providers[index]
		generate := family.Enabled && provider.Enabled && provider.AutoGenerateCert && (provider.SPCertificatePEM == "" || provider.SPPrivateKeyPEM == "")
		if provider.AutoGenerateCert && provider.SPCertPath != "" && provider.SPKeyPath != "" {
			generate = false
		}
		if generate {
			certificate, privateKey, err := generateSAMLKeyPair(provider.Name, provider.CertExpiryDays)
			if err == nil {
				provider.SPCertificatePEM = certificate
				provider.SPPrivateKeyPEM = privateKey
				changed = true
			} else if h.logger != nil {
				h.logger.LogError("saml", fmt.Sprintf("provider %s certificate generation failed", provider.Name), err)
			}
		}
		if family.Enabled && provider.Enabled && provider.Name != "" {
			h.samlProviders[provider.Name] = *provider
		}
	}
	for _, provider := range h.samlProviders {
		runtime, err := newSAMLRuntime(provider, h.siteURL, h.configDir)
		if err == nil {
			h.samlRuntimes[provider.Name] = runtime
			delete(h.samlFailureLogged, provider.Name)
		} else {
			h.notifySAMLProviderFailure(provider, err)
		}
	}
	return changed
}

func (h *AuthHandlers) notifySAMLProviderFailure(provider config.SAMLProvider, cause error) {
	if h.samlFailureLogged == nil {
		h.samlFailureLogged = make(map[string]bool)
	}
	if h.logger != nil && !h.samlFailureLogged[provider.Name] {
		h.logger.LogError("saml", fmt.Sprintf("provider %s disabled; certificate path %q and key path %q", provider.Name, provider.SPCertPath, provider.SPKeyPath), cause)
	}
	h.samlFailureLogged[provider.Name] = true
	if h.samlFailureNotified == nil {
		h.samlFailureNotified = make(map[string]bool)
	}
	if h.db == nil || h.samlFailureNotified[provider.Name] {
		return
	}
	admins, err := h.db.ListServerAdmins()
	if err != nil {
		if h.logger != nil {
			h.logger.LogError("saml", "could not list admins for provider failure notice", err)
		}
		return
	}
	saved := false
	for _, admin := range admins {
		if err := h.db.AddAdminNotification(admin.ID, &store.WebNotification{
			Type:    "warning",
			Title:   "SAML sign-in provider disabled",
			Message: fmt.Sprintf("SAML provider %q could not start and is disabled. Review its certificate and key configuration.", provider.Name),
			Link:    h.adminBase + "/security/auth/saml/" + url.PathEscape(provider.Name),
		}); err != nil && h.logger != nil {
			h.logger.LogError("saml", "could not save provider failure notice", err)
		} else if err == nil {
			saved = true
		}
	}
	if saved {
		h.samlFailureNotified[provider.Name] = true
	}
}

func generateSAMLKeyPair(name string, validityDays int) (string, string, error) {
	if validityDays < 1 || validityDays > 36500 {
		validityDays = 3650
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "cassocial SAML " + name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Duration(validityDays) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return string(certificatePEM), string(privatePEM), nil
}

func newSAMLRuntime(provider config.SAMLProvider, siteURL, configDir string) (*samlRuntime, error) {
	var metadataBytes []byte
	var err error
	if provider.IDPMetadataXML != "" {
		metadataBytes = []byte(provider.IDPMetadataXML)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		metadataBytes, err = fetchSAMLMetadata(ctx, provider.IDPMetadataURL)
		if err != nil {
			return nil, err
		}
	}
	idpMetadata, err := samlsp.ParseMetadata(metadataBytes)
	if err != nil {
		return nil, fmt.Errorf("parse SAML IdP metadata: %w", err)
	}
	certificatePEM := provider.SPCertificatePEM
	if provider.SPCertPath != "" {
		data, readErr := readSAMLFile(configDir, provider.SPCertPath, false)
		if readErr != nil {
			return nil, readErr
		}
		certificatePEM = string(data)
	}
	privatePEM := provider.SPPrivateKeyPEM
	if provider.SPKeyPath != "" {
		data, readErr := readSAMLFile(configDir, provider.SPKeyPath, true)
		if readErr != nil {
			return nil, readErr
		}
		privatePEM = string(data)
	}
	certBlock, _ := pem.Decode([]byte(certificatePEM))
	keyBlock, _ := pem.Decode([]byte(privatePEM))
	if certBlock == nil || keyBlock == nil {
		return nil, errors.New("SAML SP certificate and private key are required")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	var key crypto.Signer
	if parsed, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); parseErr == nil {
		key, _ = parsed.(crypto.Signer)
	} else if parsed, parseErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); parseErr == nil {
		key = parsed
	}
	if key == nil {
		return nil, errors.New("unsupported SAML SP private key")
	}
	certificateKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, err
	}
	privateKeyPublic, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(certificateKey, privateKeyPublic) {
		return nil, errors.New("SAML SP certificate does not match its private key")
	}
	if !time.Now().Before(certificate.NotAfter) || time.Now().Before(certificate.NotBefore) {
		return nil, errors.New("SAML SP certificate is outside its validity period")
	}
	base, err := url.Parse(siteURL)
	if err != nil || base.Host == "" {
		return nil, errors.New("SAML service URL is invalid")
	}
	path := "/server/auth/saml/" + url.PathEscape(provider.Name)
	metadataURL, acsURL, sloURL := path+"/metadata", path+"/acs", path+"/slo/callback"
	metadataURL = strings.TrimRight(siteURL, "/") + metadataURL
	acsURL = strings.TrimRight(siteURL, "/") + acsURL
	sloURL = strings.TrimRight(siteURL, "/") + sloURL
	if provider.ACSURL != "" {
		acsURL = provider.ACSURL
	}
	metadataURI, _ := url.Parse(metadataURL)
	acsURI, _ := url.Parse(acsURL)
	sloURI, _ := url.Parse(sloURL)
	entityID := provider.SPEntityID
	if entityID == "" {
		entityID = metadataURL
	}
	sp, err := samlsp.New(samlsp.Options{URL: *base, EntityID: entityID, Key: key, Certificate: certificate, IDPMetadata: idpMetadata, SignRequest: provider.SignRequests, AllowIDPInitiated: provider.AllowIDPInitiated, CookieSameSite: http.SameSiteNoneMode})
	if err != nil {
		return nil, err
	}
	sp.ServiceProvider.MetadataURL = *metadataURI
	sp.ServiceProvider.AcsURL = *acsURI
	sp.ServiceProvider.SloURL = *sloURI
	if provider.NameIDFormat != "" {
		sp.ServiceProvider.AuthnNameIDFormat = saml.NameIDFormat(provider.NameIDFormat)
	}
	sp.ServiceProvider.SignatureMethod = dsig.RSASHA256SignatureMethod
	runtime := &samlRuntime{provider: provider, sp: sp, requests: make(map[string]samlRequest), logoutRequests: make(map[string]time.Time), logoutReplay: make(map[string]time.Time), replay: &samlReplayCache{entries: make(map[string]time.Time)}}
	runtime.sp.ServiceProvider.ReplayCache = runtime.replay
	return runtime, nil
}

func fetchSAMLMetadata(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("SAML metadata URL must be a public HTTPS URL")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("SAML metadata host could not be resolved")
	}
	for _, address := range addresses {
		if !netutil.IsPublicIP(address) {
			return nil, errors.New("SAML metadata host resolves to a restricted address")
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, errors.New("could not create SAML metadata request")
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			requestHost, requestPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil || !strings.EqualFold(requestHost, host) || requestPort != port {
				return nil, errors.New("SAML metadata address changed")
			}
			dialer := net.Dialer{Timeout: 5 * time.Second}
			for _, ip := range addresses {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return connection, nil
				}
			}
			return nil, errors.New("could not connect to SAML metadata host")
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("could not fetch SAML metadata")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SAML metadata returned HTTP %d", response.StatusCode)
	}
	metadata, err := readLimited(response.Body, 4<<20)
	if err != nil {
		return nil, errors.New("SAML metadata response is unreadable or too large")
	}
	return metadata, nil
}

func (h *AuthHandlers) samlBegin(w http.ResponseWriter, r *http.Request) {
	runtime := h.samlRuntimes[r.PathValue("provider")]
	if !h.samlEnabled || runtime == nil {
		http.NotFound(w, r)
		return
	}
	if h.samlHostAllowed == nil || !h.samlHostAllowed(r) {
		http.NotFound(w, r)
		return
	}
	requestID, err := secureOIDCString(32)
	if err != nil {
		http.Error(w, "Unable to start sign in", http.StatusInternalServerError)
		return
	}
	relay, err := secureOIDCString(32)
	if err != nil {
		http.Error(w, "Unable to start sign in", http.StatusInternalServerError)
		return
	}
	apiMode := strings.Contains(r.URL.Path, "/api/")
	destination := runtime.sp.ServiceProvider.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	authnRequest, err := runtime.sp.ServiceProvider.MakeAuthenticationRequest(destination, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		http.Error(w, "Identity provider is unavailable", http.StatusBadGateway)
		return
	}
	redirect, err := authnRequest.Redirect(relay, &runtime.sp.ServiceProvider)
	if err != nil {
		http.Error(w, "Unable to start sign in", http.StatusBadGateway)
		return
	}
	runtime.mu.Lock()
	runtime.prune(time.Now())
	runtime.requests[relay] = samlRequest{id: relay, requestID: authnRequest.ID, apiRequestID: requestID, expires: time.Now().Add(oidcTransactionLifetime), apiMode: apiMode}
	runtime.mu.Unlock()
	if apiMode {
		h.oidcMu.Lock()
		if h.oidcAPITransactions == nil {
			h.oidcAPITransactions = make(map[string]*oidcAPITransaction)
		}
		h.pruneOIDCTransactionsLocked(time.Now())
		h.oidcAPITransactions[requestID] = &oidcAPITransaction{protocol: "saml", providerName: runtime.provider.Name, expires: time.Now().Add(oidcTransactionLifetime)}
		h.oidcMu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "saml_state_" + runtime.provider.Name, Value: relay, Path: h.authBase() + "/saml/" + url.PathEscape(runtime.provider.Name), MaxAge: int(oidcTransactionLifetime.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
		respondJSON(w, http.StatusOK, map[string]string{"redirect_url": redirect.String(), "request_id": requestID})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "saml_state_" + runtime.provider.Name, Value: relay, Path: h.authBase() + "/saml/" + url.PathEscape(runtime.provider.Name), MaxAge: int(oidcTransactionLifetime.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
	http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
}

func samlRequestHostAllowed(r *http.Request, configuredURL string) bool {
	configured, err := url.Parse(configuredURL)
	if err != nil || configured.Host == "" || configured.User != nil {
		return false
	}
	host := strings.TrimSpace(r.Host)
	if server.IsTrustedProxyRequest(r) {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate := strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0]); candidate != "" {
				host = applyForwardedPort(candidate, r.Header.Get("X-Forwarded-Port"))
				break
			}
		}
	}
	requestURL, err := url.Parse("//" + host)
	if err != nil || requestURL.Host == "" || requestURL.User != nil || requestURL.Path != "" || requestURL.RawQuery != "" || requestURL.Fragment != "" {
		return false
	}
	configuredHost, _, configuredErr := config.NormalizeDomainEntry(configured.Hostname())
	requestHost, _, requestErr := config.NormalizeDomainEntry(requestURL.Hostname())
	return configuredErr == nil && requestErr == nil && strings.EqualFold(configuredHost, requestHost)
}

func (h *AuthHandlers) samlMetadata(w http.ResponseWriter, r *http.Request) {
	runtime := h.samlRuntimes[r.PathValue("provider")]
	if runtime == nil {
		http.NotFound(w, r)
		return
	}
	metadata := runtime.sp.ServiceProvider.Metadata()
	if runtime.provider.SPCertificatePEMNext != "" {
		if err := validateSAMLSPCertificateMaterial([]byte(runtime.provider.SPCertificatePEMNext), []byte(runtime.provider.SPPrivateKeyPEMNext)); err != nil {
			http.Error(w, "Metadata is unavailable", http.StatusInternalServerError)
			return
		}
		if err := addSAMLMetadataCertificate(metadata, runtime.provider.SPCertificatePEMNext); err != nil {
			http.Error(w, "Metadata is unavailable", http.StatusInternalServerError)
			return
		}
	}
	data, err := xml.Marshal(metadata)
	if err != nil {
		http.Error(w, "Metadata is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(append([]byte(xml.Header), data...))
}

func addSAMLMetadataCertificate(metadata *saml.EntityDescriptor, certificatePEM string) error {
	if metadata == nil {
		return errors.New("SAML SP metadata is unavailable")
	}
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("staged SAML SP certificate is invalid")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse staged SAML SP certificate: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(certificate.Raw)
	keyDescriptors := 0
	for descriptorIndex := range metadata.SPSSODescriptors {
		descriptor := &metadata.SPSSODescriptors[descriptorIndex]
		for keyIndex := range descriptor.KeyDescriptors {
			keyDescriptors++
			certificates := &descriptor.KeyDescriptors[keyIndex].KeyInfo.X509Data.X509Certificates
			found := false
			for _, existing := range *certificates {
				if existing.Data == encoded {
					found = true
					break
				}
			}
			if !found {
				*certificates = append(*certificates, saml.X509Certificate{Data: encoded})
			}
		}
	}
	if keyDescriptors == 0 {
		return errors.New("SAML SP metadata has no key descriptors")
	}
	return nil
}

func (h *AuthHandlers) samlListProviders(w http.ResponseWriter, r *http.Request) {
	providers := make([]map[string]string, 0, len(h.samlProviders))
	for _, provider := range h.samlProviders {
		providers = append(providers, map[string]string{"name": provider.Name, "display_name": provider.DisplayName})
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i]["name"] < providers[j]["name"] })
	respondJSON(w, http.StatusOK, map[string]any{"providers": providers})
}

func (h *AuthHandlers) samlAPIExchange(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "invalid request body")
		return
	}
	var request struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(body, &request); err != nil || request.RequestID == "" {
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "request_id is required")
		return
	}
	h.oidcMu.Lock()
	transaction := h.oidcAPITransactions[request.RequestID]
	if transaction == nil || transaction.protocol != "saml" || transaction.providerName != r.PathValue("provider") {
		h.oidcMu.Unlock()
		respondAPIError(w, http.StatusGone, "REQUEST_EXPIRED", "SAML login request expired")
		return
	}
	if time.Now().After(transaction.expires) {
		delete(h.oidcAPITransactions, request.RequestID)
		h.oidcMu.Unlock()
		respondAPIError(w, http.StatusGone, "REQUEST_EXPIRED", "SAML login request expired")
		return
	}
	h.oidcMu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	h.oidcAPIExchange(w, r)
}

func (h *AuthHandlers) redirectExternalLogout(w http.ResponseWriter, r *http.Request, logout oidcLogoutSession) bool {
	if strings.HasPrefix(logout.source, "oidc:") {
		return h.redirectOIDCLogout(w, r, logout)
	}
	if !strings.HasPrefix(logout.source, "saml:") {
		return false
	}
	providerName := strings.TrimPrefix(logout.source, "saml:")
	runtime := h.samlRuntimes[providerName]
	if runtime == nil || !runtime.provider.SLOEnabled || runtime.provider.IDPSLOURL == "" {
		return false
	}
	logoutURL, err := h.makeSAMLLogoutURL(runtime, logout)
	if err != nil {
		if h.logger != nil {
			h.logger.LogAudit("", "saml.logout", providerName, map[string]any{"idp_logout": "unavailable"})
		}
		return false
	}
	http.Redirect(w, r, logoutURL.String(), http.StatusSeeOther)
	return true
}

func (h *AuthHandlers) samlBrowserInitiateLogout(w http.ResponseWriter, r *http.Request) {
	providerName := r.PathValue("provider")
	runtime := h.samlRuntimes[providerName]
	if runtime == nil || !runtime.provider.SLOEnabled || runtime.provider.IDPSLOURL == "" {
		http.NotFound(w, r)
		return
	}
	for _, candidate := range []struct{ cookieName, accountType string }{{"admin_session", "admin"}, {"user_session", "user"}} {
		cookie, err := r.Cookie(candidate.cookieName)
		if err != nil || cookie.Value == "" {
			continue
		}
		logout := h.lookupOIDCLogoutSession(cookie.Value)
		if logout == nil || logout.source != "saml:"+providerName || logout.accountType != candidate.accountType {
			continue
		}
		if h.sessions == nil || h.sessions.DestroyTypedSession(cookie.Value, candidate.accountType) != nil {
			http.Error(w, "Could not end the local session", http.StatusServiceUnavailable)
			return
		}
		identityStore, ok := any(h.db).(oidcIdentityStore)
		if !ok {
			http.Error(w, "External identity storage is unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := identityStore.DeleteExternalOIDCSession(cookie.Value); err != nil {
			http.Error(w, "Could not end the local external session", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, expiredSessionCookie(candidate.cookieName, r))
		if h.redirectExternalLogout(w, r, *logout) {
			return
		}
		http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
		return
	}
	http.Error(w, "No matching SAML session is active", http.StatusUnauthorized)
}

func (h *AuthHandlers) makeSAMLLogoutURL(runtime *samlRuntime, logout oidcLogoutSession) (*url.URL, error) {
	destination := runtime.provider.IDPSLOURL
	parsed, err := url.Parse(destination)
	schemeAllowed := false
	if err == nil {
		switch parsed.Scheme {
		case "https":
			schemeAllowed = true
		case "http":
			schemeAllowed = ldapLoopback(parsed.Hostname())
		}
	}
	if err != nil || parsed.Host == "" || !schemeAllowed {
		return nil, errors.New("SAML IdP SLO URL must use HTTPS")
	}
	request, err := runtime.sp.ServiceProvider.MakeLogoutRequest(destination, logout.subject)
	if err != nil {
		return nil, err
	}
	if logout.sid != "" {
		request.SessionIndex = &saml.SessionIndex{Value: logout.sid}
	}
	request.Signature = nil
	urlValue, err := samlLogoutRedirectURL(&runtime.sp.ServiceProvider, request, "")
	if err != nil {
		return nil, err
	}
	runtime.mu.Lock()
	runtime.prune(time.Now())
	runtime.logoutRequests[request.ID] = time.Now().Add(oidcTransactionLifetime)
	runtime.mu.Unlock()
	return urlValue, nil
}

func (h *AuthHandlers) samlAPIInitiateLogout(w http.ResponseWriter, r *http.Request) {
	providerName := r.PathValue("provider")
	runtime := h.samlRuntimes[providerName]
	if runtime == nil || !runtime.provider.SLOEnabled || runtime.provider.IDPSLOURL == "" {
		respondError(w, http.StatusNotFound, "SAML single logout is unavailable")
		return
	}
	var token string
	if header := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(header, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	}
	claims, err := h.auth.ValidateToken(token)
	if err != nil || claims.OIDCSessionID == "" {
		respondError(w, http.StatusUnauthorized, "an external session token is required")
		return
	}
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		respondError(w, http.StatusServiceUnavailable, "external identity storage is unavailable")
		return
	}
	source, subject, sid, accountType, _, err := identityStore.LookupExternalOIDCSessionDetails(claims.OIDCSessionID)
	if err != nil || source != "saml:"+providerName {
		respondError(w, http.StatusBadRequest, "session is not authenticated by this SAML provider")
		return
	}
	logoutURL, err := h.makeSAMLLogoutURL(runtime, oidcLogoutSession{source: source, subject: subject, sid: sid, accountType: accountType})
	if err != nil {
		respondError(w, http.StatusBadGateway, "could not start SAML logout")
		return
	}
	if err := identityStore.DeleteExternalOIDCSession(claims.OIDCSessionID); err != nil {
		respondError(w, http.StatusServiceUnavailable, "could not end the local session")
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"redirect_url": logoutURL.String()})
}

func (h *AuthHandlers) samlSLO(w http.ResponseWriter, r *http.Request) {
	runtime := h.samlRuntimes[r.PathValue("provider")]
	if runtime == nil || !runtime.provider.SLOEnabled {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid SAML logout message", http.StatusBadRequest)
		return
	}
	if r.FormValue("SAMLResponse") != "" || r.URL.Query().Get("SAMLResponse") != "" {
		if err := runtime.sp.ServiceProvider.ValidateLogoutResponseRequest(r); err != nil {
			h.samlFailure(w, r, runtime.provider.Name, "logout response validation failed")
			return
		}
		logoutResponse, err := parseSAMLLogoutResponse(r)
		if err != nil {
			h.samlFailure(w, r, runtime.provider.Name, "logout response parsing failed")
			return
		}
		runtime.mu.Lock()
		runtime.prune(time.Now())
		if _, ok := runtime.logoutRequests[logoutResponse.InResponseTo]; !ok || logoutResponse.InResponseTo == "" {
			runtime.mu.Unlock()
			h.samlFailure(w, r, runtime.provider.Name, "logout response request ID mismatch")
			return
		}
		delete(runtime.logoutRequests, logoutResponse.InResponseTo)
		runtime.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Signed out</title><p>You are signed out.</p><a href=\"" + html.EscapeString(h.authBase()+"/login") + "\">Return to sign in</a>"))
		return
	}
	logoutRequest, err := validateSAMLLogoutRequest(runtime, r)
	if err != nil || logoutRequest.NameID == nil || logoutRequest.NameID.Value == "" {
		h.samlFailure(w, r, runtime.provider.Name, "logout request validation failed")
		return
	}
	store, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		http.Error(w, "External identity storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	source := "saml:" + runtime.provider.Name
	if err := store.RevokeExternalOIDCSessions(source, logoutRequest.NameID.Value, samlLogoutSessionIndex(logoutRequest)); err != nil {
		http.Error(w, "Could not end matching sessions", http.StatusServiceUnavailable)
		return
	}
	response, err := runtime.sp.ServiceProvider.MakeLogoutResponse(runtime.sp.ServiceProvider.GetSLOBindingLocation(saml.HTTPPostBinding), logoutRequest.ID)
	if err != nil {
		http.Error(w, "Could not create logout response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(response.Post(r.FormValue("RelayState")))
}

func samlLogoutSessionIndex(request *saml.LogoutRequest) string {
	if request.SessionIndex == nil {
		return ""
	}
	return request.SessionIndex.Value
}

func samlLogoutRedirectURL(sp *saml.ServiceProvider, request *saml.LogoutRequest, relayState string) (*url.URL, error) {
	if sp == nil || request == nil {
		return nil, errors.New("SAML logout request is unavailable")
	}
	compressed, err := request.Deflate()
	if err != nil {
		return nil, fmt.Errorf("encode SAML logout request: %w", err)
	}
	encodedMessage := base64.StdEncoding.EncodeToString(compressed)
	query := "SAMLRequest=" + url.QueryEscape(encodedMessage)
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}
	if sp.SignatureMethod != "" {
		signedPayload := query + "&SigAlg=" + url.QueryEscape(sp.SignatureMethod)
		signature, err := signSAMLRedirectPayload(sp.Key, sp.SignatureMethod, signedPayload)
		if err != nil {
			return nil, err
		}
		query = signedPayload + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
	}
	destination, err := url.Parse(request.Destination)
	if err != nil || destination.Host == "" {
		return nil, errors.New("SAML logout destination is invalid")
	}
	if destination.RawQuery != "" {
		destination.RawQuery += "&" + query
	} else {
		destination.RawQuery = query
	}
	return destination, nil
}

func signSAMLRedirectPayload(key crypto.Signer, method, payload string) ([]byte, error) {
	if key == nil {
		return nil, errors.New("SAML logout signing key is unavailable")
	}
	var digest []byte
	var hash crypto.Hash
	switch method {
	case dsig.RSASHA256SignatureMethod:
		value := sha256.Sum256([]byte(payload))
		digest, hash = value[:], crypto.SHA256
	case dsig.RSASHA384SignatureMethod:
		value := sha512.Sum384([]byte(payload))
		digest, hash = value[:], crypto.SHA384
	case dsig.RSASHA512SignatureMethod:
		value := sha512.Sum512([]byte(payload))
		digest, hash = value[:], crypto.SHA512
	default:
		return nil, fmt.Errorf("unsupported SAML Redirect signature method %q", method)
	}
	if _, ok := key.Public().(*rsa.PublicKey); !ok {
		return nil, errors.New("SAML Redirect signing requires an RSA key")
	}
	signature, err := key.Sign(rand.Reader, digest, hash)
	if err != nil {
		return nil, fmt.Errorf("sign SAML Redirect request: %w", err)
	}
	return signature, nil
}

func validateSAMLLogoutRequest(runtime *samlRuntime, request *http.Request) (*saml.LogoutRequest, error) {
	if runtime == nil || runtime.sp == nil || request == nil {
		return nil, errors.New("SAML logout runtime is unavailable")
	}
	var raw []byte
	var err error
	switch request.Method {
	case http.MethodGet:
		if err := verifySAMLRedirectQuery(request.URL.RawQuery, "SAMLRequest", runtime.sp.ServiceProvider.IDPMetadata); err != nil {
			return nil, err
		}
		raw, err = readSAMLMessage(request.URL.Query().Get("SAMLRequest"), true)
	case http.MethodPost:
		if err := request.ParseForm(); err != nil {
			return nil, fmt.Errorf("parse SAML logout form: %w", err)
		}
		if request.PostForm.Get("SigAlg") != "" || request.PostForm.Get("Signature") != "" {
			return nil, errors.New("HTTP-POST-SimpleSign logout requests are unsupported")
		}
		raw, err = readSAMLMessage(request.PostForm.Get("SAMLRequest"), false)
	default:
		return nil, errors.New("unsupported SAML logout binding")
	}
	if err != nil {
		return nil, err
	}
	document := etree.NewDocument()
	if err := document.ReadFromBytes(raw); err != nil || document.Root() == nil {
		return nil, errors.New("SAML logout request XML is invalid")
	}
	if request.Method == http.MethodPost {
		certificates, err := samlIDPSigningCertificates(runtime.sp.ServiceProvider.IDPMetadata)
		if err != nil {
			return nil, err
		}
		store := dsig.MemoryX509CertificateStore{Roots: certificates}
		validation := dsig.NewDefaultValidationContext(&store)
		validation.IdAttribute = "ID"
		signedRoot, err := validation.Validate(document.Root())
		if err != nil {
			return nil, fmt.Errorf("validate IdP logout request signature: %w", err)
		}
		document.SetRoot(signedRoot)
	}
	verifiedXML, err := document.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("serialize verified SAML logout request: %w", err)
	}
	var logoutRequest saml.LogoutRequest
	if err := xml.Unmarshal(verifiedXML, &logoutRequest); err != nil {
		return nil, fmt.Errorf("decode SAML logout request: %w", err)
	}
	if err := validateSAMLLogoutRequestFields(runtime, &logoutRequest, time.Now()); err != nil {
		return nil, err
	}
	return &logoutRequest, nil
}

func validateSAMLLogoutRequestFields(runtime *samlRuntime, request *saml.LogoutRequest, now time.Time) error {
	if runtime == nil || runtime.sp == nil || request == nil {
		return errors.New("SAML logout runtime is unavailable")
	}
	if request.ID == "" || request.Version != "2.0" || request.NameID == nil || request.NameID.Value == "" {
		return errors.New("SAML logout request is missing required fields")
	}
	sp := runtime.sp.ServiceProvider
	if request.Destination != sp.SloURL.String() {
		return errors.New("SAML logout request destination does not match this service provider")
	}
	if request.Issuer == nil || sp.IDPMetadata == nil || request.Issuer.Value != sp.IDPMetadata.EntityID {
		return errors.New("SAML logout request issuer does not match the configured identity provider")
	}
	skew := parseOIDCDuration(runtime.provider.ClockSkew, 2*time.Minute)
	if request.IssueInstant.IsZero() || request.IssueInstant.After(now.Add(skew)) || request.IssueInstant.Add(5*time.Minute).Before(now.Add(-skew)) {
		return errors.New("SAML logout request issue time is invalid")
	}
	expires := request.IssueInstant.Add(5 * time.Minute)
	if request.NotOnOrAfter != nil {
		if request.NotOnOrAfter.Before(now.Add(-skew)) || !request.NotOnOrAfter.After(request.IssueInstant) {
			return errors.New("SAML logout request has expired")
		}
		if request.NotOnOrAfter.Before(expires) {
			expires = *request.NotOnOrAfter
		}
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	runtime.prune(now)
	if runtime.logoutReplay == nil {
		runtime.logoutReplay = make(map[string]time.Time)
	}
	if prior, exists := runtime.logoutReplay[request.ID]; exists && now.Before(prior) {
		return saml.ErrAssertionReplayed
	}
	runtime.logoutReplay[request.ID] = expires
	return nil
}

func verifySAMLRedirectQuery(rawQuery, messageParameter string, metadata *saml.EntityDescriptor) error {
	values := make(map[string]string, 4)
	rawValues := make(map[string]string, 4)
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		parts := strings.SplitN(pair, "=", 2)
		key, err := url.QueryUnescape(parts[0])
		if err != nil {
			return errors.New("SAML Redirect query is malformed")
		}
		if key != messageParameter && key != "RelayState" && key != "SigAlg" && key != "Signature" {
			continue
		}
		if _, duplicate := values[key]; duplicate || len(parts) != 2 {
			return errors.New("SAML Redirect query contains duplicate or incomplete fields")
		}
		decoded, err := url.QueryUnescape(parts[1])
		if err != nil {
			return errors.New("SAML Redirect query is malformed")
		}
		values[key] = decoded
		rawValues[key] = parts[1]
	}
	if values[messageParameter] == "" || values["SigAlg"] == "" || values["Signature"] == "" {
		return errors.New("SAML Redirect message must carry a binding signature")
	}
	if len(values["RelayState"]) > 80 {
		return errors.New("SAML RelayState exceeds the protocol limit")
	}
	signed := messageParameter + "=" + rawValues[messageParameter]
	if relay, exists := rawValues["RelayState"]; exists {
		signed += "&RelayState=" + relay
	}
	signed += "&SigAlg=" + rawValues["SigAlg"]
	signature, err := base64.StdEncoding.DecodeString(values["Signature"])
	if err != nil {
		return errors.New("SAML Redirect signature is malformed")
	}
	var digest []byte
	var hash crypto.Hash
	switch values["SigAlg"] {
	case dsig.RSASHA256SignatureMethod:
		value := sha256.Sum256([]byte(signed))
		digest, hash = value[:], crypto.SHA256
	case dsig.RSASHA384SignatureMethod:
		value := sha512.Sum384([]byte(signed))
		digest, hash = value[:], crypto.SHA384
	case dsig.RSASHA512SignatureMethod:
		value := sha512.Sum512([]byte(signed))
		digest, hash = value[:], crypto.SHA512
	default:
		return errors.New("SAML Redirect signature algorithm is unsupported")
	}
	certificates, err := samlIDPSigningCertificates(metadata)
	if err != nil {
		return err
	}
	for _, certificate := range certificates {
		if key, ok := certificate.PublicKey.(*rsa.PublicKey); ok && rsa.VerifyPKCS1v15(key, hash, digest, signature) == nil {
			return nil
		}
	}
	return errors.New("SAML Redirect signature did not match an IdP signing certificate")
}

func samlIDPSigningCertificates(metadata *saml.EntityDescriptor) ([]*x509.Certificate, error) {
	if metadata == nil {
		return nil, errors.New("SAML identity-provider metadata is unavailable")
	}
	var certificates []*x509.Certificate
	for _, descriptor := range metadata.IDPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use != "" && keyDescriptor.Use != "signing" {
				continue
			}
			for _, encoded := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded.Data), ""))
				if err != nil {
					return nil, fmt.Errorf("decode IdP signing certificate: %w", err)
				}
				certificate, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, fmt.Errorf("parse IdP signing certificate: %w", err)
				}
				certificates = append(certificates, certificate)
			}
		}
	}
	if len(certificates) == 0 {
		return nil, errors.New("IdP metadata has no signing certificate")
	}
	return certificates, nil
}

func readSAMLMessage(encoded string, compressed bool) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("SAML binding message is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("SAML binding message is not valid base64")
	}
	if compressed {
		reader := flate.NewReader(bytes.NewReader(raw))
		raw, err = io.ReadAll(io.LimitReader(reader, 1<<20+1))
		closeErr := reader.Close()
		if err != nil {
			return nil, fmt.Errorf("decompress SAML binding message: %w", err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close compressed SAML binding message: %w", closeErr)
		}
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("SAML binding message exceeds 1 MiB")
	}
	return raw, nil
}

func parseSAMLLogoutResponse(request *http.Request) (*saml.LogoutResponse, error) {
	compressed := request.Method == http.MethodGet
	encoded := request.URL.Query().Get("SAMLResponse")
	if !compressed {
		if err := request.ParseForm(); err != nil {
			return nil, fmt.Errorf("parse SAML logout response: %w", err)
		}
		encoded = request.PostForm.Get("SAMLResponse")
	}
	raw, err := readSAMLMessage(encoded, compressed)
	if err != nil {
		return nil, err
	}
	var response saml.LogoutResponse
	if err := xml.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("decode SAML logout response: %w", err)
	}
	return &response, nil
}

func (h *AuthHandlers) samlACS(w http.ResponseWriter, r *http.Request) {
	runtime := h.samlRuntimes[r.PathValue("provider")]
	if runtime == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid SAML response", http.StatusBadRequest)
		return
	}
	relay := r.FormValue("RelayState")
	if relay == "" && !runtime.provider.AllowIDPInitiated {
		http.Error(w, "Missing SAML request state", http.StatusBadRequest)
		return
	}
	runtime.mu.Lock()
	pending, exists := runtime.requests[relay]
	delete(runtime.requests, relay)
	runtime.mu.Unlock()
	if exists {
		cookie, err := r.Cookie("saml_state_" + runtime.provider.Name)
		exists = err == nil && cookie.Value == relay && time.Now().Before(pending.expires)
	} else if runtime.provider.AllowIDPInitiated && relay == "" {
		pending = samlRequest{requestID: ""}
		exists = true
	}
	if !exists {
		h.samlFailure(w, r, runtime.provider.Name, "request state mismatch or expired")
		return
	}
	assertion, err := runtime.sp.ServiceProvider.ParseResponse(r, []string{pending.requestID})
	if err != nil || assertion == nil || assertion.Signature == nil || assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Value == "" {
		h.samlFailure(w, r, runtime.provider.Name, "assertion validation failed")
		return
	}
	if !validSAMLAssertionTime(assertion, time.Now(), parseOIDCDuration(runtime.provider.ClockSkew, 2*time.Minute)) {
		h.samlFailure(w, r, runtime.provider.Name, "assertion time window is invalid")
		return
	}
	claims := samlAttributes(assertion)
	username := claims[runtime.provider.AttributeMapping.Username]
	email := claims[runtime.provider.AttributeMapping.Email]
	name := claims[runtime.provider.AttributeMapping.Name]
	groups := []string{}
	if groupValues := claims[runtime.provider.AttributeMapping.Groups+"[]"]; groupValues != "" {
		groups = strings.Split(groupValues, "\x00")
	}
	if len(groups) == 0 && claims[runtime.provider.AttributeMapping.Groups] != "" {
		groups = []string{claims[runtime.provider.AttributeMapping.Groups]}
	}
	role := mappedOIDCRole(groups, runtime.provider.RoleMapping)
	accountType := "user"
	if hasAny(groups, runtime.provider.AdminGroups) {
		accountType, role = "admin", "admin"
	}
	if accountType == "user" && !h.usersEnabled {
		h.samlFailure(w, r, runtime.provider.Name, "regular user accounts are disabled")
		return
	}
	store, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		http.Error(w, "External identity storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	source := "saml:" + runtime.provider.Name
	externalID := assertion.Subject.NameID.Value
	if assertion.Subject.NameID.Format != string(saml.PersistentNameIDFormat) {
		stableAttribute := runtime.provider.AttributeMapping.ExternalID
		if stableAttribute == "" || stableAttribute == runtime.provider.AttributeMapping.Email || stableAttribute == runtime.provider.AttributeMapping.Name {
			h.samlFailure(w, r, runtime.provider.Name, "non-persistent NameID requires a separately mapped stable external_id attribute")
			return
		}
		externalID = claims[stableAttribute]
		if externalID == "" {
			h.samlFailure(w, r, runtime.provider.Name, "mapped stable external_id attribute is missing")
			return
		}
	}
	id, localUsername, localEmail, _, storedType, _, err := store.LookupExternalOIDCIdentity(source, externalID)
	if err != nil {
		h.samlFailure(w, r, runtime.provider.Name, "identity lookup failed")
		return
	}
	if id == "" {
		if email == "" {
			h.samlFailure(w, r, runtime.provider.Name, "this provider does not expose the required account email")
			return
		}
		if accountType == "user" && !runtime.provider.AutoRegister {
			h.samlFailure(w, r, runtime.provider.Name, "automatic registration is disabled")
			return
		}
		if username == "" {
			username = emailLocalPart(email)
		}
		if username == "" {
			h.samlFailure(w, r, runtime.provider.Name, "identity has no usable username")
			return
		}
		apiRequestID := ""
		if pending.apiMode {
			apiRequestID = pending.apiRequestID
		}
		if err := h.beginExternalUsernameConfirmation(w, r, runtime.provider.UsernameResolution, source, externalID, username, email, name, role, accountType, groups, samlSessionIndex(assertion), "", apiRequestID, store); err != nil {
			h.samlFailure(w, r, runtime.provider.Name, "username confirmation could not start")
		}
		return
	}
	if storedType == "admin" && !hasAny(groups, runtime.provider.AdminGroups) {
		h.samlFailure(w, r, runtime.provider.Name, "provider no longer grants server admin access")
		return
	}
	if storedType != "" {
		accountType = storedType
	}
	if accountType == "admin" {
		role = "admin"
	}
	if email == "" {
		email = localEmail
	}
	if pending.apiMode {
		if err := store.SyncExternalOIDCIdentity(id, accountType, email, role, groups); err != nil {
			http.Error(w, "Could not synchronize external account", http.StatusInternalServerError)
			return
		}
		if err := h.completeOIDCAPI(pending.apiRequestID, id, localUsername, localEmail, role, accountType, source, externalID, samlSessionIndex(assertion), ""); err != nil {
			http.Error(w, "The sign-in request expired", http.StatusBadRequest)
			return
		}
		h.renderOIDCComplete(w, r)
		return
	}
	if err := store.SyncExternalOIDCIdentity(id, accountType, email, role, groups); err != nil {
		http.Error(w, "Could not synchronize external account", http.StatusInternalServerError)
		return
	}
	if localUsername == "" {
		http.Error(w, "External account is unavailable", http.StatusInternalServerError)
		return
	}
	if pending.apiMode {
		if err := h.completeOIDCAPI(pending.requestID, id, localUsername, localEmail, role, accountType, source, externalID, samlSessionIndex(assertion), ""); err != nil {
			http.Error(w, "The sign-in request expired", http.StatusBadRequest)
			return
		}
		h.renderOIDCComplete(w, r)
		return
	}
	if err := h.createOIDCSession(w, r, id, localUsername, role, accountType, source, externalID, samlSessionIndex(assertion), ""); err != nil {
		http.Error(w, "Unable to start a browser session", http.StatusInternalServerError)
		return
	}
}

func (runtime *samlRuntime) prune(now time.Time) {
	for relay, request := range runtime.requests {
		if now.After(request.expires) {
			delete(runtime.requests, relay)
		}
	}
	for requestID, expires := range runtime.logoutRequests {
		if now.After(expires) {
			delete(runtime.logoutRequests, requestID)
		}
	}
	for requestID, expires := range runtime.logoutReplay {
		if now.After(expires) {
			delete(runtime.logoutReplay, requestID)
		}
	}
}

func (h *AuthHandlers) samlFailure(w http.ResponseWriter, r *http.Request, provider, reason string) {
	if h.logger != nil {
		h.logger.LogAudit("", "saml.login_failed", provider, map[string]any{"reason": reason})
	}
	http.Error(w, "SAML sign in failed", http.StatusUnauthorized)
}

func samlAttributes(assertion *saml.Assertion) map[string]string {
	result := make(map[string]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if len(attribute.Values) == 1 {
				result[attribute.Name] = attribute.Values[0].Value
				continue
			}
			values := make([]string, 0, len(attribute.Values))
			for _, value := range attribute.Values {
				if value.Value != "" {
					values = append(values, value.Value)
				}
			}
			result[attribute.Name+"[]"] = strings.Join(values, "\x00")
		}
	}
	return result
}

func samlSessionIndex(assertion *saml.Assertion) string {
	if len(assertion.AuthnStatements) == 0 {
		return ""
	}
	return assertion.AuthnStatements[0].SessionIndex
}

func readSAMLFile(configDir, path string, private bool) ([]byte, error) {
	if configDir == "" || path == "" {
		return nil, errors.New("SAML certificate path is not configured")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, "ssl", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("SAML certificate path must be a regular file, got %s", info.Mode().Type())
	}
	if private && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("SAML private key must have mode 0600: %w", err)
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, readErr := readLimited(file, 1<<20)
	return data, errors.Join(readErr, file.Close())
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("input exceeds size limit")
	}
	return data, nil
}

func validSAMLAssertionTime(assertion *saml.Assertion, now time.Time, skew time.Duration) bool {
	if assertion.IssueInstant.IsZero() || assertion.IssueInstant.After(now.Add(skew)) || assertion.IssueInstant.Before(now.Add(-5*time.Minute-skew)) {
		return false
	}
	if assertion.Conditions == nil {
		return false
	}
	conditions := assertion.Conditions
	return (conditions.NotBefore.IsZero() || !conditions.NotBefore.After(now.Add(skew))) &&
		(conditions.NotOnOrAfter.IsZero() || conditions.NotOnOrAfter.After(now.Add(-skew)))
}

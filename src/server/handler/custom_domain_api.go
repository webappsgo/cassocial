package handler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	customdomainservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	"golang.org/x/net/publicsuffix"
)

var (
	errCustomDomainInvalid  = errors.New("invalid custom domain")
	errCustomDomainReserved = errors.New("custom domain is reserved")
	errCustomDomainBlocked  = errors.New("custom domain is blocked")
)

type customDomainAPI struct {
	db  *store.DB
	cfg *config.Config
	ssl *customdomainservice.CustomDomainSSLService
}

type customDomainCreateRequest struct {
	Domain string `json:"domain"`
}

type customDomainSSLRequest struct {
	Challenge   string            `json:"challenge"`
	Provider    string            `json:"provider,omitempty"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

type customDomainResponse struct {
	ID                 int64   `json:"id"`
	Domain             string  `json:"domain"`
	Status             string  `json:"status"`
	VerificationStatus string  `json:"verification_status"`
	VerifiedAt         *string `json:"verified_at,omitempty"`
	SSLStatus          string  `json:"ssl_status"`
	SSLExpiresAt       *string `json:"ssl_expires_at,omitempty"`
}

type customDomainListData struct {
	Domains []customDomainResponse `json:"domains"`
}

type customDomainCreateData struct {
	ID                 int64                       `json:"id"`
	Domain             string                      `json:"domain"`
	Status             string                      `json:"status"`
	VerificationStatus string                      `json:"verification_status"`
	VerificationToken  string                      `json:"verification_token"`
	DNSInstructions    customDomainDNSInstructions `json:"dns_instructions"`
}

type customDomainDeleteData struct {
	Deleted bool   `json:"deleted"`
	Domain  string `json:"domain"`
}

type customDomainVerificationData struct {
	Domain             string `json:"domain"`
	VerificationStatus string `json:"verification_status"`
	VerifiedAt         string `json:"verified_at"`
	Status             string `json:"status"`
}

type customDomainSSLStatusData struct {
	Domain       string  `json:"domain"`
	SSLEnabled   bool    `json:"ssl_enabled"`
	SSLStatus    string  `json:"ssl_status"`
	SSLChallenge *string `json:"ssl_challenge,omitempty"`
	SSLIssuedAt  *string `json:"ssl_issued_at,omitempty"`
	SSLExpiresAt *string `json:"ssl_expires_at,omitempty"`
}

type customDomainDNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type customDomainDNSRouting struct {
	Target       string   `json:"target,omitempty"`
	TargetIPs    []string `json:"target_ips,omitempty"`
	Instructions string   `json:"instructions"`
}

type customDomainDNSInstructions struct {
	Verification customDomainDNSRecord  `json:"verification"`
	Routing      customDomainDNSRouting `json:"routing"`
}

func newCustomDomainAPI(db *store.DB, cfg *config.Config) *customDomainAPI {
	return &customDomainAPI{db: db, cfg: cfg}
}

func (api *customDomainAPI) SetSSLService(service *customdomainservice.CustomDomainSSLService) {
	api.ssl = service
}

func (api *customDomainAPI) List(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	domains, err := api.db.ListCustomDomainsForOwner(store.CustomDomainOwnerUser, ownerID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load custom domains")
		return
	}
	result := make([]customDomainResponse, 0, len(domains))
	for i := range domains {
		result = append(result, api.publicDomain(&domains[i]))
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": customDomainListData{Domains: result}})
}

func (api *customDomainAPI) Create(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var request customDomainCreateRequest
	if err := decodeCustomDomainJSON(r, &request); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid custom domain request")
		return
	}
	domain, isApex, isWildcard, err := normalizeCustomDomain(request.Domain, api.cfg.Features.CustomDomains)
	if err != nil {
		status, code := http.StatusBadRequest, "DOMAIN_INVALID"
		if errors.Is(err, errCustomDomainReserved) {
			code = "DOMAIN_RESERVED"
		}
		if errors.Is(err, errCustomDomainBlocked) {
			code = "DOMAIN_RESERVED"
		}
		respondAPIError(w, status, code, err.Error())
		return
	}
	if err := validateCustomDomainDNS(r.Context(), domain, net.DefaultResolver); err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "UNSAFE_DOMAIN", "domain currently resolves to a private or local address")
		return
	}
	owned, err := api.db.ListCustomDomainsForOwner(store.CustomDomainOwnerUser, ownerID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load custom domains")
		return
	}
	limit := api.cfg.Features.CustomDomains.MaxDomainsPerUser
	if limit > 0 && len(owned) >= limit {
		respondAPIError(w, http.StatusBadRequest, "DOMAIN_LIMIT", "maximum custom domains reached")
		return
	}
	created, err := api.db.CreateCustomDomain(r.Context(), store.CustomDomainOwnerUser, ownerID, domain, isApex, isWildcard, "user", ownerID, time.Now().UTC())
	if err != nil {
		respondAPIError(w, http.StatusConflict, "DOMAIN_EXISTS", "domain is already registered or could not be created")
		return
	}
	response := api.publicDomain(created)
	respondJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": customDomainCreateData{
		ID: response.ID, Domain: response.Domain, Status: response.Status,
		VerificationStatus: response.VerificationStatus, VerificationToken: created.VerificationToken,
		DNSInstructions: api.dnsInstructions(created),
	}})
}

func (api *customDomainAPI) Get(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": api.publicDomain(domain)})
}

func (api *customDomainAPI) Delete(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	ownerID, _ := server.GetUserIDFromContext(r.Context())
	if err := api.db.DeleteCustomDomain(r.Context(), domain.ID, "user", ownerID, time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to delete custom domain")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": customDomainDeleteData{Deleted: true, Domain: api.domainName(domain)}})
}

func (api *customDomainAPI) Verify(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	verificationTTL, err := time.ParseDuration(api.cfg.Features.CustomDomains.VerificationTTL)
	if err != nil || verificationTTL <= 0 || time.Now().UTC().After(time.Unix(domain.CreatedAt, 0).Add(verificationTTL)) {
		respondAPIError(w, http.StatusBadRequest, "VERIFICATION_EXPIRED", "domain verification token has expired; remove and add the domain again")
		return
	}
	lookupName := "_verify." + domain.Domain
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	values, err := net.DefaultResolver.LookupTXT(ctx, lookupName)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "DNS_LOOKUP_FAILED", fmt.Sprintf("TXT lookup for %s failed", lookupName))
		return
	}
	matched := false
	for _, value := range values {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(value)), []byte(domain.VerificationToken)) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		respondAPIError(w, http.StatusBadRequest, "TXT_RECORD_MISSING", fmt.Sprintf("TXT record %s not found or does not match the verification token. DNS propagation can take up to 48 hours.", lookupName))
		return
	}
	if err := api.db.RecordCustomDomainVerification(r.Context(), domain.ID, true, time.Now().UTC()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to update domain verification")
		return
	}
	updated, err := api.db.GetCustomDomainByID(domain.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to load verified domain")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": customDomainVerificationData{
		Domain: api.domainName(updated), VerificationStatus: updated.VerificationStatus,
		VerifiedAt: time.Unix(updated.VerifiedAt.Int64, 0).UTC().Format(time.RFC3339), Status: updated.Status,
	}})
}

func (api *customDomainAPI) DNS(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": api.dnsInstructions(domain)})
}

func (api *customDomainAPI) SSLStatus(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	response := customDomainSSLStatusData{Domain: api.domainName(domain), SSLEnabled: domain.SSLEnabled, SSLStatus: domain.SSLStatus}
	if domain.SSLChallenge.Valid {
		value := domain.SSLChallenge.String
		response.SSLChallenge = &value
	}
	if domain.SSLIssuedAt.Valid {
		value := time.Unix(domain.SSLIssuedAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLIssuedAt = &value
	}
	if domain.SSLExpiresAt.Valid {
		value := time.Unix(domain.SSLExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLExpiresAt = &value
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (api *customDomainAPI) ConfigureSSL(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	if api.ssl == nil {
		respondError(w, http.StatusServiceUnavailable, "custom-domain SSL is unavailable")
		return
	}
	var request customDomainSSLRequest
	if err := decodeCustomDomainJSON(r, &request); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid SSL configuration")
		return
	}
	updated, err := api.ssl.ConfigureAndIssue(r.Context(), domain.ID, request.Challenge, request.Provider, request.Credentials)
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "SSL_CHALLENGE_FAILED", "certificate issuance failed; check the challenge configuration and DNS")
		return
	}
	api.writeSSLStatus(w, updated)
}

func (api *customDomainAPI) RenewSSL(w http.ResponseWriter, r *http.Request) {
	domain, ok := api.ownedDomain(w, r)
	if !ok {
		return
	}
	if api.ssl == nil {
		respondError(w, http.StatusServiceUnavailable, "custom-domain SSL is unavailable")
		return
	}
	updated, err := api.ssl.Renew(r.Context(), domain.ID)
	if err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "SSL_CHALLENGE_FAILED", "certificate renewal failed; check the challenge configuration and DNS")
		return
	}
	api.writeSSLStatus(w, updated)
}

func (api *customDomainAPI) writeSSLStatus(w http.ResponseWriter, domain *store.CustomDomain) {
	response := customDomainSSLStatusData{Domain: api.domainName(domain), SSLEnabled: domain.SSLEnabled, SSLStatus: domain.SSLStatus}
	if domain.SSLChallenge.Valid {
		value := domain.SSLChallenge.String
		response.SSLChallenge = &value
	}
	if domain.SSLIssuedAt.Valid {
		value := time.Unix(domain.SSLIssuedAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLIssuedAt = &value
	}
	if domain.SSLExpiresAt.Valid {
		value := time.Unix(domain.SSLExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLExpiresAt = &value
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (api *customDomainAPI) ownedDomain(w http.ResponseWriter, r *http.Request) (*store.CustomDomain, bool) {
	ownerID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return nil, false
	}
	requestedName := r.PathValue("domain")
	requestedWildcard := strings.HasPrefix(requestedName, "*.")
	if requestedWildcard {
		requestedName = strings.TrimPrefix(requestedName, "*.")
	}
	name, _, err := config.NormalizeDomainEntry(requestedName)
	if err != nil || name == "" {
		respondError(w, http.StatusNotFound, "custom domain not found")
		return nil, false
	}
	domain, err := api.db.GetCustomDomainByName(name)
	if err != nil || domain.OwnerType != store.CustomDomainOwnerUser || domain.IsWildcard != requestedWildcard || !sameOpaqueDomainOwnerID(domain.OwnerID, ownerID) {
		respondError(w, http.StatusNotFound, "custom domain not found")
		return nil, false
	}
	return domain, true
}

func sameOpaqueDomainOwnerID(stored any, expected string) bool {
	switch value := stored.(type) {
	case []byte:
		return string(value) == expected
	case string:
		return value == expected
	case int64:
		return fmt.Sprint(value) == expected
	case int:
		return fmt.Sprint(value) == expected
	default:
		return fmt.Sprint(value) == expected
	}
}

func (api *customDomainAPI) publicDomain(domain *store.CustomDomain) customDomainResponse {
	response := customDomainResponse{ID: domain.ID, Domain: api.domainName(domain), Status: domain.Status, VerificationStatus: domain.VerificationStatus, SSLStatus: domain.SSLStatus}
	if domain.VerifiedAt.Valid {
		value := time.Unix(domain.VerifiedAt.Int64, 0).UTC().Format(time.RFC3339)
		response.VerifiedAt = &value
	}
	if domain.SSLExpiresAt.Valid {
		value := time.Unix(domain.SSLExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		response.SSLExpiresAt = &value
	}
	return response
}

func (api *customDomainAPI) domainName(domain *store.CustomDomain) string {
	if domain.IsWildcard {
		return "*." + domain.Domain
	}
	return domain.Domain
}

func (api *customDomainAPI) dnsInstructions(domain *store.CustomDomain) customDomainDNSInstructions {
	result := customDomainDNSInstructions{
		Verification: customDomainDNSRecord{Type: "TXT", Name: "_verify." + domain.Domain, Value: domain.VerificationToken},
	}
	routing := customDomainDNSRouting{}
	var target string
	if host, _, err := config.NormalizeDomainEntry(api.cfg.Server.FQDN); err == nil && config.IsValidFQDNForMode(host, api.cfg.Server.Mode, config.ProjectName) {
		target = host
		routing.Target = host
	}
	ips := make([]string, 0)
	for _, ip := range config.DiscoveredPublicIPs() {
		address, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		address = address.Unmap()
		if netutil.IsPublicIP(address) {
			ips = append(ips, address.String())
		}
	}
	if len(ips) != 0 {
		routing.TargetIPs = ips
	}
	if target == "" && len(ips) == 0 {
		routing.Instructions = "Routing cannot be shown yet because the server has no resolved public target or address."
	} else if domain.IsApex {
		routing.Instructions = "Add A/AAAA records pointing to the target IPs above."
	} else if target != "" {
		routing.Instructions = "Add a CNAME record pointing to " + target + ", or A/AAAA records pointing to the target IPs above."
	} else {
		routing.Instructions = "Add A/AAAA records pointing to the target IPs above."
	}
	result.Routing = routing
	return result
}

func decodeCustomDomainJSON(r *http.Request, target any) error {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return fmt.Errorf("JSON content type is required")
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("request must contain one JSON value")
	}
	return nil
}

func normalizeCustomDomain(input string, settings config.CustomDomainsConfig) (string, bool, bool, error) {
	input = strings.TrimSpace(input)
	wildcard := strings.HasPrefix(input, "*.")
	if wildcard {
		if !settings.AllowWildcard {
			return "", false, false, fmt.Errorf("wildcard domains are not allowed: %w", errCustomDomainInvalid)
		}
		input = strings.TrimPrefix(input, "*.")
	}
	if input == "" || strings.ContainsAny(input, "/:@?#") || net.ParseIP(input) != nil {
		return "", false, false, fmt.Errorf("domain must be a hostname without a scheme, port, or path: %w", errCustomDomainInvalid)
	}
	domain, _, err := config.NormalizeDomainEntry(input)
	if err != nil || domain == "" || len(domain) > 253 {
		return "", false, false, fmt.Errorf("domain is not a valid DNS name: %w", errCustomDomainInvalid)
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return "", false, false, fmt.Errorf("domain must have a valid public suffix: %w", errCustomDomainInvalid)
	}
	isApex := domain == base && !wildcard
	if isApex && !settings.AllowApex {
		return "", false, false, fmt.Errorf("apex domains are not allowed: %w", errCustomDomainInvalid)
	}
	if !isApex && !settings.AllowSubdomain {
		return "", false, false, fmt.Errorf("subdomains are not allowed: %w", errCustomDomainInvalid)
	}
	policyDomain := domain
	if wildcard {
		policyDomain = "*." + domain
	}
	for _, reserved := range settings.Reserved {
		if matched, _ := path.Match(strings.ToLower(reserved), strings.ToLower(policyDomain)); matched {
			return "", false, false, fmt.Errorf("domain is reserved: %w", errCustomDomainReserved)
		}
	}
	for _, expression := range settings.BlockedPatterns {
		pattern, compileErr := regexp.Compile(expression)
		if compileErr == nil && pattern.MatchString(policyDomain) {
			return "", false, false, fmt.Errorf("domain is blocked by policy: %w", errCustomDomainBlocked)
		}
	}
	return domain, isApex, wildcard, nil
}

type customDomainIPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

func validateCustomDomainDNS(parent context.Context, domain string, resolver customDomainIPResolver) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	addresses, err := resolver.LookupIPAddr(ctx, domain)
	if err != nil {
		return nil
	}
	for _, resolved := range addresses {
		address, ok := netip.AddrFromSlice(resolved.IP)
		if !ok || !netutil.IsPublicIP(address.Unmap()) {
			return fmt.Errorf("domain resolves to a non-public address")
		}
	}
	return nil
}

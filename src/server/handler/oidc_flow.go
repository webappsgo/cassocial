package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"golang.org/x/oauth2"
)

const oidcTransactionLifetime = 5 * time.Minute

type oidcTransaction struct {
	state        string
	nonce        string
	verifier     string
	providerName string
	redirectURI  string
	expires      time.Time
	apiMode      bool
	requestID    string
}

type oidcAPITransaction struct {
	protocol     string
	requestID    string
	state        string
	providerName string
	expires      time.Time
	completed    bool
	code         string
	accountID    string
	username     string
	email        string
	role         string
	accountType  string
	source       string
	externalID   string
	sid          string
	idToken      string
}

type oidcProviderClient struct {
	provider           *oidc.Provider
	config             oauth2.Config
	verifier           *oidc.IDTokenVerifier
	cachedAt           time.Time
	endSessionEndpoint string
	keySet             oidc.KeySet
}

type oidcPendingIdentity struct {
	Source             string
	Subject            string
	Candidate          string
	Email              string
	DisplayName        string
	Role               string
	AccountType        string
	Groups             []string
	UsernameResolution config.UsernameResolution
	Expires            time.Time
	IDToken            string
	SID                string
	APIRequestID       string
}

// oidcIdentityStore is implemented by the canonical admins/users store. The
// stable key is always source + external_id; mutable email and username are
// never used to match an external identity.
type oidcIdentityStore interface {
	LookupExternalOIDCIdentity(source, externalID string) (id, username, email, role, accountType string, groups []string, err error)
	CreateExternalOIDCIdentity(source, externalID, username, email, role, accountType string, groups []string) (string, error)
	SyncExternalOIDCIdentity(id, accountType, email, role string, groups []string) error
	ExternalOIDCUsernameExists(username string, accountType string) (bool, error)
	RecordExternalOIDCSession(source, externalID, sid, sessionID, accountType, idToken string) error
	LookupExternalOIDCSession(sessionID string) (source, externalID, accountType, idToken string, err error)
	LookupExternalOIDCSessionDetails(sessionID string) (source, externalID, sid, accountType, idToken string, err error)
	DeleteExternalOIDCSession(sessionID string) error
	RevokeExternalOIDCSessions(source, subject, sid string) error
	AcceptOIDCBackchannelLogoutJTI(source, jti string, expiresAt time.Time) (bool, error)
}

func (h *AuthHandlers) ConfigureOIDC(providers config.OIDCFamilyConfig) {
	h.oidcEnabled = providers.Enabled
	h.oidcProviders = make(map[string]config.OIDCProvider)
	h.oidcClients = make(map[string]*oidcProviderClient)
	h.oidcTransactions = make(map[string]oidcTransaction)
	h.oidcAPITransactions = make(map[string]*oidcAPITransaction)
	for _, provider := range providers.Providers {
		if providers.Enabled && provider.Enabled && provider.Name != "" {
			h.oidcProviders[provider.Name] = provider
		}
	}
}

func (h *AuthHandlers) oidcLoginProviders() []config.OIDCProvider {
	result := make([]config.OIDCProvider, 0, len(h.oidcProviders))
	for _, provider := range h.oidcProviders {
		result = append(result, provider)
	}
	return result
}

func (h *AuthHandlers) oidcBegin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, ok := h.oidcProviders[name]
	if !h.oidcEnabled || !ok {
		http.NotFound(w, r)
		return
	}
	callbackPath := h.authBase() + "/oidc/" + url.PathEscape(name) + "/callback"
	redirectURI := h.requestPublicURL(r, callbackPath)
	if redirectURI == "" {
		h.renderAuthFormError(w, r, "login", http.StatusServiceUnavailable, "A public sign-in URL is unavailable")
		return
	}
	client, err := h.oidcClient(r.Context(), provider, redirectURI)
	if err != nil {
		h.renderAuthFormError(w, r, "login", http.StatusBadGateway, "The identity provider is unavailable")
		return
	}
	state, err := secureOIDCString(32)
	if err != nil {
		http.Error(w, "Unable to start sign in", http.StatusInternalServerError)
		return
	}
	nonce, err := secureOIDCString(32)
	if err != nil {
		http.Error(w, "Unable to start sign in", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	transaction := oidcTransaction{state: state, nonce: nonce, verifier: verifier, providerName: name, redirectURI: redirectURI, expires: time.Now().Add(oidcTransactionLifetime)}
	h.oidcMu.Lock()
	h.pruneOIDCTransactionsLocked(time.Now())
	h.oidcTransactions[state] = transaction
	h.oidcMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "oidc_state", Value: state, Path: oidcURLPath(redirectURI), MaxAge: int(oidcTransactionLifetime.Seconds()), HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(redirectURI, "https://"), SameSite: http.SameSiteLaxMode})
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	http.Redirect(w, r, client.config.AuthCodeURL(state, options...), http.StatusSeeOther)
}

func (h *AuthHandlers) oidcCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, ok := h.oidcProviders[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	h.oidcMu.Lock()
	transaction, exists := h.oidcTransactions[state]
	delete(h.oidcTransactions, state)
	var apiTransaction *oidcAPITransaction
	replayedRequestID := ""
	if exists && transaction.apiMode {
		apiTransaction = h.oidcAPITransactions[transaction.requestID]
	} else if !exists {
		for requestID, pending := range h.oidcAPITransactions {
			if pending != nil && pending.state == state {
				replayedRequestID = requestID
				break
			}
		}
	}
	h.oidcMu.Unlock()
	if !exists {
		if replayedRequestID != "" {
			h.invalidateOIDCAPI(replayedRequestID)
		}
		http.Error(w, "Invalid or expired sign-in request", http.StatusBadRequest)
		return
	}
	validState := exists && transaction.providerName == name && !time.Now().After(transaction.expires)
	if validState && transaction.apiMode {
		validState = apiTransaction != nil && apiTransaction.state == state && apiTransaction.providerName == name && !time.Now().After(apiTransaction.expires)
	} else if validState {
		cookie, cookieErr := r.Cookie("oidc_state")
		validState = cookieErr == nil && cookie.Value == state
	}
	if state == "" || !validState {
		if exists && transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
		}
		http.Error(w, "Invalid or expired sign-in request", http.StatusBadRequest)
		return
	}
	if !transaction.apiMode {
		clearOIDCStateCookie(w, r, name, transaction.redirectURI)
	}
	if errText := r.URL.Query().Get("error"); errText != "" {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "Sign in was not completed")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
		}
		http.Error(w, "Invalid identity provider response", http.StatusBadRequest)
		return
	}
	client, err := h.oidcClient(r.Context(), provider, transaction.redirectURI)
	if err != nil {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		h.renderAuthFormError(w, r, "login", http.StatusBadGateway, "The identity provider is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	token, err := client.config.Exchange(ctx, code, oauth2.VerifierOption(transaction.verifier))
	if err != nil {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "The identity provider rejected sign in")
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		http.Error(w, "Identity provider response did not include an ID token", http.StatusUnauthorized)
		return
	}
	idToken, err := client.verifier.Verify(ctx, rawIDToken)
	if err != nil || idToken.Nonce != transaction.nonce {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		http.Error(w, "Identity token verification failed", http.StatusUnauthorized)
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		http.Error(w, "Identity token is invalid", http.StatusUnauthorized)
		return
	}
	skew := parseOIDCDuration(provider.ClockSkew, 2*time.Minute)
	now := time.Now()
	if idToken.Expiry.IsZero() || idToken.IssuedAt.IsZero() || idToken.Expiry.Before(now.Add(-skew)) || idToken.IssuedAt.After(now.Add(skew)) || !oidcNotBeforeValid(claims["nbf"], now, skew) {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		http.Error(w, "Identity token is outside its valid time window", http.StatusUnauthorized)
		return
	}
	if strings.TrimSpace(idToken.Subject) == "" {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		http.Error(w, "Identity token has no stable subject", http.StatusUnauthorized)
		return
	}
	if err := h.finishOIDCLogin(w, r, provider, idToken.Subject, claims, rawIDToken, apiTransaction); err != nil {
		if transaction.apiMode {
			h.invalidateOIDCAPI(transaction.requestID)
			h.renderOIDCComplete(w, r)
			return
		}
		h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "This identity could not sign in")
	}
}

func (h *AuthHandlers) finishOIDCLogin(w http.ResponseWriter, r *http.Request, provider config.OIDCProvider, subject string, claims map[string]any, rawIDToken string, apiTransaction *oidcAPITransaction) error {
	store, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		return errors.New("external identity store is unavailable")
	}
	groups := mappedOIDCGroups(claims, provider.ClaimsMapping.Groups)
	role := mappedOIDCRole(groups, provider.RoleMapping)
	accountType := "user"
	adminGroupMatched := false
	for _, group := range groups {
		if containsExact(provider.AdminGroups, group) {
			accountType = "admin"
			role = "admin"
			adminGroupMatched = true
			break
		}
	}
	if accountType == "user" && !h.usersEnabled {
		return errors.New("regular user accounts are disabled")
	}
	source := "oidc:" + provider.Name
	id, username, email, _, storedType, _, err := store.LookupExternalOIDCIdentity(source, subject)
	if err != nil {
		return err
	}
	if id == "" {
		if mappedOIDCString(claims, provider.ClaimsMapping.Email) == "" {
			return errors.New("this provider does not expose the required account email")
		}
		if accountType == "user" && !provider.AutoRegister {
			return errors.New("automatic registration is disabled")
		}
		if username = mappedOIDCString(claims, provider.ClaimsMapping.Username); username == "" {
			username = emailLocalPart(mappedOIDCString(claims, provider.ClaimsMapping.Email))
		}
		if username == "" {
			return errors.New("identity has no usable username")
		}
		requestID := ""
		if apiTransaction != nil {
			requestID = apiTransaction.requestID
		}
		return h.beginExternalUsernameConfirmation(w, r, provider.UsernameResolution, source, subject, username, mappedOIDCString(claims, provider.ClaimsMapping.Email), mappedOIDCString(claims, provider.ClaimsMapping.Name), role, accountType, groups, mappedOIDCString(claims, "sid"), rawIDToken, requestID, store)
	}
	if storedType != "" {
		if storedType == "admin" && !adminGroupMatched {
			return errors.New("provider no longer grants server admin access")
		}
		accountType = storedType
		if storedType == "admin" {
			role = "admin"
		}
	}
	updatedEmail := mappedOIDCString(claims, provider.ClaimsMapping.Email)
	if updatedEmail == "" {
		updatedEmail = email
	}
	if err := store.SyncExternalOIDCIdentity(id, accountType, updatedEmail, role, groups); err != nil {
		return err
	}
	if username == "" {
		return errors.New("stored external identity has no username")
	}
	if apiTransaction != nil {
		if err := h.completeOIDCAPI(apiTransaction.requestID, id, username, email, role, accountType, source, subject, mappedOIDCString(claims, "sid"), rawIDToken); err != nil {
			return err
		}
		h.renderOIDCComplete(w, r)
		return nil
	}
	return h.createOIDCSession(w, r, id, username, role, accountType, source, subject, mappedOIDCString(claims, "sid"), rawIDToken)
}

func (h *AuthHandlers) oidcClient(ctx context.Context, provider config.OIDCProvider, redirectURI string) (*oidcProviderClient, error) {
	h.oidcMu.Lock()
	if client := h.oidcClients[provider.Name]; client != nil && time.Since(client.cachedAt) < parseOIDCDuration(provider.DiscoveryCacheTTL, time.Hour) {
		cached := *client
		cached.config.RedirectURL = redirectURI
		h.oidcMu.Unlock()
		return &cached, nil
	}
	h.oidcMu.Unlock()
	if err := validateOIDCIssuer(provider.Issuer); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	providerClient, err := oidc.NewProvider(ctx, provider.Issuer)
	if err != nil {
		return nil, err
	}
	client := &oidcProviderClient{provider: providerClient, cachedAt: time.Now()}
	metadata := struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
		JWKSURI            string `json:"jwks_uri"`
	}{}
	if err := providerClient.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("read OIDC provider metadata: %w", err)
	}
	client.endSessionEndpoint = metadata.EndSessionEndpoint
	client.keySet = oidc.NewRemoteKeySet(ctx, metadata.JWKSURI)
	scopes := append([]string(nil), provider.Scopes...)
	if !containsExact(scopes, "openid") {
		scopes = append(scopes, "openid")
	}
	client.config = oauth2.Config{ClientID: provider.ClientID, ClientSecret: provider.ClientSecret, Endpoint: providerClient.Endpoint(), RedirectURL: redirectURI, Scopes: scopes}
	client.verifier = providerClient.Verifier(&oidc.Config{ClientID: provider.ClientID, SkipIssuerCheck: false, SkipExpiryCheck: true})
	h.oidcMu.Lock()
	if h.oidcClients == nil {
		h.oidcClients = make(map[string]*oidcProviderClient)
	}
	h.oidcClients[provider.Name] = client
	h.oidcMu.Unlock()
	return client, nil
}

func (h *AuthHandlers) pruneOIDCTransactionsLocked(now time.Time) {
	for state, transaction := range h.oidcTransactions {
		if now.After(transaction.expires) {
			delete(h.oidcTransactions, state)
		}
	}
	for requestID, transaction := range h.oidcAPITransactions {
		if transaction == nil || now.After(transaction.expires) {
			delete(h.oidcAPITransactions, requestID)
		}
	}
}

func secureOIDCString(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func validateOIDCIssuer(raw string) error {
	parsed, err := url.Parse(raw)
	schemeAllowed := false
	if err == nil {
		switch parsed.Scheme {
		case "https":
			schemeAllowed = true
		case "http":
			schemeAllowed = isLocalOIDCHost(parsed.Hostname())
		}
	}
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !schemeAllowed {
		return fmt.Errorf("OIDC issuer must use HTTPS (HTTP is allowed only on localhost)")
	}
	return nil
}

func isLocalOIDCHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseOIDCDuration(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func oidcNotBeforeValid(value any, now time.Time, skew time.Duration) bool {
	if value == nil {
		return true
	}
	seconds, ok := value.(float64)
	if !ok {
		return false
	}
	return !time.Unix(int64(seconds), 0).After(now.Add(skew))
}

func clearOIDCStateCookie(w http.ResponseWriter, r *http.Request, provider, callbackURL string) {
	path := oidcURLPath(callbackURL)
	if path == "" {
		path = "/server/auth/oidc/" + url.PathEscape(provider) + "/callback"
	}
	http.SetCookie(w, &http.Cookie{Name: "oidc_state", Value: "", Path: path, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(callbackURL, "https://"), SameSite: http.SameSiteLaxMode})
}

func oidcURLPath(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Path == "" {
		return "/"
	}
	return parsed.Path
}

func mappedOIDCString(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return strings.TrimSpace(value)
}

func mappedOIDCGroups(claims map[string]any, name string) []string {
	value := claims[name]
	var values []string
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
				values = append(values, strings.TrimSpace(text))
			}
		}
	case []string:
		values = append(values, value...)
	case string:
		if strings.TrimSpace(value) != "" {
			values = append(values, strings.TrimSpace(value))
		}
	}
	return values
}

func mappedOIDCRole(groups []string, mapping map[string][]string) string {
	for _, role := range []string{"admin", "moderator", "user"} {
		for _, group := range groups {
			if containsExact(mapping[role], group) {
				return role
			}
		}
	}
	return "user"
}

func containsExact(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func emailLocalPart(email string) string {
	local, _, found := strings.Cut(strings.TrimSpace(email), "@")
	if !found {
		return ""
	}
	return local
}

func oidcPKCEChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func decodeOIDCClaims(raw json.RawMessage) (map[string]any, error) {
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func (h *AuthHandlers) beginExternalUsernameConfirmation(w http.ResponseWriter, r *http.Request, resolution config.UsernameResolution, source, subject, candidate, email, displayName, role, accountType string, groups []string, sid, rawIDToken, apiRequestID string, identityStore oidcIdentityStore) error {
	if localPart := emailLocalPart(candidate); localPart != "" {
		candidate = localPart
	}
	candidate = normalizedExternalUsername(candidate)
	if candidate == "" {
		return errors.New("identity has no usable username")
	}
	occupied, err := oidcUsernameUnavailable(identityStore, candidate, accountType)
	if err != nil {
		return err
	}
	if occupied && resolution.Mode == "reject_if_conflict" {
		candidate = ""
	} else if occupied {
		base := candidate
		candidate = ""
		for attempt := 0; attempt < 100; attempt++ {
			suffix, randomErr := rand.Int(rand.Reader, big.NewInt(1_000_000))
			if randomErr != nil {
				return fmt.Errorf("generate username suggestion: %w", randomErr)
			}
			digits := fmt.Sprintf("%06d", suffix.Int64())
			maxBase := 30 - len(digits)
			if len(base) > maxBase {
				base = base[:maxBase]
			}
			candidate = base + digits
			occupied, err = oidcUsernameUnavailable(identityStore, candidate, accountType)
			if err != nil {
				return err
			}
			if !occupied {
				break
			}
		}
		if candidate == "" || occupied {
			return errors.New("could not generate an available username")
		}
	}
	token, err := secureOIDCString(32)
	if err != nil {
		return err
	}
	h.oidcMu.Lock()
	if h.oidcPending == nil {
		h.oidcPending = make(map[string]oidcPendingIdentity)
	}
	h.oidcPending[token] = oidcPendingIdentity{Source: source, Subject: subject, Candidate: candidate, Email: email, DisplayName: displayName, Role: role, AccountType: accountType, Groups: append([]string(nil), groups...), UsernameResolution: resolution, Expires: time.Now().Add(oidcTransactionLifetime), SID: sid, IDToken: rawIDToken, APIRequestID: apiRequestID}
	h.oidcMu.Unlock()
	if apiRequestID != "" && strings.HasPrefix(source, "ldap:") && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		usernameURL := "/server/auth/external/username?request_id=" + url.QueryEscape(apiRequestID)
		if h.publicURL == nil {
			h.invalidateOIDCAPI(apiRequestID)
			return errors.New("public origin is unavailable for LDAP onboarding")
		}
		redirectURL := h.publicURL(r, usernameURL)
		if redirectURL == "" {
			h.invalidateOIDCAPI(apiRequestID)
			return errors.New("public origin is unavailable for LDAP onboarding")
		}
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "username_required", "request_id": apiRequestID, "redirect_url": redirectURL})
		return nil
	}
	usernameURL := "/server/auth/external/username"
	if h.publicURL != nil {
		if built := h.publicURL(r, usernameURL); built != "" {
			usernameURL = built
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "oidc_pending", Value: token, Path: oidcURLPath(usernameURL), MaxAge: int(oidcTransactionLifetime.Seconds()), HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(usernameURL, "https://"), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, usernameURL, http.StatusSeeOther)
	return nil
}

func (h *AuthHandlers) oidcUsernameConfirmation(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("oidc_pending")
	if err != nil && r.Method == http.MethodGet {
		requestID := r.URL.Query().Get("request_id")
		if requestID != "" {
			h.oidcMu.Lock()
			transaction := h.oidcAPITransactions[requestID]
			var pendingToken string
			for token, pending := range h.oidcPending {
				if pending.APIRequestID == requestID {
					pendingToken = token
					break
				}
			}
			valid := transaction != nil && transaction.protocol == "ldap" && !time.Now().After(transaction.expires) && pendingToken != ""
			h.oidcMu.Unlock()
			if !valid {
				http.Error(w, "The sign-in confirmation expired", http.StatusBadRequest)
				return
			}
			pageURL := "/server/auth/external/username"
			if publicURL := h.requestPublicURL(r, pageURL); publicURL != "" {
				pageURL = publicURL
			}
			http.SetCookie(w, &http.Cookie{Name: "oidc_pending", Value: pendingToken, Path: oidcURLPath(pageURL), MaxAge: int(oidcTransactionLifetime.Seconds()), HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(pageURL, "https://"), SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, oidcURLPath(pageURL), http.StatusSeeOther)
			return
		}
	}
	if err != nil {
		http.Error(w, "The sign-in confirmation expired", http.StatusBadRequest)
		return
	}
	h.oidcMu.Lock()
	pending, exists := h.oidcPending[cookie.Value]
	if exists && time.Now().After(pending.Expires) {
		delete(h.oidcPending, cookie.Value)
		exists = false
	}
	h.oidcMu.Unlock()
	if !exists {
		http.Error(w, "The sign-in confirmation expired", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		if h.templateData == nil {
			http.Error(w, "Sign-in confirmation is unavailable", http.StatusInternalServerError)
			return
		}
		base := h.templateData(r)
		base.OIDCCandidate = pending.Candidate
		renderTemplate(w, "oidc_username", base)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Invalid sign-in confirmation", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if !validExternalUsername(username, pending.AccountType) || (username != pending.Candidate && !pending.UsernameResolution.AllowCustomOnFirstLogin) {
		http.Error(w, "Choose a valid username", http.StatusBadRequest)
		return
	}
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		http.Error(w, "External identity storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	occupied, err := oidcUsernameUnavailable(identityStore, username, pending.AccountType)
	if err != nil || occupied {
		http.Error(w, "That username is already in use", http.StatusConflict)
		return
	}
	id, err := identityStore.CreateExternalOIDCIdentity(pending.Source, pending.Subject, username, pending.Email, pending.Role, pending.AccountType, pending.Groups)
	if err != nil {
		http.Error(w, "Unable to create the external account", http.StatusInternalServerError)
		return
	}
	h.oidcMu.Lock()
	delete(h.oidcPending, cookie.Value)
	h.oidcMu.Unlock()
	usernamePath := "/server/auth/external/username"
	if publicURL := h.requestPublicURL(r, usernamePath); publicURL != "" {
		usernamePath = oidcURLPath(publicURL)
	}
	requestURL := h.requestPublicURL(r, "")
	http.SetCookie(w, &http.Cookie{Name: "oidc_pending", Value: "", Path: usernamePath, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(requestURL, "https://"), SameSite: http.SameSiteStrictMode})
	if pending.APIRequestID != "" {
		if err := h.completeOIDCAPI(pending.APIRequestID, id, username, pending.Email, pending.Role, pending.AccountType, pending.Source, pending.Subject, pending.SID, pending.IDToken); err != nil {
			h.invalidateOIDCAPI(pending.APIRequestID)
			http.Error(w, "The sign-in request expired", http.StatusBadRequest)
			return
		}
		h.renderOIDCComplete(w, r)
		return
	}
	if err := h.createOIDCSession(w, r, id, username, pending.Role, pending.AccountType, pending.Source, pending.Subject, pending.SID, pending.IDToken); err != nil {
		http.Error(w, "Unable to start a browser session", http.StatusInternalServerError)
	}
}

func oidcUsernameUnavailable(identityStore oidcIdentityStore, username, accountType string) (bool, error) {
	if accountType == "admin" {
		if isAdminSectionUsername(username) {
			return true, nil
		}
	} else if server.IsReservedName(username) {
		return true, nil
	}
	return identityStore.ExternalOIDCUsernameExists(username, accountType)
}

func validExternalUsername(username, accountType string) bool {
	if len(username) < 3 || len(username) > 30 || normalizedExternalUsername(username) != username {
		return false
	}
	if accountType == "admin" {
		return !isAdminSectionUsername(username)
	}
	return !server.IsReservedName(username)
}

func (h *AuthHandlers) createOIDCSession(w http.ResponseWriter, r *http.Request, id, username, role, accountType, source, subject, sid, rawIDToken string) error {
	admin := accountType == "admin"
	idpSID, idpSub := "", ""
	if strings.HasPrefix(source, "oidc:") {
		idpSID, idpSub = sid, subject
	}
	session, err := h.createBrowserSessionWithSource(r, id, username, role, admin, source, idpSID, idpSub)
	if err != nil {
		return err
	}
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		_ = h.sessions.DestroyTypedSession(session.ID, accountType)
		return errors.New("external identity store is unavailable")
	}
	if err := identityStore.RecordExternalOIDCSession(source, subject, sid, session.ID, accountType, rawIDToken); err != nil {
		_ = h.sessions.DestroyTypedSession(session.ID, accountType)
		return err
	}
	h.setSessionCookie(w, r, session.CookieToken, admin)
	destination := "/users/"
	if admin {
		destination = "/server/" + h.adminBase
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
	return nil
}

func normalizedExternalUsername(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-' || char == '.' {
			builder.WriteRune(char)
		}
	}
	value = strings.Trim(builder.String(), "._-")
	if len(value) > 64 {
		value = value[:64]
	}
	return value
}

const oidcBackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

func (h *AuthHandlers) oidcBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, ok := h.oidcProviders[name]
	if !h.oidcEnabled || !ok || !provider.BackchannelLogout {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	logoutToken := r.FormValue("logout_token")
	if logoutToken == "" {
		http.Error(w, "Missing logout token", http.StatusBadRequest)
		return
	}
	client, err := h.oidcClient(r.Context(), provider, "")
	if err != nil {
		http.Error(w, "Identity provider is unavailable", http.StatusBadGateway)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	payload, err := client.keySet.VerifySignature(ctx, logoutToken)
	if err != nil {
		http.Error(w, "Invalid logout token signature", http.StatusUnauthorized)
		return
	}
	claims, err := decodeOIDCClaims(payload)
	if err != nil || !validOIDCBackchannelClaims(claims, provider.Issuer, provider.ClientID, time.Now(), parseOIDCDuration(provider.ClockSkew, 2*time.Minute)) {
		http.Error(w, "Invalid logout token claims", http.StatusUnauthorized)
		return
	}
	subject, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	jti, _ := claims["jti"].(string)
	if (subject == "" && sid == "") || jti == "" {
		http.Error(w, "Logout token is missing required claims", http.StatusUnauthorized)
		return
	}
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		http.Error(w, "External identity storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	expires := time.Unix(int64(claims["exp"].(float64)), 0)
	accepted, err := identityStore.AcceptOIDCBackchannelLogoutJTI("oidc:"+provider.Name, jti, expires)
	if err != nil {
		http.Error(w, "Could not validate logout token replay state", http.StatusServiceUnavailable)
		return
	}
	if !accepted {
		http.Error(w, "Logout token was already used", http.StatusBadRequest)
		return
	}
	if err := identityStore.RevokeExternalOIDCSessions("oidc:"+provider.Name, subject, sid); err != nil {
		http.Error(w, "Could not revoke external sessions", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validOIDCBackchannelClaims(claims map[string]any, issuer, clientID string, now time.Time, skew time.Duration) bool {
	if got, _ := claims["iss"].(string); got != issuer {
		return false
	}
	if !oidcClaimsContainAudience(claims["aud"], clientID) {
		return false
	}
	if _, exists := claims["nonce"]; exists {
		return false
	}
	if _, ok := claims["jti"].(string); !ok {
		return false
	}
	issuedAt, ok := claims["iat"].(float64)
	if !ok || time.Unix(int64(issuedAt), 0).After(now.Add(skew)) {
		return false
	}
	expires, ok := claims["exp"].(float64)
	if !ok || time.Unix(int64(expires), 0).Before(now.Add(-skew)) {
		return false
	}
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	if sub == "" && sid == "" {
		return false
	}
	events, ok := claims["events"].(map[string]any)
	if !ok {
		return false
	}
	if _, ok := events[oidcBackchannelLogoutEvent].(map[string]any); !ok {
		return false
	}
	return true
}

func oidcClaimsContainAudience(value any, clientID string) bool {
	switch value := value.(type) {
	case string:
		return value == clientID
	case []any:
		for _, item := range value {
			if audience, ok := item.(string); ok && audience == clientID {
				return true
			}
		}
	}
	return false
}

type oidcLogoutSession struct {
	source      string
	subject     string
	sid         string
	accountType string
	idToken     string
}

func (h *AuthHandlers) lookupOIDCLogoutSession(sessionID string) *oidcLogoutSession {
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		return nil
	}
	source, subject, sid, accountType, idToken, err := identityStore.LookupExternalOIDCSessionDetails(sessionID)
	if err != nil || (!strings.HasPrefix(source, "oidc:") && !strings.HasPrefix(source, "saml:")) {
		return nil
	}
	return &oidcLogoutSession{source: source, subject: subject, sid: sid, accountType: accountType, idToken: idToken}
}

func (h *AuthHandlers) deleteOIDCLogoutSession(sessionID string) {
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if ok {
		_ = identityStore.DeleteExternalOIDCSession(sessionID)
	}
}

func (h *AuthHandlers) redirectOIDCLogout(w http.ResponseWriter, r *http.Request, logout oidcLogoutSession) bool {
	providerName := strings.TrimPrefix(logout.source, "oidc:")
	provider, exists := h.oidcProviders[providerName]
	if !exists || !provider.RPInitiatedLogout {
		return false
	}
	callback := h.requestPublicURL(r, h.authBase()+"/oidc/"+url.PathEscape(providerName)+"/callback")
	if callback == "" {
		return false
	}
	client, err := h.oidcClient(r.Context(), provider, callback)
	if err != nil || client.endSessionEndpoint == "" || logout.idToken == "" {
		if h.logger != nil {
			reason := "provider has no end_session_endpoint"
			if logout.idToken == "" {
				reason = "session has no id_token_hint"
			}
			h.logger.LogAudit("", "oidc.logout", providerName, map[string]any{"idp_logout": "unavailable", "reason": reason})
		}
		return false
	}
	endpoint, err := url.Parse(client.endSessionEndpoint)
	schemeAllowed := false
	if err == nil {
		switch endpoint.Scheme {
		case "https":
			schemeAllowed = true
		case "http":
			schemeAllowed = isLocalOIDCHost(endpoint.Hostname())
		}
	}
	if err != nil || endpoint.Host == "" || !schemeAllowed {
		if h.logger != nil {
			h.logger.LogAudit("", "oidc.logout", providerName, map[string]any{"idp_logout": "unavailable", "reason": "invalid end_session_endpoint"})
		}
		return false
	}
	postLogoutURI := h.requestPublicURL(r, h.authBase()+"/login")
	if postLogoutURI == "" {
		return false
	}
	query := endpoint.Query()
	query.Set("id_token_hint", logout.idToken)
	query.Set("post_logout_redirect_uri", postLogoutURI)
	endpoint.RawQuery = query.Encode()
	http.Redirect(w, r, endpoint.String(), http.StatusSeeOther)
	if h.logger != nil {
		h.logger.LogAudit("", "oidc.logout", providerName, map[string]any{"idp_logout": "redirected"})
	}
	return true
}

func (h *AuthHandlers) oidcAPIBegin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, ok := h.oidcProviders[name]
	if !h.oidcEnabled || !ok {
		http.NotFound(w, r)
		return
	}
	callbackPath := h.authBase() + "/oidc/" + url.PathEscape(name) + "/callback"
	redirectURI := h.requestPublicURL(r, callbackPath)
	if redirectURI == "" {
		respondError(w, http.StatusServiceUnavailable, "public sign-in URL is unavailable")
		return
	}
	client, err := h.oidcClient(r.Context(), provider, redirectURI)
	if err != nil {
		respondError(w, http.StatusBadGateway, "identity provider is unavailable")
		return
	}
	requestID, err := secureOIDCString(32)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not start sign in")
		return
	}
	state, err := secureOIDCString(32)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not start sign in")
		return
	}
	nonce, err := secureOIDCString(32)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not start sign in")
		return
	}
	verifier := oauth2.GenerateVerifier()
	expires := time.Now().Add(oidcTransactionLifetime)
	transaction := oidcTransaction{state: state, nonce: nonce, verifier: verifier, providerName: name, redirectURI: redirectURI, expires: expires, apiMode: true, requestID: requestID}
	apiTransaction := &oidcAPITransaction{protocol: "oidc", requestID: requestID, state: state, providerName: name, expires: expires}
	h.oidcMu.Lock()
	if h.oidcTransactions == nil {
		h.oidcTransactions = make(map[string]oidcTransaction)
	}
	if h.oidcAPITransactions == nil {
		h.oidcAPITransactions = make(map[string]*oidcAPITransaction)
	}
	h.pruneOIDCTransactionsLocked(time.Now())
	h.oidcTransactions[state] = transaction
	h.oidcAPITransactions[requestID] = apiTransaction
	h.oidcMu.Unlock()
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	respondJSON(w, http.StatusOK, map[string]string{"redirect_url": client.config.AuthCodeURL(state, options...), "request_id": requestID})
}

func (h *AuthHandlers) oidcAPIExchange(w http.ResponseWriter, r *http.Request) {
	var request struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	if err := decodeRequest(r, &request); err != nil || request.RequestID == "" {
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "request_id is required")
		return
	}
	h.oidcMu.Lock()
	transaction := h.oidcAPITransactions[request.RequestID]
	protocol := "oidc"
	if strings.Contains(r.URL.Path, "/saml/") {
		protocol = "saml"
	} else if strings.Contains(r.URL.Path, "/ldap/") {
		protocol = "ldap"
	}
	if transaction == nil || transaction.providerName != r.PathValue("provider") || transaction.protocol != protocol || time.Now().After(transaction.expires) {
		delete(h.oidcAPITransactions, request.RequestID)
		h.oidcMu.Unlock()
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "request is invalid or expired")
		return
	}
	if !transaction.completed {
		h.oidcMu.Unlock()
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	if request.Code != "" && request.Code != transaction.code {
		delete(h.oidcAPITransactions, request.RequestID)
		h.oidcMu.Unlock()
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "request code does not match")
		return
	}
	completed := *transaction
	delete(h.oidcAPITransactions, request.RequestID)
	h.oidcMu.Unlock()
	user, isAdmin, err := h.oidcAPIUser(completed)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "external account is unavailable")
		return
	}
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		respondError(w, http.StatusServiceUnavailable, "external identity storage is unavailable")
		return
	}
	apiSessionID, err := secureOIDCString(32)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not create session token")
		return
	}
	if err := identityStore.RecordExternalOIDCSession(completed.source, completed.externalID, completed.sid, apiSessionID, completed.accountType, completed.idToken); err != nil {
		respondError(w, http.StatusServiceUnavailable, "could not create session token")
		return
	}
	if user.TwoFactorEnabled {
		partialToken, tokenErr := h.newPartialLoginToken(user, isAdmin)
		if tokenErr != nil {
			_ = identityStore.DeleteExternalOIDCSession(apiSessionID)
			respondError(w, http.StatusInternalServerError, "could not create partial session")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken, "oidc_session_id": apiSessionID})
		return
	}
	token, err := h.auth.GenerateOIDCTokenForAccount(user, apiSessionID, server.AccountKindForLogin(isAdmin))
	if err != nil {
		_ = identityStore.DeleteExternalOIDCSession(apiSessionID)
		respondError(w, http.StatusInternalServerError, "could not create session token")
		return
	}
	if isAdmin {
		user.Role = "admin"
	}
	accountKind := "user"
	if isAdmin {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(h.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"token": token, "user": responseUser})
}

func (h *AuthHandlers) oidcAPIUser(transaction oidcAPITransaction) (*model.User, bool, error) {
	if transaction.accountType == "admin" {
		admin, err := h.db.GetServerAdminByID(transaction.accountID)
		if err != nil {
			return nil, true, err
		}
		return &model.User{ID: admin.ID, Username: admin.Username, Email: admin.Email, Role: "admin", Status: "active", TwoFactorEnabled: admin.TwoFactorEnabled}, true, nil
	}
	user, err := h.auth.GetUserByID(transaction.accountID)
	if err != nil {
		return nil, false, err
	}
	if user.Status != model.StatusActive {
		return nil, false, errors.New("external user is not active")
	}
	return user, false, nil
}

func (h *AuthHandlers) completeOIDCAPI(requestID, accountID, username, email, role, accountType, source, externalID, sid, idToken string) error {
	h.oidcMu.Lock()
	defer h.oidcMu.Unlock()
	transaction := h.oidcAPITransactions[requestID]
	if transaction == nil || time.Now().After(transaction.expires) || transaction.completed {
		return errors.New("native OIDC transaction is invalid or expired")
	}
	code, err := secureOIDCString(32)
	if err != nil {
		return err
	}
	transaction.code = code
	transaction.accountID = accountID
	transaction.username = username
	transaction.email = email
	transaction.role = role
	transaction.accountType = accountType
	transaction.source = source
	transaction.externalID = externalID
	transaction.sid = sid
	transaction.idToken = idToken
	transaction.completed = true
	return nil
}

func (h *AuthHandlers) invalidateOIDCAPI(requestID string) {
	h.oidcMu.Lock()
	if transaction := h.oidcAPITransactions[requestID]; transaction != nil {
		delete(h.oidcTransactions, transaction.state)
	}
	delete(h.oidcAPITransactions, requestID)
	h.oidcMu.Unlock()
}

func (h *AuthHandlers) renderOIDCComplete(w http.ResponseWriter, r *http.Request) {
	if h.templateData == nil {
		http.Error(w, "Sign in completed. Return to the application.", http.StatusOK)
		return
	}
	base := h.templateData(r)
	renderTemplate(w, "oidc_complete", base)
}

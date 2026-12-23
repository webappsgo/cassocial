package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/model"
)

func (h *AuthHandlers) ConfigureLDAP(family config.LDAPFamilyConfig) {
	resetLDAPServicePools()
	h.ldapEnabled = family.Enabled
	h.ldapProviders = make(map[string]config.LDAPProvider)
	for _, provider := range family.Providers {
		ldapClearProviderFailure(provider.Name)
		if family.Enabled && provider.Enabled && provider.Name != "" {
			h.ldapProviders[provider.Name] = provider
		}
	}
}

func (h *AuthHandlers) ldapProvidersAPI(w http.ResponseWriter, r *http.Request) {
	providers := make([]map[string]string, 0, len(h.ldapProviders))
	if h.ldapEnabled {
		for _, provider := range h.ldapProviders {
			providers = append(providers, map[string]string{"name": provider.Name, "display_name": provider.DisplayName})
		}
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i]["name"] < providers[j]["name"] })
	respondJSON(w, http.StatusOK, map[string]any{"providers": providers})
}

type ldapLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type ldapFailureRecord struct {
	count        int
	started      time.Time
	blockedUntil time.Time
}

type ldapEndUserBindError struct{ err error }

func (bindError ldapEndUserBindError) Error() string { return "LDAP end-user bind failed" }
func (bindError ldapEndUserBindError) Unwrap() error { return bindError.err }

type ldapServiceBindFailure struct{ err error }

func (bindError ldapServiceBindFailure) Error() string { return "LDAP service account bind failed" }
func (bindError ldapServiceBindFailure) Unwrap() error { return bindError.err }

var ldapFailures = struct {
	sync.Mutex
	identities map[string]ldapFailureRecord
	providers  map[string]time.Time
}{identities: make(map[string]ldapFailureRecord), providers: make(map[string]time.Time)}

type ldapServicePool struct {
	mu     sync.Mutex
	idle   chan *ldap.Conn
	slots  chan struct{}
	closed bool
}

var ldapPools = struct {
	sync.Mutex
	items map[string]*ldapServicePool
}{items: make(map[string]*ldapServicePool)}

func (h *AuthHandlers) ldapLogin(w http.ResponseWriter, r *http.Request) {
	provider, ok := h.ldapProviders[r.PathValue("provider")]
	if !h.ldapEnabled || !ok {
		http.NotFound(w, r)
		return
	}
	var request ldapLoginRequest
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, "invalid login request")
			return
		}
	} else if err := r.ParseForm(); err != nil {
		h.renderAuthFormError(w, r, "login", http.StatusBadRequest, "Invalid login request")
		return
	} else {
		request.Username, request.Password = r.FormValue("username"), r.FormValue("password")
	}
	if strings.TrimSpace(request.Username) == "" || request.Password == "" {
		respondError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	failureKey := provider.Name + ":" + strings.ToLower(strings.TrimSpace(request.Username))
	if ldapIsBlocked(failureKey, time.Now()) {
		respondError(w, http.StatusTooManyRequests, "sign-in is temporarily rate limited")
		return
	}
	identity, err := authenticateLDAP(r, provider, request.Username, request.Password)
	if err != nil {
		var bindError ldapEndUserBindError
		if errors.As(err, &bindError) {
			ldapRecordIdentityFailure(failureKey, parseOIDCDuration(provider.BindFailureBackoff, 30*time.Second), time.Now())
		}
		if h.logger != nil {
			h.logger.LogAudit("", "ldap.login_failed", provider.Name, map[string]any{"reason": "authentication failed"})
		}
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			respondError(w, http.StatusUnauthorized, "invalid credentials")
		} else {
			h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "Sign in failed")
		}
		return
	}
	ldapClearIdentityFailure(failureKey)
	ldapClearProviderFailure(provider.Name)
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		respondError(w, http.StatusServiceUnavailable, "external identity storage is unavailable")
		return
	}
	source := "ldap:" + provider.Name
	role := mappedOIDCRole(identity.groups, provider.RoleMapping)
	accountType := "user"
	adminMatch := hasAny(identity.groups, provider.AdminGroups)
	if adminMatch {
		accountType, role = "admin", "admin"
	}
	if accountType == "user" && !h.usersEnabled {
		respondError(w, http.StatusForbidden, "regular user accounts are disabled")
		return
	}
	id, username, email, _, storedType, _, err := identityStore.LookupExternalOIDCIdentity(source, identity.externalID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not look up external account")
		return
	}
	if id == "" {
		if identity.email == "" {
			respondError(w, http.StatusForbidden, "this provider does not expose the required account email")
			return
		}
		if accountType == "user" && !provider.AutoRegister {
			respondError(w, http.StatusForbidden, "automatic registration is disabled")
			return
		}
		candidate := identity.username
		if candidate == "" {
			candidate = emailLocalPart(identity.email)
		}
		if candidate == "" {
			respondError(w, http.StatusUnauthorized, "identity has no usable username")
			return
		}
		requestID := ""
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			requestID, err = secureOIDCString(32)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "could not start username confirmation")
				return
			}
			h.oidcMu.Lock()
			if h.oidcAPITransactions == nil {
				h.oidcAPITransactions = make(map[string]*oidcAPITransaction)
			}
			h.pruneOIDCTransactionsLocked(time.Now())
			h.oidcAPITransactions[requestID] = &oidcAPITransaction{protocol: "ldap", providerName: provider.Name, expires: time.Now().Add(oidcTransactionLifetime)}
			h.oidcMu.Unlock()
		}
		if err := h.beginExternalUsernameConfirmation(w, r, provider.UsernameResolution, source, identity.externalID, candidate, identity.email, identity.displayName, role, accountType, identity.groups, "", "", requestID, identityStore); err != nil {
			if requestID != "" {
				h.invalidateOIDCAPI(requestID)
			}
			respondError(w, http.StatusUnauthorized, "this identity could not sign in")
		}
		return
	}
	if storedType == "admin" && !adminMatch {
		respondError(w, http.StatusForbidden, "provider no longer grants server admin access")
		return
	}
	if storedType != "" {
		accountType = storedType
		if storedType == "admin" {
			role = "admin"
		}
	}
	if identity.email == "" {
		identity.email = email
	}
	if err := identityStore.SyncExternalOIDCIdentity(id, accountType, identity.email, role, identity.groups); err != nil {
		respondError(w, http.StatusInternalServerError, "could not synchronize external account")
		return
	}
	if username == "" {
		respondError(w, http.StatusInternalServerError, "external account has no username")
		return
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		h.oidcJSONLogin(w, r, id, username, email, role, accountType, source, identity.externalID)
		return
	}
	if err := h.createOIDCSession(w, r, id, username, role, accountType, source, identity.externalID, "", ""); err != nil {
		http.Error(w, "Unable to start a browser session", http.StatusInternalServerError)
	}
}

type ldapIdentity struct {
	externalID  string
	username    string
	email       string
	displayName string
	groups      []string
}

func ldapServicePoolFor(provider config.LDAPProvider, address string) *ldapServicePool {
	maxConns := provider.Pool.MaxConns
	if maxConns < 1 || maxConns > 100 {
		maxConns = 10
	}
	maxIdle := provider.Pool.MaxIdle
	if maxIdle < 0 {
		maxIdle = 0
	}
	if maxIdle > maxConns {
		maxIdle = maxConns
	}
	ldapPools.Lock()
	defer ldapPools.Unlock()
	key := provider.Name + "|" + address
	pool := ldapPools.items[key]
	if pool == nil {
		pool = &ldapServicePool{idle: make(chan *ldap.Conn, maxIdle), slots: make(chan struct{}, maxConns)}
		ldapPools.items[key] = pool
	}
	return pool
}

func resetLDAPServicePools() {
	ldapPools.Lock()
	defer ldapPools.Unlock()
	for name, pool := range ldapPools.items {
		pool.mu.Lock()
		pool.closed = true
		for {
			select {
			case conn := <-pool.idle:
				_ = conn.Close()
				<-pool.slots
			default:
				pool.mu.Unlock()
				delete(ldapPools.items, name)
				goto nextPool
			}
		}
	nextPool:
	}
}

func (pool *ldapServicePool) acquire(ctx context.Context, connect func() (*ldap.Conn, error)) (*ldap.Conn, func(bool), error) {
	for {
		pool.mu.Lock()
		if pool.closed {
			pool.mu.Unlock()
			return nil, nil, errors.New("LDAP connection pool is closed")
		}
		select {
		case conn := <-pool.idle:
			pool.mu.Unlock()
			return conn, pool.releaser(conn), nil
		default:
			pool.mu.Unlock()
		}
		select {
		case pool.slots <- struct{}{}:
			conn, err := connect()
			if err != nil {
				<-pool.slots
				return nil, nil, err
			}
			return conn, pool.releaser(conn), nil
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (pool *ldapServicePool) releaser(conn *ldap.Conn) func(bool) {
	var once sync.Once
	return func(reusable bool) {
		once.Do(func() {
			pool.mu.Lock()
			if reusable && !pool.closed {
				select {
				case pool.idle <- conn:
					pool.mu.Unlock()
					return
				default:
				}
			}
			pool.mu.Unlock()
			_ = conn.Close()
			<-pool.slots
		})
	}
}

func dialLDAPService(provider config.LDAPProvider, address string) (*ldap.Conn, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("invalid LDAP server URL")
	}
	connectTimeout := parseOIDCDuration(provider.ConnectTimeout, 5*time.Second)
	requestTimeout := parseOIDCDuration(provider.RequestTimeout, 10*time.Second)
	conn, err := ldap.DialURL(address, ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}), ldap.DialWithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(requestTimeout)
	if provider.TLSMode == "starttls" {
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}); err != nil {
			return nil, errors.Join(err, conn.Close())
		}
	}
	if provider.BindDN != "" {
		if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			return nil, ldapServiceBindFailure{err: errors.Join(err, conn.Close())}
		}
	}
	return conn, nil
}

func authenticateLDAP(r *http.Request, provider config.LDAPProvider, username, password string) (ldapIdentity, error) {
	if ldapIsProviderBlocked(provider.Name, time.Now()) {
		return ldapIdentity{}, errors.New("LDAP service account is in bind-failure backoff")
	}
	addresses := append([]string{provider.Server}, provider.FailoverServers...)
	var lastErr error
	for _, address := range addresses {
		identity, err := authenticateLDAPAt(r, provider, address, username, password)
		if err == nil {
			ldapClearProviderFailure(provider.Name)
			return identity, nil
		}
		lastErr = err
		var serviceBindError ldapServiceBindFailure
		if errors.As(err, &serviceBindError) {
			break
		}
		if !provider.Pool.Reconnect {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("LDAP provider has no server")
	}
	return ldapIdentity{}, lastErr
}

func authenticateLDAPAt(r *http.Request, provider config.LDAPProvider, address, username, password string) (ldapIdentity, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") {
		return ldapIdentity{}, errors.New("invalid LDAP server URL")
	}
	mode := provider.TLSMode
	if mode == "none" && !ldapLoopback(parsed.Hostname()) {
		return ldapIdentity{}, errors.New("plaintext LDAP is allowed only on localhost")
	}
	if !provider.TLSVerify && !ldapLoopback(parsed.Hostname()) {
		return ldapIdentity{}, errors.New("LDAP certificate verification can only be disabled for localhost testing")
	}
	if (mode == "ldaps") != (parsed.Scheme == "ldaps") {
		return ldapIdentity{}, errors.New("LDAP URL scheme and TLS mode do not match")
	}
	if mode != "none" && mode != "ldaps" && mode != "starttls" {
		return ldapIdentity{}, errors.New("invalid LDAP TLS mode")
	}
	requestTimeout := parseOIDCDuration(provider.RequestTimeout, 10*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	var conn *ldap.Conn
	var release func(bool)
	if provider.BindDN != "" {
		pool := ldapServicePoolFor(provider, address)
		conn, release, err = pool.acquire(ctx, func() (*ldap.Conn, error) { return dialLDAPService(provider, address) })
		if err != nil {
			var bindError ldapServiceBindFailure
			if errors.As(err, &bindError) {
				ldapRecordProviderFailure(provider.Name, parseOIDCDuration(provider.BindFailureBackoff, 30*time.Second), time.Now())
			}
			return ldapIdentity{}, err
		}
		defer release(false)
	} else {
		conn, err = dialLDAPService(provider, address)
		if err != nil {
			return ldapIdentity{}, err
		}
		defer func() { _ = conn.Close() }()
	}
	filter := strings.ReplaceAll(provider.UserFilter, "{username}", ldap.EscapeFilter(username))
	if filter == provider.UserFilter && !strings.Contains(provider.UserFilter, "{username}") {
		return ldapIdentity{}, errors.New("LDAP user filter must contain {username}")
	}
	attributes := []string{provider.Attributes.Username, provider.Attributes.Email, provider.Attributes.Name, provider.Attributes.Groups, "dn", "entryUUID", "objectGUID", "uidNumber"}
	search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(requestTimeout.Seconds()), false, filter, uniqueLDAPAttributes(attributes), nil)
	result, err := searchLDAPContext(ctx, conn, search)
	if err != nil || result == nil || len(result.Entries) != 1 {
		return ldapIdentity{}, errors.New("LDAP user lookup failed")
	}
	if provider.FollowReferrals {
		result, err = chaseLDAPReferrals(r.Context(), provider, result, search)
		if err != nil || len(result.Entries) != 1 {
			return ldapIdentity{}, errors.New("LDAP referral user lookup failed")
		}
	}
	entry := result.Entries[0]
	userDN := entry.DN
	if userDN == "" {
		return ldapIdentity{}, errors.New("LDAP entry has no distinguished name")
	}
	if err := conn.Bind(userDN, password); err != nil {
		return ldapIdentity{}, ldapEndUserBindError{err: err}
	}
	groups := entry.GetAttributeValues(provider.Attributes.Groups)
	if provider.NestedGroups {
		if provider.BindDN != "" {
			if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
				ldapRecordProviderFailure(provider.Name, parseOIDCDuration(provider.BindFailureBackoff, 30*time.Second), time.Now())
				return ldapIdentity{}, ldapServiceBindFailure{err: err}
			}
		}
		filter := "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(userDN) + "))"
		groupSearch := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(requestTimeout.Seconds()), false, filter, []string{"dn"}, nil)
		var groupResult *ldap.SearchResult
		if provider.PageSize > 0 {
			groupResult, err = conn.SearchWithPaging(groupSearch, uint32(provider.PageSize))
		} else {
			groupResult, err = searchLDAPContext(ctx, conn, groupSearch)
		}
		if err != nil {
			return ldapIdentity{}, errors.New("LDAP nested-group lookup failed")
		}
		if provider.FollowReferrals {
			groupResult, err = chaseLDAPReferrals(r.Context(), provider, groupResult, groupSearch)
			if err != nil {
				return ldapIdentity{}, errors.New("LDAP nested-group referral lookup failed")
			}
		}
		if groupResult != nil {
			for _, group := range groupResult.Entries {
				if group.DN != "" {
					groups = append(groups, group.DN)
				}
			}
		}
	}
	stable := firstLDAPValue(entry, "entryUUID", "objectGUID", "uidNumber")
	if stable == "" {
		stable = userDN
	}
	if provider.BindDN != "" {
		if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			ldapRecordProviderFailure(provider.Name, parseOIDCDuration(provider.BindFailureBackoff, 30*time.Second), time.Now())
			return ldapIdentity{}, ldapServiceBindFailure{err: err}
		}
		release(true)
	}
	return ldapIdentity{externalID: stable, username: entry.GetAttributeValue(provider.Attributes.Username), email: entry.GetAttributeValue(provider.Attributes.Email), displayName: entry.GetAttributeValue(provider.Attributes.Name), groups: groups}, nil
}

func chaseLDAPReferrals(ctx context.Context, provider config.LDAPProvider, result *ldap.SearchResult, search *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if result == nil || len(result.Referrals) == 0 {
		return result, nil
	}
	if len(result.Referrals) > 5 {
		return nil, errors.New("LDAP referral hop limit exceeded")
	}
	visited := map[string]bool{}
	for index := 0; index < len(result.Referrals) && index < 5; index++ {
		referral := result.Referrals[index]
		if visited[referral] {
			continue
		}
		visited[referral] = true
		parsed, err := url.Parse(referral)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") {
			return nil, errors.New("LDAP returned an invalid referral URL")
		}
		if provider.TLSMode == "none" && !ldapLoopback(parsed.Hostname()) {
			return nil, errors.New("plaintext LDAP referral is allowed only on localhost")
		}
		if !provider.TLSVerify && !ldapLoopback(parsed.Hostname()) {
			return nil, errors.New("LDAP certificate verification cannot be disabled for remote referrals")
		}
		if (provider.TLSMode == "ldaps") != (parsed.Scheme == "ldaps") {
			return nil, errors.New("LDAP referral does not match configured TLS mode")
		}
		connectTimeout := parseOIDCDuration(provider.ConnectTimeout, 5*time.Second)
		conn, err := ldap.DialURL(referral, ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}), ldap.DialWithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}))
		if err != nil {
			return nil, err
		}
		conn.SetTimeout(parseOIDCDuration(provider.RequestTimeout, 10*time.Second))
		if provider.TLSMode == "starttls" {
			if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}); err != nil {
				return nil, errors.Join(err, conn.Close())
			}
		}
		if provider.BindDN != "" {
			if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
				return nil, ldapServiceBindFailure{err: errors.Join(err, conn.Close())}
			}
		}
		referralSearch := *search
		if path := strings.TrimPrefix(parsed.EscapedPath(), "/"); path != "" {
			referralSearch.BaseDN, err = url.PathUnescape(path)
			if err != nil {
				_ = conn.Close()
				return nil, errors.New("LDAP referral has invalid base DN")
			}
		}
		referralResult, searchErr := conn.SearchWithPaging(&referralSearch, uint32(max(1, provider.PageSize)))
		searchErr = errors.Join(searchErr, conn.Close())
		if searchErr != nil {
			return nil, searchErr
		}
		result.Entries = append(result.Entries, referralResult.Entries...)
		result.Referrals = append(result.Referrals, referralResult.Referrals...)
	}
	return result, nil
}

func ldapIsBlocked(key string, now time.Time) bool {
	ldapFailures.Lock()
	defer ldapFailures.Unlock()
	record, ok := ldapFailures.identities[key]
	if !ok {
		return false
	}
	if now.Before(record.blockedUntil) {
		return true
	}
	if !record.started.IsZero() && now.Sub(record.started) > 5*time.Minute {
		delete(ldapFailures.identities, key)
	}
	return false
}

func ldapRecordIdentityFailure(key string, backoff time.Duration, now time.Time) {
	ldapFailures.Lock()
	defer ldapFailures.Unlock()
	record := ldapFailures.identities[key]
	if record.started.IsZero() || now.Sub(record.started) > 5*time.Minute {
		record = ldapFailureRecord{started: now}
	}
	record.count++
	if record.count >= 5 {
		record.blockedUntil = now.Add(backoff)
		record.started = now
	}
	ldapFailures.identities[key] = record
}

func ldapClearIdentityFailure(key string) {
	ldapFailures.Lock()
	delete(ldapFailures.identities, key)
	ldapFailures.Unlock()
}

func ldapIsProviderBlocked(name string, now time.Time) bool {
	ldapFailures.Lock()
	defer ldapFailures.Unlock()
	until := ldapFailures.providers[name]
	if now.Before(until) {
		return true
	}
	delete(ldapFailures.providers, name)
	return false
}

func ldapRecordProviderFailure(name string, backoff time.Duration, now time.Time) {
	ldapFailures.Lock()
	ldapFailures.providers[name] = now.Add(backoff)
	ldapFailures.Unlock()
}

func ldapClearProviderFailure(name string) {
	ldapFailures.Lock()
	delete(ldapFailures.providers, name)
	ldapFailures.Unlock()
}

func testLDAPConnection(r *http.Request, provider config.LDAPProvider) ([]string, error) {
	if ldapIsProviderBlocked(provider.Name, time.Now()) {
		return nil, errors.New("LDAP service account is in bind-failure backoff")
	}
	parsed, err := url.Parse(provider.Server)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") {
		return nil, errors.New("invalid LDAP server URL")
	}
	if provider.TLSMode == "none" && !ldapLoopback(parsed.Hostname()) {
		return nil, errors.New("plaintext LDAP is allowed only on localhost")
	}
	if !provider.TLSVerify && !ldapLoopback(parsed.Hostname()) {
		return nil, errors.New("LDAP certificate verification can only be disabled for localhost testing")
	}
	if (provider.TLSMode == "ldaps") != (parsed.Scheme == "ldaps") {
		return nil, errors.New("LDAP URL scheme and TLS mode do not match")
	}
	if provider.TLSMode != "none" && provider.TLSMode != "ldaps" && provider.TLSMode != "starttls" {
		return nil, errors.New("invalid LDAP TLS mode")
	}
	connectTimeout := parseOIDCDuration(provider.ConnectTimeout, 5*time.Second)
	requestTimeout := parseOIDCDuration(provider.RequestTimeout, 10*time.Second)
	conn, err := ldap.DialURL(provider.Server, ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}), ldap.DialWithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(requestTimeout)
	if provider.TLSMode == "starttls" {
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !provider.TLSVerify}); err != nil {
			return nil, err
		}
	}
	if provider.BindDN != "" {
		if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			ldapRecordProviderFailure(provider.Name, parseOIDCDuration(provider.BindFailureBackoff, 30*time.Second), time.Now())
			return nil, fmt.Errorf("service bind failed: %w", ldapServiceBindFailure{err: err})
		}
	}
	if provider.BaseDN == "" {
		return nil, errors.New("LDAP base_dn is required for the sample lookup")
	}
	attributes := uniqueLDAPAttributes([]string{provider.Attributes.Username, provider.Attributes.Email, provider.Attributes.Name, provider.Attributes.Groups})
	search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, int(requestTimeout.Seconds()), false, "(objectClass=*)", attributes, nil)
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	var result *ldap.SearchResult
	if provider.PageSize > 0 {
		result, err = conn.SearchWithPaging(search, uint32(provider.PageSize))
	} else {
		result, err = searchLDAPContext(ctx, conn, search)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP sample lookup failed: %w", err)
	}
	if result == nil || len(result.Entries) == 0 {
		return nil, errors.New("LDAP sample lookup returned no entries")
	}
	if provider.FollowReferrals {
		result, err = chaseLDAPReferrals(r.Context(), provider, result, search)
		if err != nil {
			return nil, fmt.Errorf("LDAP sample referral lookup failed: %w", err)
		}
	}
	groups := result.Entries[0].GetAttributeValues(provider.Attributes.Groups)
	ldapClearProviderFailure(provider.Name)
	return groups, nil
}

func searchLDAPContext(ctx context.Context, conn *ldap.Conn, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if timeout := time.Until(deadline); timeout > 0 {
			conn.SetTimeout(timeout)
		}
	}
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.Close(); close(canceled) })
	result, err := conn.Search(request)
	if !stop() {
		<-canceled
	}
	return result, err
}

func (h *AuthHandlers) oidcJSONLogin(w http.ResponseWriter, r *http.Request, id, username, email, role, accountType, source, externalID string) {
	identityStore, ok := any(h.db).(oidcIdentityStore)
	if !ok {
		respondError(w, http.StatusServiceUnavailable, "external identity storage is unavailable")
		return
	}
	var user *model.User
	if accountType == "admin" {
		admin, err := h.db.GetServerAdminByID(id)
		if err != nil {
			respondError(w, http.StatusUnauthorized, "external account is unavailable")
			return
		}
		user = &model.User{ID: admin.ID, Username: admin.Username, Email: admin.Email, Role: "admin", Status: "active", TwoFactorEnabled: admin.TwoFactorEnabled}
	} else {
		var err error
		user, err = h.auth.GetUserByID(id)
		if err != nil || user.Status != model.StatusActive {
			respondError(w, http.StatusUnauthorized, "external account is unavailable")
			return
		}
	}
	sessionID, err := secureOIDCString(32)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	if err := identityStore.RecordExternalOIDCSession(source, externalID, "", sessionID, accountType, ""); err != nil {
		respondError(w, http.StatusServiceUnavailable, "could not create session")
		return
	}
	if user.TwoFactorEnabled {
		partialToken, tokenErr := h.newPartialLoginToken(user, accountType == "admin")
		if tokenErr != nil {
			_ = identityStore.DeleteExternalOIDCSession(sessionID)
			respondError(w, http.StatusInternalServerError, "could not create partial session")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken, "oidc_session_id": sessionID})
		return
	}
	token, err := h.auth.GenerateOIDCTokenForAccount(user, sessionID, accountType)
	if err != nil {
		_ = identityStore.DeleteExternalOIDCSession(sessionID)
		respondError(w, http.StatusInternalServerError, "could not create session token")
		return
	}
	accountKind := "user"
	if accountType == "admin" {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(h.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"token": token, "user": responseUser})
}

func firstLDAPValue(entry *ldap.Entry, names ...string) string {
	for _, name := range names {
		if value := entry.GetAttributeValue(name); value != "" {
			return value
		}
	}
	return ""
}

func uniqueLDAPAttributes(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func ldapLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasAny(values, candidates []string) bool {
	for _, value := range values {
		for _, candidate := range candidates {
			if value == candidate {
				return true
			}
		}
	}
	return false
}

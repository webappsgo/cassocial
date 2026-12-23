package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestOIDCPKCEChallengeS256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	if got, want := oidcPKCEChallenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; got != want {
		t.Fatalf("S256 challenge = %q, want %q", got, want)
	}
}

func TestOIDCRoleMappingUsesFixedPrecedenceAndExactGroups(t *testing.T) {
	mapping := map[string][]string{"user": {"members"}, "moderator": {"support"}, "admin": {"ops"}}
	if got := mappedOIDCRole([]string{"members", "support", "ops"}, mapping); got != "admin" {
		t.Fatalf("mappedOIDCRole = %q, want admin", got)
	}
	if got := mappedOIDCRole([]string{"admins"}, mapping); got != "user" {
		t.Fatalf("unmatched group role = %q, want user", got)
	}
}

func TestOIDCNotBeforeHonorsConfiguredClockSkew(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if !oidcNotBeforeValid(float64(now.Add(90*time.Second).Unix()), now, 2*time.Minute) {
		t.Fatal("nbf inside clock skew should be accepted")
	}
	if oidcNotBeforeValid(float64(now.Add(3*time.Minute).Unix()), now, 2*time.Minute) {
		t.Fatal("nbf outside clock skew should be rejected")
	}
}

func TestOIDCIssuerRequiresHTTPSExceptLoopback(t *testing.T) {
	for _, test := range []struct {
		issuer string
		valid  bool
	}{
		{issuer: "https://id.example", valid: true},
		{issuer: "http://localhost:8080", valid: true},
		{issuer: "http://192.0.2.1", valid: false},
		{issuer: "https://user:pass@id.example", valid: false},
		{issuer: "https://id.example?redirect=elsewhere", valid: false},
	} {
		err := validateOIDCIssuer(test.issuer)
		if (err == nil) != test.valid {
			t.Errorf("validateOIDCIssuer(%q) error = %v, valid = %t", test.issuer, err, test.valid)
		}
	}
}

func TestOIDCBackchannelLogoutClaimsRequireValidProtocolFields(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	claims := map[string]any{
		"iss": "https://id.example", "aud": []any{"cassocial"}, "iat": float64(now.Unix()),
		"exp": float64(now.Add(time.Minute).Unix()), "jti": "logout-once", "sid": "session-1",
		"events": map[string]any{oidcBackchannelLogoutEvent: map[string]any{}},
	}
	if !validOIDCBackchannelClaims(claims, "https://id.example", "cassocial", now, time.Minute) {
		t.Fatal("valid sid-based back-channel logout claims were rejected")
	}
	claims["nonce"] = "not-allowed"
	if validOIDCBackchannelClaims(claims, "https://id.example", "cassocial", now, time.Minute) {
		t.Fatal("logout token with nonce was accepted")
	}
	delete(claims, "nonce")
	claims["aud"] = "other-client"
	if validOIDCBackchannelClaims(claims, "https://id.example", "cassocial", now, time.Minute) {
		t.Fatal("logout token with wrong audience was accepted")
	}
}

func TestOIDCAPIExchangeReturnsPendingUntilBrowserCompletes(t *testing.T) {
	h := &AuthHandlers{oidcAPITransactions: map[string]*oidcAPITransaction{
		"request-1": {state: "state-1", providerName: "corp", protocol: "oidc", expires: time.Now().Add(time.Minute)},
	}}
	request := httptest.NewRequest("POST", "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"request-1"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "corp")
	response := httptest.NewRecorder()
	h.oidcAPIExchange(response, request)
	if response.Code != 202 || !strings.Contains(response.Body.String(), `"status":"pending"`) {
		t.Fatalf("pending exchange response = %d %s", response.Code, response.Body.String())
	}
}

func TestLDAPAPIExchangeReturnsPendingUntilBrowserUsernameConfirmation(t *testing.T) {
	h := &AuthHandlers{oidcAPITransactions: map[string]*oidcAPITransaction{
		"request-ldap": {protocol: "ldap", providerName: "corp", expires: time.Now().Add(time.Minute)},
	}}
	request := httptest.NewRequest("POST", "/api/v1/server/auth/ldap/corp/exchange", strings.NewReader(`{"request_id":"request-ldap"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "corp")
	response := httptest.NewRecorder()
	h.oidcAPIExchange(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"pending"`) {
		t.Fatalf("pending LDAP exchange response = %d %s", response.Code, response.Body.String())
	}
}

func TestLDAPAPIFirstLoginHandsOffToBrowserAndBindsTheConfirmationCookie(t *testing.T) {
	router := newTestRouter(t)
	h := &AuthHandlers{
		db:                  router.db,
		publicURL:           func(_ *http.Request, path string) string { return "https://public.example" + path },
		oidcPending:         make(map[string]oidcPendingIdentity),
		oidcAPITransactions: map[string]*oidcAPITransaction{"request-ldap": {protocol: "ldap", providerName: "corp", expires: time.Now().Add(time.Minute)}},
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", strings.NewReader(`{"username":"alice","password":"secret"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	if err := h.beginExternalUsernameConfirmation(response, request, config.UsernameResolution{}, "ldap:corp", "subject-1", "alice", "alice@example.test", "Alice", "user", "user", nil, "", "", "request-ldap", router.db); err != nil {
		t.Fatalf("begin LDAP username confirmation: %v", err)
	}
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"username_required"`) || !strings.Contains(response.Body.String(), `"redirect_url":"https://public.example/server/auth/external/username?request_id=request-ldap"`) {
		t.Fatalf("LDAP handoff response = %d %s", response.Code, response.Body.String())
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatal("API response unexpectedly bound the browser session")
	}

	request = httptest.NewRequest(http.MethodGet, "https://public.example/server/auth/external/username?request_id=request-ldap", nil)
	response = httptest.NewRecorder()
	h.oidcUsernameConfirmation(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/external/username" {
		t.Fatalf("browser handoff response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "oidc_pending" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Value == "" {
		t.Fatalf("browser handoff cookie = %#v", cookies)
	}
}

func TestOIDCUsernameConfirmationDoesNotRenderPendingCookieValue(t *testing.T) {
	newTestRouter(t)
	const pendingToken = "pending-transaction-secret"
	handler := &AuthHandlers{
		oidcPending: map[string]oidcPendingIdentity{
			pendingToken: {Candidate: "alice", AccountType: "user", Expires: time.Now().Add(time.Minute)},
		},
		templateData: func(*http.Request) BaseTemplateData {
			return BaseTemplateData{SiteName: "Cassocial", Lang: "en", Direction: "ltr", Theme: "dark", AuthBase: "/server/auth", T: func(key string) string { return key }}
		},
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/external/username", nil)
	request.AddCookie(&http.Cookie{Name: "oidc_pending", Value: pendingToken})
	response := httptest.NewRecorder()
	handler.oidcUsernameConfirmation(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("username confirmation status = %d, want 200", response.Code)
	}
	if strings.Contains(response.Body.String(), pendingToken) || strings.Contains(response.Body.String(), `name="pending_token"`) {
		t.Fatalf("pending transaction credential leaked into the page: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "auth.username") || !strings.Contains(response.Body.String(), "auth.create_account") {
		t.Fatalf("username confirmation labels were not translated: %s", response.Body.String())
	}
}

func TestOIDCAPIExchangeConsumesMismatchedCodeTransaction(t *testing.T) {
	h := &AuthHandlers{oidcAPITransactions: map[string]*oidcAPITransaction{
		"request-1": {state: "state-1", providerName: "corp", expires: time.Now().Add(time.Minute), completed: true, code: "one-time"},
	}}
	request := httptest.NewRequest("POST", "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"request-1","code":"replay"}`))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("provider", "corp")
	response := httptest.NewRecorder()
	h.oidcAPIExchange(response, request)
	if response.Code != 400 || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("mismatched code response = %d %s", response.Code, response.Body.String())
	}
	if _, exists := h.oidcAPITransactions["request-1"]; exists {
		t.Fatal("mismatched code did not terminate the transaction")
	}
}

func TestCompleteOIDCAPIStoresOneTimeResultAfterAccountExists(t *testing.T) {
	h := &AuthHandlers{oidcAPITransactions: map[string]*oidcAPITransaction{
		"request-1": {state: "state-1", providerName: "corp", expires: time.Now().Add(time.Minute)},
	}}
	if err := h.completeOIDCAPI("request-1", "account-1", "alice", "alice@example.test", "user", "user", "oidc:corp", "subject-1", "sid-1", "id-token"); err != nil {
		t.Fatalf("completeOIDCAPI: %v", err)
	}
	transaction := h.oidcAPITransactions["request-1"]
	if !transaction.completed || transaction.code == "" || transaction.accountID != "account-1" || transaction.source != "oidc:corp" || transaction.externalID != "subject-1" {
		t.Fatalf("API result was not stored: %+v", transaction)
	}
	if err := h.completeOIDCAPI("request-1", "account-1", "alice", "alice@example.test", "user", "user", "oidc:corp", "subject-1", "sid-1", "id-token"); err == nil {
		t.Fatal("completed transaction accepted a second completion")
	}
}

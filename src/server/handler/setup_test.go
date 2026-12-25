package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

// newTestSetupHandler creates a SetupHandler backed by an in-memory SQLite database
// and a config that writes to a temp directory.
func newTestSetupHandler(t *testing.T) (*SetupHandler, *store.DB) {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	// Use a temp dir so Config.Save() can write without touching the real system.
	tmpDir := t.TempDir()
	cfg, err := config.Load(tmpDir, filepath.Join(tmpDir, "data"), filepath.Join(tmpDir, "log"))
	if err != nil {
		t.Fatalf("config.Load returned error: %v", err)
	}

	return NewSetupHandler(cfg, db), db
}

func TestSetupConfigDoesNotPersistTimezone(t *testing.T) {
	handler, db := newTestSetupHandler(t)
	if err := db.CreateServerAdmin(&store.ServerAdmin{
		ID: "setup-timezone-admin", Username: "steward", Email: "steward@example.com",
		PasswordHash: "test-hash", IsPrimary: true,
	}); err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	if err := handler.markSetupProgress("token", "done"); err != nil {
		t.Fatalf("mark token step: %v", err)
	}
	if err := handler.markSetupProgress("config", "done"); err != nil {
		t.Fatalf("mark config step: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/config", strings.NewReader(`{"site_name":"Cassocial","timezone":"Pacific/Honolulu"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.HandleSetupConfig(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("setup config status = %d, body = %s; want 200", response.Code, response.Body.String())
	}
	if _, err := db.GetSetting("site_timezone"); err == nil {
		t.Fatal("setup persisted site_timezone; the wizard must only display the process timezone")
	}
}

func TestPrimaryAdminCredentialRecoveryReplacesCredentialsAndConsumesMarker(t *testing.T) {
	handler, db := newTestSetupHandler(t)
	initialPassword := "Initial-Password-482!"
	initialHash, err := server.HashPassword(initialPassword)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "recovery-primary-admin", Username: "steward", Email: "steward@example.com", PasswordHash: initialHash, IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	tokenStore, _, err := server.EnsureSetupToken(handler.config.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	recoveryToken, err := tokenStore.BeginRecovery("credentials")
	if err != nil {
		t.Fatal(err)
	}
	handler.tokenStore = nil
	handler.auth = server.NewAuth(db, "setup-recovery-test-secret")
	handler.logger, err = server.NewLogger(handler.config.LogDir, "json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handler.logger.Close() })
	if !handler.primaryRecoveryPending(admin.ID) {
		t.Fatal("primary admin was not fenced while recovery was pending")
	}
	newPassword := "Recovered-Password-682!"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/recovery", strings.NewReader(`{"password":"`+newPassword+`"}`))
	request.Header.Set("Authorization", "Bearer "+recoveryToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.HandlePrimaryAdminRecovery(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("credential recovery status = %d, body = %s", response.Code, response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || !payload.OK || payload.Data.Token == "" {
		t.Fatalf("credential recovery response = %s; expected one-time API token", response.Body.String())
	}
	if handler.primaryRecoveryPending(admin.ID) {
		t.Fatal("primary admin remained fenced after recovery completed")
	}
	user, isAdmin, err := handler.auth.AuthenticatePassword(admin.Username, newPassword)
	if err != nil || !isAdmin || user.ID != admin.ID {
		t.Fatalf("recovered password authentication = (%v, %t, %v)", user, isAdmin, err)
	}
	if tokenStore.Validate(recoveryToken) {
		t.Fatal("recovery token remained valid after completion")
	}
}

func TestPrimaryAdminRecoveryBrowserValidationRendersSetupPage(t *testing.T) {
	handler, _ := newTestSetupHandler(t)
	tokenStore, _, err := server.EnsureSetupToken(handler.config.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	token, err := tokenStore.BeginRecovery("credentials")
	if err != nil {
		t.Fatal(err)
	}
	handler.tokenStore = nil
	handler.recoveryResult = func(w http.ResponseWriter, _ *http.Request, recoveryToken, message string) {
		if recoveryToken != "" {
			t.Errorf("validation response unexpectedly contains a token")
		}
		_, _ = w.Write([]byte("setup recovery form: " + message))
	}
	form := url.Values{"setup_token": {token}, "password": {"Recovered-Password-682!"}, "confirm_password": {"different-password"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup/recovery", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.HandlePrimaryAdminRecovery(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "setup recovery form: Passwords do not match") {
		t.Fatalf("browser recovery validation response = %d %s", response.Code, response.Body.String())
	}
}

func TestPrimaryAdminCredentialRecoveryUsesClusterMarkerAndClaim(t *testing.T) {
	handler, db := newTestSetupHandler(t)
	handler.config.Database.Driver = "postgres"
	if _, err := db.Exec(`CREATE TABLE srv_cluster_state (
		key TEXT NOT NULL,
		node_id TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "cluster-recovery-primary", Username: "steward", Email: "steward@example.com", PasswordHash: "old-hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	token, err := server.GenerateRandomToken(16)
	if err != nil {
		t.Fatal(err)
	}
	marker := store.PrimaryAdminRecoveryMarker{Scope: "credentials", Hash: server.HashToken(token)}
	if err := db.SetPrimaryAdminRecoveryMarker(context.Background(), marker); err != nil {
		t.Fatal(err)
	}
	handler.auth = server.NewAuth(db, "cluster-recovery-test-secret")
	handler.logger, err = server.NewLogger(handler.config.LogDir, "json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handler.logger.Close() })
	if !handler.primaryRecoveryPending(admin.ID) || !handler.validSetupToken(token) {
		t.Fatal("cluster marker did not fence the primary admin and validate its token")
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/recovery", strings.NewReader(`{"password":"Recovered-Password-682!"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.HandlePrimaryAdminRecovery(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("cluster recovery status = %d, body = %s", response.Code, response.Body.String())
	}
	if _, err := db.GetPrimaryAdminRecoveryMarker(); err == nil {
		t.Fatal("cluster recovery marker remains after completion")
	}
	if _, err := db.GetClusterState("recovery.claim", ""); err == nil {
		t.Fatal("cluster recovery claim remains after completion")
	}
}

// ---- NewSetupHandler ----

func TestNewSetupHandler(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	if h == nil {
		t.Fatal("NewSetupHandler returned nil")
	}
}

func TestSetupFormRendersValidationErrorsForBrowserRequests(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	tokenStore, token, err := server.EnsureSetupToken(h.config.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	h.tokenStore = tokenStore
	form := url.Values{"setup_token": {token}}
	handler := h.SetupForm(2, func(w http.ResponseWriter, r *http.Request) {
		h.renderError(w, http.StatusBadRequest, "Admin email is invalid")
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("step") != "1" {
			t.Errorf("validation page step = %q, want 1", r.URL.Query().Get("step"))
		}
		if message, ok := r.Context().Value(setupFlashErrorContextKey{}).(string); !ok || message != "Admin email is invalid" {
			t.Errorf("validation page error = %q, want the setup validation message", message)
		}
		_, _ = w.Write([]byte("setup validation page"))
	})
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup/account", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") == "application/json" || !strings.Contains(response.Body.String(), "setup validation page") {
		t.Fatalf("browser validation response = %d %q %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

// ---- HandleSetupStatus ----

func TestSetupHandler_HandleSetupStatus_NotInitialized(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/status", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupStatus(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupStatus returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp struct {
		OK   bool `json:"ok"`
		Data struct {
			Steps map[string]string `json:"steps"`
		} `json:"data"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !resp.OK {
		t.Fatal("setup status response is missing ok=true")
	}
	want := []string{"account", "token", "config", "security", "services"}
	if len(resp.Data.Steps) != len(want) {
		t.Fatalf("setup status steps = %#v; want exactly %d entries", resp.Data.Steps, len(want))
	}
	for _, name := range want {
		if resp.Data.Steps[name] != "pending" {
			t.Errorf("setup status %s = %q; want pending", name, resp.Data.Steps[name])
		}
	}
}

func TestSetupHandler_VerifiesBearerTokenWithoutCreatingSession(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	tokenStore, token, err := server.EnsureSetupToken(h.config.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	h = NewSetupHandlerWithToken(h.config, h.db, tokenStore)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("Authorization", "Bearer wrong")
	response := httptest.NewRecorder()
	h.HandleSetupVerify(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token status=%d, want 401", response.Code)
	}

	replacement, err := tokenStore.Rotate()
	if err != nil {
		t.Fatalf("rotate setup token: %v", err)
	}
	if tokenStore.Validate(token) || !tokenStore.Validate(replacement) {
		t.Fatal("setup token rotation did not replace the pending token")
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("Authorization", "Bearer "+replacement)
	response = httptest.NewRecorder()
	h.HandleSetupVerify(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid token status=%d body=%s", response.Code, response.Body.String())
	}
	if cookies := response.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("setup verification created cookies: %#v", cookies)
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token="+replacement))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !h.HasValidSetupToken(request) {
		t.Fatal("valid form setup token was not accepted")
	}
}

func TestSetupHandlerWebTokenReplacementRevokesUnacknowledgedToken(t *testing.T) {
	h, db := newTestSetupHandler(t)
	admin := &store.ServerAdmin{ID: "setup-token-admin", Username: "setupadmin", Email: "setup@example.test", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	tokenStore, _, err := server.EnsureSetupToken(h.config.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	h = NewSetupHandlerWithToken(h.config, db, tokenStore)

	requestToken := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/administration/setup/token", nil)
		response := httptest.NewRecorder()
		h.HandleSetupToken(response, req)
		return response
	}
	first := requestToken()
	if first.Code != http.StatusCreated {
		t.Fatalf("first web token response = %d %s", first.Code, first.Body.String())
	}
	firstRaw := decodeSetupToken(t, first.Body.Bytes())
	if status, err := h.setupProgress("token"); err != nil || status != "pending_ack" {
		t.Fatalf("first token progress = %q, %v; want pending_ack", status, err)
	}

	second := requestToken()
	if second.Code != http.StatusCreated {
		t.Fatalf("replacement web token response = %d %s", second.Code, second.Body.String())
	}
	secondRaw := decodeSetupToken(t, second.Body.Bytes())
	if firstRaw == secondRaw {
		t.Fatal("replacement setup API token reused the previous plaintext token")
	}
	tokens, err := db.ListAllAPITokens()
	if err != nil {
		t.Fatal(err)
	}
	setupTokenCount := 0
	for _, token := range tokens {
		if token.OwnerType == "admin" && token.OwnerID == admin.ID && token.Name == "setup" {
			setupTokenCount++
		}
	}
	if setupTokenCount != 1 {
		t.Fatalf("unacknowledged setup API token count = %d, want 1", setupTokenCount)
	}
}

func decodeSetupToken(t *testing.T, data []byte) string {
	t.Helper()
	var response struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if response.Token == "" {
		t.Fatal("setup API token response did not include the one-time token")
	}
	return response.Token
}

func TestSetupHandler_RejectsReservedPrimaryAdminUsername(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", bytes.NewBufferString(`{"admin_username":"administrator","admin_email":"admin@cassocial.invalid","admin_password":"securepass1","admin_password_confirm":"securepass1"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.HandleSetupAccount(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "not available") {
		t.Fatalf("reserved username response = %d %s", response.Code, response.Body.String())
	}
}

func TestSetupHandler_RejectsAdminSectionUsername(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", bytes.NewBufferString(`{"admin_username":"agents","admin_email":"admin@cassocial.invalid","admin_password":"securepass1","admin_password_confirm":"securepass1"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.HandleSetupAccount(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "not available") {
		t.Fatalf("admin section username response = %d %s", response.Code, response.Body.String())
	}
}

func TestSetupHandler_SavesBackupPasswordEncryptedAtRest(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	if err := h.db.SetSetting("setup_progress_config", "done"); err != nil {
		t.Fatal(err)
	}
	password := "test-backup-password"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/security", bytes.NewBufferString(`{"backup_password":"`+password+`","backup_password_confirm":"`+password+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.HandleSetupSecurity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security setup response = %d %s", response.Code, response.Body.String())
	}
	secretFile, err := os.ReadFile(filepath.Join(h.config.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(secretFile, []byte(password)) {
		t.Fatal("secrets.yml contains the plaintext backup password")
	}
	loaded, err := config.Load(h.config.ConfigDir, h.config.DataDir, h.config.LogDir)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Server.Backup.Encryption.Enabled || loaded.Server.Backup.Encryption.Password != password {
		t.Fatal("backup password was not loaded from encrypted secret storage")
	}
}

func TestSetupHandler_HandleSetupStatus_Initialized(t *testing.T) {
	h, db := newTestSetupHandler(t)

	if err := db.SetSetting("initialized", "true"); err != nil {
		t.Fatalf("SetSetting returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/setup/status", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupStatus(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupStatus returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["initialized"] != true {
		t.Errorf("expected initialized=true, got %v", resp["initialized"])
	}
}

// ---- HandleSetupWelcome ----

func TestSetupHandler_HandleSetupWelcome(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/welcome", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupWelcome(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupWelcome returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if step, _ := resp["step"].(float64); step != 1 {
		t.Errorf("expected step=1, got %v", resp["step"])
	}
}

// ---- HandleSetupBasic ----

func TestSetupHandler_HandleSetupBasic_GET(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/basic", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupBasic(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupBasic GET returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if step, _ := resp["step"].(float64); step != 2 {
		t.Errorf("expected step=2, got %v", resp["step"])
	}
}

func TestSetupHandler_HandleSetupBasic_POST(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]string{
		"site_name":        "My Test Site",
		"site_description": "A test description",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/basic", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupBasic(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupBasic POST returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "success" {
		t.Errorf("expected status=success, got %v", resp["status"])
	}
}

func TestSetupHandler_HandleSetupBasic_POST_InvalidBody(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/basic", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupBasic(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupBasic POST with invalid body returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupBasic_MethodNotAllowed(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/setup/basic", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupBasic(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("HandleSetupBasic DELETE returned %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

// ---- HandleSetupEmail ----

func TestSetupHandler_HandleSetupEmail_GET(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/email", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupEmail(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupEmail GET returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if step, _ := resp["step"].(float64); step != 4 {
		t.Errorf("expected step=4, got %v", resp["step"])
	}
}

func TestSetupHandler_HandleSetupEmail_POST_Enabled(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]interface{}{
		"enabled":  true,
		"host":     "smtp.cassocial.invalid",
		"port":     587,
		"username": "user@cassocial.invalid",
		"password": "secret",
		"from":     "noreply@cassocial.invalid",
		"tls":      true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/email", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupEmail(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupEmail POST enabled returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupEmail_POST_Disabled(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]interface{}{
		"enabled": false,
		"host":    "",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/email", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupEmail(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupEmail POST disabled returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupEmail_POST_InvalidBody(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/email", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupEmail(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupEmail POST with invalid body returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupEmail_MethodNotAllowed(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPut, "/api/setup/email", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupEmail(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("HandleSetupEmail PUT returned %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

// ---- HandleSetupFeatures ----

func TestSetupHandler_HandleSetupFeatures_GET(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/features", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupFeatures(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupFeatures GET returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if step, _ := resp["step"].(float64); step != 5 {
		t.Errorf("expected step=5, got %v", resp["step"])
	}
}

func TestSetupHandler_HandleSetupFeatures_POST_AllowRegistration(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]interface{}{
		"allow_registration":    true,
		"max_profiles_per_user": 5,
		"max_links_per_profile": 100,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/features", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupFeatures(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupFeatures POST allow returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupFeatures_POST_DenyRegistration(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]interface{}{
		"allow_registration": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/features", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupFeatures(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupFeatures POST deny returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupFeatures_POST_InvalidBody(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/features", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupFeatures(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupFeatures POST with invalid body returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupFeatures_MethodNotAllowed(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/setup/features", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupFeatures(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("HandleSetupFeatures DELETE returned %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

// ---- HandleSetupDatabase ----

func TestSetupHandler_HandleSetupDatabase_GET(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/database", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupDatabase(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupDatabase GET returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if step, _ := resp["step"].(float64); step != 6 {
		t.Errorf("expected step=6, got %v", resp["step"])
	}
}

func TestSetupHandler_HandleSetupDatabase_POST_Valid(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]interface{}{
		"driver": "sqlite",
		"name":   ":memory:",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/setup/database", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupDatabase(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupDatabase POST returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupDatabase_POST_InvalidBody(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/database", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupDatabase(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupDatabase POST with invalid body returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupDatabase_MethodNotAllowed(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPatch, "/api/setup/database", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupDatabase(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("HandleSetupDatabase PATCH returned %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

// ---- HandleSetupComplete ----

func TestSetupHandler_HandleSetupComplete_MethodNotAllowed(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/setup/complete", nil)
	rr := httptest.NewRecorder()
	h.HandleSetupComplete(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("HandleSetupComplete GET returned %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

func TestSetupHandler_HandleSetupComplete_InvalidBody(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/complete", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupComplete(rr, req)

	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "SETUP_STEP_ORDER") {
		t.Errorf("HandleSetupComplete before required steps returned %d %s", rr.Code, rr.Body.String())
	}
}

func TestSetupHandler_HandleSetupAccount_UsernameTooShort(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]string{
		"admin_username": "ab",
		"admin_email":    "admin@cassocial.invalid",
		"admin_password": "ValidPass1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupAccount(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupAccount with short username returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupAccount_PasswordTooShort(t *testing.T) {
	h, _ := newTestSetupHandler(t)

	body, _ := json.Marshal(map[string]string{
		"admin_username": "adminuser",
		"admin_email":    "admin@cassocial.invalid",
		"admin_password": "short",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupAccount(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("HandleSetupAccount with short password returned %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestSetupHandler_HandleSetupComplete_Valid(t *testing.T) {
	h, db := newTestSetupHandler(t)
	prepareSetupCompletion(t, h)

	// Config.Save() writes to a temp dir (already configured in newTestSetupHandler).
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/complete", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupComplete(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupComplete valid returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "success" {
		t.Errorf("expected status=success, got %v", resp["status"])
	}
	admin, ok := resp["admin"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected admin object in response, got %T: %v", resp["admin"], resp["admin"])
	}
	if admin["username"] != "adminuser" {
		t.Errorf("expected admin.username=adminuser, got %v", admin["username"])
	}
	createdAdmin, err := db.GetServerAdminByUsername("adminuser")
	if err != nil {
		t.Fatalf("GetServerAdminByUsername: %v", err)
	}
	var regularUserCount int
	if err := db.QueryRowR("SELECT COUNT(*) FROM users WHERE id = ?", createdAdmin.ID).Scan(&regularUserCount); err != nil {
		t.Fatalf("query for mirrored Regular User row: %v", err)
	}
	if regularUserCount != 0 {
		t.Errorf("setup created %d Regular User rows for the Server Admin; want 0", regularUserCount)
	}
	var sessionCount int
	if err := db.QueryRowR("SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ?", createdAdmin.ID).Scan(&sessionCount); err != nil {
		t.Fatalf("query for setup admin session: %v", err)
	}
	if sessionCount != 0 {
		t.Errorf("setup created %d admin sessions; want none", sessionCount)
	}
	if cookie := rr.Header().Get("Set-Cookie"); cookie != "" {
		t.Errorf("setup completion set a session cookie: %q", cookie)
	}
}

func TestCompleteSetupRejectsPendingStepsAtomically(t *testing.T) {
	h, db := newTestSetupHandler(t)
	admin := &store.ServerAdmin{ID: "setup-pending-admin", Username: "steward", Email: "steward@example.com", PasswordHash: "test-hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	for _, step := range []string{"token", "config", "security"} {
		if err := h.markSetupProgress(step, "done"); err != nil {
			t.Fatalf("mark %s step: %v", step, err)
		}
	}
	err := db.CompleteSetup()
	var completionErr *store.SetupCompletionError
	if !errors.As(err, &completionErr) {
		t.Fatalf("CompleteSetup error = %v, want pending-step error", err)
	}
	if len(completionErr.Pending) != 1 || completionErr.Pending[0] != "services" {
		t.Fatalf("pending steps = %#v, want [services]", completionErr.Pending)
	}
	var sessionCount int
	if err := db.QueryRowR("SELECT COUNT(*) FROM admin_sessions").Scan(&sessionCount); err != nil {
		t.Fatalf("query admin sessions: %v", err)
	}
	if sessionCount != 0 {
		t.Fatalf("failed setup completion stored %d admin sessions", sessionCount)
	}
	if value, err := db.GetSetting("initialized"); err == nil && value == "true" {
		t.Fatal("failed setup completion marked the server initialized")
	}
}

func TestSetupHandler_HandleSetupCompleteDoesNotRewriteConfigFile(t *testing.T) {
	h, _ := newTestSetupHandler(t)
	prepareSetupCompletion(t, h)
	configFile := filepath.Join(h.config.ConfigDir, "server.yml")
	if err := os.Remove(configFile); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove setup-step config fixture: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/complete", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.HandleSetupComplete(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("HandleSetupComplete returned %d; body: %s", rr.Code, rr.Body.String())
	}

	// Each setup step persists its configuration; completion only commits setup state.
	if _, err := os.Stat(configFile); !os.IsNotExist(err) {
		t.Errorf("setup completion unexpectedly wrote config file %s: err=%v", configFile, err)
	}
}

func TestSetupTOTPStartReplacesPendingAcknowledgement(t *testing.T) {
	handler, db := newTestSetupHandler(t)
	admin := &store.ServerAdmin{ID: "setup-totp-restart-admin", Username: "steward", Email: "steward@example.com", PasswordHash: "test-hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	handler.auth = server.NewAuth(db, "setup-totp-test-secret")
	now := time.Now().UTC()
	expires := now.Add(15 * time.Minute)
	oldID, err := db.StoreTOTPSecret("admin", admin.ID, "JBSWY3DPEHPK3PXP", "pending_setup", &expires, handler.config.Server.Security.EncryptionKey, now)
	if err != nil {
		t.Fatalf("store initial pending TOTP: %v", err)
	}
	keys := []string{
		"00000000-0001", "00000000-0002", "00000000-0003", "00000000-0004", "00000000-0005",
		"00000000-0006", "00000000-0007", "00000000-0008", "00000000-0009", "00000000-0010",
	}
	oldAck, err := db.PrepareTOTPRecoveryAcknowledgement("admin", admin.ID, oldID, keys, now)
	if err != nil {
		t.Fatalf("prepare initial recovery keys: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/setup", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.HandleSetupTOTPStart(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("restart setup TOTP status = %d, body = %s; want 200", response.Code, response.Body.String())
	}
	if err := db.AcknowledgeTOTPRecoveryKeys("admin", admin.ID, oldAck, time.Now().UTC()); !errors.Is(err, store.ErrMFAEnrollmentNotAcknowledgable) {
		t.Fatalf("replaced acknowledgement error = %v; want not-acknowledgeable", err)
	}
	credential, err := db.GetTOTPSecretForOwner("admin", admin.ID, []string{"pending_setup"}, handler.config.Server.Security.EncryptionKey)
	if err != nil || credential == nil || credential.ID == oldID {
		t.Fatalf("replacement pending TOTP = %#v, err=%v; want a new pending credential", credential, err)
	}
}

func prepareSetupCompletion(t *testing.T, h *SetupHandler) {
	t.Helper()
	account := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", strings.NewReader(`{"admin_username":"adminuser","admin_email":"admin@cassocial.invalid","admin_password":"SecurePass1","admin_password_confirm":"SecurePass1"}`))
	account.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.HandleSetupAccount(response, account)
	if response.Code != http.StatusCreated {
		t.Fatalf("create primary admin for setup completion: %d %s", response.Code, response.Body.String())
	}
	tokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/token", strings.NewReader("{}"))
	tokenRequest.Header.Set("Content-Type", "application/json")
	tokenResponse := httptest.NewRecorder()
	h.HandleSetupToken(tokenResponse, tokenRequest)
	if tokenResponse.Code != http.StatusCreated {
		t.Fatalf("create setup API token: %d %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	for _, step := range []string{"config", "security", "services"} {
		if err := h.db.SetSetting("setup_progress_"+step, "done"); err != nil {
			t.Fatalf("mark %s setup step complete: %v", step, err)
		}
	}
}

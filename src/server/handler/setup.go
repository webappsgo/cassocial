package handler

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

// SetupHandler handles first-run setup wizard
type SetupHandler struct {
	config         *config.Config
	db             *store.DB
	tokenStore     *server.SetupTokenStore
	auth           *server.Auth
	logger         *server.Logger
	recoveryResult func(http.ResponseWriter, *http.Request, string, string)
	sessionMu      sync.Mutex
	apiTokens      map[string]string
	recovery       map[string][]string
	setupAcks      map[string]string
	passwords      map[string]string
}

type setupFlashErrorContextKey struct{}

// NewSetupHandler creates a new setup handler
func NewSetupHandler(cfg *config.Config, db *store.DB) *SetupHandler {
	return NewSetupHandlerWithToken(cfg, db, nil)
}

// NewSetupHandlerWithToken creates a setup handler with first-run token storage.
func NewSetupHandlerWithToken(cfg *config.Config, db *store.DB, tokenStore *server.SetupTokenStore, dependencies ...any) *SetupHandler {
	handler := &SetupHandler{
		config:     cfg,
		db:         db,
		tokenStore: tokenStore,
		apiTokens:  make(map[string]string),
		recovery:   make(map[string][]string),
		setupAcks:  make(map[string]string),
		passwords:  make(map[string]string),
	}
	for _, dependency := range dependencies {
		switch value := dependency.(type) {
		case *server.Auth:
			handler.auth = value
		case *server.Logger:
			handler.logger = value
		}
	}
	return handler
}

// SetupAdminPassword returns the generated password associated with this setup token.
func (h *SetupHandler) SetupAdminPassword(r *http.Request) string {
	key := setupTokenKey(r)
	if key == "" {
		return ""
	}
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	if password := h.passwords[key]; password != "" {
		return password
	}
	password, err := server.GenerateRandomToken(16)
	if err != nil {
		return ""
	}
	h.passwords[key] = password
	return password
}

// SetupForm adapts an API step handler to a no-JavaScript web form while
// preserving the API handler's validation and persistence behavior.
func (h *SetupHandler) SetupForm(step int, handler, render http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		response := httptest.NewRecorder()
		handler(response, r)
		if response.Code < http.StatusBadRequest {
			if step == 3 {
				var payload struct {
					Token string `json:"token"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || payload.Token == "" {
					http.Error(w, "Could not prepare API token display", http.StatusInternalServerError)
					return
				}
				if key := setupTokenKey(r); key != "" {
					h.sessionMu.Lock()
					h.apiTokens[key] = payload.Token
					h.sessionMu.Unlock()
				}
			}
			if step == 4 {
				var payload struct {
					RecoveryKeys []string `json:"recovery_keys"`
					AckID        string   `json:"acknowledgement_id"`
				}
				if json.Unmarshal(response.Body.Bytes(), &payload) == nil && len(payload.RecoveryKeys) > 0 {
					if key := setupTokenKey(r); key != "" {
						h.sessionMu.Lock()
						h.recovery[key] = payload.RecoveryKeys
						h.setupAcks[key] = payload.AckID
						h.sessionMu.Unlock()
					}
				}
			}
			request := r.Clone(r.Context())
			requestURL := *r.URL
			query := requestURL.Query()
			query.Set("step", fmt.Sprint(step))
			requestURL.RawQuery = query.Encode()
			request.URL = &requestURL
			render(w, request)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/server/") {
			var payload struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.Error == "" {
				payload.Error = "Setup could not save this step. Review the values and try again."
			}
			request := r.Clone(context.WithValue(r.Context(), setupFlashErrorContextKey{}, payload.Error))
			requestURL := *r.URL
			query := requestURL.Query()
			query.Set("step", fmt.Sprint(step-1))
			requestURL.RawQuery = query.Encode()
			request.URL = &requestURL
			render(w, request)
			return
		}
		for key, values := range response.Header() {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.Code)
		_, _ = io.Copy(w, response.Body)
	}
}

// SetupTOTPRecoveryAcknowledgement returns and removes the pending one-time key acknowledgement.
func (h *SetupHandler) SetupTOTPRecoveryAcknowledgement(r *http.Request) string {
	key := setupTokenKey(r)
	if key == "" {
		return ""
	}
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	acknowledgementID := h.setupAcks[key]
	return acknowledgementID
}

// TakeSetupRecoveryCodes returns and removes recovery codes waiting to be shown once.
func (h *SetupHandler) TakeSetupRecoveryCodes(r *http.Request) []string {
	key := setupTokenKey(r)
	if key == "" {
		return nil
	}
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	codes := h.recovery[key]
	delete(h.recovery, key)
	return codes
}

// TakeSetupAPIToken returns and removes a token waiting to be shown once.
func (h *SetupHandler) TakeSetupAPIToken(r *http.Request) string {
	key := setupTokenKey(r)
	if key == "" {
		return ""
	}
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	token := h.apiTokens[key]
	delete(h.apiTokens, key)
	return token
}

func setupTokenKey(r *http.Request) string {
	token := setupTokenFromRequest(r)
	if token == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// HasValidSetupToken reports whether the request carries the pending setup token.
func (h *SetupHandler) HasValidSetupToken(r *http.Request) bool {
	token := setupTokenFromRequest(r)
	return h.validSetupToken(token)
}

func setupTokenFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authorization, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	}
	if strings.HasPrefix(r.URL.Path, "/server/") {
		if err := r.ParseForm(); err == nil {
			return strings.TrimSpace(r.Form.Get("setup_token"))
		}
	}
	return ""
}

func (h *SetupHandler) validSetupToken(token string) bool {
	if h.clusterRecoveryMode() {
		marker, err := h.db.GetPrimaryAdminRecoveryMarker()
		if err == nil {
			stored, decodeErr := hex.DecodeString(marker.Hash)
			if decodeErr != nil || len(stored) != sha256.Size || token == "" {
				return false
			}
			got := sha256.Sum256([]byte(token))
			return subtle.ConstantTimeCompare(got[:], stored) == 1
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false
		}
		if initialized, settingErr := h.db.GetSetting("initialized"); settingErr == nil && config.IsTruthy(initialized) {
			return false
		}
	}
	tokenStore := h.tokenStore
	if h.config != nil && h.config.ConfigDir != "" {
		if persisted, err := server.OpenSetupTokenStore(h.config.ConfigDir); err == nil {
			tokenStore = persisted
		}
	}
	return tokenStore != nil && tokenStore.Validate(token)
}

func (h *SetupHandler) recoveryState() (string, bool, string, bool) {
	if h.clusterRecoveryMode() {
		marker, err := h.db.GetPrimaryAdminRecoveryMarker()
		if err == nil {
			return marker.Scope, marker.ReplacesRestore, marker.Hash[:12], true
		}
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, "", false
		}
		return "invalid", false, "", true
	}
	tokenStore := h.setupTokenStore()
	return tokenStore.RecoveryState()
}

func (h *SetupHandler) clusterRecoveryMode() bool {
	return h != nil && h.config != nil && store.IsClusterDatabase(h.config.Database.Driver)
}

func (h *SetupHandler) setupTokenStore() *server.SetupTokenStore {
	tokenStore := h.tokenStore
	if h.config != nil && h.config.ConfigDir != "" {
		if persisted, err := server.OpenSetupTokenStore(h.config.ConfigDir); err == nil {
			tokenStore = persisted
		}
	}
	return tokenStore
}

func (h *SetupHandler) invalidateSetupToken(requestID string) error {
	if h.clusterRecoveryMode() {
		return h.db.DeletePrimaryAdminRecoveryMarkerWithClaim(context.Background(), requestID, time.Now().UTC())
	}
	return h.setupTokenStore().Invalidate()
}

func (h *SetupHandler) acquireRecoveryClaim(ctx context.Context) (func() error, func() error, string, bool, error) {
	if !h.clusterRecoveryMode() {
		return func() error { return nil }, func() error { return nil }, "", true, nil
	}
	requestID, err := server.GenerateRandomToken(16)
	if err != nil {
		return nil, nil, "", false, fmt.Errorf("generate recovery request ID: %w", err)
	}
	claimed, err := h.db.TryClaimPrimaryAdminRecovery(ctx, requestID, time.Now().UTC())
	if err != nil || !claimed {
		return nil, nil, "", claimed, err
	}
	stopRenewal := make(chan struct{})
	renewalStopped := make(chan struct{})
	claimLost := atomic.Bool{}
	go func() {
		defer close(renewalStopped)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopRenewal:
				return
			case <-ticker.C:
				renewed, err := h.db.RenewPrimaryAdminRecoveryClaim(context.Background(), requestID, time.Now().UTC())
				if err != nil || !renewed {
					claimLost.Store(true)
					return
				}
			}
		}
	}()
	var releaseOnce sync.Once
	var releaseErr error
	release := func() error {
		releaseOnce.Do(func() {
			close(stopRenewal)
			<-renewalStopped
			releaseErr = h.db.ReleasePrimaryAdminRecoveryClaim(context.Background(), requestID)
		})
		return releaseErr
	}
	ensureClaim := func() error {
		if claimLost.Load() {
			return errors.New("primary-admin recovery claim was lost")
		}
		renewed, err := h.db.RenewPrimaryAdminRecoveryClaim(context.Background(), requestID, time.Now().UTC())
		if err != nil {
			claimLost.Store(true)
			return fmt.Errorf("renew primary-admin recovery claim: %w", err)
		}
		if !renewed {
			claimLost.Store(true)
			return errors.New("primary-admin recovery claim was lost")
		}
		return nil
	}
	return release, ensureClaim, requestID, true, nil
}

func (h *SetupHandler) primaryRecoveryPending(adminID string) bool {
	_, _, _, pending := h.recoveryState()
	if !pending || adminID == "" {
		return false
	}
	admin, err := h.db.GetServerAdminByID(adminID)
	return err == nil && admin.IsPrimary
}

func (h *SetupHandler) HandlePrimaryAdminRecovery(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/server/") {
		h.handlePrimaryAdminRecovery(w, r)
		return
	}
	if h.recoveryResult == nil {
		h.renderError(w, http.StatusInternalServerError, "Could not render recovery result")
		return
	}
	recorder := httptest.NewRecorder()
	h.handlePrimaryAdminRecovery(recorder, r)
	if recorder.Code >= http.StatusBadRequest {
		var payload struct {
			Error json.RawMessage `json:"error"`
		}
		message := strings.TrimSpace(recorder.Body.String())
		if json.Unmarshal(recorder.Body.Bytes(), &payload) == nil {
			var simpleMessage string
			if json.Unmarshal(payload.Error, &simpleMessage) == nil && simpleMessage != "" {
				message = simpleMessage
			} else {
				var detail struct {
					Message string `json:"message"`
				}
				if json.Unmarshal(payload.Error, &detail) == nil && detail.Message != "" {
					message = detail.Message
				}
			}
		}
		w.WriteHeader(recorder.Code)
		h.recoveryResult(w, r, "", message)
		return
	}
	var payload struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil || payload.Data.Token == "" {
		h.recoveryResult(w, r, "", "Could not prepare the one-time profile token")
		return
	}
	h.recoveryResult(w, r, payload.Data.Token, "")
}

func (h *SetupHandler) handlePrimaryAdminRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scope, replacesRestore, recoveryRef, pending := h.recoveryState()
	if !pending || scope != "credentials" {
		h.renderError(w, http.StatusConflict, "Primary admin credential recovery is not pending")
		return
	}
	if !h.validSetupToken(setupTokenFromRequest(r)) {
		h.renderError(w, http.StatusUnauthorized, "Invalid setup token")
		return
	}
	var request struct {
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := decodeRequest(r, &request); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid recovery request")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/server/") && request.ConfirmPassword != request.Password {
		h.renderError(w, http.StatusBadRequest, "Passwords do not match")
		return
	}
	if h.auth != nil {
		if err := h.auth.ValidatePassword(request.Password); err != nil {
			h.renderError(w, http.StatusBadRequest, "Password does not meet the password policy")
			return
		}
	}
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusConflict, "Primary Server Admin is unavailable")
		return
	}
	releaseClaim, ensureClaim, requestID, claimed, err := h.acquireRecoveryClaim(r.Context())
	if err != nil {
		h.renderError(w, http.StatusServiceUnavailable, "Could not claim primary admin recovery")
		return
	}
	if !claimed {
		h.renderError(w, http.StatusConflict, "Another primary admin recovery request is active")
		return
	}
	claimReleased := false
	defer func() {
		if !claimReleased {
			_ = releaseClaim()
		}
	}()
	passwordHash, err := server.HashPassword(request.Password)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not secure the password")
		return
	}
	token, err := server.GenerateAdminAPIToken()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not generate the profile token")
		return
	}
	if err := ensureClaim(); err != nil {
		h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry the recovery")
		return
	}
	if h.clusterRecoveryMode() {
		err = h.db.RecoverPrimaryAdminCredentialsWithClaim(requestID, admin.ID, passwordHash, server.HashToken(token), token[:8], token[len(token)-4:], time.Now().UTC())
	} else {
		err = h.db.RecoverPrimaryAdminCredentials(admin.ID, passwordHash, server.HashToken(token), token[:8], token[len(token)-4:], time.Now().UTC())
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not recover primary admin credentials")
		return
	}
	if err := ensureClaim(); err != nil {
		h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry the recovery")
		return
	}
	if err := h.db.DeleteWebSessionsBySubject(admin.ID, "admin"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not revoke primary admin sessions")
		return
	}
	if err := ensureClaim(); err != nil {
		h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry the recovery")
		return
	}
	if err := h.logRecoveryEvent("admin.credentials_recovered", recoveryRef); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not record primary admin recovery")
		return
	}
	if replacesRestore {
		if err := ensureClaim(); err != nil {
			h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry the recovery")
			return
		}
		if err := h.logRecoveryEvent("admin.restore_verified", recoveryRef); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not record restore verification")
			return
		}
	}
	if err := ensureClaim(); err != nil {
		h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry the recovery")
		return
	}
	if err := h.invalidateSetupToken(requestID); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not complete primary admin recovery")
		return
	}
	if err := releaseClaim(); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not release primary admin recovery claim")
		return
	}
	claimReleased = true
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"token": token}})
}

// HandleSetupVerify validates the one-time token without creating a session.
func (h *SetupHandler) HandleSetupVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.validSetupToken(setupTokenFromRequest(r)) {
		h.renderError(w, http.StatusUnauthorized, "Invalid setup token")
		return
	}
	if initialized, _ := h.db.GetSetting("initialized"); config.IsTruthy(initialized) {
		scope, _, recoveryRef, recoveryPending := h.recoveryState()
		if recoveryPending && scope == "restore" {
			releaseClaim, ensureClaim, requestID, claimed, err := h.acquireRecoveryClaim(r.Context())
			if err != nil {
				h.renderError(w, http.StatusServiceUnavailable, "Could not claim restore verification")
				return
			}
			if !claimed {
				h.renderError(w, http.StatusConflict, "Another primary admin recovery request is active")
				return
			}
			claimReleased := false
			defer func() {
				if !claimReleased {
					_ = releaseClaim()
				}
			}()
			if err := ensureClaim(); err != nil {
				h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry restore verification")
				return
			}
			if err := h.logRecoveryEvent("admin.restore_verified", recoveryRef); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Could not record restore verification")
				return
			}
			if err := ensureClaim(); err != nil {
				h.renderError(w, http.StatusConflict, "Primary admin recovery claim was lost; retry restore verification")
				return
			}
			if err := h.invalidateSetupToken(requestID); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Could not complete restore verification")
				return
			}
			if err := releaseClaim(); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Could not release restore verification claim")
				return
			}
			claimReleased = true
			if strings.HasPrefix(r.URL.Path, "/server/") {
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}
			h.renderJSON(w, http.StatusOK, map[string]bool{"verified": true})
			return
		}
		if recoveryPending && scope == "credentials" {
			if strings.HasPrefix(r.URL.Path, "/server/") {
				w.WriteHeader(http.StatusOK)
				return
			}
			h.renderJSON(w, http.StatusOK, map[string]any{"verified": true, "recovery": "credentials"})
			return
		}
		h.renderError(w, http.StatusConflict, "Setup is already complete")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/server/") {
		w.WriteHeader(http.StatusOK)
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func (h *SetupHandler) logRecoveryEvent(action, recoveryRef string) error {
	if h.logger == nil {
		return fmt.Errorf("audit logger is unavailable")
	}
	return h.logger.LogAuditSync("root", action, "primary_admin", "server", map[string]any{"recovery_ref": recoveryRef})
}

// SetupStep represents a step in the setup wizard
type SetupStep struct {
	Step        int    `json:"step"`
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Completed   bool   `json:"completed"`
	Status      string `json:"status"`
}

func (h *SetupHandler) setupProgress(name string) (string, error) {
	if name == "account" {
		if _, err := h.db.GetPrimaryAdmin(); err == nil {
			return "done", nil
		} else if errors.Is(err, sql.ErrNoRows) {
			return "pending", nil
		} else {
			return "", err
		}
	}
	value, err := h.db.GetSetting("setup_progress_" + name)
	if errors.Is(err, sql.ErrNoRows) {
		return "pending", nil
	}
	return value, err
}

func (h *SetupHandler) markSetupProgress(name, value string) error {
	return h.db.SetSetting("setup_progress_"+name, value)
}

func (h *SetupHandler) requireSetupSteps(w http.ResponseWriter, names ...string) bool {
	pending := make([]string, 0, len(names))
	for _, name := range names {
		status, err := h.setupProgress(name)
		if err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not read setup progress")
			return false
		}
		if status != "done" {
			pending = append(pending, name)
		}
	}
	if len(pending) == 0 {
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "SETUP_STEP_ORDER", "pending": pending})
	return false
}

// HandleSetupStatus checks if setup is needed
func (h *SetupHandler) HandleSetupStatus(w http.ResponseWriter, r *http.Request) {
	// Check if already initialized
	initialized, _ := h.db.GetSetting("initialized")

	if config.IsTruthy(initialized) {
		h.renderJSON(w, http.StatusOK, map[string]interface{}{
			"initialized": true,
			"message":     "System already configured",
		})
		return
	}

	// Return setup steps
	steps := []SetupStep{
		{Step: 1, Name: "account", Title: "Create admin account", Description: "Create the primary Server Admin"},
		{Step: 2, Name: "token", Title: "API token", Description: "Generate and acknowledge the primary admin API token"},
		{Step: 3, Name: "config", Title: "Server configuration", Description: "Configure branding and public host"},
		{Step: 4, Name: "security", Title: "Security settings", Description: "Set backup encryption and optional two-factor authentication"},
		{Step: 5, Name: "services", Title: "Optional services", Description: "Configure optional services"},
		{Step: 6, Name: "complete", Title: "Complete setup", Description: "Activate the primary Server Admin"},
	}
	for i := range steps {
		status, err := h.setupProgress(steps[i].Name)
		if err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not read setup progress")
			return
		}
		steps[i].Status = status
		steps[i].Completed = steps[i].Status == "done"
	}

	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"initialized": false,
		"steps":       steps,
	})
}

// HandleSetupWelcome handles the welcome step
func (h *SetupHandler) HandleSetupWelcome(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"step":        1,
		"title":       "Welcome to Cassocial",
		"description": "Let's get your link aggregator set up",
		"site_name":   h.config.Cassocial.SiteName,
	}

	h.renderJSON(w, http.StatusOK, data)
}

// HandleSetupAccount creates the non-deletable primary Server Admin.
func (h *SetupHandler) HandleSetupAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Username        string `json:"admin_username"`
		Email           string `json:"admin_email"`
		Password        string `json:"admin_password"`
		PasswordConfirm string `json:"admin_password_confirm"`
	}
	if err := decodeRequest(r, &request); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid admin account request")
		return
	}
	if len(request.Username) < 3 || len(request.Username) > 30 {
		h.renderError(w, http.StatusBadRequest, "Username must contain 3 to 30 characters")
		return
	}
	request.Username = strings.TrimSpace(request.Username)
	request.Email = strings.TrimSpace(request.Email)
	if server.IsReservedName(request.Username) || isAdminSectionUsername(request.Username) {
		h.renderError(w, http.StatusBadRequest, "Username is not available")
		return
	}
	parsedEmail, emailErr := mail.ParseAddress(request.Email)
	if emailErr != nil || parsedEmail.Address != request.Email {
		h.renderError(w, http.StatusBadRequest, "A valid admin email address is required")
		return
	}
	generatedPassword := request.Password == ""
	if len(request.Password) < 8 {
		if request.Password != "" {
			h.renderError(w, http.StatusBadRequest, "Password must contain at least 8 characters")
			return
		}
		if key := setupTokenKey(r); key != "" {
			h.sessionMu.Lock()
			request.Password = h.passwords[key]
			h.sessionMu.Unlock()
		}
	}
	if request.Password == "" {
		h.renderError(w, http.StatusBadRequest, "Enter an admin password or use the generated password")
		return
	}
	if !generatedPassword && request.PasswordConfirm != request.Password {
		h.renderError(w, http.StatusBadRequest, "Passwords do not match")
		return
	}
	if h.auth != nil {
		if err := h.auth.ValidatePassword(request.Password); err != nil {
			h.renderError(w, http.StatusBadRequest, "Admin password does not meet the password policy")
			return
		}
	}
	if _, err := h.db.GetPrimaryAdmin(); err == nil {
		h.renderError(w, http.StatusConflict, "Primary Server Admin already exists")
		return
	}
	if err := h.markSetupProgress("account", "done"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save setup progress")
		return
	}
	passwordHash, err := server.HashPassword(request.Password)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to hash admin password")
		return
	}
	admin := &store.ServerAdmin{ID: generateUUID(), Username: request.Username, Email: request.Email, EmailVerified: h.auth == nil || !h.auth.EmailVerificationRequired(), PasswordHash: passwordHash, IsPrimary: true}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		h.renderError(w, http.StatusConflict, "Could not create primary Server Admin")
		return
	}
	if key := setupTokenKey(r); key != "" {
		h.sessionMu.Lock()
		delete(h.passwords, key)
		h.sessionMu.Unlock()
	}
	h.renderJSON(w, http.StatusCreated, map[string]string{"username": admin.Username, "email": admin.Email})
}

// HandleSetupToken generates the primary admin's one-time API credential.
func (h *SetupHandler) HandleSetupToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.requireSetupSteps(w, "account") {
		return
	}
	tokenProgress, err := h.setupProgress("token")
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not read setup progress")
		return
	}
	if tokenProgress == "done" {
		h.renderError(w, http.StatusConflict, "The setup API token has already been acknowledged")
		return
	}
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusConflict, "Create the primary Server Admin first")
		return
	}
	if tokenProgress == "pending_ack" {
		tokens, listErr := h.db.ListAllAPITokens()
		if listErr != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not replace the unacknowledged API token")
			return
		}
		for _, existing := range tokens {
			if existing.OwnerType == "admin" && existing.OwnerID == admin.ID && existing.Name == "setup" {
				if _, err := h.db.DeleteAPITokenByID(existing.ID); err != nil {
					h.renderError(w, http.StatusInternalServerError, "Could not replace the unacknowledged API token")
					return
				}
			}
		}
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not generate admin API token")
		return
	}
	metadata := &store.UserAPIToken{Name: "setup", TokenPrefix: rawToken[:8], TokenLast4: rawToken[len(rawToken)-4:], Scope: "global", CreatedAt: time.Now().UTC()}
	if err := h.db.CreateAdminAPIToken(metadata, server.HashToken(rawToken), admin.ID); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save admin API token")
		return
	}
	progress := "done"
	if strings.HasPrefix(r.URL.Path, "/server/") {
		progress = "pending_ack"
	}
	if err := h.markSetupProgress("token", progress); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save setup progress")
		return
	}
	h.renderJSON(w, http.StatusCreated, map[string]any{"token": rawToken, "metadata": metadata})
}

// SetupTOTP returns or creates the current admin's transient setup secret.
func (h *SetupHandler) SetupTOTP(r *http.Request) *server.TwoFactorSetup {
	key := setupTokenKey(r)
	if key == "" || h.auth == nil {
		return nil
	}
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		return nil
	}
	credential, err := h.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"pending_setup", "pending_ack"}, h.config.Server.Security.EncryptionKey)
	if err != nil || credential == nil {
		return nil
	}
	siteName := h.config.Cassocial.SiteName
	if siteName == "" {
		siteName = "Cassocial"
	}
	label := url.QueryEscape(siteName + ":" + admin.Username)
	query := url.Values{"secret": {credential.Secret}, "issuer": {siteName}}
	qrPayload := "otpauth://totp/" + label + "?" + query.Encode()
	qrPNG, err := qrcode.Encode(qrPayload, qrcode.Medium, 256)
	if err != nil {
		return nil
	}
	return &server.TwoFactorSetup{Secret: credential.Secret, QRCodeURL: "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG)}
}

// HandleSetupTOTPStart creates the primary admin's encrypted pending TOTP credential.
func (h *SetupHandler) HandleSetupTOTPStart(w http.ResponseWriter, r *http.Request) {
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusConflict, "Create the primary Server Admin first")
		return
	}
	if err := h.db.DeleteExpiredMFAState(time.Now().UTC()); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not clear expired MFA enrollment")
		return
	}
	if existing, err := h.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"active", "pending_setup", "pending_ack"}, h.config.Server.Security.EncryptionKey); err == nil && existing != nil {
		h.renderError(w, http.StatusConflict, "An authenticator enrollment already exists")
		return
	} else if err != sql.ErrNoRows {
		h.renderError(w, http.StatusInternalServerError, "Could not load authenticator enrollment")
		return
	}
	if h.auth == nil {
		h.renderError(w, http.StatusServiceUnavailable, "Authenticator enrollment is unavailable")
		return
	}
	setup, err := h.auth.Generate2FASecret(&model.User{Username: admin.Username})
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not generate authenticator enrollment")
		return
	}
	now := time.Now().UTC()
	expires := now.Add(15 * time.Minute)
	if _, err := h.db.StoreTOTPSecret("admin", admin.ID, setup.Secret, "pending_setup", &expires, h.config.Server.Security.EncryptionKey, now); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not store authenticator enrollment")
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]any{"secret": setup.Secret, "qr_payload": setup.QRCodeURL, "status": "pending_setup"})
}

// HandleSetupTOTPVerify stages recovery keys for the primary admin's pending TOTP credential.
func (h *SetupHandler) HandleSetupTOTPVerify(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeRequest(r, &request); err != nil || strings.TrimSpace(request.Code) == "" {
		h.renderError(w, http.StatusBadRequest, "A valid authenticator code is required")
		return
	}
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusConflict, "Create the primary Server Admin first")
		return
	}
	credential, err := h.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"pending_setup"}, h.config.Server.Security.EncryptionKey)
	if err != nil || credential == nil || h.auth == nil || !h.auth.VerifyTOTPSecret(credential.Secret, request.Code) {
		h.renderError(w, http.StatusConflict, "Authenticator code is invalid or expired")
		return
	}
	keys, _, _, err := passkeyRecoveryKeys()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not generate recovery keys")
		return
	}
	acknowledgementID, err := h.db.PrepareTOTPRecoveryAcknowledgement("admin", admin.ID, credential.ID, keys, time.Now().UTC())
	if err != nil {
		h.renderError(w, http.StatusConflict, "Could not prepare recovery keys")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/server/") {
		key := setupTokenKey(r)
		h.sessionMu.Lock()
		h.recovery[key] = keys
		h.setupAcks[key] = acknowledgementID
		h.sessionMu.Unlock()
	}
	h.renderJSON(w, http.StatusOK, map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"})
}

// HandleSetupTOTPAcknowledge activates only the primary admin's verified pending TOTP credential.
func (h *SetupHandler) HandleSetupTOTPAcknowledge(w http.ResponseWriter, r *http.Request) {
	var request struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if err := decodeRequest(r, &request); err != nil || request.AcknowledgementID == "" || !request.Acknowledged {
		h.renderError(w, http.StatusBadRequest, "Recovery-key acknowledgement is required")
		return
	}
	admin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusConflict, "Create the primary Server Admin first")
		return
	}
	if err := h.db.AcknowledgeTOTPRecoveryKeys("admin", admin.ID, request.AcknowledgementID, time.Now().UTC()); err != nil {
		h.renderError(w, http.StatusConflict, "Recovery-key acknowledgement is invalid or expired")
		return
	}
	key := setupTokenKey(r)
	h.sessionMu.Lock()
	delete(h.setupAcks, key)
	h.sessionMu.Unlock()
	h.renderJSON(w, http.StatusOK, map[string]string{"status": "active"})
}

// HandleSetupConfig saves the branding and server settings from setup step 3.
func (h *SetupHandler) HandleSetupConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.requireSetupSteps(w, "account") {
		return
	}
	var request struct {
		SiteName        string `json:"site_name"`
		SiteDescription string `json:"site_description"`
		FQDN            string `json:"fqdn"`
		Mode            string `json:"mode"`
		TokenAck        bool   `json:"token_ack"`
	}
	if err := decodeRequest(r, &request); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid server configuration")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/server/") && !request.TokenAck {
		h.renderError(w, http.StatusBadRequest, "Acknowledge saving the one-time API token before continuing")
		return
	}
	tokenProgress, err := h.setupProgress("token")
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not read setup progress")
		return
	}
	if tokenProgress != "done" && tokenProgress != "pending_ack" {
		h.renderError(w, http.StatusConflict, "Generate the primary admin API token before continuing")
		return
	}
	request.SiteName = strings.TrimSpace(request.SiteName)
	request.SiteDescription = strings.TrimSpace(request.SiteDescription)
	request.FQDN = strings.TrimSpace(request.FQDN)
	request.Mode = strings.TrimSpace(request.Mode)
	if len(request.SiteName) > 100 || len(request.SiteDescription) > 500 || request.Mode != "" && request.Mode != "production" && request.Mode != "development" && request.Mode != "debug" {
		h.renderError(w, http.StatusBadRequest, "Server configuration values are invalid")
		return
	}
	mode := request.Mode
	if mode == "" {
		mode = h.config.Server.Mode
	}
	if request.FQDN != "" && !config.IsValidFQDNForMode(request.FQDN, mode, "cassocial") {
		h.renderError(w, http.StatusBadRequest, "Domain/FQDN is invalid")
		return
	}
	if request.SiteName != "" {
		h.config.Cassocial.SiteName = request.SiteName
		if err := h.db.SetSetting("site_name", request.SiteName); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not save site name")
			return
		}
	}
	h.config.Cassocial.SiteDescription = request.SiteDescription
	if request.FQDN != "" {
		h.config.Server.FQDN = request.FQDN
	}
	if request.Mode != "" {
		h.config.Server.Mode = request.Mode
	}
	if err := h.config.Save(); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save server configuration")
		return
	}
	if err := h.markSetupProgress("token", "done"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save API token acknowledgement")
		return
	}
	if err := h.markSetupProgress("config", "done"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save setup progress")
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]string{"status": "success"})
}

// HandleSetupSecurity saves backup encryption and optional admin 2FA settings.
func (h *SetupHandler) HandleSetupSecurity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.requireSetupSteps(w, "config") {
		return
	}
	var request struct {
		BackupPassword        string `json:"backup_password"`
		BackupPasswordConfirm string `json:"backup_password_confirm"`
	}
	if err := decodeRequest(r, &request); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid security settings")
		return
	}
	if request.BackupPassword != "" {
		if request.BackupPassword != request.BackupPasswordConfirm {
			h.renderError(w, http.StatusBadRequest, "Backup passwords do not match")
			return
		}
	}
	if request.BackupPassword != "" {
		if err := config.SaveBackupEncryptionPassword(h.config.ConfigDir, h.config.Server.Security.EncryptionKey, request.BackupPassword); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not save backup encryption password")
			return
		}
		h.config.Server.Backup.Encryption.Password = request.BackupPassword
		h.config.Server.Backup.Encryption.Enabled = true
	}
	if err := h.config.Save(); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save security settings")
		return
	}
	if err := h.markSetupProgress("security", "done"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save setup progress")
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]string{"status": "success"})
}

// HandleSetupServices saves optional service settings from setup step 5.
func (h *SetupHandler) HandleSetupServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.requireSetupSteps(w, "security") {
		return
	}
	var request struct {
		EnableMultiUser bool   `json:"enable_multi_user"`
		EnableHTTPS     bool   `json:"enable_https"`
		LetsEncrypt     bool   `json:"letsencrypt"`
		CertFile        string `json:"cert_file"`
		KeyFile         string `json:"key_file"`
		Domain          string `json:"domain"`
	}
	if err := decodeRequest(r, &request); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid optional service settings")
		return
	}
	if request.EnableHTTPS {
		request.Domain = strings.TrimSpace(request.Domain)
		if request.LetsEncrypt && !config.IsValidFQDN(request.Domain) || !request.LetsEncrypt && (request.CertFile == "" || request.KeyFile == "") {
			h.renderError(w, http.StatusBadRequest, "HTTPS requires certificate files or a valid Let's Encrypt domain")
			return
		}
		h.config.Server.SSL.LetsEncrypt.Enabled = request.LetsEncrypt
		h.config.Server.SSL.LetsEncrypt.Challenge = "http-01"
		h.config.Server.SSL.CertFile = strings.TrimSpace(request.CertFile)
		h.config.Server.SSL.KeyFile = strings.TrimSpace(request.KeyFile)
		h.config.Server.SSL.Domains = []string{strings.TrimSpace(request.Domain)}
	}
	h.config.Server.Users.Enabled = request.EnableMultiUser
	h.config.Server.SSL.Enabled = request.EnableHTTPS
	if err := h.config.Save(); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save optional services")
		return
	}
	if err := h.markSetupProgress("services", "done"); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not save setup progress")
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]string{"status": "success"})
}

// HandleSetupBasic handles basic configuration step
func (h *SetupHandler) HandleSetupBasic(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data := map[string]interface{}{
			"step":             2,
			"title":            "Basic Configuration",
			"site_name":        h.config.Cassocial.SiteName,
			"site_description": h.config.Cassocial.SiteDescription,
		}
		h.renderJSON(w, http.StatusOK, data)
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			SiteName        string `json:"site_name"`
			SiteDescription string `json:"site_description"`
		}

		if err := decodeRequest(r, &req); err != nil {
			h.renderError(w, http.StatusBadRequest, "Invalid request")
			return
		}

		if err := h.db.SetSetting("site_name", req.SiteName); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Failed to save site name")
			return
		}
		if err := h.db.SetSetting("site_description", req.SiteDescription); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Failed to save site description")
			return
		}
		h.renderJSON(w, http.StatusOK, map[string]string{
			"status": "success",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// HandleSetupEmail handles email configuration
func (h *SetupHandler) HandleSetupEmail(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data := map[string]interface{}{
			"step":     4,
			"title":    "Email Configuration",
			"enabled":  h.config.Email.Enabled,
			"host":     h.config.Email.Host,
			"port":     h.config.Email.Port,
			"username": h.config.Email.Username,
			"from":     h.config.Email.From,
			"tls":      h.config.Email.TLS,
		}
		h.renderJSON(w, http.StatusOK, data)
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Enabled  bool   `json:"enabled"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
			Password string `json:"password"`
			From     string `json:"from"`
			TLS      bool   `json:"tls"`
		}

		if err := decodeRequest(r, &req); err != nil {
			h.renderError(w, http.StatusBadRequest, "Invalid request")
			return
		}

		if req.Enabled {
			if err := h.db.SetSetting("email_enabled", "true"); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Failed to save email setting")
				return
			}
		} else {
			if err := h.db.SetSetting("email_enabled", "false"); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Failed to save email setting")
				return
			}
		}
		for key, value := range map[string]string{"smtp_host": req.Host, "smtp_user": req.Username, "smtp_from_address": req.From} {
			if err := h.db.SetSetting(key, value); err != nil {
				h.renderError(w, http.StatusInternalServerError, "Failed to save email configuration")
				return
			}
		}
		h.renderJSON(w, http.StatusOK, map[string]string{
			"status": "success",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// HandleSetupFeatures handles features and limits configuration
func (h *SetupHandler) HandleSetupFeatures(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data := map[string]interface{}{
			"step":                  5,
			"title":                 "Features & Limits",
			"allow_registration":    h.config.Server.Users.Registration.Mode == "open",
			"max_profiles_per_user": h.config.Cassocial.MaxProfilesPerUser,
			"max_links_per_profile": h.config.Cassocial.MaxLinksPerProfile,
		}
		h.renderJSON(w, http.StatusOK, data)
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			AllowRegistration  bool `json:"allow_registration"`
			MaxProfilesPerUser int  `json:"max_profiles_per_user"`
			MaxLinksPerProfile int  `json:"max_links_per_profile"`
		}

		if err := decodeRequest(r, &req); err != nil {
			h.renderError(w, http.StatusBadRequest, "Invalid request")
			return
		}

		if req.AllowRegistration {
			h.config.Server.Users.Registration.Mode = "open"
		} else {
			h.config.Server.Users.Registration.Mode = "private"
		}
		if err := h.config.SaveAccountsArea(); err != nil {
			h.renderError(w, http.StatusInternalServerError, "Failed to save registration setting")
			return
		}
		h.renderJSON(w, http.StatusOK, map[string]string{
			"status": "success",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// HandleSetupDatabase handles database configuration
func (h *SetupHandler) HandleSetupDatabase(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data := map[string]interface{}{
			"step":   6,
			"title":  "Database",
			"driver": h.config.Database.Driver,
		}
		h.renderJSON(w, http.StatusOK, data)
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Driver   string `json:"driver"` // sqlite, libsql, postgres, mysql
			Host     string `json:"host,omitempty"`
			Port     int    `json:"port,omitempty"`
			Name     string `json:"name"`
			User     string `json:"user,omitempty"`
			Password string `json:"password,omitempty"`
		}

		if err := decodeRequest(r, &req); err != nil {
			h.renderError(w, http.StatusBadRequest, "Invalid request")
			return
		}

		if err := h.db.Ping(); err != nil {
			h.renderError(w, http.StatusBadRequest, "Database connection failed: "+err.Error())
			return
		}
		h.renderJSON(w, http.StatusOK, map[string]string{
			"status": "success",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// HandleSetupComplete completes the setup wizard
func (h *SetupHandler) HandleSetupComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !h.requireSetupSteps(w, "account", "token", "config", "security", "services") {
		return
	}
	serverAdmin, err := h.db.GetPrimaryAdmin()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Could not load the primary Server Admin")
		return
	}
	if _, err := h.db.GetAdminAPITokenByName(serverAdmin.ID, "setup"); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "SETUP_STEP_ORDER", "pending": []string{"token"}})
		return
	}

	// Save config
	if err := h.config.Save(); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to save configuration")
		return
	}
	if err := h.db.CompleteSetup(); err != nil {
		var completionErr *store.SetupCompletionError
		if errors.As(err, &completionErr) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "SETUP_STEP_ORDER", "pending": completionErr.Pending})
			return
		}
		h.renderError(w, http.StatusInternalServerError, "Failed to complete setup")
		return
	}
	if h.tokenStore != nil {
		if err := h.tokenStore.Invalidate(); err != nil {
			log.Printf("warning: could not remove completed setup token: %v", err)
		}
	}
	if !isJSONRequest(r) {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Setup completed successfully",
		"admin": map[string]string{
			"username": serverAdmin.Username,
			"email":    serverAdmin.Email,
		},
	})
}

// renderJSON renders a JSON response
func (h *SetupHandler) renderJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// renderError renders an error response
func (h *SetupHandler) renderError(w http.ResponseWriter, status int, message string) {
	h.renderJSON(w, status, map[string]string{
		"error": message,
	})
}

package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

// AuthHandlers handles authentication-related HTTP requests
type AuthHandlers struct {
	auth                   *Auth
	configDir              string
	db                     *store.DB
	mailer                 *service.Mailer
	siteURL                string
	adminBase              string
	apiBase                string
	sessions               *server.SessionManager
	usersEnabled           bool
	registrationMode       string
	partialSessionTTL      time.Duration
	logger                 *server.Logger
	primaryRecoveryPending func(string) bool
	recordFailedLogin      func(*http.Request, string) time.Time
	isIPAllowlisted        func(string) bool
	templateData           func(*http.Request) BaseTemplateData
	publicURL              func(*http.Request, string) string
	customEmailTemplate    func(string) (string, error)
	samlHostAllowed        func(*http.Request) bool
	oidcEnabled            bool
	oidcProviders          map[string]config.OIDCProvider
	ldapEnabled            bool
	ldapProviders          map[string]config.LDAPProvider
	samlEnabled            bool
	samlProviders          map[string]config.SAMLProvider
	samlRuntimes           map[string]*samlRuntime
	samlFailureLogged      map[string]bool
	samlFailureNotified    map[string]bool
	oidcMu                 sync.Mutex
	oidcTransactions       map[string]oidcTransaction
	oidcAPITransactions    map[string]*oidcAPITransaction
	oidcClients            map[string]*oidcProviderClient
	oidcPending            map[string]oidcPendingIdentity
}

// NewAuthHandlers creates a new AuthHandlers instance. mailer may be a
// disabled Mailer (IsEnabled() == false) when SMTP is not configured — per
// AI.md PART 18, callers must never attempt to send in that case; every
// send call below is already guarded by mailer.IsEnabled().
func NewAuthHandlers(authService *Auth, db *store.DB, mailer *service.Mailer, siteURL string) *AuthHandlers {
	return &AuthHandlers{
		auth:                authService,
		db:                  db,
		mailer:              mailer,
		siteURL:             siteURL,
		usersEnabled:        true,
		registrationMode:    "open",
		partialSessionTTL:   5 * time.Minute,
		samlFailureLogged:   make(map[string]bool),
		samlFailureNotified: make(map[string]bool),
	}
}

// ConfigureUserAccounts applies the server's Regular User account policy.
func (h *AuthHandlers) ConfigureUserAccounts(enabled bool, registrationMode string) {
	h.usersEnabled = enabled
	h.registrationMode = registrationMode
}

// ConfigurePartialSessionTTL sets the accepted lifetime for MFA login handoffs.
func (h *AuthHandlers) ConfigurePartialSessionTTL(ttl time.Duration) {
	if ttl < time.Minute || ttl > 15*time.Minute {
		ttl = 5 * time.Minute
	}
	h.partialSessionTTL = ttl
}

// ConfigureEmailVerification applies the configured verification policy when SMTP works.
func (h *AuthHandlers) ConfigureEmailVerification(required bool) {
	h.auth.SetEmailVerificationRequired(required && h.mailer.IsEnabled())
}

func (h *AuthHandlers) publicRegistrationEnabled() bool {
	return h.usersEnabled && h.registrationMode == "open"
}

func (h *AuthHandlers) requestPublicURL(r *http.Request, route string) string {
	if h.publicURL == nil {
		return ""
	}
	return h.publicURL(r, route)
}

// RegisterRequest represents a user registration request
type RegisterRequest struct {
	Username        string `json:"username"`
	Email           string `json:"email"`
	Password        string `json:"password"`
	PasswordConfirm string `json:"password_confirm,omitempty"`
}

// LoginRequest represents a user login request
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Login2FARequest represents a 2FA login request
type Login2FARequest struct {
	PartialToken  string `json:"partial_token" form:"partial_token"`
	Code          string `json:"code"`
	OIDCSessionID string `json:"oidc_session_id,omitempty"`
}

// ForgotPasswordRequest represents a forgot password request
type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

type ForgotUsernameRequest struct {
	Email string `json:"email"`
}

// ResetPasswordRequest represents a password reset request
type ResetPasswordRequest struct {
	Token           string `json:"token"`
	Password        string `json:"password"`
	PasswordConfirm string `json:"password_confirm,omitempty"`
}

// Enable2FAResponse represents the response for enabling 2FA
type Enable2FAResponse struct {
	Secret string `json:"secret"`
	QRCode string `json:"qr_code"`
}

// Verify2FARequest represents a 2FA verification request
type Verify2FARequest struct {
	Code   string `json:"code"`
	Secret string `json:"secret,omitempty"`
}

// Register handles user registration
// POST /api/{api_version}/server/auth/register
func (h *AuthHandlers) Register(w http.ResponseWriter, r *http.Request) {
	if !h.publicRegistrationEnabled() {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "register", http.StatusNotFound, "Registration is unavailable")
			return
		}
		respondError(w, http.StatusNotFound, "registration is unavailable")
		return
	}
	var req RegisterRequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.PasswordConfirm != "" && req.Password != req.PasswordConfirm {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "register", http.StatusBadRequest, "Passwords do not match")
		} else {
			respondError(w, http.StatusBadRequest, "password confirmation does not match")
		}
		return
	}
	verificationRequired := h.auth.EmailVerificationRequired()
	verificationURLBase := ""
	if verificationRequired {
		verificationURLBase = h.requestPublicURL(r, h.authBase()+"/verify/")
		if verificationURLBase == "" {
			log.Printf("WARN: registration requires email verification but no absolute public origin resolved")
			if !isJSONRequest(r) {
				h.renderAuthFormError(w, r, "register", http.StatusServiceUnavailable, "Registration is temporarily unavailable")
			} else {
				respondError(w, http.StatusServiceUnavailable, "registration is temporarily unavailable")
			}
			return
		}
	}

	// Create user
	user, err := h.auth.Register(req.Username, req.Email, req.Password)
	if err != nil {
		if errors.Is(err, server.ErrUsernameExists) || errors.Is(err, server.ErrEmailExists) {
			if verificationRequired {
				if _, hashErr := server.HashPassword(req.Password); hashErr != nil {
					respondError(w, http.StatusInternalServerError, "failed to create user")
					return
				}
				if !isJSONRequest(r) {
					http.Redirect(w, r, h.authBase()+"/login?registered=1", http.StatusSeeOther)
					return
				}
				respondJSON(w, http.StatusCreated, map[string]string{"status": "pending_verification"})
				return
			}
			if !isJSONRequest(r) {
				h.renderAuthFormError(w, r, "register", http.StatusUnprocessableEntity, "Unable to complete registration.")
			} else {
				respondError(w, http.StatusUnprocessableEntity, "Unable to complete registration.")
			}
			return
		}
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "register", http.StatusBadRequest, err.Error())
			return
		}
		switch err {
		case server.ErrInvalidUsername:
			respondError(w, http.StatusBadRequest, "invalid username")
		case server.ErrInvalidEmail:
			respondError(w, http.StatusBadRequest, "invalid email")
		case server.ErrWeakPassword:
			respondError(w, http.StatusBadRequest, err.Error())
		default:
			respondError(w, http.StatusInternalServerError, "failed to create user")
		}
		return
	}

	// Send the welcome email (with an email-verification link when the new
	// user isn't already auto-verified). Per AI.md PART 18, no SMTP means no
	// email is attempted at all — mailer.IsEnabled() already reflects a live
	// connection test performed once at startup.
	if h.mailer.IsEnabled() {
		verificationURL := ""
		if !user.EmailVerified {
			if vToken, terr := h.auth.GenerateEmailVerificationToken(user.ID); terr == nil {
				verificationURL = verificationURLBase + url.PathEscape(vToken)
			} else {
				log.Printf("failed to generate email verification token for %s: %v", user.Email, terr)
			}
		}
		if err := h.mailer.SendWelcome(user.Email, user.Username, verificationURL); err != nil {
			log.Printf("failed to send welcome email to %s: %v", user.Email, err)
		}
	}

	if !isJSONRequest(r) {
		if user.CanLogin() {
			session, err := h.createBrowserSession(r, user.ID, user.Username, user.Role, false)
			if err != nil {
				h.renderAuthFormError(w, r, "register", http.StatusInternalServerError, "Could not start a browser session")
				return
			}
			h.setSessionCookie(w, r, session.CookieToken, false)
		} else {
			http.Redirect(w, r, h.authBase()+"/login?registered=1", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, h.userBase()+"/", http.StatusSeeOther)
		return
	}
	status := "active"
	if !user.CanLogin() {
		status = "pending_verification"
	}
	respondJSON(w, http.StatusCreated, map[string]string{"status": status})
}

// Login handles user login
// POST /api/{api_version}/server/auth/login
func (h *AuthHandlers) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Verify the account without creating a JWT for this transport.
	allowlisted := h.isIPAllowlisted != nil && h.isIPAllowlisted(server.ClientIP(r))
	user, isAdmin, err := h.auth.AuthenticatePasswordWithLockoutBypass(req.Username, req.Password, allowlisted)
	if err != nil {
		var lockedErr *server.AccountLockedError
		var stuffingRetryAt time.Time
		if (err == server.ErrInvalidCredentials || errors.As(err, &lockedErr)) && h.recordFailedLogin != nil && !allowlisted {
			stuffingRetryAt = h.recordFailedLogin(r, req.Username)
		}
		if !stuffingRetryAt.IsZero() {
			if !isJSONRequest(r) {
				retryAfter := time.Until(stuffingRetryAt).Round(time.Second)
				if retryAfter < time.Second {
					retryAfter = time.Second
				}
				w.Header().Set("Retry-After", strconv.FormatInt(int64(retryAfter.Seconds()), 10))
				message := fmt.Sprintf(h.translateAuthText(r, "auth.account_locked_retry", "Too many attempts, try again in %s"), retryAfter)
				h.renderAuthFormError(w, r, "login", http.StatusTooManyRequests, message)
				return
			}
			writeRateLimitResponse(w, stuffingRetryAt)
			return
		}
		if !isJSONRequest(r) {
			if message, retryAfter, locked := h.accountLockoutMessage(r, err); locked {
				if retryAfter > 0 {
					w.Header().Set("Retry-After", strconv.FormatInt(int64(retryAfter.Seconds()), 10))
				}
				h.renderAuthFormError(w, r, "login", http.StatusTooManyRequests, message)
				return
			}
			if err == server.Err2FARequired && user != nil {
				if isAdmin && h.primaryRecoveryPending != nil && h.primaryRecoveryPending(user.ID) {
					h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "Invalid username or password")
					return
				}
				partialToken, tokenErr := h.newPartialLoginToken(user, isAdmin)
				if tokenErr != nil {
					h.renderAuthFormError(w, r, "login", http.StatusInternalServerError, "Could not start the authentication step")
					return
				}
				h.setPartialSessionCookie(w, r, partialToken, h.partialSessionTTL)
				h.renderAuth2FAForm(w, r, partialToken)
				return
			}
			status := http.StatusUnauthorized
			if err == server.ErrUserNotActive || err == server.ErrEmailNotVerified {
				status = http.StatusForbidden
			}
			h.renderAuthFormError(w, r, "login", status, "Invalid username or password")
			return
		}
		switch {
		case errors.Is(err, server.ErrAccountLocked):
			message, retryAfter, _ := h.accountLockoutMessage(r, err)
			if retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(int64(retryAfter.Seconds()), 10))
			}
			respondAPIError(w, http.StatusTooManyRequests, "ACCOUNT_LOCKED", message)
		case err == server.ErrInvalidCredentials:
			respondAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password")
		case err == server.ErrUserNotActive:
			respondError(w, http.StatusForbidden, "user account is not active")
		case err == server.ErrEmailNotVerified:
			respondError(w, http.StatusForbidden, "email not verified")
		case err == server.Err2FARequired:
			if isAdmin && user != nil && h.primaryRecoveryPending != nil && h.primaryRecoveryPending(user.ID) {
				respondAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password")
				return
			}
			partialToken, tokenErr := h.newPartialLoginToken(user, isAdmin)
			if tokenErr != nil {
				respondError(w, http.StatusInternalServerError, "login failed")
				return
			}
			respondJSON(w, http.StatusOK, map[string]interface{}{"requires_2fa": true, "partial_token": partialToken})
		default:
			respondError(w, http.StatusInternalServerError, "login failed")
		}
		return
	}
	if isAdmin && h.primaryRecoveryPending != nil && h.primaryRecoveryPending(user.ID) {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "Invalid username or password")
			return
		}
		respondAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password")
		return
	}
	mustChangePassword, err := h.mustChangePassword(user)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "password status is unavailable")
		return
	}
	if err := h.auth.ResetAccountLoginLockout(user, isAdmin); err != nil {
		respondError(w, http.StatusServiceUnavailable, "account security status is unavailable")
		return
	}
	if !isJSONRequest(r) {
		session, err := h.createBrowserSession(r, user.ID, user.Username, user.Role, isAdmin)
		if err != nil {
			h.renderAuthFormError(w, r, "login", http.StatusInternalServerError, "Could not start a browser session")
			return
		}
		h.setSessionCookie(w, r, session.CookieToken, isAdmin)
		h.auth.CompletePasswordLogin(user, isAdmin)
		destination := h.userBase() + "/"
		if mustChangePassword {
			destination = h.authBase() + "/password/change-required"
		} else if isAdmin {
			destination = h.adminBase + "/"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}

	apiToken, err := h.issueLoginAPIToken(user, isAdmin)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "login failed")
		return
	}
	h.auth.CompletePasswordLogin(user, isAdmin)
	accountKind := "user"
	if isAdmin {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(h.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"token":                apiToken,
		"user":                 responseUser,
		"must_change_password": mustChangePassword,
	})
}

func (h *AuthHandlers) newPartialLoginToken(user *model.User, isAdmin bool) (string, error) {
	token, err := server.GenerateRandomToken(32)
	if err != nil {
		return "", err
	}
	ownerType := "user"
	if isAdmin {
		ownerType = "admin"
	}
	if err := h.db.CreatePartialSession(token, ownerType, user.ID, time.Now().UTC().Add(h.partialSessionTTL)); err != nil {
		return "", err
	}
	return token, nil
}

func (h *AuthHandlers) issueLoginAPIToken(user *model.User, isAdmin bool) (string, error) {
	ownerType := "user"
	if isAdmin {
		ownerType = "admin"
	}
	for attempt := 0; attempt < 5; attempt++ {
		nameSuffix, err := server.GenerateRandomToken(4)
		if err != nil {
			return "", err
		}
		var rawToken string
		if ownerType == "admin" {
			rawToken, err = server.GenerateAdminAPIToken()
		} else {
			rawToken, err = generateUserAPIToken()
		}
		if err != nil {
			return "", err
		}
		expiresAt := time.Now().UTC().Add(24 * time.Hour)
		metadata := &store.UserAPIToken{
			Name:        "login-" + nameSuffix,
			TokenPrefix: rawToken[:8],
			TokenLast4:  rawToken[len(rawToken)-4:],
			Scope:       "global",
			ExpiresAt:   &expiresAt,
			CreatedAt:   time.Now().UTC(),
		}
		if ownerType == "admin" {
			err = h.db.CreateAdminAPIToken(metadata, server.HashToken(rawToken), user.ID)
		} else {
			err = h.db.CreateUserAPIToken(metadata, server.HashToken(rawToken), user.ID)
		}
		if err == nil {
			return rawToken, nil
		}
		if !errors.Is(err, store.ErrDuplicateTokenName) {
			return "", err
		}
	}
	return "", store.ErrDuplicateTokenName
}

// LoginWith2FA handles 2FA login
// POST /api/{api_version}/server/auth/2fa
func (h *AuthHandlers) LoginWith2FA(w http.ResponseWriter, r *http.Request) {
	var req Login2FARequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.PartialToken == "" {
		if cookie, err := r.Cookie("partial_session"); err == nil {
			req.PartialToken = cookie.Value
		}
	}
	partialSession, err := h.db.GetPartialSession(req.PartialToken, time.Now().UTC())
	if err != nil {
		if !isJSONRequest(r) {
			h.clearPartialSessionCookie(w, r)
			h.renderAuthFormError(w, r, "login", http.StatusUnauthorized, "Invalid authentication code")
			return
		}
		respondError(w, http.StatusUnauthorized, "invalid 2FA code")
		return
	}

	// Verify 2FA and login
	allowlisted := h.isIPAllowlisted != nil && h.isIPAllowlisted(server.ClientIP(r))
	user, isAdmin, err := h.auth.Verify2FAForAccountWithLockoutBypass(partialSession.UserType, partialSession.UserID, req.Code, allowlisted)
	if err != nil {
		if message, retryAfter, locked := h.accountLockoutMessage(r, err); locked {
			if retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(int64(retryAfter.Seconds()), 10))
			}
			if !isJSONRequest(r) {
				h.renderAuth2FAFormStatus(w, r, req.PartialToken, http.StatusTooManyRequests, message)
				return
			}
			respondAPIError(w, http.StatusTooManyRequests, "ACCOUNT_LOCKED", message)
			return
		}
		if !isJSONRequest(r) {
			h.renderAuth2FAForm(w, r, req.PartialToken, "Invalid authentication code")
			return
		}
		respondError(w, http.StatusUnauthorized, "invalid 2FA code")
		return
	}
	if _, err := h.db.ConsumePartialSession(req.PartialToken, time.Now().UTC()); err != nil {
		if !isJSONRequest(r) {
			h.clearPartialSessionCookie(w, r)
		}
		respondError(w, http.StatusUnauthorized, "invalid 2FA code")
		return
	}
	if !isJSONRequest(r) {
		h.clearPartialSessionCookie(w, r)
	}
	var token string
	if req.OIDCSessionID != "" {
		store, ok := any(h.db).(oidcIdentityStore)
		if !ok {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		source, externalID, accountType, _, lookupErr := store.LookupExternalOIDCSession(req.OIDCSessionID)
		if lookupErr != nil {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		id, _, _, _, identityType, _, identityErr := store.LookupExternalOIDCIdentity(source, externalID)
		if identityErr != nil || id != user.ID || accountType != identityType || isAdmin != (accountType == "admin") {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		token, err = h.auth.GenerateOIDCTokenForAccount(user, req.OIDCSessionID, server.AccountKindForLogin(isAdmin))
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to generate session token")
			return
		}
	}
	mustChangePassword, err := h.mustChangePassword(user)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "password status is unavailable")
		return
	}
	if err := h.auth.ResetAccountLoginLockout(user, isAdmin); err != nil {
		respondError(w, http.StatusServiceUnavailable, "account security status is unavailable")
		return
	}
	if !isJSONRequest(r) {
		session, err := h.createBrowserSession(r, user.ID, user.Username, user.Role, isAdmin)
		if err != nil {
			h.renderAuthFormError(w, r, "login", http.StatusInternalServerError, "Could not start a browser session")
			return
		}
		h.setSessionCookie(w, r, session.CookieToken, isAdmin)
		h.auth.Record2FALogin(user, isAdmin)
		destination := h.userBase() + "/"
		if mustChangePassword {
			destination = h.authBase() + "/password/change-required"
		} else if isAdmin {
			destination = h.adminBase + "/"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}

	// API login uses the persisted opaque-token contract for both password-only
	// and second-factor completion; browser sessions are issued in the branch above.
	if req.OIDCSessionID == "" {
		token, err = h.issueLoginAPIToken(user, isAdmin)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "login failed")
			return
		}
	}
	h.auth.Record2FALogin(user, isAdmin)
	accountKind := "user"
	if isAdmin {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(h.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"token":                token,
		"user":                 responseUser,
		"must_change_password": mustChangePassword,
	})
}

// RecoveryUseRequest carries a partial login token and one recovery key.
type RecoveryUseRequest struct {
	PartialToken  string `json:"partial_token"`
	RecoveryKey   string `json:"recovery_key"`
	OIDCSessionID string `json:"oidc_session_id,omitempty"`
}

// RecoveryUse completes a login with one recovery key and its partial session.
func (h *AuthHandlers) RecoveryUse(w http.ResponseWriter, r *http.Request) {
	var request RecoveryUseRequest
	if err := decodeRequest(r, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if request.PartialToken == "" {
		if cookie, err := r.Cookie("partial_session"); err == nil {
			request.PartialToken = cookie.Value
		}
	}
	partial, err := h.db.GetPartialSession(request.PartialToken, time.Now().UTC())
	if err != nil {
		if !isJSONRequest(r) {
			h.clearPartialSessionCookie(w, r)
			http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
			return
		}
		respondError(w, http.StatusUnauthorized, "invalid recovery key")
		return
	}
	user, isAdmin, err := h.auth.GetPartialSessionAccount(partial.UserType, partial.UserID)
	if err != nil {
		if !isJSONRequest(r) {
			h.clearPartialSessionCookie(w, r)
			http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
			return
		}
		respondError(w, http.StatusUnauthorized, "invalid recovery key")
		return
	}
	remaining, err := h.db.ConsumePartialSessionRecovery(request.PartialToken, partial.UserType, partial.UserID, request.RecoveryKey, time.Now().UTC())
	if err != nil {
		h.invalidRecoveryUse(w, r, request.PartialToken)
		return
	}
	if !isJSONRequest(r) {
		h.clearPartialSessionCookie(w, r)
	}
	mustChangePassword, err := h.mustChangePassword(user)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "password status is unavailable")
		return
	}
	if !isJSONRequest(r) {
		session, err := h.createBrowserSession(r, user.ID, user.Username, user.Role, isAdmin)
		if err != nil {
			h.renderAuthFormError(w, r, "login", http.StatusInternalServerError, "Could not start a browser session")
			return
		}
		h.setSessionCookie(w, r, session.CookieToken, isAdmin)
		h.auth.Record2FALogin(user, isAdmin)
		destination := h.userBase() + "/security"
		if mustChangePassword {
			destination = h.authBase() + "/password/change-required"
		} else if isAdmin {
			destination = h.adminBase + "/" + url.PathEscape(user.Username) + "/profile/security"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	var token string
	if request.OIDCSessionID != "" {
		identityStore, ok := any(h.db).(oidcIdentityStore)
		if !ok {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		source, externalID, accountType, _, lookupErr := identityStore.LookupExternalOIDCSession(request.OIDCSessionID)
		if lookupErr != nil {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		id, _, _, _, identityType, _, identityErr := identityStore.LookupExternalOIDCIdentity(source, externalID)
		if identityErr != nil || id != user.ID || accountType != identityType || isAdmin != (accountType == "admin") {
			respondError(w, http.StatusUnauthorized, "invalid OIDC session")
			return
		}
		token, err = h.auth.GenerateOIDCTokenForAccount(user, request.OIDCSessionID, server.AccountKindForLogin(isAdmin))
	} else {
		token, err = h.issueLoginAPIToken(user, isAdmin)
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "login failed")
		return
	}
	h.auth.Record2FALogin(user, isAdmin)
	accountKind := "user"
	if isAdmin {
		accountKind = "admin"
	}
	responseUser, err := accountUserJSON(h.db, accountKind, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not encode account ID")
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"token": token, "user": responseUser, "remaining_keys": remaining,
		"must_change_password": mustChangePassword,
	})
}

func (h *AuthHandlers) invalidRecoveryUse(w http.ResponseWriter, r *http.Request, partialToken string) {
	if isJSONRequest(r) {
		respondError(w, http.StatusUnauthorized, "invalid recovery key")
		return
	}
	h.renderAuth2FAForm(w, r, partialToken, "Invalid recovery key")
}

// TwoFactorPage renders the login continuation only for a valid partial-session cookie.
func (h *AuthHandlers) TwoFactorPage(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("partial_session")
	if err != nil {
		http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
		return
	}
	if _, err := h.db.GetPartialSession(cookie.Value, time.Now().UTC()); err != nil {
		h.clearPartialSessionCookie(w, r)
		http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
		return
	}
	h.renderAuth2FAForm(w, r, cookie.Value)
}

func (h *AuthHandlers) renderAuth2FAForm(w http.ResponseWriter, r *http.Request, partialToken string, message ...string) {
	h.renderAuth2FAFormStatus(w, r, partialToken, http.StatusOK, message...)
}

func (h *AuthHandlers) renderAuth2FAFormStatus(w http.ResponseWriter, r *http.Request, partialToken string, status int, message ...string) {
	w.Header().Set("Cache-Control", "no-store")
	base := BaseTemplateData{SiteName: "Cassocial", AppVersion: appVersionString, CurrentYear: time.Now().Year(),
		MetaTitle: "Two-Factor Authentication", TwoFactorRequired: true, TwoFactorPartialToken: partialToken,
		AuthBase: h.authBase(), AdminBase: h.adminBase, APIBase: h.apiBase, UserBase: h.userBase(),
		Stats: map[string]int{}, CSRFToken: server.CSRFTokenFromContext(r)}
	if len(message) > 0 {
		base.FlashError = message[0]
	}
	if name, err := h.db.GetSetting("site_name"); err == nil && name != "" {
		base.SiteName = name
	}
	renderTemplateStatus(w, "login", base, status)
}

func (h *AuthHandlers) setPartialSessionCookie(w http.ResponseWriter, r *http.Request, token string, ttl time.Duration) {
	path := h.authBase()
	if path == "" {
		path = "/server/auth"
	}
	maxAge := int(ttl.Seconds())
	http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: token, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context()), SameSite: http.SameSiteStrictMode})
}

func (h *AuthHandlers) clearPartialSessionCookie(w http.ResponseWriter, r *http.Request) {
	path := h.authBase()
	if path == "" {
		path = "/server/auth"
	}
	http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context()), SameSite: http.SameSiteStrictMode})
}

// Logout handles user logout
// POST /api/{api_version}/server/auth/logout
func (h *AuthHandlers) Logout(w http.ResponseWriter, r *http.Request) {
	isAPIRequest := strings.HasPrefix(r.URL.Path, "/api/")
	if isAPIRequest {
		if header := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(header, "Bearer ") {
			rawToken := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
			if strings.HasPrefix(rawToken, "adm_") || strings.HasPrefix(rawToken, "usr_") {
				token, err := h.db.LookupAPIToken(server.HashToken(rawToken))
				if err == nil {
					if _, err := h.db.DeleteAPITokenByID(token.ID); err != nil {
						respondError(w, http.StatusServiceUnavailable, "could not revoke API token")
						return
					}
				} else if !errors.Is(err, store.ErrAPITokenRevoked) && !errors.Is(err, store.ErrAPITokenExpired) {
					respondError(w, http.StatusServiceUnavailable, "could not revoke API token")
					return
				} else if token != nil {
					if _, err := h.db.DeleteAPITokenByID(token.ID); err != nil {
						respondError(w, http.StatusServiceUnavailable, "could not revoke API token")
						return
					}
				}
			} else if claims, err := h.auth.ValidateToken(rawToken); err == nil && claims.OIDCSessionID != "" {
				h.deleteOIDCLogoutSession(claims.OIDCSessionID)
			}
		}
		respondJSON(w, http.StatusOK, map[string]interface{}{"message": "logged out successfully"})
		return
	}

	switch {
	case r.URL.Path == "/server/auth/logout":
		var externalLogout *oidcLogoutSession
		for _, target := range []struct {
			cookieName string
			userType   string
			message    string
		}{
			{cookieName: "admin_session", userType: "admin", message: "Could not revoke admin session"},
			{cookieName: "user_session", userType: "user", message: "Could not revoke user session"},
		} {
			cookie, err := r.Cookie(target.cookieName)
			if err != nil || cookie.Value == "" {
				continue
			}
			logoutSession := h.lookupOIDCLogoutSession(cookie.Value)
			if h.sessions == nil || h.sessions.DestroyTypedSession(cookie.Value, target.userType) != nil {
				http.Error(w, target.message, http.StatusServiceUnavailable)
				return
			}
			if logoutSession != nil {
				h.deleteOIDCLogoutSession(cookie.Value)
				externalLogout = logoutSession
			}
		}
		for _, name := range []string{"admin_session", "user_session"} {
			http.SetCookie(w, expiredSessionCookie(name, r))
		}
		if externalLogout != nil && h.redirectExternalLogout(w, r, *externalLogout) {
			return
		}
	case h.adminBase != "" && strings.HasPrefix(r.URL.Path, h.adminBase+"/"):
		cookie, err := r.Cookie("admin_session")
		if err != nil || cookie.Value == "" || h.sessions == nil {
			http.Error(w, "Could not revoke admin session", http.StatusServiceUnavailable)
			return
		}
		logoutSession := h.lookupOIDCLogoutSession(cookie.Value)
		if err := h.sessions.DestroyTypedSession(cookie.Value, "admin"); err != nil {
			http.Error(w, "Could not revoke admin session", http.StatusServiceUnavailable)
			return
		}
		h.deleteOIDCLogoutSession(cookie.Value)
		http.SetCookie(w, expiredSessionCookie("admin_session", r))
		if logoutSession != nil && h.redirectExternalLogout(w, r, *logoutSession) {
			return
		}
	case strings.HasPrefix(r.URL.Path, "/users/"):
		cookie, err := r.Cookie("user_session")
		if err != nil || cookie.Value == "" || h.sessions == nil {
			http.Error(w, "Could not revoke user session", http.StatusServiceUnavailable)
			return
		}
		logoutSession := h.lookupOIDCLogoutSession(cookie.Value)
		if err := h.sessions.DestroyTypedSession(cookie.Value, "user"); err != nil {
			http.Error(w, "Could not revoke user session", http.StatusServiceUnavailable)
			return
		}
		h.deleteOIDCLogoutSession(cookie.Value)
		http.SetCookie(w, expiredSessionCookie("user_session", r))
		if logoutSession != nil && h.redirectExternalLogout(w, r, *logoutSession) {
			return
		}
	default:
		http.Error(w, "Unsupported logout route", http.StatusBadRequest)
		return
	}
	if isJSONRequest(r) {
		respondJSON(w, http.StatusOK, map[string]string{"message": "logged out successfully"})
		return
	}
	http.Redirect(w, r, h.authBase()+"/login", http.StatusSeeOther)
}

func expiredSessionCookie(name string, r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
		HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode,
	}
}

func isJSONRequest(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

func (h *AuthHandlers) createBrowserSession(r *http.Request, userID, username, role string, admin bool) (*server.Session, error) {
	return h.createBrowserSessionWithAuthMethod(r, userID, username, role, admin, "password")
}

func (h *AuthHandlers) createBrowserSessionWithAuthMethod(r *http.Request, userID, username, role string, admin bool, authMethod string) (*server.Session, error) {
	if h.sessions == nil {
		return nil, fmt.Errorf("persistent browser sessions are unavailable")
	}
	userType := "user"
	if admin {
		userType = "admin"
	}
	ipAddress := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ipAddress = host
	}
	return h.sessions.CreateTypedSessionWithAuthMethod(userID, userType, username, role, ipAddress, r.UserAgent(), authMethod)
}

func (h *AuthHandlers) createBrowserSessionWithSource(r *http.Request, userID, username, role string, admin bool, source, idpSID, idpSub string) (*server.Session, error) {
	if h.sessions == nil {
		return nil, fmt.Errorf("persistent browser sessions are unavailable")
	}
	userType := "user"
	if admin {
		userType = "admin"
	}
	ipAddress := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ipAddress = host
	}
	return h.sessions.CreateTypedSessionWithSource(userID, userType, username, role, ipAddress, r.UserAgent(), "password", source, idpSID, idpSub)
}

func (h *AuthHandlers) setSessionCookie(w http.ResponseWriter, r *http.Request, sessionID string, admin bool) {
	cookie := &http.Cookie{Name: "user_session", Value: sessionID, Path: "/", MaxAge: 7 * 24 * 60 * 60, HttpOnly: true, Secure: server.IsSecureRequest(r), SameSite: http.SameSiteStrictMode}
	if admin {
		cookie.Name = "admin_session"
		cookie.MaxAge = 30 * 24 * 60 * 60
	}
	http.SetCookie(w, cookie)
}

func (h *AuthHandlers) authBase() string {
	if h.adminBase == "" {
		return "/server/auth"
	}
	return "/server/auth"
}

func (h *AuthHandlers) userBase() string { return "/users" }

func (h *AuthHandlers) accountLockoutMessage(r *http.Request, err error) (string, time.Duration, bool) {
	var lockedErr *server.AccountLockedError
	if !errors.As(err, &lockedErr) {
		return "", 0, false
	}
	if lockedErr.Permanent || lockedErr.LockedUntil == nil {
		return h.translateAuthText(r, "auth.account_locked_permanent", "This account is locked. Reset the password or contact an administrator."), 0, true
	}
	remaining := time.Until(*lockedErr.LockedUntil).Round(time.Second)
	if remaining < time.Second {
		remaining = time.Second
	}
	message := fmt.Sprintf(h.translateAuthText(r, "auth.account_locked_retry", "Too many attempts, try again in %s"), remaining)
	return message, remaining, true
}

func (h *AuthHandlers) renderAuthFormError(w http.ResponseWriter, r *http.Request, page string, status int, message string) {
	siteName := "Cassocial"
	if name, err := h.db.GetSetting("site_name"); err == nil && name != "" {
		siteName = name
	}
	metaTitle := "Sign in"
	if page == "register" {
		metaTitle = "Create Account"
	}
	if page == "forgot_password" {
		metaTitle = "Reset Password"
	}
	if page == "forgot_username" {
		metaTitle = h.translateAuthText(r, "auth.username_reminder.title", "Username reminder")
	}
	if page == "reset_password" {
		metaTitle = "Choose a New Password"
	}
	base := BaseTemplateData{SiteName: siteName, AppVersion: appVersionString, CurrentYear: time.Now().Year(),
		MetaTitle: metaTitle, FlashError: message, FormUsername: r.FormValue("username"),
		FormEmail: r.FormValue("email"), RegistrationEnabled: h.publicRegistrationEnabled(), AdminBase: h.adminBase,
		AuthBase: h.authBase(), APIBase: h.apiBase, UserBase: h.userBase(),
		Token: r.FormValue("token"), CSRFToken: server.CSRFTokenFromContext(r), Stats: map[string]int{"TotalUsers": 0, "TotalProfiles": 0, "TotalLinks": 0, "TotalRequests": 0, "TotalViews": 0, "TotalClicks": 0}}
	if h.templateData != nil {
		localized := h.templateData(r)
		base.Lang = localized.Lang
		base.T = localized.T
	}
	renderTemplateStatus(w, page, base, status)
}

func (h *AuthHandlers) renderAuthFormSuccess(w http.ResponseWriter, r *http.Request, page, message string) {
	metaTitle := "Reset Password"
	if page == "forgot_username" {
		metaTitle = h.translateAuthText(r, "auth.username_reminder.title", "Username reminder")
		message = h.translateAuthText(r, "auth.username_reminder.generic", "If the email is registered and verified, a username reminder will be sent.")
	}
	base := BaseTemplateData{SiteName: "Cassocial", AppVersion: appVersionString, CurrentYear: time.Now().Year(),
		MetaTitle: metaTitle, FlashSuccess: message, FormEmail: r.FormValue("email"),
		AuthBase: h.authBase(), AdminBase: h.adminBase, APIBase: h.apiBase, UserBase: h.userBase(),
		Stats: map[string]int{}, CSRFToken: server.CSRFTokenFromContext(r)}
	if name, err := h.db.GetSetting("site_name"); err == nil && name != "" {
		base.SiteName = name
	}
	if h.templateData != nil {
		localized := h.templateData(r)
		base.Lang = localized.Lang
		base.T = localized.T
	}
	renderTemplate(w, page, base)
}

func (h *AuthHandlers) translateAuthText(r *http.Request, key, fallback string) string {
	if h.templateData == nil {
		return fallback
	}
	if translated := h.templateData(r).T(key); translated != "" && translated != key {
		return translated
	}
	return fallback
}

// RefreshToken handles token refresh
// POST /api/{api_version}/server/auth/refresh
func (h *AuthHandlers) RefreshToken(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		respondError(w, http.StatusBadRequest, "bearer tokens cannot be refreshed")
		return
	}
	if h.sessions == nil {
		respondError(w, http.StatusServiceUnavailable, "browser sessions are unavailable")
		return
	}
	var cookieName, userType, sessionID string
	for _, candidate := range []struct {
		name     string
		typeName string
	}{{"admin_session", "admin"}, {"user_session", "user"}} {
		for _, cookie := range r.Cookies() {
			if cookie.Name != candidate.name {
				continue
			}
			if cookieName != "" {
				respondError(w, http.StatusBadRequest, "exactly one browser session is required")
				return
			}
			cookieName, userType, sessionID = candidate.name, candidate.typeName, cookie.Value
		}
	}
	if cookieName == "" || sessionID == "" {
		respondError(w, http.StatusUnauthorized, "a valid browser session is required")
		return
	}
	session, err := h.sessions.RotateTypedSession(sessionID, userType)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "invalid or expired browser session")
		return
	}
	h.setSessionCookie(w, r, session.CookieToken, userType == "admin")
	respondJSON(w, http.StatusOK, map[string]interface{}{"expires_at": session.ExpiresAt})
}

// ForgotPassword handles forgot password request
// POST /api/{api_version}/server/auth/password/forgot
func (h *AuthHandlers) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req ForgotPasswordRequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Per AI.md PART 18: with no working SMTP, password reset is a hidden/
	// disabled feature — never attempt to generate or send a reset link.
	if !h.mailer.IsEnabled() {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "forgot_password", http.StatusServiceUnavailable, "Password reset is unavailable. Contact the server operator.")
			return
		}
		respondError(w, http.StatusServiceUnavailable, "password reset is unavailable: contact the administrator")
		return
	}

	resetURL := h.requestPublicURL(r, h.authBase()+"/password/reset")
	var token string
	var err error
	if resetURL != "" {
		token, err = h.auth.RequestPasswordReset(req.Email)
	}
	if err != nil || token == "" {
		// Don't reveal if email exists or not
		if !isJSONRequest(r) {
			h.renderAuthFormSuccess(w, r, "forgot_password", "If this email is registered, reset instructions will be sent.")
			return
		}
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"message": "if the email exists, a password reset link has been sent",
		})
		return
	}

	if user, uerr := h.auth.GetUserByEmail(req.Email); uerr == nil {
		link := resetURL + "/" + url.PathEscape(token)
		if serr := h.mailer.SendPasswordResetWithTTL(user.Email, user.Username, link, h.auth.PasswordResetTTL()); serr != nil {
			log.Printf("failed to send password reset email to %s: %v", user.Email, serr)
		}
	}

	if !isJSONRequest(r) {
		h.renderAuthFormSuccess(w, r, "forgot_password", "If this email is registered, reset instructions will be sent.")
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "password reset link has been sent to your email",
	})
}

// ForgotUsername sends a username reminder only to a verified matching address.
func (h *AuthHandlers) ForgotUsername(w http.ResponseWriter, r *http.Request) {
	var req ForgotUsernameRequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if h.mailer.IsEnabled() {
		if user, err := h.auth.GetUserByEmail(req.Email); err == nil && user.EmailVerified {
			language := "en"
			if h.templateData != nil {
				language = h.templateData(r).Lang
			}
			customBody := ""
			if h.customEmailTemplate != nil {
				if body, templateErr := h.customEmailTemplate("username_reminder"); templateErr == nil {
					customBody = body
				}
			}
			if err := h.mailer.SendUsernameReminder(user.Email, user.Username, language, customBody); err != nil {
				log.Printf("failed to send username reminder: %v", err)
			}
		}
	}
	if !isJSONRequest(r) {
		h.renderAuthFormSuccess(w, r, "forgot_username", h.translateAuthText(r, "auth.username_reminder.generic", "If the email is registered and verified, a username reminder will be sent."))
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]interface{}{
		"message": "if the email is registered and verified, a username reminder will be sent",
	})
}

// ResetPassword handles password reset
// POST /api/{api_version}/server/auth/password/reset
func (h *AuthHandlers) ResetPassword(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("token") != "" {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
	}
	var req ResetPasswordRequest
	if err := decodeRequest(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if pathToken := r.PathValue("token"); pathToken != "" {
		req.Token = pathToken
	}
	if req.PasswordConfirm != "" && req.Password != req.PasswordConfirm {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "reset_password", http.StatusBadRequest, "Passwords do not match")
		} else {
			respondError(w, http.StatusBadRequest, "password confirmation does not match")
		}
		return
	}

	// Resolve the user before the token is consumed, so a confirmation email
	// can be sent after a successful reset.
	userID, _ := h.auth.ValidatePasswordResetToken(req.Token)

	// Reset password
	err := h.auth.ResetPassword(req.Token, req.Password)
	if err != nil {
		if !isJSONRequest(r) {
			h.renderAuthFormError(w, r, "reset_password", http.StatusBadRequest, "Invalid or expired reset link")
			return
		}
		switch err {
		case server.ErrInvalidToken:
			respondError(w, http.StatusBadRequest, "invalid or expired reset token")
		case server.ErrWeakPassword:
			respondError(w, http.StatusBadRequest, err.Error())
		default:
			if errors.Is(err, server.ErrPasswordRecentlyUsed) {
				respondError(w, http.StatusUnprocessableEntity, err.Error())
			} else {
				respondError(w, http.StatusInternalServerError, "failed to reset password")
			}
		}
		return
	}

	if h.mailer.IsEnabled() && userID != "" {
		if user, uerr := h.auth.GetUserByID(userID); uerr == nil {
			if serr := h.mailer.SendNotification(user.Email, user.Username,
				"Your Password Was Changed", "Your password was just changed. If this wasn't you, contact the administrator immediately.",
				"warning", 1); serr != nil {
				log.Printf("failed to send password-changed email to %s: %v", user.Email, serr)
			}
		}
	}

	if !isJSONRequest(r) {
		http.Redirect(w, r, h.authBase()+"/login?password_reset=1", http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "password reset successfully",
	})
}

// VerifyEmail serves the confirmation page and consumes email verification tokens.
func (h *AuthHandlers) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	apiRequest := strings.HasPrefix(r.URL.Path, "/api/")
	if r.Method == http.MethodGet && !apiRequest {
		token := r.PathValue("code")
		valid, err := h.auth.EmailVerificationTokenValid(token)
		if err != nil {
			renderFallbackError(w, r, http.StatusInternalServerError)
			return
		}
		if !valid {
			renderFallbackError(w, r, http.StatusNotFound)
			return
		}
		base := BaseTemplateData{SiteName: "Cassocial", CurrentYear: time.Now().Year(), AuthBase: h.authBase()}
		if h.templateData != nil {
			base = h.templateData(r)
		}
		base.MetaTitle = base.T("auth.verify_email")
		base.MetaRobots = "noindex, nofollow"
		base.Token = token
		base.CSRFToken = server.CSRFTokenFromContext(r)
		renderTemplateStatusRequest(w, r, "verify_email", base, http.StatusOK)
		return
	}

	token := ""
	if r.PathValue("code") != "" {
		token = r.PathValue("code")
	} else if apiRequest {
		var request struct {
			Token string `json:"token"`
		}
		if err := decodeRequest(r, &request); err == nil {
			token = request.Token
		}
	} else {
		if err := r.ParseForm(); err == nil {
			token = r.FormValue("token")
		}
	}
	if err := h.auth.VerifyEmail(token); err != nil {
		if errors.Is(err, server.ErrInvalidVerificationToken) || token == "" {
			if apiRequest {
				respondAPIError(w, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", "invalid verification token")
			} else {
				renderFallbackError(w, r, http.StatusNotFound)
			}
			return
		}
		if apiRequest {
			respondError(w, http.StatusInternalServerError, "failed to verify email")
		} else {
			renderFallbackError(w, r, http.StatusInternalServerError)
		}
		return
	}
	if apiRequest {
		respondJSON(w, http.StatusOK, map[string]interface{}{"verified": true})
		return
	}
	http.Redirect(w, r, h.authBase()+"/login?verified=1", http.StatusSeeOther)
}

// sendTwoFactorStateEmail notifies the user of a 2FA state change. Errors are
// logged, never returned — 2FA enable/disable must not fail on email issues.
func (h *AuthHandlers) sendTwoFactorStateEmail(userID, title, message string) {
	if !h.mailer.IsEnabled() {
		return
	}
	user, err := h.auth.GetUserByID(userID)
	if err != nil {
		return
	}
	if err := h.mailer.SendNotification(user.Email, user.Username, title, message, "warning", 1); err != nil {
		log.Printf("failed to send 2FA state-change email to %s: %v", user.Email, err)
	}
}

// Enable2FA handles enabling 2FA for the authenticated user
// POST /api/{api_version}/server/auth/2fa/enable
func (h *AuthHandlers) Enable2FA(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// Get user
	user, err := h.auth.GetUserByID(userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	// Check if 2FA is already enabled
	if user.TwoFactorEnabled {
		respondError(w, http.StatusBadRequest, "2FA is already enabled")
		return
	}

	// Generate 2FA secret
	setup, err := h.auth.Generate2FASecret(user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to generate 2FA secret")
		return
	}

	respondJSON(w, http.StatusOK, Enable2FAResponse{
		Secret: setup.Secret,
		QRCode: setup.QRCodeURL,
	})
}

// Verify2FA handles verifying and enabling 2FA
// POST /api/{api_version}/server/auth/2fa/verify
func (h *AuthHandlers) Verify2FA(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req Verify2FARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Enable 2FA: verifies TOTP code, stores secret, generates and stores backup code hashes
	backupCodes, err := h.auth.Enable2FA(userID, req.Secret, req.Code)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid 2FA code")
		return
	}

	h.sendTwoFactorStateEmail(userID, "Two-Factor Authentication Enabled",
		"Two-factor authentication was just enabled on your account. If this wasn't you, contact the administrator immediately.")

	// backup_codes are shown to the user exactly once
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message":      "2FA enabled successfully",
		"backup_codes": backupCodes,
	})
}

// Disable2FA handles disabling 2FA for the authenticated user
// POST /api/{api_version}/server/auth/2fa/disable
func (h *AuthHandlers) Disable2FA(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req Verify2FARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Get user
	user, err := h.auth.GetUserByID(userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	// Verify 2FA code before disabling
	valid, err := h.auth.Verify2FACode(user, req.Code)
	if err != nil || !valid {
		respondError(w, http.StatusBadRequest, "invalid 2FA code")
		return
	}

	// Disable 2FA
	err = h.auth.Disable2FA(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to disable 2FA")
		return
	}

	h.sendTwoFactorStateEmail(userID, "Two-Factor Authentication Disabled",
		"Two-factor authentication was just removed from your account. If this wasn't you, contact the administrator immediately.")

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "2FA disabled successfully",
	})
}

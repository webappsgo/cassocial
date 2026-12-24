package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	"golang.org/x/text/unicode/norm"
)

// randReaderAuth is the source of random bytes for generateRandomString.
// Replaced in tests to inject failures.
var randReaderAuth io.Reader = rand.Reader

var (
	ErrInvalidCredentials       = errors.New("invalid credentials")
	ErrUserNotFound             = errors.New("user not found")
	ErrUserNotActive            = errors.New("user account is not active")
	ErrEmailNotVerified         = errors.New("email not verified")
	ErrUsernameExists           = errors.New("username already exists")
	ErrInvalidUsername          = errors.New("username is invalid")
	ErrEmailExists              = errors.New("email already exists")
	ErrInvalidEmail             = errors.New("email is invalid")
	ErrWeakPassword             = errors.New("password does not meet requirements")
	ErrInvalidToken             = errors.New("invalid or expired token")
	Err2FARequired              = errors.New("two-factor authentication required")
	ErrAccountLocked            = errors.New("account is locked")
	ErrInvalidVerificationToken = errors.New("invalid verification token")
)

type passwordRecentlyUsedError struct{}

func (passwordRecentlyUsedError) Error() string { return "Password was used recently" }

var ErrPasswordRecentlyUsed error = passwordRecentlyUsedError{}

// Auth handles authentication operations
type Auth struct {
	db                        *store.DB
	jwtSecret                 []byte
	emailVerificationRequired bool
	usernameBlocklistExtra    []string
	defaultUserRole           string
	passwordPolicy            *config.PasswordPolicyConfig
	passwordResetTTL          time.Duration
	encryptionKey             []byte
	accountLockoutMu          sync.RWMutex
	accountLockoutPolicy      store.AccountLockoutPolicy
}

// SetEncryptionKey configures encrypted authenticator credential access.
func (a *Auth) SetEncryptionKey(key []byte) {
	a.encryptionKey = append([]byte(nil), key...)
}

// SetPasswordPolicy applies the server's normalized password policy.
func (a *Auth) SetPasswordPolicy(policy config.PasswordPolicyConfig) {
	copy := policy
	a.passwordPolicy = &copy
}

// SetEmailVerificationRequired applies the SMTP-gated registration policy.
func (a *Auth) SetEmailVerificationRequired(required bool) {
	a.emailVerificationRequired = required
}

// EmailVerificationRequired reports whether new accounts must verify email.
func (a *Auth) EmailVerificationRequired() bool {
	return a.emailVerificationRequired
}

// SetUsernameBlocklistExtra applies operator-defined regular-user name blocks.
func (a *Auth) SetUsernameBlocklistExtra(extra []string) {
	a.usernameBlocklistExtra = append([]string(nil), extra...)
}

// SetDefaultUserRole sets the role assigned to public registrations.
func (a *Auth) SetDefaultUserRole(role string) {
	if strings.TrimSpace(role) != "" {
		a.defaultUserRole = strings.TrimSpace(role)
	}
}

// JWTClaims represents the JWT token claims
type JWTClaims struct {
	UserID        string `json:"user_id"`
	Username      string `json:"username"`
	Role          string `json:"role"`
	AccountType   string `json:"account_type,omitempty"`
	OIDCSessionID string `json:"oidc_session_id,omitempty"`
	jwt.RegisteredClaims
}

func (claims *JWTClaims) AccountKind() string {
	if claims == nil {
		return ""
	}
	if claims.AccountType == "user" || claims.AccountType == "admin" {
		return claims.AccountType
	}
	if claims.Role == "admin" {
		return "admin"
	}
	return "user"
}

// PasswordRequirements stores password validation rules
type PasswordRequirements struct {
	MinLength      int
	RequireUpper   bool
	RequireLower   bool
	RequireNumber  bool
	RequireSpecial bool
}

// NewAuth creates a new Auth instance
func NewAuth(db *store.DB, jwtSecret string) *Auth {
	if jwtSecret == "" {
		// Generate a random secret if none provided
		jwtSecret = generateRandomString(32)
	}
	return &Auth{
		db:               db,
		jwtSecret:        []byte(jwtSecret),
		passwordResetTTL: PasswordResetTokenExpiry,
		accountLockoutPolicy: store.AccountLockoutPolicy{
			SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
			HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
			PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
		},
	}
}

func (a *Auth) ConfigureAccountLockout(settings config.AccountLockoutConfig) {
	if err := settings.Normalize(); err != nil {
		return
	}
	softWindow, err1 := time.ParseDuration(settings.SoftLockWindow)
	softDuration, err2 := time.ParseDuration(settings.SoftLockDuration)
	hardWindow, err3 := time.ParseDuration(settings.HardLockWindow)
	hardDuration, err4 := time.ParseDuration(settings.HardLockDuration)
	permanentWindow, err5 := time.ParseDuration(settings.PermanentLockWindow)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		return
	}
	policy := store.AccountLockoutPolicy{
		SoftAttempts: settings.SoftLockAttempts, SoftWindow: softWindow, SoftDuration: softDuration,
		HardAttempts: settings.HardLockAttempts, HardWindow: hardWindow, HardDuration: hardDuration,
		PermanentAttempts: settings.PermanentLockAttempts, PermanentWindow: permanentWindow,
	}
	a.accountLockoutMu.Lock()
	a.accountLockoutPolicy = policy
	a.accountLockoutMu.Unlock()
}

func (a *Auth) accountLockoutPolicySnapshot() store.AccountLockoutPolicy {
	a.accountLockoutMu.RLock()
	defer a.accountLockoutMu.RUnlock()
	return a.accountLockoutPolicy
}

type AccountLockedError struct {
	LockedUntil *time.Time
	Permanent   bool
}

func (err *AccountLockedError) Error() string { return ErrAccountLocked.Error() }
func (err *AccountLockedError) Unwrap() error { return ErrAccountLocked }

// SetPasswordResetTTL applies the configured one-time reset-link lifetime.
func (a *Auth) SetPasswordResetTTL(ttl time.Duration) {
	if ttl > 0 {
		a.passwordResetTTL = ttl
	}
}

// PasswordResetTTL returns the active password reset-link lifetime.
func (a *Auth) PasswordResetTTL() time.Duration {
	if a.passwordResetTTL <= 0 {
		return PasswordResetTokenExpiry
	}
	return a.passwordResetTTL
}

// Register creates a new user account
func (a *Auth) Register(username, email, password string) (*model.User, error) {
	username = strings.ToLower(norm.NFKC.String(strings.TrimSpace(username)))
	username = strings.TrimPrefix(username, "@")
	if len(username) < 2 || len(username) > 39 || !regularUsernamePattern.MatchString(username) || strings.Contains(username, "--") {
		return nil, ErrInvalidUsername
	}
	if IsReservedName(username) || IsBlockedUsername(username, a.usernameBlocklistExtra) {
		return nil, ErrUsernameExists
	}
	email = strings.ToLower(norm.NFKC.String(strings.TrimSpace(email)))
	address, emailErr := mail.ParseAddress(email)
	if emailErr != nil || address.Address != email || strings.Count(email, "@") != 1 || len(email) > 320 {
		return nil, ErrInvalidEmail
	}
	// Validate password requirements
	if err := a.ValidatePassword(password); err != nil {
		return nil, err
	}

	// Check if username exists
	exists, err := a.usernameExists(username)
	if err != nil {
		return nil, fmt.Errorf("failed to check username: %w", err)
	}
	if exists {
		return nil, ErrUsernameExists
	}

	// Check if email exists
	exists, err = a.emailExists(email)
	if err != nil {
		return nil, fmt.Errorf("failed to check email: %w", err)
	}
	if exists {
		return nil, ErrEmailExists
	}

	// Hash password using Argon2id
	passwordHash, err := HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	emailVerified := !a.emailVerificationRequired

	// Create user
	user := &model.User{
		Username:         username,
		Email:            email,
		PasswordHash:     passwordHash,
		Role:             a.registrationRole(),
		Status:           model.StatusActive,
		EmailVerified:    emailVerified,
		TwoFactorEnabled: false,
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}

	// Validate user model
	if err := user.Validate(); err != nil {
		return nil, err
	}
	roleID, err := a.db.ServerRoleID(user.Role)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve user role: %w", err)
	}

	keyType, err := a.db.AccountKeyType("user")
	if err != nil {
		return nil, fmt.Errorf("inspect user account key: %w", err)
	}
	values := []any{user.Username, user.Email, user.PasswordHash, user.Role, roleID, user.Status,
		a.db.BindTime(user.CreatedAt), a.db.BindTime(user.UpdatedAt), user.EmailVerified, a.db.BindTime(user.CreatedAt)}
	if keyType == store.AccountKeyInteger && (a.db.Driver == "postgres" || a.db.Driver == "pgx") {
		query := `INSERT INTO users (username, email, password_hash, role, role_id, status, created_at, updated_at, email_verified, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`
		err = a.db.QueryRowR(query, values...).Scan(&user.ID)
	} else if keyType == store.AccountKeyInteger {
		query := `INSERT INTO users (username, email, password_hash, role, role_id, status, created_at, updated_at, email_verified, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		var result sql.Result
		result, err = a.db.ExecR(query, values...)
		if err == nil {
			var id int64
			id, err = result.LastInsertId()
			user.ID = strconv.FormatInt(id, 10)
		}
	} else {
		userID := generateUUID()
		user.ID = userID
		_, err = a.db.ExecR(`INSERT INTO users (id, username, email, password_hash, role, role_id, status, created_at, updated_at, email_verified, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, append([]any{userID}, values...)...)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	return user, nil
}

func (a *Auth) registrationRole() string {
	if a.defaultUserRole != "" {
		return a.defaultUserRole
	}
	return model.RoleUser
}

// AuthenticatePassword validates password credentials and reports the account
// type without issuing a browser, JWT, or API credential.
func (a *Auth) AuthenticatePassword(username, password string) (*model.User, bool, error) {
	return a.AuthenticatePasswordWithLockoutBypass(username, password, false)
}

func (a *Auth) AuthenticatePasswordWithLockoutBypass(username, password string, bypassLockout bool) (*model.User, bool, error) {
	user, userErr := a.GetUserByUsernameOrEmail(username)
	if userErr == nil {
		correct := VerifyPassword(password, user.PasswordHash)
		if !bypassLockout {
			if lockoutErr := a.accountLockoutError("user", user.ID); lockoutErr != nil {
				return user, false, lockoutErr
			}
		}
		if correct {
			if !user.IsActive() {
				if !bypassLockout {
					if err := a.recordAccountLoginFailure("user", user.ID); err != nil {
						return nil, false, err
					}
				}
				return nil, false, ErrUserNotActive
			}
			if a.emailVerificationRequired && !user.EmailVerified {
				if !bypassLockout {
					if err := a.recordAccountLoginFailure("user", user.ID); err != nil {
						return nil, false, err
					}
				}
				return nil, false, ErrEmailNotVerified
			}
			mfaEnabled, mfaErr := a.db.HasActiveMFA("user", user.ID)
			if mfaErr != nil {
				return nil, false, fmt.Errorf("failed to check MFA credentials: %w", mfaErr)
			}
			if mfaEnabled {
				return user, false, Err2FARequired
			}
			return user, false, nil
		}
		if !bypassLockout {
			if err := a.recordAccountLoginFailure("user", user.ID); err != nil {
				return nil, false, err
			}
		}
	}
	if userErr != nil && userErr != ErrUserNotFound && userErr != sql.ErrNoRows {
		return nil, false, fmt.Errorf("failed to get user: %w", userErr)
	}

	admin, adminErr := a.serverAdminByUsernameOrEmail(username)
	if adminErr != nil {
		if adminErr != sql.ErrNoRows && adminErr != ErrUserNotFound {
			return nil, false, fmt.Errorf("failed to get administrator: %w", adminErr)
		}
		return nil, false, ErrInvalidCredentials
	}
	correct := VerifyPassword(password, admin.PasswordHash)
	if !bypassLockout {
		if lockoutErr := a.accountLockoutError("admin", admin.ID); lockoutErr != nil {
			return serverAdminAsUser(admin), true, lockoutErr
		}
	}
	if !correct {
		if !bypassLockout {
			if err := a.recordAccountLoginFailure("admin", admin.ID); err != nil {
				return nil, false, err
			}
		}
		return nil, false, ErrInvalidCredentials
	}
	if a.pendingSetupAdmin(admin.ID) {
		return nil, false, ErrInvalidCredentials
	}
	adminUser := serverAdminAsUser(admin)
	adminMFAEnabled, mfaErr := a.db.HasActiveMFA("admin", admin.ID)
	if mfaErr != nil {
		return nil, false, fmt.Errorf("failed to check administrator MFA credentials: %w", mfaErr)
	}
	if adminMFAEnabled {
		return adminUser, true, Err2FARequired
	}
	return adminUser, true, nil
}

// CompletePasswordLogin records a successful login after the caller has
// successfully created the credential for its transport.
func (a *Auth) CompletePasswordLogin(user *model.User, isAdmin bool) {
	user.UpdateLastLogin()
	if isAdmin {
		a.updateServerAdminLastLogin(user.ID)
		return
	}
	a.recordUserLogin(user.ID, "success")
	if err := a.updateLastLogin(user.ID); err != nil {
		log.Printf("update last login for user %q: %v", user.ID, err)
	}
}

// Login authenticates a user and returns a JWT token.
func (a *Auth) Login(username, password string) (string, *model.User, error) {
	user, isAdmin, err := a.AuthenticatePassword(username, password)
	if err != nil {
		return "", user, err
	}
	if err := a.ResetAccountLoginLockout(user, isAdmin); err != nil {
		return "", nil, fmt.Errorf("reset account login lockout: %w", err)
	}
	token, err := a.GenerateTokenForAccount(user, AccountKindForLogin(isAdmin))
	if err != nil {
		if !isAdmin {
			a.recordUserLogin(user.ID, "failed")
		}
		return "", nil, fmt.Errorf("failed to generate token: %w", err)
	}
	a.CompletePasswordLogin(user, isAdmin)
	return token, user, nil
}

func (a *Auth) recordUserLogin(userID, result string) {
	if err := a.db.RecordUserActivity(userID, "login", result, time.Now().UTC()); err != nil {
		log.Printf("record user login activity for %q: %v", userID, err)
	}
}

func (a *Auth) accountLockoutError(kind, accountID string) error {
	policy := a.accountLockoutPolicySnapshot()
	state, err := a.db.AccountLoginLockout(kind, accountID, policy.PermanentAttempts)
	if err != nil {
		return fmt.Errorf("check account lockout: %w", err)
	}
	if state.Permanent || (state.LockedUntil != nil && state.LockedUntil.After(time.Now().UTC())) {
		return &AccountLockedError{LockedUntil: state.LockedUntil, Permanent: state.Permanent}
	}
	return nil
}

func (a *Auth) recordAccountLoginFailure(kind, accountID string) error {
	state, err := a.db.RecordAccountLoginFailure(context.Background(), kind, accountID, time.Now().UTC(), a.accountLockoutPolicySnapshot())
	if err != nil {
		return fmt.Errorf("record failed account login: %w", err)
	}
	if state.Permanent || state.LockedUntil != nil {
		return &AccountLockedError{LockedUntil: state.LockedUntil, Permanent: state.Permanent}
	}
	return nil
}

func (a *Auth) ResetAccountLoginLockout(user *model.User, isAdmin bool) error {
	if user == nil {
		return errors.New("account is required to reset login lockout")
	}
	kind := "user"
	if isAdmin {
		kind = "admin"
	}
	if err := a.db.ResetAccountLoginLockout(context.Background(), kind, user.ID); err != nil {
		return fmt.Errorf("reset %s account login lockout: %w", kind, err)
	}
	return nil
}

// LoginWith2FA authenticates a user with 2FA code
func (a *Auth) LoginWith2FA(userID, code string) (string, *model.User, error) {
	user, err := a.GetUserByID(userID)
	if err != nil {
		admin, adminErr := a.db.GetServerAdminByID(userID)
		if adminErr != nil {
			return "", nil, err
		}
		user = serverAdminAsUser(admin)
		return a.loginWith2FAAccount(user, true, code)
	}
	isAdmin, _ := a.IsServerAdmin(userID)
	return a.loginWith2FAAccount(user, isAdmin, code)
}

// LoginWith2FAForAccount authenticates the exact account type named by a trusted challenge.
func (a *Auth) LoginWith2FAForAccount(userType, userID, code string) (string, *model.User, error) {
	user, isAdmin, err := a.Verify2FAForAccount(userType, userID, code)
	if err != nil {
		return "", nil, err
	}
	return a.Complete2FALogin(user, isAdmin)
}

// Verify2FAForAccount checks one account's second factor without recording a successful login.
func (a *Auth) Verify2FAForAccount(userType, userID, code string) (*model.User, bool, error) {
	return a.Verify2FAForAccountWithLockoutBypass(userType, userID, code, false)
}

func (a *Auth) Verify2FAForAccountWithLockoutBypass(userType, userID, code string, bypassLockout bool) (*model.User, bool, error) {
	switch userType {
	case "admin":
		admin, err := a.db.GetServerAdminByID(userID)
		if err != nil {
			return nil, false, ErrInvalidCredentials
		}
		return a.verify2FAAccountWithLockoutBypass(serverAdminAsUser(admin), true, code, bypassLockout)
	case "user":
		user, err := a.GetUserByID(userID)
		if err != nil {
			return nil, false, ErrInvalidCredentials
		}
		return a.verify2FAAccountWithLockoutBypass(user, false, code, bypassLockout)
	default:
		return nil, false, ErrInvalidCredentials
	}
}

// GetPartialSessionAccount resolves only the account type already stored by a login challenge.
func (a *Auth) GetPartialSessionAccount(userType, userID string) (*model.User, bool, error) {
	switch userType {
	case "admin":
		admin, err := a.db.GetServerAdminByID(userID)
		if err != nil || a.pendingSetupAdmin(userID) {
			return nil, false, ErrInvalidCredentials
		}
		return serverAdminAsUser(admin), true, nil
	case "user":
		user, err := a.GetUserByID(userID)
		if err != nil || !user.IsActive() {
			return nil, false, ErrInvalidCredentials
		}
		return user, false, nil
	default:
		return nil, false, ErrInvalidCredentials
	}
}

func (a *Auth) loginWith2FAAccount(user *model.User, isAdmin bool, code string) (string, *model.User, error) {
	verifiedUser, admin, err := a.verify2FAAccount(user, isAdmin, code)
	if err != nil {
		return "", nil, err
	}
	return a.Complete2FALogin(verifiedUser, admin)
}

func (a *Auth) verify2FAAccount(user *model.User, isAdmin bool, code string) (*model.User, bool, error) {
	return a.verify2FAAccountWithLockoutBypass(user, isAdmin, code, false)
}

func (a *Auth) verify2FAAccountWithLockoutBypass(user *model.User, isAdmin bool, code string, bypassLockout bool) (*model.User, bool, error) {
	userID := user.ID
	kind := "user"
	if isAdmin {
		kind = "admin"
	}
	if !bypassLockout {
		if lockoutErr := a.accountLockoutError(kind, userID); lockoutErr != nil {
			return nil, false, lockoutErr
		}
	}
	// Verify a time-based code first, then allow one canonical recovery key.
	valid, err := a.Verify2FACode(user, code)
	if isAdmin && a.pendingSetupAdmin(userID) {
		return nil, false, ErrInvalidCredentials
	}
	if !valid {
		ownerType := "user"
		if isAdmin {
			ownerType = "admin"
		}
		_, valid, err = a.db.ConsumeRecoveryKey(ownerType, user.ID, code, time.Now().UTC())
	}
	if err != nil || !valid {
		if !bypassLockout {
			if lockoutErr := a.recordAccountLoginFailure(kind, userID); lockoutErr != nil {
				return nil, false, lockoutErr
			}
		} else if !isAdmin {
			a.recordUserLogin(userID, "failed")
		}
		return nil, false, ErrInvalidCredentials
	}
	return user, isAdmin, nil
}

// Complete2FALogin issues the legacy JWT credential after a valid second factor.
func (a *Auth) Complete2FALogin(user *model.User, isAdmin bool) (string, *model.User, error) {
	if err := a.ResetAccountLoginLockout(user, isAdmin); err != nil {
		return "", nil, fmt.Errorf("reset account login lockout: %w", err)
	}
	// Generate JWT token
	token, err := a.GenerateTokenForAccount(user, AccountKindForLogin(isAdmin))
	if err != nil {
		if !isAdmin {
			a.recordUserLogin(user.ID, "failed")
		}
		return "", nil, fmt.Errorf("failed to generate token: %w", err)
	}
	a.Record2FALogin(user, isAdmin)
	return token, user, nil
}

// Record2FALogin records activity after the transport credential has been issued.
func (a *Auth) Record2FALogin(user *model.User, isAdmin bool) {
	if user == nil {
		return
	}
	if !isAdmin {
		a.recordUserLogin(user.ID, "success")
	}
	user.UpdateLastLogin()
	if isAdmin {
		a.updateServerAdminLastLogin(user.ID)
	} else {
		if err := a.updateLastLogin(user.ID); err != nil {
			log.Printf("update last login for user %q: %v", user.ID, err)
		}
	}
}

// GenerateToken creates a JWT token for a user
func (a *Auth) GenerateToken(user *model.User) (string, error) {
	return a.GenerateTokenForAccount(user, "user")
}

func (a *Auth) GenerateTokenForAccount(user *model.User, accountType string) (string, error) {
	if accountType != "user" && accountType != "admin" {
		return "", fmt.Errorf("unsupported account type %q", accountType)
	}
	return a.generateToken(user, "", accountType)
}

func AccountKindForLogin(isAdmin bool) string {
	if isAdmin {
		return "admin"
	}
	return "user"
}

// GenerateOIDCToken binds a native OIDC JWT to its persisted, revocable
// external session-index entry. ValidateToken rejects it after that entry is
// removed by logout or back-channel logout.
func (a *Auth) GenerateOIDCToken(user *model.User, oidcSessionID string) (string, error) {
	return a.GenerateOIDCTokenForAccount(user, oidcSessionID, "user")
}

func (a *Auth) GenerateOIDCTokenForAccount(user *model.User, oidcSessionID, accountType string) (string, error) {
	if strings.TrimSpace(oidcSessionID) == "" {
		return "", fmt.Errorf("OIDC session identifier is required")
	}
	if accountType != "user" && accountType != "admin" {
		return "", fmt.Errorf("unsupported account type %q", accountType)
	}
	if err := a.validateOIDCSessionBinding(user.ID, oidcSessionID); err != nil {
		return "", ErrInvalidToken
	}
	return a.generateToken(user, oidcSessionID, accountType)
}

func (a *Auth) generateToken(user *model.User, oidcSessionID, accountType string) (string, error) {
	if user != nil {
		if isAdmin, err := a.IsServerAdmin(user.ID); err == nil && isAdmin && a.pendingSetupAdmin(user.ID) {
			return "", ErrInvalidCredentials
		}
	}
	// Get session timeout from settings (default 1440 minutes = 24 hours)
	sessionTimeoutStr, err := a.db.GetSetting("session_timeout_minutes")
	if err != nil {
		sessionTimeoutStr = "1440"
	}
	sessionTimeout, _ := strconv.Atoi(sessionTimeoutStr)
	if sessionTimeout == 0 {
		sessionTimeout = 1440
	}

	expirationTime := time.Now().Add(time.Duration(sessionTimeout) * time.Minute)

	claims := &JWTClaims{
		UserID:        user.ID,
		Username:      user.Username,
		Role:          user.Role,
		AccountType:   accountType,
		OIDCSessionID: oidcSessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "cassocial",
			Subject:   user.ID,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(a.jwtSecret)
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

// ValidateToken validates a JWT token and returns the claims
func (a *Auth) ValidateToken(tokenString string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return a.jwtSecret, nil
	})

	if err != nil {
		return nil, ErrInvalidToken
	}

	if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
		if claims.AccountKind() == "admin" && a.pendingSetupAdmin(claims.UserID) {
			return nil, ErrInvalidToken
		}
		if claims.OIDCSessionID != "" {
			if err := a.validateOIDCSessionBinding(claims.UserID, claims.OIDCSessionID); err != nil {
				return nil, ErrInvalidToken
			}
		}
		return claims, nil
	}

	return nil, ErrInvalidToken
}

func (a *Auth) pendingSetupAdmin(id string) bool {
	admin, err := a.db.GetPrimaryAdmin()
	if err != nil || admin.ID != id {
		return false
	}
	progress, err := a.db.GetSetting("setup_progress_account")
	if err != nil || progress != "done" {
		return false
	}
	completed, err := a.db.GetSetting("setup_progress_complete")
	return err != nil || completed != "done"
}

func (a *Auth) validateOIDCSessionBinding(userID, sessionID string) error {
	source, externalID, sessionType, _, err := a.db.LookupExternalOIDCSession(sessionID)
	if err != nil || (!strings.HasPrefix(source, "oidc:") && !strings.HasPrefix(source, "ldap:") && !strings.HasPrefix(source, "saml:")) {
		return ErrInvalidToken
	}
	identityID, _, _, _, identityType, _, err := a.db.LookupExternalOIDCIdentity(source, externalID)
	if err != nil || identityID != userID || identityType != sessionType {
		return ErrInvalidToken
	}
	return nil
}

// RefreshToken generates a new token from an existing valid token
func (a *Auth) RefreshToken(tokenString string) (string, error) {
	claims, err := a.ValidateToken(tokenString)
	if err != nil {
		return "", err
	}

	// Get user to ensure they still exist and are active
	if claims.AccountKind() == "admin" {
		admin, adminErr := a.db.GetServerAdminByID(claims.UserID)
		if adminErr != nil {
			return "", ErrUserNotFound
		}
		if claims.OIDCSessionID != "" {
			return a.GenerateOIDCTokenForAccount(serverAdminAsUser(admin), claims.OIDCSessionID, "admin")
		}
		return a.GenerateTokenForAccount(serverAdminAsUser(admin), "admin")
	}
	user, err := a.GetUserByID(claims.UserID)
	if err != nil {
		return "", err
	}

	if !user.IsActive() {
		return "", ErrUserNotActive
	}

	// Generate new token
	if claims.OIDCSessionID != "" {
		return a.GenerateOIDCTokenForAccount(user, claims.OIDCSessionID, "user")
	}
	return a.GenerateTokenForAccount(user, "user")
}

func (a *Auth) serverAdminByUsernameOrEmail(usernameOrEmail string) (*store.ServerAdmin, error) {
	admin, err := a.db.GetServerAdminByUsername(usernameOrEmail)
	if err == nil || err != sql.ErrNoRows {
		return admin, err
	}
	return a.db.GetServerAdminByEmail(usernameOrEmail)
}

func serverAdminAsUser(admin *store.ServerAdmin) *model.User {
	lastLogin := sql.NullTime{}
	if admin.LastLogin != nil {
		lastLogin = sql.NullTime{Time: *admin.LastLogin, Valid: true}
	}
	return &model.User{
		ID:               admin.ID,
		AccountType:      "admin",
		Username:         admin.Username,
		Email:            admin.Email,
		PasswordHash:     admin.PasswordHash,
		Role:             model.RoleAdmin,
		Status:           model.StatusActive,
		EmailVerified:    true,
		TwoFactorEnabled: admin.TwoFactorEnabled,
		CreatedAt:        admin.CreatedAt,
		UpdatedAt:        admin.UpdatedAt,
		LastLogin:        lastLogin,
	}
}

func (a *Auth) IsServerAdmin(id string) (bool, error) {
	_, err := a.db.GetServerAdminByID(id)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, err
}

func (a *Auth) updateServerAdminLastLogin(id string) {
	query := "UPDATE server_admins SET last_login = ? WHERE id = ?"
	if a.db.Driver == "postgres" {
		query = "UPDATE server_admins SET last_login = $1 WHERE id = $2"
	}
	_, _ = a.db.ExecR(query, a.db.BindTime(time.Now()), id)
}

// ValidatePassword validates a password against requirements
func (a *Auth) ValidatePassword(password string) error {
	reqs, err := a.GetPasswordRequirements()
	if err != nil {
		// Use defaults if can't get from database
		reqs = &PasswordRequirements{
			MinLength:      8,
			RequireUpper:   true,
			RequireNumber:  true,
			RequireSpecial: false,
		}
	}

	if len(password) < reqs.MinLength {
		return fmt.Errorf("%w: password must be at least %d characters", ErrWeakPassword, reqs.MinLength)
	}

	if reqs.RequireUpper && !strings.ContainsAny(password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return fmt.Errorf("%w: password must contain at least one uppercase letter", ErrWeakPassword)
	}

	if reqs.RequireLower && !strings.ContainsAny(password, "abcdefghijklmnopqrstuvwxyz") {
		return fmt.Errorf("%w: password must contain at least one lowercase letter", ErrWeakPassword)
	}

	if reqs.RequireNumber && !strings.ContainsAny(password, "0123456789") {
		return fmt.Errorf("%w: password must contain at least one number", ErrWeakPassword)
	}

	if reqs.RequireSpecial && !strings.ContainsAny(password, "!@#$%^&*()_+-=[]{}|;:,.<>?") {
		return fmt.Errorf("%w: password must contain at least one special character", ErrWeakPassword)
	}

	return nil
}

// GetPasswordRequirements retrieves password requirements from settings
func (a *Auth) GetPasswordRequirements() (*PasswordRequirements, error) {
	if a.passwordPolicy != nil {
		policy := a.passwordPolicy
		return &PasswordRequirements{
			MinLength: policy.MinLength, RequireUpper: policy.RequireUpper,
			RequireLower: policy.RequireLower, RequireNumber: policy.RequireNumber,
			RequireSpecial: policy.RequireSpecial,
		}, nil
	}
	minLengthStr, _ := a.db.GetSetting("password_min_length")
	requireUpperStr, _ := a.db.GetSetting("password_require_uppercase")
	requireNumberStr, _ := a.db.GetSetting("password_require_number")
	requireSpecialStr, _ := a.db.GetSetting("password_require_special")

	minLength, _ := strconv.Atoi(minLengthStr)
	if minLength == 0 {
		minLength = 8
	}

	return &PasswordRequirements{
		MinLength:      minLength,
		RequireUpper:   config.IsTruthy(requireUpperStr),
		RequireNumber:  config.IsTruthy(requireNumberStr),
		RequireSpecial: config.IsTruthy(requireSpecialStr),
	}, nil
}

// PasswordExpired reports whether the account must replace an expired or
// previously undated password under the active server policy.
func (a *Auth) PasswordExpired(accountKind, accountID string, now time.Time) (bool, error) {
	if a.passwordPolicy == nil || a.passwordPolicy.MaxAgeDays <= 0 {
		return false, nil
	}
	var query string
	switch accountKind {
	case "admin":
		query = `SELECT password_changed_at FROM server_admins WHERE id = ?`
	case "user":
		query = `SELECT password_changed_at FROM users WHERE id = ?`
	default:
		return false, fmt.Errorf("unsupported password account kind %q", accountKind)
	}
	var changedAt sql.NullTime
	if err := a.db.QueryRowR(query, accountID).Scan(&changedAt); err != nil {
		return false, err
	}
	if !changedAt.Valid {
		return true, nil
	}
	return !now.Before(changedAt.Time.AddDate(0, 0, a.passwordPolicy.MaxAgeDays)), nil
}

// ChangeExpiredPassword applies the configured strength policy and atomically
// records the new hash and change time for an authenticated account.
func (a *Auth) ChangeExpiredPassword(accountKind, accountID, password string, now time.Time) error {
	if strings.TrimSpace(accountID) == "" {
		return errors.New("account ID is required")
	}
	if err := a.ValidatePassword(password); err != nil {
		return err
	}
	currentHash, err := a.currentPasswordHash(accountKind, accountID)
	if err != nil {
		return err
	}
	if err := a.validatePasswordHistory(accountKind, accountID, password, currentHash); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash replacement password: %w", err)
	}
	historyCount := 0
	if a.passwordPolicy != nil {
		historyCount = a.passwordPolicy.HistoryCount
	}
	if err := a.db.UpdateAccountPasswordWithHistory(accountKind, accountID, currentHash, hash, historyCount, now); err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	return nil
}

func (a *Auth) currentPasswordHash(accountKind, accountID string) (string, error) {
	var query string
	switch accountKind {
	case "admin":
		query = `SELECT password_hash FROM server_admins WHERE id = ?`
	case "user":
		query = `SELECT password_hash FROM users WHERE id = ?`
	default:
		return "", fmt.Errorf("unsupported password account kind %q", accountKind)
	}
	var hash string
	if err := a.db.QueryRowR(query, accountID).Scan(&hash); err != nil {
		return "", err
	}
	return hash, nil
}

func (a *Auth) validatePasswordHistory(accountKind, accountID, password, currentHash string) error {
	if a.passwordPolicy == nil || a.passwordPolicy.HistoryCount <= 0 {
		return nil
	}
	if currentHash != "" && VerifyPassword(password, currentHash) {
		return ErrPasswordRecentlyUsed
	}
	hashes, err := a.db.ListPasswordHistory(accountKind, accountID)
	if err != nil {
		return fmt.Errorf("read password history: %w", err)
	}
	for _, hash := range hashes {
		if VerifyPassword(password, hash) {
			return ErrPasswordRecentlyUsed
		}
	}
	return nil
}

// ChangeAccountPassword verifies the current credential, validates the new
// password, rejects recent reuse, and updates the hash and history atomically.
func (a *Auth) ChangeAccountPassword(accountKind, accountID, currentPassword, newPassword string, now time.Time) error {
	return a.changeAccountPassword(accountKind, accountID, currentPassword, newPassword, now)
}

// ChangeAdminPasswordWithSessions makes password and session changes atomic
// when the shared remote database stores both account and session tables.
func (a *Auth) ChangeAdminPasswordWithSessions(adminID, currentPassword, newPassword string, changedAt time.Time, keepSessionID string) (bool, error) {
	if a.db.Driver == "sqlite" {
		return false, a.changeAccountPassword("admin", adminID, currentPassword, newPassword, changedAt)
	}
	currentHash, err := a.currentPasswordHash("admin", adminID)
	if err != nil {
		return false, err
	}
	if !VerifyPassword(currentPassword, currentHash) {
		return false, ErrInvalidCredentials
	}
	if a.passwordPolicy == nil || a.passwordPolicy.HistoryCount <= 0 {
		if VerifyPassword(newPassword, currentHash) {
			return false, errors.New("new password must be different from current password")
		}
	}
	if err := a.ValidatePassword(newPassword); err != nil {
		return false, err
	}
	if err := a.validatePasswordHistory("admin", adminID, newPassword, currentHash); err != nil {
		return false, err
	}
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return false, fmt.Errorf("hash new password: %w", err)
	}
	historyCount := 0
	if a.passwordPolicy != nil {
		historyCount = a.passwordPolicy.HistoryCount
	}
	if err := a.db.UpdateAdminPasswordWithHistoryAndSessions(adminID, currentHash, newHash, historyCount, changedAt, keepSessionID); err != nil {
		return false, fmt.Errorf("update admin password and sessions: %w", err)
	}
	return true, nil
}

func (a *Auth) changeAccountPassword(accountKind, accountID, currentPassword, newPassword string, now time.Time) error {
	currentHash, err := a.currentPasswordHash(accountKind, accountID)
	if err != nil {
		return err
	}
	if !VerifyPassword(currentPassword, currentHash) {
		return ErrInvalidCredentials
	}
	if a.passwordPolicy == nil || a.passwordPolicy.HistoryCount <= 0 {
		if VerifyPassword(newPassword, currentHash) {
			return errors.New("new password must be different from current password")
		}
	}
	if err := a.ValidatePassword(newPassword); err != nil {
		return err
	}
	if err := a.validatePasswordHistory(accountKind, accountID, newPassword, currentHash); err != nil {
		return err
	}
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}
	historyCount := 0
	if a.passwordPolicy != nil {
		historyCount = a.passwordPolicy.HistoryCount
	}
	if err := a.db.UpdateAccountPasswordWithHistory(accountKind, accountID, currentHash, newHash, historyCount, now); err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	return nil
}

// GetUserByID retrieves a user by ID
func (a *Auth) GetUserByID(id string) (*model.User, error) {
	accountID, err := a.db.AccountIDArg("user", id)
	if err != nil {
		return nil, err
	}
	user := &model.User{}
	query := `SELECT id, username, email, COALESCE(password_hash, ''), role, status, created_at, updated_at,
			  last_login, email_verified
			  FROM users WHERE id = ?`

	if a.db.Driver == "postgres" {
		query = strings.Replace(query, "?", "$1", 1)
	}

	err = a.db.QueryRowR(query, accountID).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.Status,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin, &user.EmailVerified,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	user.TwoFactorEnabled, err = a.db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByUsername retrieves a user by username
func (a *Auth) GetUserByUsername(username string) (*model.User, error) {
	username = strings.ToLower(norm.NFKC.String(strings.TrimSpace(username)))
	user := &model.User{}
	query := `SELECT id, username, email, COALESCE(password_hash, ''), role, status, created_at, updated_at,
			  last_login, email_verified
			  FROM users WHERE LOWER(username) = ?`

	if a.db.Driver == "postgres" {
		query = strings.Replace(query, "?", "$1", 1)
	}

	err := a.db.QueryRowR(query, username).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.Status,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin, &user.EmailVerified,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	user.TwoFactorEnabled, err = a.db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByEmail retrieves a user by email
func (a *Auth) GetUserByEmail(email string) (*model.User, error) {
	email = strings.ToLower(norm.NFKC.String(strings.TrimSpace(email)))
	user := &model.User{}
	query := `SELECT id, username, email, COALESCE(password_hash, ''), role, status, created_at, updated_at,
			  last_login, email_verified
			  FROM users WHERE LOWER(email) = ?`

	if a.db.Driver == "postgres" {
		query = strings.Replace(query, "?", "$1", 1)
	}

	err := a.db.QueryRowR(query, email).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.Status,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin, &user.EmailVerified,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	user.TwoFactorEnabled, err = a.db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByUsernameOrEmail retrieves a user by username or email
func (a *Auth) GetUserByUsernameOrEmail(usernameOrEmail string) (*model.User, error) {
	usernameOrEmail = strings.ToLower(norm.NFKC.String(strings.TrimSpace(usernameOrEmail)))
	user := &model.User{}
	query := `SELECT id, username, email, COALESCE(password_hash, ''), role, status, created_at, updated_at,
			  last_login, email_verified
			  FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?`

	if a.db.Driver == "postgres" {
		query = strings.Replace(query, "?", "$1", 1)
		query = strings.Replace(query, "?", "$2", 1)
	}

	err := a.db.QueryRowR(query, usernameOrEmail, usernameOrEmail).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.Status,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin, &user.EmailVerified,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	user.TwoFactorEnabled, err = a.db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// usernameExists checks if a username already exists
func (a *Auth) usernameExists(username string) (bool, error) {
	var count int
	query := "SELECT COUNT(*) FROM users WHERE LOWER(username) = ?"

	if a.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM users WHERE LOWER(username) = $1"
	}

	err := a.db.QueryRowR(query, username).Scan(&count)
	if err != nil {
		return false, err
	}

	return count > 0, nil
}

// emailExists checks if an email already exists
func (a *Auth) emailExists(email string) (bool, error) {
	var count int
	query := "SELECT COUNT(*) FROM users WHERE LOWER(email) = ?"

	if a.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM users WHERE LOWER(email) = $1"
	}

	err := a.db.QueryRowR(query, email).Scan(&count)
	if err != nil {
		return false, err
	}

	return count > 0, nil
}

// updateLastLogin updates the last login timestamp for a user
func (a *Auth) updateLastLogin(userID string) error {
	query := "UPDATE users SET last_login = ? WHERE id = ?"

	if a.db.Driver == "postgres" {
		query = "UPDATE users SET last_login = $1 WHERE id = $2"
	}

	_, err := a.db.ExecR(query, a.db.BindTime(time.Now()), userID)
	return err
}

// generateRandomString generates a random hex string of specified length
func generateRandomString(length int) string {
	b := make([]byte, length)
	if _, err := io.ReadFull(randReaderAuth, b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// generateUUID generates a simple UUID
func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

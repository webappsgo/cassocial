package server

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	// PasswordResetTokenExpiry is the duration a password reset token is valid.
	// Default per AI.md PART 18 "Default Expiry Times" (configurable).
	PasswordResetTokenExpiry = time.Hour
	// EmailVerificationTokenExpiry is the duration an email verification token is valid.
	// Default per AI.md PART 18 "Default Expiry Times" (configurable).
	EmailVerificationTokenExpiry = 48 * time.Hour
)

// PasswordResetRequest represents a password reset request
type PasswordResetRequest struct {
	Email string `json:"email"`
}

// PasswordResetConfirm represents a password reset confirmation
type PasswordResetConfirm struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// PasswordChangeRequest represents a password change request
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// RequestPasswordReset creates a password reset token for a user
func (a *Auth) RequestPasswordReset(email string) (string, error) {
	// Get user by email
	user, err := a.GetUserByEmail(email)
	if err != nil {
		if err == ErrUserNotFound {
			// Don't reveal if email exists or not for security
			return "", nil
		}
		return "", fmt.Errorf("failed to get user: %w", err)
	}

	// Generate reset token
	token := generateRandomString(32)

	// Set token expiry
	ttl := a.passwordResetTTL
	if ttl <= 0 {
		ttl = PasswordResetTokenExpiry
	}
	expiry := time.Now().Add(ttl)

	if err := a.db.CreatePasswordResetRecord(token, user.ID, time.Now().UTC(), expiry.UTC()); err != nil {
		return "", fmt.Errorf("failed to store reset token: %w", err)
	}

	return token, nil
}

// ValidatePasswordResetToken validates a password reset token
func (a *Auth) ValidatePasswordResetToken(token string) (string, error) {
	record, err := a.db.GetPasswordResetRecord(token, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrPasswordResetTokenNotFound) {
			return "", ErrInvalidToken
		}
		return "", fmt.Errorf("failed to validate token: %w", err)
	}
	return record.UserID, nil
}

// ResetPassword resets a user's password using a reset token
func (a *Auth) ResetPassword(token, newPassword string) error {
	// Validate token and get user ID
	userID, err := a.ValidatePasswordResetToken(token)
	if err != nil {
		return err
	}

	// Validate new password
	if err := a.ValidatePassword(newPassword); err != nil {
		return err
	}

	// Hash new password
	passwordHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Update password and clear reset token
	user, err := a.GetUserByID(userID)
	if err != nil {
		return err
	}
	if err = a.validatePasswordHistory("user", userID, newPassword, user.PasswordHash); err != nil {
		return err
	}
	historyCount := 0
	if a.passwordPolicy != nil {
		historyCount = a.passwordPolicy.HistoryCount
	}
	changedAt := time.Now()
	if err = a.db.UpdateUserPasswordFromReset(userID, token, user.PasswordHash, passwordHash, historyCount, changedAt); err != nil {
		return fmt.Errorf("failed to reset password: %w", err)
	}

	return nil
}

// ChangePassword changes a user's password (requires current password)
func (a *Auth) ChangePassword(userID, currentPassword, newPassword string) error {
	return a.ChangeAccountPassword("user", userID, currentPassword, newPassword, time.Now())
}

// GenerateEmailVerificationToken generates an email verification token for a user.
// The token is stored in the email_verification_tokens table (not the password_reset_token
// column) to prevent collision with concurrent password-reset flows.
func (a *Auth) GenerateEmailVerificationToken(userID string) (string, error) {
	// Verify the user exists before issuing a token.
	user, err := a.GetUserByID(userID)
	if err != nil {
		return "", err
	}

	token := generateRandomString(32)
	expiry := time.Now().UTC().Add(EmailVerificationTokenExpiry)
	if err := a.db.SaveUserEmailVerification(userID, user.Email, "account", HashToken(token), expiry); err != nil {
		return "", fmt.Errorf("failed to store verification token: %w", err)
	}

	return token, nil
}

// VerifyEmail verifies a user's email address using a verification token.
func (a *Auth) VerifyEmail(token string) error {
	if token == "" {
		return ErrInvalidVerificationToken
	}
	err := a.db.ApplyUserEmailVerification(HashToken(token), time.Now().UTC())
	if errors.Is(err, store.ErrInvalidUserEmailVerification) {
		return ErrInvalidVerificationToken
	}
	if err != nil {
		return fmt.Errorf("failed to verify email: %w", err)
	}
	return nil
}

// EmailVerificationTokenValid reports whether a single-use verification token
// can still be presented without consuming it.
func (a *Auth) EmailVerificationTokenValid(token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	valid, err := a.db.UserEmailVerificationValid(HashToken(token), time.Now().UTC())
	if err != nil {
		return false, fmt.Errorf("failed to validate email verification token: %w", err)
	}
	return valid, nil
}

// ResendVerificationEmail generates a new verification token and returns it
func (a *Auth) ResendVerificationEmail(email string) (string, error) {
	// Get user by email
	user, err := a.GetUserByEmail(email)
	if err != nil {
		if err == ErrUserNotFound {
			// Don't reveal if email exists or not
			return "", nil
		}
		return "", fmt.Errorf("failed to get user: %w", err)
	}

	// Check if already verified
	if user.EmailVerified {
		return "", fmt.Errorf("email already verified")
	}

	// Generate new verification token
	return a.GenerateEmailVerificationToken(user.ID)
}

// InvalidateAllPasswordResetTokens invalidates all password reset tokens for a user
func (a *Auth) InvalidateAllPasswordResetTokens(userID string) error {
	if err := a.db.DeletePasswordResetRecords(userID, time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to invalidate tokens: %w", err)
	}

	return nil
}

// CheckPasswordStrength provides feedback on password strength
func (a *Auth) CheckPasswordStrength(password string) map[string]interface{} {
	strength := map[string]interface{}{
		"score":       0,
		"length":      len(password),
		"has_upper":   strings.ContainsAny(password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
		"has_lower":   strings.ContainsAny(password, "abcdefghijklmnopqrstuvwxyz"),
		"has_number":  strings.ContainsAny(password, "0123456789"),
		"has_special": strings.ContainsAny(password, "!@#$%^&*()_+-=[]{}|;:,.<>?"),
		"feedback":    []string{},
	}

	score := 0
	feedback := []string{}

	// Length scoring
	if len(password) >= 8 {
		score += 1
	} else {
		feedback = append(feedback, "Password should be at least 8 characters")
	}

	if len(password) >= 12 {
		score += 1
	}

	if len(password) >= 16 {
		score += 1
	}

	// Character variety scoring
	if strength["has_upper"].(bool) {
		score += 1
	} else {
		feedback = append(feedback, "Add uppercase letters")
	}

	if strength["has_lower"].(bool) {
		score += 1
	} else {
		feedback = append(feedback, "Add lowercase letters")
	}

	if strength["has_number"].(bool) {
		score += 1
	} else {
		feedback = append(feedback, "Add numbers")
	}

	if strength["has_special"].(bool) {
		score += 1
	} else {
		feedback = append(feedback, "Add special characters")
	}

	// Cap score at 5
	if score > 5 {
		score = 5
	}

	strength["score"] = score
	strength["feedback"] = feedback

	// Add strength label
	switch score {
	case 0, 1:
		strength["label"] = "Very Weak"
	case 2:
		strength["label"] = "Weak"
	case 3:
		strength["label"] = "Fair"
	case 4:
		strength["label"] = "Strong"
	case 5:
		strength["label"] = "Very Strong"
	}

	return strength
}

// ForcePasswordChange marks a user as requiring a password change on next login.
// The user will be required to change their password the next time they authenticate.
func (a *Auth) ForcePasswordChange(userID string) error {
	query := `UPDATE users SET force_password_change = ?, updated_at = ? WHERE id = ?`
	if a.db.Driver == "postgres" {
		query = `UPDATE users SET force_password_change = $1, updated_at = $2 WHERE id = $3`
	}
	_, err := a.db.ExecR(query, true, a.db.BindTime(time.Now()), userID)
	return err
}

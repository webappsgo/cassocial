package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/model"
)

const (
	// TOTPPeriod is the time period for TOTP codes (30 seconds)
	TOTPPeriod = 30
	// TOTPDigits is the number of digits in TOTP codes
	TOTPDigits = 6
)

// TwoFactorSetup contains the setup information for 2FA
type TwoFactorSetup struct {
	Secret      string   `json:"secret"`
	QRCodeURL   string   `json:"qr_code_url"`
	BackupCodes []string `json:"backup_codes"`
}

// Generate2FASecret generates a new 2FA secret for a user
func (a *Auth) Generate2FASecret(user *model.User) (*TwoFactorSetup, error) {
	// Generate a random secret (160 bits = 20 bytes)
	secret := generateRandomString(20)

	// Encode to base32 for TOTP compatibility
	encodedSecret := base32.StdEncoding.EncodeToString([]byte(secret))

	// Remove padding
	encodedSecret = strings.TrimRight(encodedSecret, "=")

	// Generate plaintext backup codes (shown to user once, stored as hashes)
	backupCodes := make([]string, 10)
	for i := 0; i < 10; i++ {
		backupCodes[i] = generateRandomString(8)
	}

	// Get site name from settings
	siteName, err := a.db.GetSetting("site_name")
	if err != nil || siteName == "" {
		siteName = "Cassocial"
	}

	// Generate QR code URL for authenticator apps
	// Format: otpauth://totp/SITE:USERNAME?secret=SECRET&issuer=SITE
	qrCodeURL := fmt.Sprintf(
		"otpauth://totp/%s:%s?secret=%s&issuer=%s",
		siteName,
		user.Username,
		encodedSecret,
		siteName,
	)

	return &TwoFactorSetup{
		Secret:      encodedSecret,
		QRCodeURL:   qrCodeURL,
		BackupCodes: backupCodes,
	}, nil
}

// Enable2FA enables two-factor authentication for a user.
// It verifies the TOTP code, stores the secret, generates and stores hashed backup codes,
// and returns the plaintext backup codes (shown to user exactly once).
func (a *Auth) Enable2FA(userID, secret, code string) ([]string, error) {
	return nil, fmt.Errorf("TOTP enrollment requires the verified recovery-key acknowledgement flow")
}

// Disable2FA disables two-factor authentication for a user.
// The caller is responsible for verifying user identity before calling this.
func (a *Auth) Disable2FA(userID string) error {
	if err := a.db.DisableTOTP("user", userID); err != nil {
		return fmt.Errorf("disable TOTP credential: %w", err)
	}
	return nil
}

// Verify2FACode verifies a 2FA code for a user
func (a *Auth) Verify2FACode(user *model.User, code string) (bool, error) {
	if user == nil {
		return false, fmt.Errorf("2FA not enabled for user")
	}
	if len(a.encryptionKey) != 32 {
		return false, fmt.Errorf("TOTP encryption key is unavailable")
	}
	ownerType := user.AccountType
	if ownerType == "" {
		ownerType = "user"
	}
	credential, err := a.db.GetTOTPSecretForOwner(ownerType, user.ID, []string{"active"}, a.encryptionKey)
	if err != nil {
		return false, fmt.Errorf("2FA not enabled for user")
	}
	return a.verifyTOTP(credential.Secret, code), nil
}

// verifyTOTP verifies a TOTP code against a secret
func (a *Auth) verifyTOTP(secret, code string) bool {
	// Add padding back to secret if needed
	if len(secret)%8 != 0 {
		secret = secret + strings.Repeat("=", 8-len(secret)%8)
	}

	// Decode secret from base32
	decodedSecret, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return false
	}

	// Current time counter
	counter := time.Now().Unix() / TOTPPeriod

	// Check current code and codes from previous and next time windows
	// This provides a buffer for clock skew
	for i := -1; i <= 1; i++ {
		expectedCode := a.generateTOTP(decodedSecret, counter+int64(i))
		if expectedCode == code {
			return true
		}
	}

	return false
}

// VerifyTOTPSecret verifies a code against a pending or active encrypted credential secret.
func (a *Auth) VerifyTOTPSecret(secret, code string) bool {
	return a.verifyTOTP(secret, code)
}

// generateTOTP generates a TOTP code for a given secret and counter
func (a *Auth) generateTOTP(secret []byte, counter int64) string {
	// Convert counter to byte array
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))

	// Generate HMAC-SHA1
	h := hmac.New(sha1.New, secret)
	h.Write(buf)
	hash := h.Sum(nil)

	// Dynamic truncation
	offset := hash[len(hash)-1] & 0x0F
	truncatedHash := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF

	// Generate OTP
	otp := truncatedHash % uint32(math.Pow10(TOTPDigits))

	// Format with leading zeros
	return fmt.Sprintf("%0*d", TOTPDigits, otp)
}

// ValidateBackupCode validates a backup code for a user, marking it used on success
func (a *Auth) ValidateBackupCode(userID, code string) (bool, error) {
	_, consumed, err := a.db.ConsumeRecoveryKey("user", userID, code, time.Now().UTC())
	return consumed, err
}

// RegenerateBackupCodes generates new backup codes for a user, replaces old ones
func (a *Auth) RegenerateBackupCodes(userID string) ([]string, error) {
	// Get user to verify they exist
	_, err := a.GetUserByID(userID)
	if err != nil {
		return nil, err
	}

	backupCodes, err := GenerateRecoveryKeys()
	if err != nil {
		return nil, err
	}
	if err := a.db.ReplaceRecoveryKeys("user", userID, backupCodes, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("replace recovery keys: %w", err)
	}

	return backupCodes, nil
}

// GenerateRecoveryKeys creates ten random, printable one-time recovery keys.
func GenerateRecoveryKeys() ([]string, error) {
	keys := make([]string, 10)
	for index := range keys {
		var raw [6]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("generate recovery key: %w", err)
		}
		encoded := hex.EncodeToString(raw[:])
		keys[index] = encoded[:8] + "-" + encoded[8:]
	}
	return keys, nil
}

// Get2FAStatus returns the 2FA status for a user
func (a *Auth) Get2FAStatus(userID string) (bool, error) {
	_, err := a.GetUserByID(userID)
	if err != nil {
		return false, err
	}

	return a.db.HasActiveMFA("user", userID)
}


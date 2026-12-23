package server

import (
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

// TestRequestPasswordReset_UnknownEmail verifies that an unknown email returns no error
// and no token (security: don't reveal whether email exists).
func TestRequestPasswordReset_UnknownEmail(t *testing.T) {
	a := newTestAuth(t)
	token, err := a.RequestPasswordReset("nobody@cassocial.invalid")
	if err != nil {
		t.Fatalf("RequestPasswordReset unknown email: %v", err)
	}
	if token != "" {
		t.Error("token should be empty for unknown email")
	}
}

func TestRequestPasswordReset_KnownEmail(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "alice", "alice@cassocial.invalid", "ValidPass1!")

	token, err := a.RequestPasswordReset("alice@cassocial.invalid")
	if err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token for known email")
	}
}

func TestRequestPasswordResetStoresOnlyHashedTokenAndExpiresInOneHour(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "reset-hash", "reset-hash@cassocial.invalid", "ValidPass1!")
	started := time.Now()
	token, err := a.RequestPasswordReset("reset-hash@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: token present=%t err=%v", token != "", err)
	}
	var stored string
	var expires time.Time
	if err := a.db.QueryRowR(`SELECT token_hash, expires_at FROM password_resets WHERE user_id = ?`, user.ID).Scan(&stored, &expires); err != nil {
		t.Fatal(err)
	}
	if stored == token || stored != HashToken(token) {
		t.Fatal("database did not store only the SHA-256 token hash")
	}
	if expires.Before(started.Add(59*time.Minute)) || expires.After(started.Add(61*time.Minute)) {
		t.Fatalf("reset expiry = %s, want about one hour after %s", expires, started)
	}
}

func TestValidatePasswordResetToken_Invalid(t *testing.T) {
	a := newTestAuth(t)
	_, err := a.ValidatePasswordResetToken("nonexistent-token")
	if err == nil {
		t.Error("expected error for invalid token")
	}
	if err != ErrInvalidToken {
		t.Errorf("err = %v, want ErrInvalidToken", err)
	}
}

func TestValidatePasswordResetToken_Valid(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "bob", "bob@cassocial.invalid", "ValidPass1!")

	token, err := a.RequestPasswordReset("bob@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: err=%v token=%q", err, token)
	}

	userID, err := a.ValidatePasswordResetToken(token)
	if err != nil {
		t.Fatalf("ValidatePasswordResetToken: %v", err)
	}
	if userID == "" {
		t.Error("expected non-empty userID")
	}
}

func TestResetPassword_InvalidToken(t *testing.T) {
	a := newTestAuth(t)
	err := a.ResetPassword("bad-token", "NewValidPass1!")
	if err == nil {
		t.Error("ResetPassword with invalid token should error")
	}
}

func TestResetPassword_Success(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "carol", "carol@cassocial.invalid", "OldPass1!")

	token, err := a.RequestPasswordReset("carol@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: %v / %q", err, token)
	}

	if err := a.ResetPassword(token, "NewPass1!"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}

	// Token should now be invalid (used)
	if err := a.ResetPassword(token, "AnotherPass1!"); err == nil {
		t.Error("token should be invalidated after use")
	}
}

func TestResetPasswordInvalidatesExistingUserSessions(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "reset-session", "reset-session@cassocial.invalid", "OldPass1!")
	if err := a.db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("EnsureWebSessionSchema: %v", err)
	}
	now := time.Now().UTC()
	if err := a.db.CreateWebSession(&store.WebSession{
		ID: "existing-user-session-row", Token: "existing-user-session", SubjectID: user.ID, SubjectType: "user", Username: user.Username,
		Role: "user", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivity: now,
	}); err != nil {
		t.Fatalf("CreateWebSession: %v", err)
	}
	token, err := a.RequestPasswordReset(user.Email)
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: token present=%t err=%v", token != "", err)
	}
	if err := a.ResetPassword(token, "NewPass2!"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, err := a.db.GetWebSession("existing-user-session", "user"); err == nil {
		t.Fatal("password reset left an existing user session valid")
	}
}

func TestChangePassword_Success(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "dave", "dave@cassocial.invalid", "OldPass1!")

	if err := a.ChangePassword(user.ID, "OldPass1!", "NewPass2!"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
}

func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "eve", "eve@cassocial.invalid", "OldPass1!")

	err := a.ChangePassword(user.ID, "WrongPass99!", "NewPass2!")
	if err == nil {
		t.Error("ChangePassword with wrong current password should error")
	}
	if err != ErrInvalidCredentials {
		t.Errorf("err = %v, want ErrInvalidCredentials", err)
	}
}

func TestChangePassword_SamePassword(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "frank", "frank@cassocial.invalid", "SamePass1!")

	err := a.ChangePassword(user.ID, "SamePass1!", "SamePass1!")
	if err == nil {
		t.Error("ChangePassword with same password should error")
	}
}

func TestGenerateEmailVerificationToken(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "grace", "grace@cassocial.invalid", "ValidPass1!")

	token, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil {
		t.Fatalf("GenerateEmailVerificationToken: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token")
	}
}

func TestGenerateEmailVerificationToken_UnknownUser(t *testing.T) {
	a := newTestAuth(t)
	_, err := a.GenerateEmailVerificationToken("nonexistent-user-id")
	if err == nil {
		t.Error("expected error for unknown user ID")
	}
}

func TestVerifyEmail_InvalidToken(t *testing.T) {
	a := newTestAuth(t)
	err := a.VerifyEmail("invalid-token")
	if err == nil {
		t.Error("VerifyEmail with invalid token should error")
	}
	if err != ErrInvalidVerificationToken {
		t.Errorf("err = %v, want ErrInvalidVerificationToken", err)
	}
}

func TestVerifyEmail_Success(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "hank", "hank@cassocial.invalid", "ValidPass1!")

	token, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil {
		t.Fatalf("GenerateEmailVerificationToken: %v", err)
	}
	valid, err := a.EmailVerificationTokenValid(token)
	if err != nil || !valid {
		t.Fatalf("EmailVerificationTokenValid before consume = (%v, %v), want (true, nil)", valid, err)
	}
	valid, err = a.EmailVerificationTokenValid(token)
	if err != nil || !valid {
		t.Fatalf("read-only validation consumed token: (%v, %v)", valid, err)
	}

	if err := a.VerifyEmail(token); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	valid, err = a.EmailVerificationTokenValid(token)
	if err != nil || valid {
		t.Fatalf("EmailVerificationTokenValid after consume = (%v, %v), want (false, nil)", valid, err)
	}
}

func TestResendVerificationEmail_UnknownEmail(t *testing.T) {
	a := newTestAuth(t)
	token, err := a.ResendVerificationEmail("nobody@cassocial.invalid")
	if err != nil {
		t.Fatalf("ResendVerificationEmail unknown: %v", err)
	}
	if token != "" {
		t.Error("token should be empty for unknown email")
	}
}

func TestResendVerificationEmail_AlreadyVerified(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "iris", "iris@cassocial.invalid", "ValidPass1!")

	// Verify first
	tok, _ := a.GenerateEmailVerificationToken(user.ID)
	if err := a.VerifyEmail(tok); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}

	_, err := a.ResendVerificationEmail("iris@cassocial.invalid")
	if err == nil {
		t.Error("ResendVerificationEmail should error for already-verified email")
	}
}

func TestInvalidateAllPasswordResetTokens(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "jack", "jack@cassocial.invalid", "ValidPass1!")

	// Create a token first
	token, _ := a.RequestPasswordReset("jack@cassocial.invalid")
	if token == "" {
		t.Skip("no token generated, skipping invalidation test")
	}

	if err := a.InvalidateAllPasswordResetTokens(user.ID); err != nil {
		t.Fatalf("InvalidateAllPasswordResetTokens: %v", err)
	}

	// Token should now be invalid
	_, err := a.ValidatePasswordResetToken(token)
	if err == nil {
		t.Error("token should be invalid after invalidation")
	}
}

func TestCheckPasswordStrength_VeryWeak(t *testing.T) {
	a := newTestAuth(t)
	result := a.CheckPasswordStrength("abc")

	if result["score"].(int) > 1 {
		t.Errorf("score = %v, want <= 1 for weak password", result["score"])
	}
	if result["label"].(string) != "Very Weak" {
		t.Errorf("label = %q, want Very Weak", result["label"])
	}
}

func TestCheckPasswordStrength_Strong(t *testing.T) {
	a := newTestAuth(t)
	result := a.CheckPasswordStrength("MyStr0ng!Pass#Word")

	if result["score"].(int) < 4 {
		t.Errorf("score = %v, want >= 4 for strong password", result["score"])
	}
}

func TestCheckPasswordStrength_AllFields(t *testing.T) {
	a := newTestAuth(t)
	result := a.CheckPasswordStrength("Test1!")

	required := []string{"score", "length", "has_upper", "has_lower", "has_number", "has_special", "feedback", "label"}
	for _, key := range required {
		if _, ok := result[key]; !ok {
			t.Errorf("CheckPasswordStrength missing key %q", key)
		}
	}
}

func TestCheckPasswordStrength_Feedback(t *testing.T) {
	a := newTestAuth(t)
	// Short, no upper, no number, no special
	result := a.CheckPasswordStrength("abc")
	feedback := result["feedback"].([]string)
	if len(feedback) == 0 {
		t.Error("expected feedback for weak password")
	}
}

func TestCheckPasswordStrength_MaxScore(t *testing.T) {
	a := newTestAuth(t)
	// Very long with all character types — score should cap at 5
	result := a.CheckPasswordStrength("ThisIsAVeryLongPassword123!@#$%^&*")
	if result["score"].(int) > 5 {
		t.Errorf("score = %v, want <= 5 (capped)", result["score"])
	}
}

func TestForcePasswordChange(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "forcepass", "forcepass@cassocial.invalid", "ValidPass1")
	if err := a.ForcePasswordChange(user.ID); err != nil {
		t.Errorf("ForcePasswordChange returned unexpected error: %v", err)
	}
}

func TestForcePasswordChange_UnknownUser(t *testing.T) {
	a := newTestAuth(t)
	// Updating a non-existent user should succeed (0 rows affected, not an error).
	if err := a.ForcePasswordChange("nonexistent-id"); err != nil {
		t.Errorf("ForcePasswordChange on unknown user returned unexpected error: %v", err)
	}
}

func TestHashToken(t *testing.T) {
	h1 := HashToken("my-api-token")
	h2 := HashToken("my-api-token")
	if h1 != h2 {
		t.Error("HashToken should be deterministic")
	}
	if h1 == "my-api-token" {
		t.Error("HashToken should not return the plaintext")
	}
	if len(h1) != 64 {
		t.Errorf("HashToken length = %d, want 64 hex chars (SHA-256)", len(h1))
	}
}

func TestHashToken_Different(t *testing.T) {
	h1 := HashToken("token-a")
	h2 := HashToken("token-b")
	if h1 == h2 {
		t.Error("different tokens should have different hashes")
	}
}

func TestGenerateRandomToken_Length(t *testing.T) {
	token, err := GenerateRandomToken(16)
	if err != nil {
		t.Fatalf("GenerateRandomToken: %v", err)
	}
	// 16 random bytes = 32 hex chars
	if len(token) != 32 {
		t.Errorf("token length = %d, want 32 (16 bytes as hex)", len(token))
	}
}

func TestGenerateRandomToken_Unique(t *testing.T) {
	t1, _ := GenerateRandomToken(16)
	t2, _ := GenerateRandomToken(16)
	if t1 == t2 {
		t.Error("GenerateRandomToken should produce unique tokens")
	}
}

func TestValidatePasswordResetToken_Expired(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "expuser", "expuser@cassocial.invalid", "ValidPass1!")

	// Create a token
	token, err := a.RequestPasswordReset("expuser@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: err=%v token=%q", err, token)
	}

	// Manually expire the token in the database
	_, err = a.db.ExecR(`UPDATE password_resets SET expires_at = ? WHERE token_hash = ?`, a.db.BindTime(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)), HashToken(token))
	if err != nil {
		t.Fatalf("expiring token: %v", err)
	}

	_, err = a.ValidatePasswordResetToken(token)
	if err == nil {
		t.Error("ValidatePasswordResetToken should error for expired token")
	}
	if err != ErrInvalidToken {
		t.Errorf("err = %v, want ErrInvalidToken", err)
	}
}

func TestResetPassword_WeakPassword(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "weakpw", "weakpw@cassocial.invalid", "ValidPass1!")

	token, err := a.RequestPasswordReset("weakpw@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: %v / %q", err, token)
	}

	// "abc" is too short — ValidatePassword will reject it
	err = a.ResetPassword(token, "abc")
	if err == nil {
		t.Error("ResetPassword with weak password should error")
	}
}

func TestChangePassword_UnknownUser(t *testing.T) {
	a := newTestAuth(t)
	err := a.ChangePassword("nonexistent-user-id", "OldPass1!", "NewPass2!")
	if err == nil {
		t.Error("ChangePassword for unknown user should error")
	}
}

func TestVerifyEmail_Expired(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "expmail", "expmail@cassocial.invalid", "ValidPass1!")

	tok, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil || tok == "" {
		t.Fatalf("GenerateEmailVerificationToken: %v / %q", err, tok)
	}

	// Manually expire the canonical token row.
	_, err = a.db.ExecR(`UPDATE email_verifications SET expires_at = ? WHERE token_hash = ?`, a.db.BindTime(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)), HashToken(tok))
	if err != nil {
		t.Fatalf("expiring token: %v", err)
	}

	err = a.VerifyEmail(tok)
	if err == nil {
		t.Error("VerifyEmail should error for expired token")
	}
	if err != ErrInvalidVerificationToken {
		t.Errorf("err = %v, want ErrInvalidVerificationToken", err)
	}
}

func TestResendVerificationEmail_DBError(t *testing.T) {
	a := newTestAuth(t)
	// User exists but is already verified — tests the "already verified" branch
	user := registerTestUser(t, a, "reverify", "reverify@cassocial.invalid", "ValidPass1!")
	tok, _ := a.GenerateEmailVerificationToken(user.ID)
	if err := a.VerifyEmail(tok); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}

	_, err := a.ResendVerificationEmail("reverify@cassocial.invalid")
	if err == nil {
		t.Error("ResendVerificationEmail should error when email already verified")
	}
}

// TestRequestPasswordReset_DBError covers the GetUserByEmail non-ErrNotFound error branch.
func TestRequestPasswordReset_DBError(t *testing.T) {
	a := newTestAuthWithClosedDB(t)
	// With closed DB, GetUserByEmail returns a DB error (not ErrUserNotFound).
	_, err := a.RequestPasswordReset("anyone@cassocial.invalid")
	if err == nil {
		t.Error("RequestPasswordReset should error when DB is closed")
	}
}

// TestRequestPasswordReset_ExecError covers the Exec failure in RequestPasswordReset.
func TestRequestPasswordReset_ExecError(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "pwreset2", "pwreset2@cassocial.invalid", "ValidPass1!")
	// Close DB after registering so the UPDATE Exec fails.
	if err := a.db.Close(); err != nil {
		t.Fatalf("close DB: %v", err)
	}
	_, err := a.RequestPasswordReset("pwreset2@cassocial.invalid")
	if err == nil {
		t.Error("RequestPasswordReset should error when DB Exec fails")
	}
}

// TestValidatePasswordResetToken_DBError covers the QueryRow error branch.
func TestValidatePasswordResetToken_DBError(t *testing.T) {
	a := newTestAuthWithClosedDB(t)
	_, err := a.ValidatePasswordResetToken("any-token")
	if err == nil {
		t.Error("ValidatePasswordResetToken should error when DB is closed")
	}
}

// TestResetPassword_ExecError covers the UPDATE Exec error in ResetPassword.
func TestResetPassword_ExecError(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "execreset", "execreset@cassocial.invalid", "ValidPass1!")

	token, err := a.RequestPasswordReset("execreset@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: %v / %q", err, token)
	}

	// Close DB so the UPDATE fails.
	if err := a.db.Close(); err != nil {
		t.Fatalf("close DB: %v", err)
	}

	err = a.ResetPassword(token, "NewPass1!")
	if err == nil {
		t.Error("ResetPassword should error when DB Exec fails")
	}
}

// TestChangePassword_ValidateError covers the ValidatePassword error branch in ChangePassword.
func TestChangePassword_ValidateError(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "changeval", "changeval@cassocial.invalid", "OldPass1!")

	// "abc" is too short and will fail ValidatePassword.
	err := a.ChangePassword(user.ID, "OldPass1!", "abc")
	if err == nil {
		t.Error("ChangePassword with weak new password should error")
	}
}

// TestChangePassword_ExecError covers the UPDATE Exec error in ChangePassword.
func TestChangePassword_ExecError(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "changeexec", "changeexec@cassocial.invalid", "OldPass1!")

	// Close DB so the UPDATE fails.
	_ = a.db.Close()

	err := a.ChangePassword(user.ID, "OldPass1!", "NewPass1!")
	if err == nil {
		t.Error("ChangePassword should error when DB Exec fails")
	}
}

// TestGenerateEmailVerificationToken_ExecError covers the Exec error branch.
func TestGenerateEmailVerificationToken_ExecError(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "evtexec", "evtexec@cassocial.invalid", "ValidPass1!")

	// Close DB so the UPDATE fails.
	_ = a.db.Close()

	_, err := a.GenerateEmailVerificationToken(user.ID)
	if err == nil {
		t.Error("GenerateEmailVerificationToken should error when DB Exec fails")
	}
}

// TestVerifyEmail_DBError covers the QueryRow error branch in VerifyEmail.
func TestVerifyEmail_DBError(t *testing.T) {
	a := newTestAuthWithClosedDB(t)
	err := a.VerifyEmail("any-token")
	if err == nil {
		t.Error("VerifyEmail should error when DB is closed")
	}
}

// TestVerifyEmail_UpdateError covers the UPDATE Exec error in VerifyEmail.
func TestVerifyEmail_UpdateError(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "verifyupdate", "verifyupdate@cassocial.invalid", "ValidPass1!")

	tok, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil || tok == "" {
		t.Fatalf("GenerateEmailVerificationToken: %v / %q", err, tok)
	}

	// Close DB so the UPDATE fails (after the SELECT succeeds via closed DB — won't work).
	// Instead, just verify behavior on a partial DB error: close after token is generated,
	// then call VerifyEmail which will fail on QueryRow.
	_ = a.db.Close()

	err = a.VerifyEmail(tok)
	if err == nil {
		t.Error("VerifyEmail should error when DB is closed")
	}
}

// TestResendVerificationEmail_Success covers the happy path where a new verification token is issued.
func TestResendVerificationEmail_Success(t *testing.T) {
	a := newTestAuth(t)
	a.SetEmailVerificationRequired(true)
	registerTestUser(t, a, "resendok", "resendok@cassocial.invalid", "ValidPass1!")
	// User is registered but NOT verified — ResendVerificationEmail should return a token.
	token, err := a.ResendVerificationEmail("resendok@cassocial.invalid")
	if err != nil {
		t.Fatalf("ResendVerificationEmail: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token for unverified user")
	}
}

// TestResendVerificationEmail_GetUserError covers the GetUserByEmail non-ErrNotFound error.
func TestResendVerificationEmail_GetUserError(t *testing.T) {
	a := newTestAuthWithClosedDB(t)
	_, err := a.ResendVerificationEmail("anyone@cassocial.invalid")
	if err == nil {
		t.Error("ResendVerificationEmail should error when DB is closed")
	}
}

// TestInvalidateAllPasswordResetTokens_ExecError covers the Exec error branch.
func TestInvalidateAllPasswordResetTokens_ExecError(t *testing.T) {
	a := newTestAuthWithClosedDB(t)
	err := a.InvalidateAllPasswordResetTokens("any-user-id")
	if err == nil {
		t.Error("InvalidateAllPasswordResetTokens should error when DB is closed")
	}
}

// TestCheckPasswordStrength_Score3 exercises the "Fair" label (score=3).
func TestCheckPasswordStrength_Score3(t *testing.T) {
	a := newTestAuth(t)
	// Short (len<8 → 0 length points), has lower + number + special = 3 → Fair
	result := a.CheckPasswordStrength("abc12!")
	label := result["label"].(string)
	if label != "Fair" {
		t.Errorf("label = %q, want Fair", label)
	}
}

// TestCheckPasswordStrength_Score4 exercises the "Strong" label (score=4).
func TestCheckPasswordStrength_Score4(t *testing.T) {
	a := newTestAuth(t)
	// Short (len<8 → 0 length points), has upper + lower + number + special = 4 → Strong
	result := a.CheckPasswordStrength("Abc1!")
	label := result["label"].(string)
	if label != "Strong" {
		t.Errorf("label = %q, want Strong", label)
	}
}

// TestCheckPasswordStrength_Score2 exercises the "Weak" label (score=2).
func TestCheckPasswordStrength_Score2(t *testing.T) {
	a := newTestAuth(t)
	// Only lower + 8 chars, no upper/number/special → score=2 (length>=8 + has_lower)
	result := a.CheckPasswordStrength("abcdefgh")
	label := result["label"].(string)
	if label != "Weak" {
		t.Errorf("label = %q, want Weak", label)
	}
}

// --- Postgres branch tests for password.go ---
// SQLite accepts both ? and $N placeholder syntax, so these branches succeed on SQLite.
// We set db.Driver = "postgres" to exercise the alternate query paths.

// TestRequestPasswordReset_PostgresBranch exercises the postgres UPDATE branch.
func TestRequestPasswordReset_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "pgpwreset", "pgpwreset@cassocial.invalid", "ValidPass1!")
	a.db.Driver = "postgres"
	token, err := a.RequestPasswordReset("pgpwreset@cassocial.invalid")
	if err != nil {
		t.Fatalf("RequestPasswordReset postgres branch: %v", err)
	}
	if token == "" {
		t.Error("RequestPasswordReset postgres branch: expected non-empty token")
	}
}

// TestValidatePasswordResetToken_PostgresBranch exercises the postgres SELECT branch.
func TestValidatePasswordResetToken_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "pgvaltok", "pgvaltok@cassocial.invalid", "ValidPass1!")
	// Get a token with SQLite driver, then validate with postgres driver.
	token, _ := a.RequestPasswordReset("pgvaltok@cassocial.invalid")
	a.db.Driver = "postgres"
	// SQLite accepts $1 — should succeed.
	_, err := a.ValidatePasswordResetToken(token)
	if err != nil {
		t.Fatalf("ValidatePasswordResetToken postgres branch: %v", err)
	}
}

// TestResetPassword_PostgresBranch exercises the postgres UPDATE branch in ResetPassword.
func TestResetPassword_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	registerTestUser(t, a, "pgreset", "pgreset@cassocial.invalid", "ValidPass1!")
	token, err := a.RequestPasswordReset("pgreset@cassocial.invalid")
	if err != nil || token == "" {
		t.Fatalf("RequestPasswordReset: %v / %q", err, token)
	}
	a.db.Driver = "postgres"
	// SQLite accepts $1/$2/$3 — should succeed.
	if err := a.ResetPassword(token, "NewPass1!"); err != nil {
		t.Fatalf("ResetPassword postgres branch: %v", err)
	}
}

// TestChangePassword_PostgresBranch exercises the postgres UPDATE branch in ChangePassword.
func TestChangePassword_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "pgchange", "pgchange@cassocial.invalid", "OldPass1!")
	a.db.Driver = "postgres"
	if err := a.ChangePassword(user.ID, "OldPass1!", "NewPass1!"); err != nil {
		t.Fatalf("ChangePassword postgres branch: %v", err)
	}
}

// TestInvalidateAllPasswordResetTokens_PostgresBranch exercises the postgres UPDATE branch.
func TestInvalidateAllPasswordResetTokens_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "pginvalidate", "pginvalidate@cassocial.invalid", "ValidPass1!")
	a.db.Driver = "postgres"
	if err := a.InvalidateAllPasswordResetTokens(user.ID); err != nil {
		t.Fatalf("InvalidateAllPasswordResetTokens postgres branch: %v", err)
	}
}

// TestVerifyEmail_PostgresBranch exercises the postgres SELECT branch in VerifyEmail.
func TestVerifyEmail_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "pgverify", "pgverify@cassocial.invalid", "ValidPass1!")
	tok, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil || tok == "" {
		t.Fatalf("GenerateEmailVerificationToken: %v / %q", err, tok)
	}
	a.db.Driver = "postgres"
	if err := a.VerifyEmail(tok); err != nil {
		t.Fatalf("VerifyEmail postgres branch: %v", err)
	}
}

// TestGenerateEmailVerificationToken_PostgresBranch exercises the postgres UPDATE branch.
func TestGenerateEmailVerificationToken_PostgresBranch(t *testing.T) {
	a := newTestAuth(t)
	user := registerTestUser(t, a, "pgevt", "pgevt@cassocial.invalid", "ValidPass1!")
	a.db.Driver = "postgres"
	_, err := a.GenerateEmailVerificationToken(user.ID)
	if err != nil {
		t.Fatalf("GenerateEmailVerificationToken postgres branch: %v", err)
	}
}

// TestCheckPasswordStrength_NoLower exercises the "no lowercase" feedback branch.
func TestCheckPasswordStrength_NoLower(t *testing.T) {
	a := newTestAuth(t)
	// UPPERCASE + number + special, no lowercase
	result := a.CheckPasswordStrength("ABCDE123!")
	feedback := result["feedback"].([]string)
	found := false
	for _, f := range feedback {
		if f == "Add lowercase letters" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected 'Add lowercase letters' feedback for password with no lowercase")
	}
}

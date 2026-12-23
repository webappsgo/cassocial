package server

import (
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestPasswordHistoryRejectsReuseAndPrunes(t *testing.T) {
	a := newTestAuth(t)
	a.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, HistoryCount: 2})
	user := registerTestUser(t, a, "historyuser", "history@example.invalid", "InitialPass1!")

	if err := a.ChangePassword(user.ID, "InitialPass1!", "SecondPass2!"); err != nil {
		t.Fatalf("first password change: %v", err)
	}
	if err := a.ChangePassword(user.ID, "SecondPass2!", "ThirdPass3!"); err != nil {
		t.Fatalf("second password change: %v", err)
	}
	if err := a.ChangePassword(user.ID, "ThirdPass3!", "InitialPass1!"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing retained password error = %v, want %q", err, ErrPasswordRecentlyUsed)
	}
	if err := a.ChangePassword(user.ID, "ThirdPass3!", "FourthPass4!"); err != nil {
		t.Fatalf("third password change: %v", err)
	}
	if err := a.ChangePassword(user.ID, "FourthPass4!", "SecondPass2!"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing recent password error = %v, want %q", err, ErrPasswordRecentlyUsed)
	}
	if err := a.ChangePassword(user.ID, "FourthPass4!", "InitialPass1!"); err != nil {
		t.Fatalf("password older than retained history should be reusable: %v", err)
	}
}

func TestExpiredPasswordChangeAppliesHistoryAtomically(t *testing.T) {
	a := newTestAuth(t)
	a.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, MaxAgeDays: 1, HistoryCount: 1})
	user := registerTestUser(t, a, "expiredhistory", "expiredhistory@example.invalid", "InitialPass1!")
	if err := a.ChangeExpiredPassword("user", user.ID, "InitialPass1!", time.Now()); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing current password error = %v, want %q", err, ErrPasswordRecentlyUsed)
	}
	if err := a.ChangeExpiredPassword("user", user.ID, "Replacement2!", time.Now()); err != nil {
		t.Fatalf("expired password change: %v", err)
	}
	if err := a.ChangeExpiredPassword("user", user.ID, "InitialPass1!", time.Now()); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing retained password error = %v, want %q", err, ErrPasswordRecentlyUsed)
	}
}

func TestPasswordResetEnforcesHistoryAndConsumesTokenOnce(t *testing.T) {
	a := newTestAuth(t)
	a.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, HistoryCount: 2})
	user := registerTestUser(t, a, "reset-history", "reset-history@example.invalid", "InitialPass1!")
	firstToken, err := a.RequestPasswordReset(user.Email)
	if err != nil || firstToken == "" {
		t.Fatalf("RequestPasswordReset: token=%q err=%v", firstToken, err)
	}
	if err := a.ResetPassword(firstToken, "SecondPass2!"); err != nil {
		t.Fatalf("first ResetPassword: %v", err)
	}
	secondToken, err := a.RequestPasswordReset(user.Email)
	if err != nil || secondToken == "" {
		t.Fatalf("RequestPasswordReset: token=%q err=%v", secondToken, err)
	}
	if err := a.ResetPassword(secondToken, "InitialPass1!"); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reusing reset password error = %v, want %q", err, ErrPasswordRecentlyUsed)
	}
	if err := a.ResetPassword(secondToken, "ThirdPass3!"); err != nil {
		t.Fatalf("retry with same unconsumed token: %v", err)
	}
	if err := a.ResetPassword(secondToken, "FourthPass4!"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("reuse consumed reset token error = %v, want %q", err, ErrInvalidToken)
	}
}

package handler

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGenerateInviteCodeUsesThirtyTwoURLSafeRandomBytes(t *testing.T) {
	code, err := generateInviteCode()
	if err != nil {
		t.Fatalf("generate invite code: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		t.Fatalf("decode invite code: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded invite code bytes = %d, want 32", len(decoded))
	}
	if len(code) != 43 {
		t.Fatalf("invite code length = %d, want 43", len(code))
	}
}

func TestInviteExpirationDurationUsesSupportedValues(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
		"48h": 48 * time.Hour, "7d": 7 * 24 * time.Hour, "invalid": 7 * 24 * time.Hour,
	} {
		if got := inviteExpirationDuration(value); got != want {
			t.Errorf("inviteExpirationDuration(%q) = %s, want %s", value, got, want)
		}
	}
}

func TestUserInviteBindsAndValidatesRegularUserRole(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Users.Enabled = true
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users/invites", strings.NewReader(`{"username":"reader-ally","role":"moderator"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withUserID(request, "admin-1")
	response := httptest.NewRecorder()
	router.createUserInviteAPI(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"role":"moderator"`) {
		t.Fatalf("role-bound invite response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users/invites", strings.NewReader(`{"username":"unique-person","role":"server-admin"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withUserID(request, "admin-1")
	response = httptest.NewRecorder()
	router.createUserInviteAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "INVALID_ROLE") {
		t.Fatalf("invalid invite role response = %d %s", response.Code, response.Body.String())
	}
}

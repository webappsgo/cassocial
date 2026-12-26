package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestNewCountrySensitiveActionRequiresSecondFactorAndAlertsUser(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "newcountryuser", "new-country@example.invalid")
	admin := &store.ServerAdmin{ID: "unusual-access-admin", Username: "unusual-access-admin", Email: "admin@example.invalid", PasswordHash: "test-hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create breach alert administrator: %v", err)
	}
	password := "New country test password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatalf("set test password: %v", err)
	}
	if _, err := rt.sessions.CreateTypedSession(userID, "user", "newcountryuser", "user", "8.8.8.8", "prior browser"); err != nil {
		t.Fatalf("create prior-country session: %v", err)
	}
	current, err := rt.sessions.CreateTypedSession(userID, "user", "newcountryuser", "user", "1.1.1.1", "current browser")
	if err != nil {
		t.Fatalf("create current-country session: %v", err)
	}
	rt.geoIPCountryCode = func(address string) (string, error) {
		switch address {
		case "8.8.8.8":
			return "US", nil
		case "1.1.1.1":
			return "FR", nil
		default:
			return "", server.ErrGeoIPDatabaseUnavailable
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", bytes.NewBufferString(`{"password":"`+password+`"}`))
	request.RemoteAddr = "1.1.1.1:44321"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: current.CookieToken})
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, userID))
	response := httptest.NewRecorder()
	rt.verifyUserReauthentication(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("new-country reauthentication status = %d body=%s, want 401", response.Code, response.Body.String())
	}
	var errorResponse struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &errorResponse); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if errorResponse.Error != "REAUTHENTICATION_REQUIRED" {
		t.Fatalf("new-country reauthentication error = %q, want REAUTHENTICATION_REQUIRED", errorResponse.Error)
	}
	breach, err := rt.db.GetBreach(unusualAccessBreachID(userID, "FR"))
	if err != nil || breach.Type != "unusual_access" || breach.Severity != store.SeverityMedium {
		t.Fatalf("unusual-access breach = %#v, %v", breach, err)
	}
	notifications, err := rt.db.ListUserNotifications(userID, false, 10)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "security" {
		t.Fatalf("unusual-access user notifications = %#v, %v", notifications, err)
	}
	adminNotifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(adminNotifications) != 1 || adminNotifications[0].ID != "breach-alert-"+breach.ID+"-"+admin.ID {
		t.Fatalf("unusual-access admin notifications = %#v, %v", adminNotifications, err)
	}
	var proofCount int
	if err := rt.db.QueryRowR(`SELECT COUNT(*) FROM reauth_proofs WHERE user_id = ?`, userID).Scan(&proofCount); err != nil || proofCount != 0 {
		t.Fatalf("unexpected reauthentication proofs: count=%d err=%v", proofCount, err)
	}
}

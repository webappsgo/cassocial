package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestSessionAnomalyCreatesHighBreachAndAlertsAccount(t *testing.T) {
	rt := newTestRouter(t)
	user := &store.User{Username: "sessionanomaly", Email: "session-anomaly@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := rt.db.CreateUser(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	session := &server.Session{ID: "session-anomaly-row", UserID: user.ID, UserType: "user"}
	request := httptest.NewRequest("GET", "/users/security/sessions", nil)
	rt.recordSessionAnomaly(request, session, true)

	breach, err := rt.db.GetBreach(sessionAnomalyBreachID(session.ID))
	if err != nil {
		t.Fatalf("get session-anomaly breach: %v", err)
	}
	if breach.Type != "session_anomaly" || breach.Severity != store.SeverityHigh || breach.DetectionMethod != "automated" {
		t.Fatalf("session-anomaly breach = %#v", breach)
	}
	notifications, err := rt.db.ListUserNotifications(user.ID, false, 10)
	if err != nil || len(notifications) != 1 || !strings.Contains(notifications[0].Message, "invalidated") {
		t.Fatalf("user notifications = %#v, %v", notifications, err)
	}
	if first, second := sessionAnomalyBreachID(session.ID), sessionAnomalyBreachID(session.ID); first != second {
		t.Fatalf("breach IDs differ for the same session: %q != %q", first, second)
	}
}

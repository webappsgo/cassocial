package server

import (
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestDatabaseAnomalyCreatesCriticalBreachAndAdminNotification(t *testing.T) {
	app := newTestServer(t)
	admin := &store.ServerAdmin{ID: "database-anomaly-admin", Username: "databaseadmin", Email: "database-admin@example.invalid"}
	if err := app.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create Server Admin: %v", err)
	}
	app.handleDatabaseAnomaly(store.DatabaseAnomaly{
		Database: "users", Signal: "foreign_key_check", Code: "violation", DetectedAt: time.Now().UTC(),
	})
	breaches, err := app.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 || breaches[0].Type != "database_anomaly" || breaches[0].Severity != store.SeverityCritical {
		t.Fatalf("database anomaly breaches = %#v, %v", breaches, err)
	}
	notifications, err := app.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "security" {
		t.Fatalf("database anomaly admin notifications = %#v, %v", notifications, err)
	}
	if notifications[0].Link == "" {
		t.Fatal("database anomaly admin notification has no breach link")
	}
}

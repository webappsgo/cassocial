package server

import (
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestDispatchAdminNotificationEventAlwaysStoresAndDeduplicatesWebUI(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{Username: "operator", Email: "operator@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	secondAdmin := &store.ServerAdmin{Username: "operator-two", Email: "operator-two@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(secondAdmin); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "admin"}}
	link := "/server/admin/{username}/notifications"
	if err := DispatchAdminNotificationEvent(cfg, db, nil, "update_failed", "update-failed-v2", "Update Failed", "Failure details", link); err != nil {
		t.Fatalf("dispatch update failure: %v", err)
	}
	if err := DispatchAdminNotificationEvent(cfg, db, nil, "update_failed", "update-failed-v2", "Changed title", "Changed details", link); err != nil {
		t.Fatalf("redispatch update failure: %v", err)
	}
	for _, recipient := range []*store.ServerAdmin{admin, secondAdmin} {
		items, err := db.ListAdminNotifications(recipient.ID, false, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].ID != "update-failed-v2-"+recipient.ID || items[0].Title != "Update Failed" || items[0].Type != "error" || items[0].Link != "/server/admin/"+recipient.Username+"/notifications" {
			t.Fatalf("stored update notifications for %s = %+v, want one deduplicated owner-scoped event", recipient.Username, items)
		}
	}
}

func TestUpdateFailureMessageDistinguishesFailedRollback(t *testing.T) {
	active := UpdateFailureMessage("v1", "v2", "verification", "checksum_mismatch")
	if active == "" || !strings.Contains(active, "v1 remains active") {
		t.Fatalf("ordinary failure message = %q, want previous version active", active)
	}
	blocked := UpdateFailureMessage("v1", "v2", "rollback", "restore_failed")
	if !strings.Contains(blocked, "Startup is blocked") || !strings.Contains(blocked, "recovery data is retained") {
		t.Fatalf("rollback failure message = %q, want fail-closed recovery notice", blocked)
	}
}

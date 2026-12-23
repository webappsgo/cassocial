package store

import (
	"fmt"
	"testing"
	"time"
)

func TestNotificationHistoryIsOwnerScopedAndCapped(t *testing.T) {
	db := newTestDB(t)
	userA := createAccountIDTestUser(t, db, "user-a", "user-a", "user-a@example.invalid", "hash")
	userB := createAccountIDTestUser(t, db, "user-b", "user-b", "user-b@example.invalid", "hash")
	for index := 0; index < maxNotifications+1; index++ {
		item := &WebNotification{Type: "info", Title: "Update", Message: fmt.Sprintf("Entry %d", index), CreatedAt: time.Now().UTC().Add(time.Duration(index) * time.Second)}
		if err := db.AddUserNotification(userA, item); err != nil {
			t.Fatalf("add notification %d: %v", index, err)
		}
	}
	if err := db.AddUserNotification(userB, &WebNotification{Type: "warning", Title: "Private", Message: "Other owner"}); err != nil {
		t.Fatalf("add other owner's notification: %v", err)
	}
	items, err := db.ListUserNotifications(userA, false, 200)
	if err != nil {
		t.Fatalf("list notifications: %v", err)
	}
	newest := ""
	if len(items) > 0 {
		newest = items[0].Message
	}
	if len(items) != maxNotifications || newest != "Entry 100" {
		t.Fatalf("owner A history count/newest = %d/%q, want %d/Entry 100", len(items), newest, maxNotifications)
	}
	if err := db.MarkUserNotificationRead(userA, items[0].ID); err != nil {
		t.Fatalf("mark notification read: %v", err)
	}
	count, err := db.CountUnreadUserNotifications(userA)
	if err != nil || count != maxNotifications-1 {
		t.Fatalf("unread count = %d, err = %v; want %d and nil", count, err, maxNotifications-1)
	}
	otherOwner, err := db.ListUserNotifications(userB, false, 100)
	if err != nil || len(otherOwner) != 1 || otherOwner[0].Title != "Private" {
		t.Fatalf("owner B history = %+v, err = %v", otherOwner, err)
	}
	if err := db.MarkAllUserNotificationsRead(userB); err != nil {
		t.Fatalf("mark all read: %v", err)
	}
	count, err = db.CountUnreadUserNotifications(userB)
	if err != nil || count != 0 {
		t.Fatalf("owner B unread count = %d, err = %v; want 0 and nil", count, err)
	}
}

func TestAdminNotificationHistoryIsOwnerScoped(t *testing.T) {
	db := newTestDB(t)
	adminIDs := make([]string, 0, 2)
	for index, username := range []string{"admin-a", "admin-b"} {
		admin := &ServerAdmin{Username: username, Email: fmt.Sprintf("%s@example.invalid", username), PasswordHash: "hash", IsPrimary: index == 0}
		if err := db.CreateServerAdmin(admin); err != nil {
			t.Fatalf("create admin %s: %v", username, err)
		}
		adminIDs = append(adminIDs, admin.ID)
	}
	if err := db.AddAdminNotification(adminIDs[0], &WebNotification{Type: "success", Title: "Saved", Message: "Settings saved"}); err != nil {
		t.Fatalf("add admin notification: %v", err)
	}
	items, err := db.ListAdminNotifications(adminIDs[1], false, 100)
	if err != nil || len(items) != 0 {
		t.Fatalf("admin B history = %+v, err = %v; want empty", items, err)
	}
	count, err := db.CountUnreadAdminNotifications(adminIDs[0])
	if err != nil || count != 1 {
		t.Fatalf("admin A unread count = %d, err = %v; want 1 and nil", count, err)
	}
}

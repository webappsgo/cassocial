package store

import (
	"errors"
	"strings"
	"time"
)

const (
	notificationRetention = 30 * 24 * time.Hour
	maxNotifications      = 100
)

func (db *DB) AddAdminNotification(ownerID string, notification *WebNotification) error {
	return db.addWebNotification("admin_notifications", "admin_id", ownerID, notification)
}

func (db *DB) AddUserNotification(ownerID string, notification *WebNotification) error {
	return db.addWebNotification("user_notifications", "user_id", ownerID, notification)
}

func (db *DB) addWebNotification(table, ownerColumn, ownerID string, notification *WebNotification) error {
	if notification == nil || strings.TrimSpace(ownerID) == "" || strings.TrimSpace(notification.Type) == "" ||
		strings.TrimSpace(notification.Title) == "" || strings.TrimSpace(notification.Message) == "" {
		return errors.New("notification owner, type, title, and message are required")
	}
	if notification.ID == "" {
		notification.ID = "notif_" + generateUUID()
	}
	if notification.CreatedAt.IsZero() {
		notification.CreatedAt = time.Now().UTC()
	}
	_, err := db.ExecR("INSERT INTO "+table+" (id, "+ownerColumn+", type, title, message, link, is_read, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		notification.ID, ownerID, notification.Type, notification.Title, notification.Message, notification.Link, notification.Read, db.BindTime(notification.CreatedAt))
	if err != nil {
		return err
	}
	_, err = db.ExecR("DELETE FROM "+table+" WHERE "+ownerColumn+" = ? AND created_at < ?", ownerID, db.BindTime(time.Now().UTC().Add(-notificationRetention)))
	if err != nil {
		return err
	}
	query := "DELETE FROM " + table + " WHERE " + ownerColumn + " = ? AND id NOT IN (SELECT id FROM " + table + " WHERE " + ownerColumn + " = ? ORDER BY created_at DESC, id DESC LIMIT 100)"
	if db.Driver == "sqlserver" {
		query = "DELETE FROM " + table + " WHERE " + ownerColumn + " = ? AND id NOT IN (SELECT TOP (100) id FROM " + table + " WHERE " + ownerColumn + " = ? ORDER BY created_at DESC, id DESC)"
	}
	_, err = db.ExecR(query, ownerID, ownerID)
	return err
}

func (db *DB) ListAdminNotifications(ownerID string, unreadOnly bool, limit int) ([]WebNotification, error) {
	return db.listWebNotifications("admin_notifications", "admin_id", ownerID, unreadOnly, limit)
}

// HasAdminNotification reports whether the administrator already has a notification with this ID.
func (db *DB) HasAdminNotification(ownerID, notificationID string) (bool, error) {
	ownerArg, err := db.AccountIDArg("admin", ownerID)
	if err != nil {
		return false, err
	}
	var count int
	err = db.QueryRowR("SELECT COUNT(*) FROM admin_notifications WHERE admin_id = ? AND id = ?", ownerArg, notificationID).Scan(&count)
	return count > 0, err
}

func (db *DB) ListUserNotifications(ownerID string, unreadOnly bool, limit int) ([]WebNotification, error) {
	return db.listWebNotifications("user_notifications", "user_id", ownerID, unreadOnly, limit)
}

func (db *DB) listWebNotifications(table, ownerColumn, ownerID string, unreadOnly bool, limit int) ([]WebNotification, error) {
	if limit <= 0 || limit > maxNotifications {
		limit = maxNotifications
	}
	query := "SELECT id, type, title, message, link, is_read, created_at FROM " + table + " WHERE " + ownerColumn + " = ? AND created_at >= ?"
	args := []interface{}{ownerID, db.BindTime(time.Now().UTC().Add(-notificationRetention))}
	if unreadOnly {
		query += " AND is_read = ?"
		args = append(args, false)
	}
	if db.Driver == "sqlserver" {
		query += " ORDER BY created_at DESC, id DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY"
	} else {
		query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	}
	args = append(args, limit)
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]WebNotification, 0)
	for rows.Next() {
		var item WebNotification
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &item.Read, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) CountUnreadAdminNotifications(ownerID string) (int, error) {
	return db.countUnreadWebNotifications("admin_notifications", "admin_id", ownerID)
}

func (db *DB) CountUnreadUserNotifications(ownerID string) (int, error) {
	return db.countUnreadWebNotifications("user_notifications", "user_id", ownerID)
}

func (db *DB) countUnreadWebNotifications(table, ownerColumn, ownerID string) (int, error) {
	var count int
	err := db.QueryRowR("SELECT COUNT(*) FROM "+table+" WHERE "+ownerColumn+" = ? AND is_read = ? AND created_at >= ?", ownerID, false, db.BindTime(time.Now().UTC().Add(-notificationRetention))).Scan(&count)
	return count, err
}

func (db *DB) MarkAdminNotificationRead(ownerID, notificationID string) error {
	return db.markWebNotificationRead("admin_notifications", "admin_id", ownerID, notificationID)
}

func (db *DB) MarkUserNotificationRead(ownerID, notificationID string) error {
	return db.markWebNotificationRead("user_notifications", "user_id", ownerID, notificationID)
}

func (db *DB) markWebNotificationRead(table, ownerColumn, ownerID, notificationID string) error {
	_, err := db.ExecR("UPDATE "+table+" SET is_read = ? WHERE "+ownerColumn+" = ? AND id = ?", true, ownerID, notificationID)
	return err
}

func (db *DB) MarkAllAdminNotificationsRead(ownerID string) error {
	return db.markAllWebNotificationsRead("admin_notifications", "admin_id", ownerID)
}

func (db *DB) MarkAllUserNotificationsRead(ownerID string) error {
	return db.markAllWebNotificationsRead("user_notifications", "user_id", ownerID)
}

func (db *DB) markAllWebNotificationsRead(table, ownerColumn, ownerID string) error {
	_, err := db.ExecR("UPDATE "+table+" SET is_read = ? WHERE "+ownerColumn+" = ? AND is_read = ?", true, ownerID, false)
	return err
}

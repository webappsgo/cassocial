package store

import (
	"database/sql"
	"fmt"
)

func (db *DB) GetAdminPreferences(adminID string) (*AdminPreferences, error) {
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	prefs := &AdminPreferences{AdminID: adminID}
	err = db.QueryRowR(`
SELECT theme, font_size, reduce_motion, date_format, time_format, notifications
FROM admin_preferences WHERE admin_id = ?
	`, accountID).Scan(&prefs.Theme, &prefs.FontSize, &prefs.ReduceMotion, &prefs.DateFormat, &prefs.TimeFormat, &prefs.Notifications)
	if err == nil {
		return prefs, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	prefs.Theme = "dark"
	prefs.FontSize = "medium"
	prefs.DateFormat = "auto"
	prefs.TimeFormat = "auto"
	prefs.Notifications = "{}"
	if _, err := db.ExecR(`
INSERT INTO admin_preferences (id, admin_id, theme, font_size, reduce_motion, date_format, time_format, notifications)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, generateUUID(), accountID, prefs.Theme, prefs.FontSize, prefs.ReduceMotion, prefs.DateFormat, prefs.TimeFormat, prefs.Notifications); err != nil {
		// Another request may have created the row after the initial read.
		if prefs, readErr := db.GetAdminPreferences(adminID); readErr == nil {
			return prefs, nil
		}
		return nil, fmt.Errorf("create admin preferences: %w", err)
	}
	return prefs, nil
}

func (db *DB) SaveAdminPreferences(prefs *AdminPreferences) error {
	accountID, err := db.AccountIDArg("admin", prefs.AdminID)
	if err != nil {
		return err
	}
	result, err := db.ExecR(`
UPDATE admin_preferences SET theme = ?, font_size = ?, reduce_motion = ?, date_format = ?, time_format = ?, notifications = ?, updated_at = CURRENT_TIMESTAMP
WHERE admin_id = ?
	`, prefs.Theme, prefs.FontSize, prefs.ReduceMotion, prefs.DateFormat, prefs.TimeFormat, prefs.Notifications, accountID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 0 {
		return nil
	}
	_, err = db.ExecR(`
INSERT INTO admin_preferences (id, admin_id, theme, font_size, reduce_motion, date_format, time_format, notifications)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, generateUUID(), accountID, prefs.Theme, prefs.FontSize, prefs.ReduceMotion, prefs.DateFormat, prefs.TimeFormat, prefs.Notifications)
	return err
}

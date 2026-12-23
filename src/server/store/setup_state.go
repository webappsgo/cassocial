package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// SetupCompletionError reports the setup steps that still prevent completion.
type SetupCompletionError struct {
	Pending []string
}

func (err *SetupCompletionError) Error() string {
	return "setup completion has pending steps"
}

// CompleteSetup commits setup completion after all required wizard steps finish.
func (db *DB) CompleteSetup() error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		settingsTable := db.tableName("settings")
		readSetting := func(key string) (string, error) {
			var value string
			err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT value FROM %s WHERE key = ?`, settingsTable)), key).Scan(&value)
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil
			}
			return value, err
		}

		initialized, err := readSetting("initialized")
		if err != nil {
			return err
		}
		pending := make([]string, 0, 5)
		if initialized == "true" || initialized == "1" || initialized == "yes" || initialized == "on" {
			return &SetupCompletionError{}
		}
		for _, name := range []string{"token", "config", "security", "services"} {
			value, err := readSetting("setup_progress_" + name)
			if err != nil {
				return err
			}
			if value != "done" {
				pending = append(pending, name)
			}
		}
		if len(pending) > 0 {
			return &SetupCompletionError{Pending: pending}
		}

		for _, setting := range []struct{ key, value string }{
			{"initialized", "true"},
			{"setup_completed", "true"},
			{"setup_progress_complete", "done"},
		} {
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = ?`, settingsTable)), setting.value, setting.key)
			if err != nil {
				return err
			}
			updated, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if updated == 0 {
				if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`, settingsTable)), setting.key, setting.value); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

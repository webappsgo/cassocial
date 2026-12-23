package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// UpdateCheckState is the last successful server release-channel check.
type UpdateCheckState struct {
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

// SaveUpdateCheckState replaces the singleton result after a successful check.
func (db *DB) SaveUpdateCheckState(state UpdateCheckState) error {
	if state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return errors.New("update check state is incomplete")
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind("DELETE FROM update_check_state WHERE id = ?"), "server"); err != nil {
			return err
		}
		_, err := tx.Exec(db.Rebind(`INSERT INTO update_check_state (id, channel, current_version, latest_version, available, checked_at)
VALUES (?, ?, ?, ?, ?, ?)`), "server", state.Channel, state.CurrentVersion, state.LatestVersion,
			state.Available, state.CheckedAt.UTC().Unix())
		return err
	})
}

// GetUpdateCheckState returns the last successful server release-channel check.
func (db *DB) GetUpdateCheckState() (*UpdateCheckState, error) {
	var state UpdateCheckState
	var checkedAt int64
	err := db.QueryRowR(`SELECT channel, current_version, latest_version, available, checked_at
FROM update_check_state WHERE id = 'server'`).Scan(&state.Channel, &state.CurrentVersion,
		&state.LatestVersion, &state.Available, &checkedAt)
	if err != nil {
		return nil, err
	}
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return &state, nil
}

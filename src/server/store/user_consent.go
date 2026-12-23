package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

var ErrInvalidUserConsent = errors.New("invalid user consent")

// UserConsent is one immutable account consent assertion.
type UserConsent struct {
	ID            string    `json:"id"`
	Category      string    `json:"category"`
	Granted       bool      `json:"granted"`
	PolicyVersion string    `json:"policy_version"`
	Source        string    `json:"source"`
	OccurredAt    time.Time `json:"occurred_at"`
}

// UserConsentSnapshot separates the current value per category from its full
// append-only history.
type UserConsentSnapshot struct {
	Latest  map[string]UserConsent `json:"latest"`
	History []UserConsent          `json:"history"`
}

// AppendUserConsents atomically appends a batch of assertions for one account.
// It deliberately exposes no update or delete operation.
func (db *DB) AppendUserConsents(ctx context.Context, userID, policyVersion, source string, values map[string]bool, occurredAt time.Time) error {
	if userID == "" || policyVersion == "" || len(values) == 0 {
		return ErrInvalidUserConsent
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	if source != "account_update" && source != "user_import" && source != "web_consent" {
		return ErrInvalidUserConsent
	}
	for category := range values {
		if category != "preferences" && category != "analytics" && category != "essential" {
			return ErrInvalidUserConsent
		}
		if category == "essential" && !values[category] {
			return ErrInvalidUserConsent
		}
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	} else {
		occurredAt = occurredAt.UTC()
	}
	categories := make([]string, 0, len(values))
	for category := range values {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		for _, category := range categories {
			id, err := newUserConsentID()
			if err != nil {
				return fmt.Errorf("generate user consent ID: %w", err)
			}
			if _, err := tx.Exec(db.Rebind(`INSERT INTO user_consents (id, user_id, category, granted, policy_version, source, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)`), id, accountID, category, values[category], policyVersion, source, occurredAt.Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("append user consent: %w", err)
			}
		}
		return nil
	})
}

// GetUserConsents returns the authenticated account's latest category values
// and all recorded assertions in reverse chronological order.
func (db *DB) GetUserConsents(userID string) (*UserConsentSnapshot, error) {
	if userID == "" {
		return nil, ErrInvalidUserConsent
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT id, category, granted, policy_version, source, occurred_at FROM user_consents WHERE user_id = ? ORDER BY occurred_at DESC, id DESC`, accountID)
	if err != nil {
		return nil, fmt.Errorf("query user consent history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	snapshot := &UserConsentSnapshot{Latest: make(map[string]UserConsent, 3), History: make([]UserConsent, 0)}
	for rows.Next() {
		var consent UserConsent
		var occurredAt string
		if err := rows.Scan(&consent.ID, &consent.Category, &consent.Granted, &consent.PolicyVersion, &consent.Source, &occurredAt); err != nil {
			return nil, fmt.Errorf("scan user consent history: %w", err)
		}
		consent.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse user consent timestamp: %w", err)
		}
		snapshot.History = append(snapshot.History, consent)
		if _, exists := snapshot.Latest[consent.Category]; !exists {
			snapshot.Latest[consent.Category] = consent
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read user consent history: %w", err)
	}
	return snapshot, nil
}

func newUserConsentID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(value[0:4]), hex.EncodeToString(value[4:6]), hex.EncodeToString(value[6:8]), hex.EncodeToString(value[8:10]), hex.EncodeToString(value[10:16])), nil
}

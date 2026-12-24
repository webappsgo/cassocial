package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SecurityPGPKeyMetadata stores the active public-key identity and lifecycle.
type SecurityPGPKeyMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           *time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished string
	Revoked             bool
}

type SecurityPGPPublishedKeyserver struct {
	Host        string    `json:"host"`
	PublishedAt time.Time `json:"published_at"`
}

// GetSecurityPGPKeyMetadata returns the single project-level PGP metadata row.
func (db *DB) GetSecurityPGPKeyMetadata() (*SecurityPGPKeyMetadata, error) {
	table := db.tableName("security_pgp_key_metadata")
	var metadata SecurityPGPKeyMetadata
	var expiresAt, lastRotatedAt sql.NullTime
	err := db.QueryRowR(fmt.Sprintf(`SELECT fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked FROM %s WHERE id = 1`, table)).Scan(&metadata.Fingerprint, &metadata.CreatedAt, &expiresAt, &lastRotatedAt, &metadata.KeyserversPublished, &metadata.Revoked)
	if err != nil {
		return nil, err
	}
	metadata.CreatedAt = metadata.CreatedAt.UTC()
	if expiresAt.Valid {
		value := expiresAt.Time.UTC()
		metadata.ExpiresAt = &value
	}
	if lastRotatedAt.Valid {
		value := lastRotatedAt.Time.UTC()
		metadata.LastRotatedAt = &value
	}
	return &metadata, nil
}

// UpsertSecurityPGPKeyMetadataTx stores the commit marker in the caller's transaction.
func (db *DB) UpsertSecurityPGPKeyMetadataTx(tx *sql.Tx, metadata SecurityPGPKeyMetadata) error {
	if tx == nil || metadata.Fingerprint == "" || metadata.CreatedAt.IsZero() {
		return fmt.Errorf("PGP key metadata is invalid")
	}
	table := db.tableName("security_pgp_key_metadata")
	if strings.TrimSpace(metadata.KeyserversPublished) == "" {
		metadata.KeyserversPublished = "[]"
	}
	result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET fingerprint = ?, created_at = ?, expires_at = ?, last_rotated_at = ?, keyservers_published = ?, revoked = ? WHERE id = 1`, table)), metadata.Fingerprint, db.BindTime(metadata.CreatedAt.UTC()), db.BindNullableTime(metadata.ExpiresAt), db.BindNullableTime(metadata.LastRotatedAt), metadata.KeyserversPublished, metadata.Revoked)
	if err != nil {
		return fmt.Errorf("update PGP key metadata: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check PGP key metadata update: %w", err)
	}
	if changed != 0 {
		return nil
	}
	var exists int
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT 1 FROM %s WHERE id = 1`, table))).Scan(&exists); err == nil {
		return nil
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("check PGP key metadata row: %w", err)
	}
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, ?, ?, ?)`, table)), metadata.Fingerprint, db.BindTime(metadata.CreatedAt.UTC()), db.BindNullableTime(metadata.ExpiresAt), db.BindNullableTime(metadata.LastRotatedAt), metadata.KeyserversPublished, metadata.Revoked); err != nil {
		return fmt.Errorf("insert PGP key metadata: %w", err)
	}
	return nil
}

// StoreSecurityPGPKeyMetadata writes metadata in a dedicated transaction.
func (db *DB) StoreSecurityPGPKeyMetadata(metadata SecurityPGPKeyMetadata) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		return db.UpsertSecurityPGPKeyMetadataTx(tx, metadata)
	})
}

// SetSecurityPGPPublishedKeyservers updates the current key's public publication inventory.
func (db *DB) SetSecurityPGPPublishedKeyservers(fingerprint string, keyservers []SecurityPGPPublishedKeyserver) error {
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	if fingerprint == "" {
		return fmt.Errorf("PGP key fingerprint is required")
	}
	encoded, err := json.Marshal(keyservers)
	if err != nil {
		return fmt.Errorf("encode published PGP keyservers: %w", err)
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		table := db.tableName("security_pgp_key_metadata")
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET keyservers_published = ? WHERE id = 1 AND fingerprint = ?`, table)), string(encoded), fingerprint)
		if err != nil {
			return fmt.Errorf("store published PGP keyservers: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check published PGP keyservers update: %w", err)
		}
		if changed != 1 {
			var existing string
			if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT fingerprint FROM %s WHERE id = 1 AND fingerprint = ?`, table)), fingerprint).Scan(&existing); err != nil {
				return err
			}
		}
		return nil
	})
}

// MigrateLegacyPGPKeyMetadata replaces the app_secrets metadata in one
// transaction so a restart cannot leave two competing lifecycle records.
func (db *DB) MigrateLegacyPGPKeyMetadata(metadata SecurityPGPKeyMetadata, names []string) error {
	if len(names) == 0 {
		return db.StoreSecurityPGPKeyMetadata(metadata)
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		if err := db.UpsertSecurityPGPKeyMetadataTx(tx, metadata); err != nil {
			return err
		}
		table := db.tableName("app_secrets")
		for _, name := range names {
			if name == "" {
				return fmt.Errorf("legacy PGP secret name is empty")
			}
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE name = ?`, table)), name); err != nil {
				return fmt.Errorf("remove legacy PGP metadata %s: %w", name, err)
			}
		}
		return nil
	})
}

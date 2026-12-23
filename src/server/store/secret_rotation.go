package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// PutAppSecretsAtomic writes related secret state in one database transaction.
func (db *DB) PutAppSecretsAtomic(values map[string]string) error {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return err
	}
	if len(values) == 0 {
		return fmt.Errorf("at least one app secret is required")
	}
	query := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET version = app_secrets.version + CASE WHEN app_secrets.value <> excluded.value THEN 1 ELSE 0 END, value = excluded.value, updated_at = excluded.updated_at`
	switch db.Driver {
	case "mysql":
		query = `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE version = version + IF(value <> VALUES(value), 1, 0), value = VALUES(value), updated_at = VALUES(updated_at)`
	case "sqlserver":
		query = `MERGE dbo.srv_app_secrets WITH (HOLDLOCK) AS target
		USING (SELECT ? AS name, ? AS value, ? AS updated_at) AS source
		ON target.name = source.name
		WHEN MATCHED THEN UPDATE SET
			version = target.version + CASE WHEN target.value <> source.value THEN 1 ELSE 0 END,
			value = source.value,
			updated_at = source.updated_at
		WHEN NOT MATCHED THEN INSERT (name, value, updated_at)
			VALUES (source.name, source.value, source.updated_at);`
	}
	query = db.Rebind(query)
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		for name, value := range values {
			if _, err := tx.Exec(query, name, value, updatedAt); err != nil {
				return fmt.Errorf("write app secret %s: %w", name, err)
			}
		}
		return nil
	})
}

// CleanupExpiredPreviousSecrets removes retired rotation values and their expiry markers.
func (db *DB) CleanupExpiredPreviousSecrets(now time.Time) error {
	rows, err := db.QueryR(`SELECT name,value FROM app_secrets`)
	if err != nil {
		return err
	}
	expired := make([]string, 0)
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			_ = rows.Close()
			return err
		}
		if !strings.HasSuffix(name, "_previous_until") {
			continue
		}
		until, err := time.Parse(time.RFC3339, value)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("invalid expiry for app secret %s", name)
		}
		if !until.After(now.UTC()) {
			expired = append(expired, name)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if len(expired) == 0 {
		return nil
	}
	deleteQuery := db.Rebind(`DELETE FROM app_secrets WHERE name = ?`)
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		for _, expiryName := range expired {
			base := expiryName[:len(expiryName)-len("_previous_until")]
			if _, err := tx.Exec(deleteQuery, base+"_previous"); err != nil {
				return err
			}
			if _, err := tx.Exec(deleteQuery, expiryName); err != nil {
				return err
			}
			if base == "encryption_key" && db.Driver != "sqlite" {
				rotationDelete := db.Rebind(`DELETE FROM srv_secrets WHERE key = ?`)
				if _, err := tx.Exec(rotationDelete, "security.encryption_key_rotation"); err != nil {
					return fmt.Errorf("delete expired cluster encryption key handoff: %w", err)
				}
			}
		}
		return nil
	})
}

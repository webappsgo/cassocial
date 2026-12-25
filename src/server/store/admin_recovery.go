package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PrimaryAdminRecoveryMarker stores only the scope and token hash shared by cluster nodes.
type PrimaryAdminRecoveryMarker struct {
	Scope           string `json:"scope"`
	Hash            string `json:"hash"`
	ReplacesRestore bool   `json:"replaces_restore"`
}

type primaryAdminRecoveryClaim struct {
	RequestID string    `json:"request_id"`
	ClaimedAt time.Time `json:"claimed_at"`
}

const primaryAdminRecoveryClaimLease = 5 * time.Minute

// IsClusterDatabase reports whether a remote database selects cluster mode.
func IsClusterDatabase(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "pgx", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

// SetPrimaryAdminRecoveryMarker atomically writes the global recovery marker.
func (db *DB) SetPrimaryAdminRecoveryMarker(ctx context.Context, marker PrimaryAdminRecoveryMarker) error {
	if (marker.Scope != "restore" && marker.Scope != "credentials") || len(marker.Hash) != 64 {
		return errors.New("cluster primary-admin recovery marker is invalid")
	}
	if decoded, err := hex.DecodeString(marker.Hash); err != nil || len(decoded) != 32 {
		return errors.New("cluster primary-admin recovery hash is invalid")
	}
	value, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("encode primary-admin recovery marker: %w", err)
	}
	return db.SetClusterState(ctx, ClusterState{Key: "recovery.marker", Value: value})
}

// GetPrimaryAdminRecoveryMarker loads and validates the global recovery marker.
func (db *DB) GetPrimaryAdminRecoveryMarker() (*PrimaryAdminRecoveryMarker, error) {
	state, err := db.GetClusterState("recovery.marker", "")
	if err != nil {
		return nil, err
	}
	var marker PrimaryAdminRecoveryMarker
	if err := json.Unmarshal(state.Value, &marker); err != nil || (marker.Scope != "restore" && marker.Scope != "credentials") || len(marker.Hash) != 64 {
		return nil, errors.New("cluster primary-admin recovery marker is invalid")
	}
	if decoded, err := hex.DecodeString(marker.Hash); err != nil || len(decoded) != 32 {
		return nil, errors.New("cluster primary-admin recovery hash is invalid")
	}
	return &marker, nil
}

// DeletePrimaryAdminRecoveryMarker removes the global recovery marker.
func (db *DB) DeletePrimaryAdminRecoveryMarker(ctx context.Context) error {
	err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind("DELETE FROM srv_cluster_state WHERE key = ? AND node_id = ''"), "recovery.marker")
		return err
	})
	if err != nil {
		return fmt.Errorf("delete primary-admin recovery marker: %w", err)
	}
	return nil
}

// TryClaimPrimaryAdminRecovery atomically acquires or takes over an expired global claim.
func (db *DB) TryClaimPrimaryAdminRecovery(ctx context.Context, requestID string, now time.Time) (bool, error) {
	if strings.TrimSpace(requestID) == "" {
		return false, errors.New("cluster primary-admin recovery claim is invalid")
	}
	claim := primaryAdminRecoveryClaim{RequestID: requestID, ClaimedAt: now.UTC()}
	value, err := json.Marshal(claim)
	if err != nil {
		return false, fmt.Errorf("encode primary-admin recovery claim: %w", err)
	}
	acquired := false
	err = db.Write(ctx, func(tx *sql.Tx) error {
		insert := `INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
			VALUES ('recovery.claim', '', ?, CURRENT_TIMESTAMP)
			ON CONFLICT (key, node_id) DO NOTHING`
		switch db.Driver {
		case "mysql", "mariadb":
			insert = `INSERT IGNORE INTO srv_cluster_state (key, node_id, value, updated_at)
				VALUES ('recovery.claim', '', ?, CURRENT_TIMESTAMP)`
		case "mssql", "sqlserver":
			insert = `MERGE dbo.srv_cluster_state WITH (HOLDLOCK) AS target
				USING (SELECT 'recovery.claim' AS [key], '' AS node_id, ? AS value) AS source
				ON target.[key] = source.[key] AND target.node_id = source.node_id
				WHEN NOT MATCHED THEN INSERT ([key], node_id, value, updated_at)
				VALUES (source.[key], source.node_id, source.value, SYSUTCDATETIME());`
		}
		result, err := tx.Exec(db.Rebind(insert), string(value))
		if err != nil {
			return fmt.Errorf("insert primary-admin recovery claim: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("inspect primary-admin recovery claim: %w", err)
		}
		if changed == 1 {
			acquired = true
			return nil
		}
		var oldValue string
		if err := tx.QueryRow(db.Rebind("SELECT value FROM srv_cluster_state WHERE key = 'recovery.claim' AND node_id = ''")).Scan(&oldValue); err != nil {
			return fmt.Errorf("read primary-admin recovery claim: %w", err)
		}
		var oldClaim primaryAdminRecoveryClaim
		if err := json.Unmarshal([]byte(oldValue), &oldClaim); err != nil || oldClaim.RequestID == "" || oldClaim.ClaimedAt.IsZero() {
			return errors.New("stored primary-admin recovery claim is invalid")
		}
		if !now.UTC().After(oldClaim.ClaimedAt.Add(primaryAdminRecoveryClaimLease)) {
			return nil
		}
		update := "UPDATE srv_cluster_state SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = 'recovery.claim' AND node_id = '' AND value = ?"
		args := []any{string(value), oldValue}
		if db.Driver == "mssql" || db.Driver == "sqlserver" {
			update = "UPDATE dbo.srv_cluster_state SET value = ?, updated_at = SYSUTCDATETIME() WHERE [key] = 'recovery.claim' AND node_id = '' AND JSON_VALUE(value, '$.request_id') = ?"
			args = []any{string(value), oldClaim.RequestID}
		}
		result, err = tx.Exec(db.Rebind(update), args...)
		if err != nil {
			return fmt.Errorf("take over stale primary-admin recovery claim: %w", err)
		}
		changed, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("inspect stale primary-admin recovery claim: %w", err)
		}
		acquired = changed == 1
		return nil
	})
	return acquired, err
}

// RenewPrimaryAdminRecoveryClaim extends a matching claim's lease.
func (db *DB) RenewPrimaryAdminRecoveryClaim(ctx context.Context, requestID string, now time.Time) (bool, error) {
	if strings.TrimSpace(requestID) == "" {
		return false, errors.New("cluster primary-admin recovery claim is invalid")
	}
	claim := primaryAdminRecoveryClaim{RequestID: requestID, ClaimedAt: now.UTC()}
	value, err := json.Marshal(claim)
	if err != nil {
		return false, fmt.Errorf("encode primary-admin recovery claim: %w", err)
	}
	var renewed bool
	err = db.Write(ctx, func(tx *sql.Tx) error {
		var oldValue string
		query := "SELECT value FROM srv_cluster_state WHERE key = 'recovery.claim' AND node_id = ''"
		if db.Driver == "mssql" || db.Driver == "sqlserver" {
			query = "SELECT value FROM dbo.srv_cluster_state WHERE [key] = 'recovery.claim' AND node_id = ''"
		}
		if err := tx.QueryRow(db.Rebind(query)).Scan(&oldValue); errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var current primaryAdminRecoveryClaim
		if err := json.Unmarshal([]byte(oldValue), &current); err != nil || current.RequestID != requestID {
			return nil
		}
		update := "UPDATE srv_cluster_state SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = 'recovery.claim' AND node_id = '' AND value = ?"
		args := []any{string(value), oldValue}
		if db.Driver == "mssql" || db.Driver == "sqlserver" {
			update = "UPDATE dbo.srv_cluster_state SET value = ?, updated_at = SYSUTCDATETIME() WHERE [key] = 'recovery.claim' AND node_id = '' AND JSON_VALUE(value, '$.request_id') = ?"
			args = []any{string(value), requestID}
		}
		result, err := tx.Exec(db.Rebind(update), args...)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		renewed = changed == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("renew primary-admin recovery claim: %w", err)
	}
	return renewed, nil
}

// RecoverPrimaryAdminCredentialsWithClaim fences credential replacement with the cluster claim in one transaction.
func (db *DB) RecoverPrimaryAdminCredentialsWithClaim(requestID, adminID, passwordHash, tokenHash, tokenPrefix, tokenLast4 string, now time.Time) error {
	if strings.TrimSpace(requestID) == "" || strings.TrimSpace(adminID) == "" || passwordHash == "" || tokenHash == "" || tokenPrefix == "" || tokenLast4 == "" {
		return errors.New("cluster primary-admin recovery claim is invalid")
	}
	if db.Driver == "sqlite" || db.Driver == "sqlite3" {
		return db.RecoverPrimaryAdminCredentials(adminID, passwordHash, tokenHash, tokenPrefix, tokenLast4, now)
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	adminTable := db.tableName("server_admins")
	tokenTable := db.tableName("tokens")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		if err := db.renewPrimaryAdminRecoveryClaimInTx(tx, requestID, now); err != nil {
			return err
		}
		result, err := tx.Exec(db.Rebind("UPDATE "+adminTable+" SET password_hash = ?, updated_at = ?, password_changed_at = ? WHERE id = ? AND is_primary = ?"), passwordHash, db.BindTime(now.UTC()), db.BindTime(now.UTC()), ownerID, true)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		if _, err := tx.Exec(db.Rebind("DELETE FROM "+tokenTable+" WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'"), ownerID); err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind("INSERT INTO "+tokenTable+" (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at) VALUES ('admin', ?, 'profile', ?, ?, ?, 'global', NULL, ?)"), ownerID, tokenHash, tokenPrefix, tokenLast4, db.BindTime(now.UTC()))
		return err
	})
}

func (db *DB) renewPrimaryAdminRecoveryClaimInTx(tx *sql.Tx, requestID string, now time.Time) error {
	claim := primaryAdminRecoveryClaim{RequestID: requestID, ClaimedAt: now.UTC()}
	value, err := json.Marshal(claim)
	if err != nil {
		return fmt.Errorf("encode primary-admin recovery claim: %w", err)
	}
	selectQuery := "SELECT value FROM srv_cluster_state WHERE key = 'recovery.claim' AND node_id = ''"
	if db.Driver == "mssql" || db.Driver == "sqlserver" {
		selectQuery = "SELECT value FROM dbo.srv_cluster_state WHERE [key] = 'recovery.claim' AND node_id = ''"
	}
	var oldValue string
	if err := tx.QueryRow(db.Rebind(selectQuery)).Scan(&oldValue); err != nil {
		return errors.New("primary-admin recovery claim was lost")
	}
	var current primaryAdminRecoveryClaim
	if err := json.Unmarshal([]byte(oldValue), &current); err != nil || current.RequestID != requestID || now.UTC().After(current.ClaimedAt.Add(primaryAdminRecoveryClaimLease)) {
		return errors.New("primary-admin recovery claim was lost")
	}
	updateQuery := "UPDATE srv_cluster_state SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = 'recovery.claim' AND node_id = '' AND value = ?"
	args := []any{string(value), oldValue}
	if db.Driver == "mssql" || db.Driver == "sqlserver" {
		updateQuery = "UPDATE dbo.srv_cluster_state SET value = ?, updated_at = SYSUTCDATETIME() WHERE [key] = 'recovery.claim' AND node_id = '' AND JSON_VALUE(value, '$.request_id') = ?"
		args = []any{string(value), requestID}
	}
	result, err := tx.Exec(db.Rebind(updateQuery), args...)
	if err != nil {
		return fmt.Errorf("fence primary-admin recovery claim: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("primary-admin recovery claim was lost")
	}
	return nil
}

// DeletePrimaryAdminRecoveryMarkerWithClaim fences marker removal with the cluster claim.
func (db *DB) DeletePrimaryAdminRecoveryMarkerWithClaim(ctx context.Context, requestID string, now time.Time) error {
	if strings.TrimSpace(requestID) == "" {
		return errors.New("cluster primary-admin recovery claim is invalid")
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		if err := db.renewPrimaryAdminRecoveryClaimInTx(tx, requestID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(db.Rebind("DELETE FROM srv_cluster_state WHERE key = ? AND node_id = ''"), "recovery.marker"); err != nil {
			return err
		}
		if _, err := tx.Exec(db.Rebind("DELETE FROM srv_cluster_state WHERE key = ? AND node_id = ''"), "recovery.claim"); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("delete primary-admin recovery marker: %w", err)
	}
	return nil
}

// ReleasePrimaryAdminRecoveryClaim removes the matching recovery request's claim.
func (db *DB) ReleasePrimaryAdminRecoveryClaim(ctx context.Context, requestID string) error {
	if strings.TrimSpace(requestID) == "" {
		return errors.New("cluster primary-admin recovery claim is invalid")
	}
	var oldValue string
	err := db.QueryRowR("SELECT value FROM srv_cluster_state WHERE key = 'recovery.claim' AND node_id = ''").Scan(&oldValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read primary-admin recovery claim before release: %w", err)
	}
	var claim primaryAdminRecoveryClaim
	if err := json.Unmarshal([]byte(oldValue), &claim); err != nil {
		return fmt.Errorf("decode primary-admin recovery claim before release: %w", err)
	}
	if claim.RequestID != requestID {
		return nil
	}
	query := "DELETE FROM srv_cluster_state WHERE key = 'recovery.claim' AND node_id = '' AND value = ?"
	args := []any{oldValue}
	if db.Driver == "mssql" || db.Driver == "sqlserver" {
		query = "DELETE FROM dbo.srv_cluster_state WHERE [key] = 'recovery.claim' AND node_id = '' AND JSON_VALUE(value, '$.request_id') = ?"
		args = []any{requestID}
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(query), args...)
		return err
	})
	if err != nil {
		return fmt.Errorf("release primary-admin recovery claim: %w", err)
	}
	return nil
}

// RecoverPrimaryAdminCredentials atomically replaces the primary admin password
// and profile token in the users database.
func (db *DB) RecoverPrimaryAdminCredentials(adminID, passwordHash, tokenHash, tokenPrefix, tokenLast4 string, now time.Time) error {
	if strings.TrimSpace(adminID) == "" || passwordHash == "" || tokenHash == "" || tokenPrefix == "" || tokenLast4 == "" {
		return errors.New("primary admin recovery credentials are incomplete")
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	adminTable := db.tableName("server_admins")
	tokenTable := db.tableName("tokens")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind("UPDATE "+adminTable+" SET password_hash = ?, updated_at = ?, password_changed_at = ? WHERE id = ? AND is_primary = ?"), passwordHash, db.BindTime(now.UTC()), db.BindTime(now.UTC()), ownerID, true)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		if _, err := tx.Exec(db.Rebind("DELETE FROM "+tokenTable+" WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'"), ownerID); err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind("INSERT INTO "+tokenTable+" (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at) VALUES ('admin', ?, 'profile', ?, ?, ?, 'global', NULL, ?)"), ownerID, tokenHash, tokenPrefix, tokenLast4, db.BindTime(now.UTC()))
		return err
	})
}

// ClearPrimaryAdminMFAForRecovery removes only the primary admin's MFA factors.
func (db *DB) ClearPrimaryAdminMFAForRecovery(adminID string) error {
	if strings.TrimSpace(adminID) == "" {
		return errors.New("primary admin ID is required")
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	adminTable := db.tableName("server_admins")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(db.Rebind("SELECT EXISTS(SELECT 1 FROM "+adminTable+" WHERE id = ? AND is_primary = ?)"), ownerID, true).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return sql.ErrNoRows
		}
		for _, table := range []string{"totp_secrets", "passkeys", "recovery_keys"} {
			if _, err := tx.Exec(db.Rebind("DELETE FROM "+db.tableName(table)+" WHERE user_type = 'admin' AND user_id = ?"), ownerID); err != nil {
				return err
			}
		}
		return nil
	})
}

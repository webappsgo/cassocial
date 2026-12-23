package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type clusterPrimaryValue struct {
	NodeID string `json:"node_id"`
	Epoch  int64  `json:"epoch"`
}

// RemoveClusterNodeSelf records secret revocations, removes only the named
// node, and emits the corresponding audit event after handing off primary.
func (db *DB) RemoveClusterNodeSelf(ctx context.Context, nodeID string) error {
	if !clusterNodeIDPattern.MatchString(nodeID) {
		return errors.New("cluster node ID is invalid")
	}
	if err := db.requireClusterDatabase(); err != nil {
		return err
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		if err := db.handoffClusterPrimaryTx(ctx, tx, nodeID); err != nil {
			return err
		}
		table := db.tableName("nodes")
		var node ClusterNodeRecord
		err := tx.QueryRowContext(ctx, db.Rebind(fmt.Sprintf(`SELECT id,
			installation_secret_version, cookie_signing_key_version, csrf_token_secret_version
			FROM %s WHERE id = ?`, table)), nodeID).Scan(
			&node.ID, &node.InstallationSecretVersion, &node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion)
		if err != nil {
			return fmt.Errorf("read node %q before self-removal: %w", nodeID, err)
		}
		versions := map[string]int64{
			"installation_secret": node.InstallationSecretVersion,
			"cookie_signing_key":  node.CookieSigningKeyVersion,
			"csrf_token_secret":   node.CSRFTokenSecretVersion,
		}
		result, err := tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, table)), nodeID)
		if err != nil {
			return fmt.Errorf("delete self-removing cluster node %q: %w", nodeID, err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count deleted cluster node rows: %w", err)
		}
		if changed != 1 {
			return fmt.Errorf("self-removing cluster node %q changed %d rows", nodeID, changed)
		}
		revocationQuery := db.Rebind(fmt.Sprintf(`INSERT INTO %s (name, version, node_id, revoked_at)
			VALUES (?, ?, ?, ?)`, db.tableName("app_secret_revocations")))
		for name, reportedVersion := range versions {
			currentVersion := int64(0)
			versionErr := tx.QueryRowContext(ctx, db.Rebind(fmt.Sprintf(`SELECT version FROM %s WHERE name = ?`, db.tableName("app_secrets"))), name).Scan(&currentVersion)
			if versionErr != nil && versionErr != sql.ErrNoRows {
				return fmt.Errorf("read current %s version during self-removal: %w", name, versionErr)
			}
			revokedVersions := make([]int64, 0, 2)
			if reportedVersion > 0 {
				revokedVersions = append(revokedVersions, reportedVersion)
			}
			if currentVersion > 0 && (reportedVersion == 0 || currentVersion > reportedVersion) {
				revokedVersions = append(revokedVersions, currentVersion)
			}
			for _, version := range revokedVersions {
				if _, err := tx.ExecContext(ctx, revocationQuery, name, version, nodeID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
					return fmt.Errorf("record revoked %s version %d for node %q: %w", name, version, nodeID, err)
				}
			}
		}
		metadata, err := json.Marshal(map[string]string{"node_id": nodeID, "removed_by": nodeID})
		if err != nil {
			return fmt.Errorf("encode cluster node removal audit metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`INSERT INTO %s
			(id, action, resource_type, resource_id, metadata, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, db.tableName("audit_log"))),
			NewUUID(), "cluster.node_removed", "cluster_node", nodeID, string(metadata), db.BindTime(time.Now().UTC())); err != nil {
			return fmt.Errorf("audit cluster node self-removal %q: %w", nodeID, err)
		}
		return nil
	})
}

func (db *DB) handoffClusterPrimaryTx(ctx context.Context, tx *sql.Tx, leavingNodeID string) error {
	stateTable := db.tableName("srv_cluster_state")
	nodesTable := db.tableName("nodes")
	for attempt := 0; attempt < 16; attempt++ {
		var recorded []byte
		err := tx.QueryRowContext(ctx, db.Rebind(fmt.Sprintf(`SELECT value FROM %s WHERE key = ? AND node_id = ''`, stateTable)), "cluster.primary").Scan(&recorded)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read recorded cluster primary: %w", err)
		}
		var primary clusterPrimaryValue
		if err := json.Unmarshal(recorded, &primary); err != nil || primary.NodeID == "" || primary.Epoch < 1 {
			return errors.New("recorded cluster primary is invalid")
		}
		if primary.NodeID != leavingNodeID {
			return nil
		}
		var successor string
		successorQuery := fmt.Sprintf(`SELECT id FROM %s WHERE id <> ? AND status = 'healthy' ORDER BY id LIMIT 1`, nodesTable)
		if db.Driver == "sqlserver" {
			successorQuery = fmt.Sprintf(`SELECT TOP (1) id FROM %s WHERE id <> ? AND status = 'healthy' ORDER BY id`, nodesTable)
		}
		err = tx.QueryRowContext(ctx, db.Rebind(successorQuery), leavingNodeID).Scan(&successor)
		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("find healthy successor for cluster primary: %w", err)
		}
		var result sql.Result
		if err == sql.ErrNoRows {
			result, err = tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`DELETE FROM %s
				WHERE key = ? AND node_id = '' AND value = ?`, stateTable)), "cluster.primary", string(recorded))
		} else {
			updated, marshalErr := json.Marshal(clusterPrimaryValue{NodeID: successor, Epoch: primary.Epoch + 1})
			if marshalErr != nil {
				return fmt.Errorf("encode next cluster primary: %w", marshalErr)
			}
			result, err = tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`UPDATE %s SET value = ?, updated_at = ?
				WHERE key = ? AND node_id = '' AND value = ?`, stateTable)),
				string(updated), db.BindTime(time.Now().UTC()), "cluster.primary", string(recorded))
		}
		if err != nil {
			return fmt.Errorf("compare-and-set cluster primary handover: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count cluster primary handover rows: %w", err)
		}
		if changed == 1 {
			return nil
		}
	}
	return errors.New("cluster primary changed repeatedly during self-removal")
}

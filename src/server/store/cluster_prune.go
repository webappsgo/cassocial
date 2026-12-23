package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type PrunedClusterNode struct {
	ID            string
	LastHeartbeat time.Time
}

func (db *DB) PruneStaleClusterNodes(ctx context.Context, nodeID string, threshold time.Duration, now time.Time) ([]PrunedClusterNode, error) {
	if !clusterNodeIDPattern.MatchString(nodeID) {
		return nil, errors.New("cluster node ID is invalid")
	}
	if err := db.requireClusterDatabase(); err != nil {
		return nil, err
	}
	if threshold <= 0 {
		return nil, nil
	}
	if now.IsZero() {
		return nil, errors.New("cluster prune time is required")
	}
	cutoff := now.UTC().Add(-threshold)
	pruned := make([]PrunedClusterNode, 0)
	err := db.Write(ctx, func(tx *sql.Tx) error {
		stateTable := db.tableName("srv_cluster_state")
		nodesTable := db.tableName("nodes")
		var primaryJSON []byte
		stateErr := tx.QueryRowContext(ctx, db.Rebind(fmt.Sprintf(`SELECT value FROM %s WHERE key = ? AND node_id = ''`, stateTable)), "cluster.primary").Scan(&primaryJSON)
		if stateErr == sql.ErrNoRows {
			return nil
		}
		if stateErr != nil {
			return fmt.Errorf("read primary before pruning cluster nodes: %w", stateErr)
		}
		var primary clusterPrimaryValue
		if err := json.Unmarshal(primaryJSON, &primary); err != nil || primary.NodeID == "" || primary.Epoch < 1 {
			return errors.New("recorded cluster primary is invalid")
		}
		if primary.NodeID != nodeID {
			return nil
		}
		rows, err := tx.QueryContext(ctx, db.Rebind(fmt.Sprintf(`SELECT id, last_heartbeat,
			installation_secret_version, cookie_signing_key_version, csrf_token_secret_version
			FROM %s WHERE id <> ? AND last_heartbeat < ? ORDER BY id`, nodesTable)), nodeID, db.BindTime(cutoff))
		if err != nil {
			return fmt.Errorf("list stale cluster nodes: %w", err)
		}
		type staleNode struct {
			id            string
			lastHeartbeat time.Time
			installation  int64
			cookie        int64
			csrf          int64
		}
		stale := make([]staleNode, 0)
		for rows.Next() {
			var node staleNode
			if err := rows.Scan(&node.id, &node.lastHeartbeat, &node.installation, &node.cookie, &node.csrf); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read stale cluster node: %w", err)
			}
			stale = append(stale, node)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate stale cluster nodes: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close stale cluster node rows: %w", err)
		}
		for _, node := range stale {
			result, err := tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ? AND id <> ? AND last_heartbeat < ?`, nodesTable)), node.id, nodeID, db.BindTime(cutoff))
			if err != nil {
				return fmt.Errorf("remove stale cluster node %q: %w", node.id, err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("count removed cluster node %q: %w", node.id, err)
			}
			if changed == 0 {
				continue
			}
			versions := map[string]int64{
				"installation_secret": node.installation,
				"cookie_signing_key":  node.cookie,
				"csrf_token_secret":   node.csrf,
			}
			revocationQuery := db.Rebind(fmt.Sprintf(`INSERT INTO %s (name, version, node_id, revoked_at) VALUES (?, ?, ?, ?)`, db.tableName("app_secret_revocations")))
			for name, reported := range versions {
				var current int64
				versionErr := tx.QueryRowContext(ctx, db.Rebind(fmt.Sprintf(`SELECT version FROM %s WHERE name = ?`, db.tableName("app_secrets"))), name).Scan(&current)
				if versionErr != nil && versionErr != sql.ErrNoRows {
					return fmt.Errorf("read current %s version while pruning node %q: %w", name, node.id, versionErr)
				}
				heldVersions := make([]int64, 0, 2)
				if reported > 0 {
					heldVersions = append(heldVersions, reported)
				}
				if current > reported {
					heldVersions = append(heldVersions, current)
				}
				for _, version := range heldVersions {
					if _, err := tx.ExecContext(ctx, revocationQuery, name, version, node.id, now.UTC().Format(time.RFC3339Nano)); err != nil {
						return fmt.Errorf("record revoked %s version %d for pruned node %q: %w", name, version, node.id, err)
					}
				}
			}
			metadata, err := json.Marshal(map[string]any{
				"node_id": node.id, "last_heartbeat": node.lastHeartbeat.UTC().Format(time.RFC3339Nano),
				"threshold": threshold.String(),
			})
			if err != nil {
				return fmt.Errorf("encode prune audit metadata for node %q: %w", node.id, err)
			}
			if _, err := tx.ExecContext(ctx, db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, action, resource_type, resource_id, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?)`, db.tableName("audit_log"))), NewUUID(), "cluster.node_pruned", "cluster_node", node.id, string(metadata), db.BindTime(now.UTC())); err != nil {
				return fmt.Errorf("audit pruned node %q: %w", node.id, err)
			}
			pruned = append(pruned, PrunedClusterNode{ID: node.id, LastHeartbeat: node.lastHeartbeat})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pruned, nil
}

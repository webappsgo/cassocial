package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ClusterState is a JSON value owned by one node or by the cluster globally.
type ClusterState struct {
	Key       string
	NodeID    string
	Value     json.RawMessage
	UpdatedAt time.Time
}

// SetClusterState atomically inserts or replaces a global or node-owned value.
func (db *DB) SetClusterState(ctx context.Context, state ClusterState) error {
	if state.Key == "" || len(state.Key) > 255 {
		return errors.New("cluster state key must contain 1 to 255 bytes")
	}
	if len(state.NodeID) > 255 {
		return errors.New("cluster state node ID exceeds 255 bytes")
	}
	if !json.Valid(state.Value) {
		return errors.New("cluster state value must be valid JSON")
	}
	query := clusterStateUpsertSQL(db.Driver)
	value := any([]byte(state.Value))
	if db.Driver == "sqlserver" {
		value = string(state.Value)
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(query), state.Key, state.NodeID, value); err != nil {
			return fmt.Errorf("write cluster state %q: %w", state.Key, err)
		}
		return nil
	})
}

func clusterStateUpsertSQL(driver string) string {
	query := `INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
		VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT (key, node_id) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`
	if driver == "sqlserver" {
		return `MERGE dbo.srv_cluster_state WITH (HOLDLOCK) AS target
			USING (SELECT ? AS [key], ? AS node_id, ? AS value) AS source
			ON target.[key] = source.[key] AND target.node_id = source.node_id
			WHEN MATCHED THEN UPDATE SET value = source.value, updated_at = SYSUTCDATETIME()
			WHEN NOT MATCHED THEN INSERT ([key], node_id, value, updated_at)
			VALUES (source.[key], source.node_id, source.value, SYSUTCDATETIME());`
	}
	if driver == "mysql" || driver == "mariadb" {
		return `INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
			VALUES (?, ?, ?, CURRENT_TIMESTAMP)
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = CURRENT_TIMESTAMP`
	}
	return query
}

// GetClusterState returns one node-owned value or the global value when nodeID is empty.
func (db *DB) GetClusterState(key, nodeID string) (*ClusterState, error) {
	state := &ClusterState{}
	err := scanClusterState(db.QueryRowR(`
		SELECT key, node_id, value, updated_at
		FROM srv_cluster_state
		WHERE key = ? AND node_id = ?
	`, key, nodeID), state)
	if err != nil {
		return nil, err
	}
	return state, nil
}

func scanClusterState(scanner interface{ Scan(...any) error }, state *ClusterState) error {
	var value any
	if err := scanner.Scan(&state.Key, &state.NodeID, &value, &state.UpdatedAt); err != nil {
		return err
	}
	switch stored := value.(type) {
	case string:
		state.Value = json.RawMessage(stored)
	case []byte:
		state.Value = append(state.Value[:0], stored...)
	default:
		return fmt.Errorf("cluster state value has unsupported type %T", value)
	}
	return nil
}

// ListClusterState returns all values owned by a node in key order.
func (db *DB) ListClusterState(nodeID string) ([]ClusterState, error) {
	rows, err := db.QueryR(`
		SELECT key, node_id, value, updated_at
		FROM srv_cluster_state
		WHERE node_id = ?
		ORDER BY key
	`, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	states := make([]ClusterState, 0)
	for rows.Next() {
		var state ClusterState
		if err := scanClusterState(rows, &state); err != nil {
			return nil, err
		}
		states = append(states, state)
	}
	return states, rows.Err()
}

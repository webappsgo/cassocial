package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

var (
	ErrClusterNodeIDImmutable        = errors.New("cluster node ID is immutable after joining")
	ErrClusterNodeIdentityIDConflict = errors.New("cluster node ID is already in use")
)

// ClusterNodeRecord is a shared-database node registry row.
type ClusterNodeRecord struct {
	ID                                 string
	Hostname                           string
	IPAddress                          string
	PublicURL                          string
	Version                            string
	CommitHash                         string
	Status                             string
	LastHeartbeat                      time.Time
	JoinedAt                           time.Time
	DisplayName                        string
	UptimeSeconds                      int64
	SystemInfo                         json.RawMessage
	InstallationSecretVersion          int64
	ServerSecurityEncryptionKeyVersion int64
	CookieSigningKeyVersion            int64
	CSRFTokenSecretVersion             int64
	LearnedOriginsVersion              *time.Time
}

// ClusterNodeHeartbeat contains the mutable health and version values sent every 30 seconds.
type ClusterNodeHeartbeat struct {
	ID                                 string
	Version                            string
	CommitHash                         string
	Status                             string
	LastHeartbeat                      time.Time
	UptimeSeconds                      int64
	SystemInfo                         json.RawMessage
	InstallationSecretVersion          int64
	ServerSecurityEncryptionKeyVersion int64
	CookieSigningKeyVersion            int64
	CSRFTokenSecretVersion             int64
	LearnedOriginsVersion              *time.Time
}

// Validate checks the persisted node fields shared by registration and heartbeat writes.
func (node ClusterNodeRecord) Validate() error {
	if !clusterNodeIDPattern.MatchString(node.ID) {
		return errors.New("cluster node ID is invalid")
	}
	if node.Hostname == "" || len(node.Hostname) > 253 || node.PublicURL == "" || node.DisplayName == "" || node.JoinedAt.IsZero() {
		return errors.New("cluster node identity is incomplete")
	}
	return (ClusterNodeHeartbeat{
		ID: node.ID, Version: node.Version, CommitHash: node.CommitHash, Status: node.Status,
		LastHeartbeat: node.LastHeartbeat, UptimeSeconds: node.UptimeSeconds, SystemInfo: node.SystemInfo,
		InstallationSecretVersion:          node.InstallationSecretVersion,
		ServerSecurityEncryptionKeyVersion: node.ServerSecurityEncryptionKeyVersion,
		CookieSigningKeyVersion:            node.CookieSigningKeyVersion,
		CSRFTokenSecretVersion:             node.CSRFTokenSecretVersion,
		LearnedOriginsVersion:              node.LearnedOriginsVersion,
	}).Validate()
}

// Validate checks one heartbeat before it is written to shared state.
func (heartbeat ClusterNodeHeartbeat) Validate() error {
	if !clusterNodeIDPattern.MatchString(heartbeat.ID) {
		return errors.New("cluster node ID is invalid")
	}
	if heartbeat.Status != "healthy" && heartbeat.Status != "degraded" && heartbeat.Status != "offline" {
		return errors.New("cluster node status is invalid")
	}
	if heartbeat.LastHeartbeat.IsZero() {
		return errors.New("cluster heartbeat timestamp is required")
	}
	if heartbeat.UptimeSeconds < 0 || heartbeat.InstallationSecretVersion < 0 || heartbeat.ServerSecurityEncryptionKeyVersion < 0 || heartbeat.CookieSigningKeyVersion < 0 || heartbeat.CSRFTokenSecretVersion < 0 {
		return errors.New("cluster node counters cannot be negative")
	}
	if !json.Valid(heartbeat.SystemInfo) {
		return errors.New("cluster node system info must be valid JSON")
	}
	return nil
}

// CreateClusterNodeRecord inserts one node into the shared cluster registry.
func (db *DB) CreateClusterNodeRecord(node ClusterNodeRecord) error {
	if err := node.Validate(); err != nil {
		return err
	}
	_, err := db.ExecR(`INSERT INTO nodes (
		id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at,
		display_name, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version,
		learned_origins_version
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash, node.Status,
		db.BindTime(node.LastHeartbeat), db.BindTime(node.JoinedAt), node.DisplayName, node.UptimeSeconds,
		[]byte(node.SystemInfo), node.InstallationSecretVersion, node.ServerSecurityEncryptionKeyVersion,
		node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, db.BindNullableTime(node.LearnedOriginsVersion))
	if err != nil {
		return fmt.Errorf("create cluster node %q: %w", node.ID, err)
	}
	return nil
}

// CompleteClusterJoinRegistration inserts the joining node and records its ID
// on the already-consumed token in one transaction. An empty tokenID is used
// only for joins authenticated with the cluster API key.
func (db *DB) CompleteClusterJoinRegistration(ctx context.Context, tokenID string, node ClusterNodeRecord) error {
	if err := node.Validate(); err != nil {
		return err
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		table := db.tableName("nodes")
		query := db.Rebind(fmt.Sprintf(`INSERT INTO %s (
			id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at,
			display_name, uptime_seconds, system_info, installation_secret_version,
			server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version,
			learned_origins_version
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, table))
		if _, err := tx.Exec(query,
			node.ID, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash, node.Status,
			db.BindTime(node.LastHeartbeat), db.BindTime(node.JoinedAt), node.DisplayName, node.UptimeSeconds,
			[]byte(node.SystemInfo), node.InstallationSecretVersion, node.ServerSecurityEncryptionKeyVersion,
			node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, db.BindNullableTime(node.LearnedOriginsVersion)); err != nil {
			return fmt.Errorf("register joined cluster node %q: %w", node.ID, err)
		}
		if tokenID == "" {
			return nil
		}
		tokenTable := db.tableName("cluster_join_tokens")
		query = db.Rebind(fmt.Sprintf(`UPDATE %s SET used_by = ? WHERE id = ? AND used_at IS NOT NULL AND used_by IS NULL`, tokenTable))
		result, err := tx.Exec(query, node.ID, tokenID)
		if err != nil {
			return fmt.Errorf("record joined cluster node on token %q: %w", tokenID, err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count cluster join token assignment rows: %w", err)
		}
		if changed != 1 {
			return fmt.Errorf("cluster join token %q is unavailable for node assignment", tokenID)
		}
		return nil
	})
}

// UpdateClusterNodeHeartbeat updates only the heartbeat-owned fields.
// A false result means the node was removed from the shared registry.
func (db *DB) UpdateClusterNodeHeartbeat(heartbeat ClusterNodeHeartbeat) (bool, error) {
	if err := heartbeat.Validate(); err != nil {
		return false, err
	}
	result, err := db.ExecR(`UPDATE nodes SET
		version = ?, commit_hash = ?, status = ?, last_heartbeat = ?, uptime_seconds = ?, system_info = ?,
		installation_secret_version = ?, server_security_encryption_key_version = ?,
		cookie_signing_key_version = ?, csrf_token_secret_version = ?, learned_origins_version = ?
		WHERE id = ?`,
		heartbeat.Version, heartbeat.CommitHash, heartbeat.Status, db.BindTime(heartbeat.LastHeartbeat), heartbeat.UptimeSeconds,
		[]byte(heartbeat.SystemInfo), heartbeat.InstallationSecretVersion, heartbeat.ServerSecurityEncryptionKeyVersion,
		heartbeat.CookieSigningKeyVersion, heartbeat.CSRFTokenSecretVersion, db.BindNullableTime(heartbeat.LearnedOriginsVersion), heartbeat.ID)
	if err != nil {
		return false, fmt.Errorf("update cluster node heartbeat %q: %w", heartbeat.ID, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count updated cluster node heartbeat rows: %w", err)
	}
	return affected == 1, nil
}

// GetClusterNodeRecord returns the shared registry row for one node ID.
func (db *DB) GetClusterNodeRecord(id string) (*ClusterNodeRecord, error) {
	var node ClusterNodeRecord
	var learnedOriginsVersion sql.NullTime
	query := fmt.Sprintf(`SELECT
		id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at,
		display_name, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version,
		learned_origins_version
		FROM %s WHERE id = ?`, db.tableName("nodes"))
	err := db.QueryRowR(query, id).Scan(
		&node.ID, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.Version, &node.CommitHash,
		&node.Status, &node.LastHeartbeat, &node.JoinedAt, &node.DisplayName, &node.UptimeSeconds,
		&node.SystemInfo, &node.InstallationSecretVersion, &node.ServerSecurityEncryptionKeyVersion,
		&node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion, &learnedOriginsVersion)
	if err != nil {
		return nil, err
	}
	if learnedOriginsVersion.Valid {
		node.LearnedOriginsVersion = &learnedOriginsVersion.Time
	}
	return &node, nil
}

// IsClusterNodeJoined reports whether the identity is already registered in the shared nodes table.
func (db *DB) IsClusterNodeJoined(ctx context.Context, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if id == "" {
		return false, nil
	}
	if !clusterNodeIDPattern.MatchString(id) {
		return false, errors.New("cluster node ID is invalid")
	}
	if strings.EqualFold(db.Driver, "sqlite") {
		registryTable := db.tableName("nodes")
		var registryExists int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, registryTable).Scan(&registryExists); err != nil {
			return false, fmt.Errorf("check local cluster node registry: %w", err)
		}
		if registryExists == 0 {
			return false, nil
		}
	}
	var count int
	query := db.Rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = ?", db.tableName("nodes")))
	if err := db.QueryRowR(query, id).Scan(&count); err != nil {
		return false, fmt.Errorf("check cluster node membership: %w", err)
	}
	return count > 0, nil
}

// ApplyClusterNodeIdentity checks node-ID uniqueness and updates the joined
// node's mutable identity in one server-database transaction.
func (db *DB) ApplyClusterNodeIdentity(ctx context.Context, currentID, nextID, displayName, publicURL string) (bool, error) {
	if !clusterNodeIDPattern.MatchString(currentID) || !clusterNodeIDPattern.MatchString(nextID) {
		return false, errors.New("cluster node ID is invalid")
	}
	if strings.TrimSpace(displayName) == "" || len([]rune(displayName)) > 80 {
		return false, errors.New("cluster node identity is incomplete")
	}
	if strings.EqualFold(db.Driver, "sqlite") {
		var registryExists int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'nodes'`).Scan(&registryExists); err != nil {
			return false, fmt.Errorf("check local cluster node registry: %w", err)
		}
		if registryExists == 0 {
			return false, nil
		}
	}
	table := db.tableName("nodes")
	joined := false
	err := db.Write(ctx, func(tx *sql.Tx) error {
		var currentCount int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = ?", table)), currentID).Scan(&currentCount); err != nil {
			return fmt.Errorf("check current cluster node identity: %w", err)
		}
		joined = currentCount > 0
		if joined && currentID != nextID {
			return ErrClusterNodeIDImmutable
		}
		if joined && strings.TrimSpace(publicURL) == "" {
			return errors.New("joined cluster node public URL is required")
		}
		if currentID != nextID {
			var collisionCount int
			if err := tx.QueryRow(db.Rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = ?", table)), nextID).Scan(&collisionCount); err != nil {
				return fmt.Errorf("check cluster node ID uniqueness: %w", err)
			}
			if collisionCount > 0 {
				return ErrClusterNodeIdentityIDConflict
			}
		}
		if !joined {
			return nil
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf("UPDATE %s SET display_name = ?, public_url = ? WHERE id = ?", table)), displayName, publicURL, currentID)
		if err != nil {
			return fmt.Errorf("update cluster node identity: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check cluster node identity update: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("cluster node identity update affected %d rows", affected)
		}
		return nil
	})
	return joined, err
}

// ListClusterNodeRecords returns nodes in stable ID order.
func (db *DB) ListClusterNodeRecords() ([]ClusterNodeRecord, error) {
	query := fmt.Sprintf(`SELECT
		id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at,
		display_name, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version,
		learned_origins_version
		FROM %s ORDER BY id`, db.tableName("nodes"))
	rows, err := db.QueryR(query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	nodes := make([]ClusterNodeRecord, 0)
	for rows.Next() {
		var node ClusterNodeRecord
		var learnedOriginsVersion sql.NullTime
		if err := rows.Scan(
			&node.ID, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.Version, &node.CommitHash,
			&node.Status, &node.LastHeartbeat, &node.JoinedAt, &node.DisplayName, &node.UptimeSeconds,
			&node.SystemInfo, &node.InstallationSecretVersion, &node.ServerSecurityEncryptionKeyVersion,
			&node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion, &learnedOriginsVersion); err != nil {
			return nil, err
		}
		if learnedOriginsVersion.Valid {
			node.LearnedOriginsVersion = &learnedOriginsVersion.Time
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

// DeleteClusterNodeRecord removes one node from the shared registry.
func (db *DB) DeleteClusterNodeRecord(id string) (bool, error) {
	result, err := db.ExecR(`DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("delete cluster node %q: %w", id, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count deleted cluster node rows: %w", err)
	}
	return affected == 1, nil
}

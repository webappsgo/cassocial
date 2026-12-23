package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const clusterJoinTokenLifetime = 15 * time.Minute
const clusterJoinTokenReuseLockout = 90 * 24 * time.Hour

// GenerateClusterJoinToken creates a one-time token and persists only its hash.
func (db *DB) GenerateClusterJoinToken(ctx context.Context, hostname, label, adminID, nodeID string, now time.Time) (string, *ClusterJoinTokenRecord, error) {
	if now.IsZero() {
		return "", nil, errors.New("cluster join token creation time is required")
	}
	secretBytes := make([]byte, 24)
	if _, err := rand.Read(secretBytes); err != nil {
		return "", nil, fmt.Errorf("generate cluster join token: %w", err)
	}
	token := "node_" + base64.RawURLEncoding.EncodeToString(secretBytes)
	record := &ClusterJoinTokenRecord{
		ID: NewUUID(), TokenHash: HashClusterJoinToken(token), Hostname: strings.ToLower(strings.TrimSpace(hostname)), Label: strings.TrimSpace(label),
		CreatedBy: adminID, CreatedOn: nodeID, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(clusterJoinTokenLifetime),
	}
	if err := db.CreateClusterJoinToken(ctx, *record); err != nil {
		return "", nil, err
	}
	return token, record, nil
}

// ClusterJoinTokenRecord contains the persisted, non-secret metadata for one
// enrollment token. TokenHash is a lowercase SHA-256 digest, never plaintext.
type ClusterJoinTokenRecord struct {
	ID           string
	TokenHash    string
	Hostname     string
	Label        string
	CreatedBy    string
	CreatedOn    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
	UsedBy       *string
	LockoutUntil *time.Time
}

// HashClusterJoinToken returns the lowercase SHA-256 digest used for lookup.
func HashClusterJoinToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// CreateClusterJoinToken records a token without retaining the plaintext.
// The caller generates and returns the token only after cluster readiness has
// been established.
func (db *DB) CreateClusterJoinToken(ctx context.Context, token ClusterJoinTokenRecord) error {
	if token.ID == "" || token.CreatedBy == "" || token.CreatedOn == "" {
		return errors.New("cluster join token identity is required")
	}
	if len(token.TokenHash) != sha256.Size*2 {
		return errors.New("cluster join token hash is invalid")
	}
	if _, err := hex.DecodeString(token.TokenHash); err != nil || token.TokenHash != strings.ToLower(token.TokenHash) {
		return errors.New("cluster join token hash is invalid")
	}
	token.Hostname = strings.ToLower(strings.TrimSpace(token.Hostname))
	token.Label = strings.TrimSpace(token.Label)
	if !validClusterJoinHostname(token.Hostname) {
		return errors.New("cluster join token hostname is invalid")
	}
	if len([]rune(token.Label)) > 80 {
		return errors.New("cluster join token label exceeds 80 characters")
	}
	if token.CreatedAt.IsZero() {
		return errors.New("cluster join token creation time is required")
	}
	token.CreatedAt = token.CreatedAt.UTC()
	if token.ExpiresAt.IsZero() {
		token.ExpiresAt = token.CreatedAt.Add(clusterJoinTokenLifetime)
	}
	token.ExpiresAt = token.ExpiresAt.UTC()
	if !token.ExpiresAt.Equal(token.CreatedAt.Add(clusterJoinTokenLifetime)) {
		return errors.New("cluster join token must expire 15 minutes after creation")
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		table := db.tableName("cluster_join_tokens")
		query := db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE hostname = ? AND used_at IS NULL AND expires_at <= ?`, table))
		if _, err := tx.Exec(query, token.Hostname, db.BindTime(token.CreatedAt)); err != nil {
			return fmt.Errorf("remove expired cluster join tokens: %w", err)
		}
		query = db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at, used_at, used_by, lockout_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)`, table))
		_, err := tx.Exec(query, token.ID, token.TokenHash, token.Hostname, token.Label, token.CreatedBy, token.CreatedOn, db.BindTime(token.CreatedAt), db.BindTime(token.ExpiresAt))
		if err != nil {
			return fmt.Errorf("create cluster join token: %w", err)
		}
		return nil
	})
}

// ConsumeClusterJoinToken atomically accepts an unexpired token for its bound
// hostname. A mismatched hostname does not change the row.
func (db *DB) ConsumeClusterJoinToken(ctx context.Context, rawToken, hostname string, now time.Time) (*ClusterJoinTokenRecord, bool, error) {
	if rawToken == "" {
		return nil, false, nil
	}
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if !validClusterJoinHostname(hostname) {
		return nil, false, nil
	}
	if now.IsZero() {
		return nil, false, errors.New("cluster join token consumption time is required")
	}
	now = now.UTC()
	var record ClusterJoinTokenRecord
	err := db.Write(ctx, func(tx *sql.Tx) error {
		table := db.tableName("cluster_join_tokens")
		query := db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ?, lockout_until = ? WHERE token_hash = ? AND LOWER(hostname) = ? AND used_at IS NULL AND expires_at > ? AND (lockout_until IS NULL OR lockout_until <= ?)`, table))
		result, err := tx.Exec(query, db.BindTime(now), db.BindTime(now.Add(clusterJoinTokenReuseLockout)), HashClusterJoinToken(rawToken), hostname, db.BindTime(now), db.BindTime(now))
		if err != nil {
			return fmt.Errorf("consume cluster join token: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count consumed cluster join tokens: %w", err)
		}
		if changed != 1 {
			return nil
		}
		query = db.Rebind(fmt.Sprintf(`SELECT id, token_hash, hostname, label, created_by, created_on, created_at, expires_at, used_at, used_by, lockout_until FROM %s WHERE token_hash = ?`, table))
		var usedAt, lockoutUntil sql.NullTime
		var usedBy sql.NullString
		if err := tx.QueryRow(query, HashClusterJoinToken(rawToken)).Scan(&record.ID, &record.TokenHash, &record.Hostname, &record.Label, &record.CreatedBy, &record.CreatedOn, &record.CreatedAt, &record.ExpiresAt, &usedAt, &usedBy, &lockoutUntil); err != nil {
			return fmt.Errorf("read consumed cluster join token: %w", err)
		}
		if usedAt.Valid {
			record.UsedAt = &usedAt.Time
		}
		if usedBy.Valid {
			record.UsedBy = &usedBy.String
		}
		if lockoutUntil.Valid {
			record.LockoutUntil = &lockoutUntil.Time
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if record.ID == "" {
		return nil, false, nil
	}
	return &record, true, nil
}

// RecordClusterJoinTokenNode records the joining node after its node row has
// been inserted. The update is conditional to prevent reassignment.
func (db *DB) RecordClusterJoinTokenNode(ctx context.Context, tokenID, nodeID string) (bool, error) {
	if tokenID == "" || nodeID == "" {
		return false, errors.New("cluster join token and node IDs are required")
	}
	result, err := db.ExecR(`UPDATE cluster_join_tokens SET used_by = ? WHERE id = ? AND used_at IS NOT NULL AND used_by IS NULL`, nodeID, tokenID)
	if err != nil {
		return false, fmt.Errorf("record cluster join token node: %w", err)
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func validClusterJoinHostname(hostname string) bool {
	if len(hostname) == 0 || len(hostname) > 253 || strings.HasSuffix(hostname, ".") {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

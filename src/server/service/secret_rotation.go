package service

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

const encryptionKeyGracePeriod = 30 * 24 * time.Hour

const (
	rotationAuditPrefix   = "encryption_key_rotation_audit_"
	rotationAuditStateKey = rotationAuditPrefix + "state"
)

type secretRotationAudit struct {
	ID        string `json:"id"`
	Event     string `json:"event"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
}

// RotateEncryptionKey stages, activates, and migrates data to a new AES key.
func RotateEncryptionKey(cfg *config.Config, db *store.DB, actor, ip, reason string) error {
	return WithPGPKeypairLock(func() error {
		return rotateEncryptionKeyLocked(cfg, db, actor, ip, reason)
	})
}

func rotateEncryptionKeyLocked(cfg *config.Config, db *store.DB, actor, ip, reason string) error {
	if cfg == nil || db == nil || len(cfg.Server.Security.EncryptionKey) != 32 {
		return fmt.Errorf("encryption key rotation is unavailable")
	}
	if err := validateRotationReason(reason); err != nil {
		return err
	}
	if err := checkSecretRotationCluster(db); err != nil {
		return err
	}
	if err := ensureNoPreviousEncryptionKey(db); err != nil {
		return err
	}
	audit, err := newEncryptionKeyRotationAudit(actor, ip, reason, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := persistEncryptionRotationAudit(db, audit, "prepared"); err != nil {
		return fmt.Errorf("persist pending encryption key audit: %w", err)
	}
	oldKey := append([]byte(nil), cfg.Server.Security.EncryptionKey...)
	defer zeroRotationKey(oldKey)
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return fmt.Errorf("generate encryption key")
	}
	defer zeroRotationKey(newKey)
	version := cfg.Server.Security.EncryptionKeyVersion + 1
	if version < 2 {
		version = 2
	}
	if err := config.StageEncryptionKey(cfg.ConfigDir, oldKey, newKey, version); err != nil {
		_ = setEncryptionRotationAuditState(db, "aborted")
		return err
	}
	wrapped, err := wrapPreviousEncryptionKey(newKey, oldKey)
	if err != nil {
		return err
	}
	rotatedAt := time.Now().UTC()
	previousUntil := rotatedAt.Add(encryptionKeyGracePeriod).Format(time.RFC3339)
	rotationValues := map[string]string{
		"encryption_key_previous":       wrapped,
		"encryption_key_previous_until": previousUntil,
		"encryption_key_rotated_at":     rotatedAt.Format(time.RFC3339),
		rotationAuditStateKey:           "pending",
	}
	if err := persistEncryptionRotationState(cfg, db, rotationValues, oldKey, newKey, int64(version)); err != nil {
		return fmt.Errorf("persist previous encryption key: %w", err)
	}
	if err := config.ActivateStagedEncryptionKey(cfg.ConfigDir); err != nil {
		return err
	}
	cfg.Server.Security.EncryptionKey = append([]byte(nil), newKey...)
	cfg.Server.Security.EncryptionKeyVersion = version
	if err := finishEncryptionKeyMigration(cfg, db, oldKey, newKey); err != nil {
		return err
	}
	return finishEncryptionRotationAudit(db, cfg.LogDir)
}

// RecoverEncryptionKeyRotation completes a staged or partially migrated key
// rotation before the server begins serving requests.
func RecoverEncryptionKeyRotation(cfg *config.Config, db *store.DB) error {
	if cfg == nil || db == nil || len(cfg.Server.Security.EncryptionKey) != 32 {
		return fmt.Errorf("encryption key recovery is unavailable")
	}
	stagedKey, stagedVersion, stageErr := config.StagedEncryptionKey(cfg.ConfigDir)
	if stageErr != nil && !errors.Is(stageErr, os.ErrNotExist) {
		return stageErr
	}
	if stageErr == nil {
		defer zeroRotationKey(stagedKey)
		if db.Driver != "sqlite" {
			handoffKey, handoffVersion, handoffErr := db.ClusterEncryptionKeyRotation(cfg.Server.Security.EncryptionKey)
			if handoffErr == nil && handoffVersion == int64(stagedVersion) && equalRotationKey(handoffKey, stagedKey) {
				defer zeroRotationKey(handoffKey)
				if err := config.ActivateStagedEncryptionKey(cfg.ConfigDir); err != nil {
					return err
				}
				oldKey := append([]byte(nil), cfg.Server.Security.EncryptionKey...)
				defer zeroRotationKey(oldKey)
				cfg.Server.Security.EncryptionKey = append([]byte(nil), stagedKey...)
				cfg.Server.Security.EncryptionKeyVersion = stagedVersion
				if err := finishEncryptionKeyMigration(cfg, db, oldKey, stagedKey); err != nil {
					return err
				}
				return finishEncryptionRotationAudit(db, cfg.LogDir)
			}
			if handoffErr != nil && !errors.Is(handoffErr, sql.ErrNoRows) {
				return handoffErr
			}
		}
		if err := ensureRecoveredEncryptionRotationAudit(db); err != nil {
			return err
		}
		oldKey, err := loadPreviousEncryptionKey(db, stagedKey)
		if errors.Is(err, sql.ErrNoRows) {
			oldKey = append([]byte(nil), cfg.Server.Security.EncryptionKey...)
			wrapped, wrapErr := wrapPreviousEncryptionKey(stagedKey, oldKey)
			if wrapErr != nil {
				return wrapErr
			}
			rotationValues := map[string]string{
				"encryption_key_previous":       wrapped,
				"encryption_key_previous_until": time.Now().UTC().Add(encryptionKeyGracePeriod).Format(time.RFC3339),
				"encryption_key_rotated_at":     time.Now().UTC().Format(time.RFC3339),
				rotationAuditStateKey:           "pending",
			}
			if putErr := persistEncryptionRotationState(cfg, db, rotationValues, oldKey, stagedKey, int64(stagedVersion)); putErr != nil {
				zeroRotationKey(oldKey)
				return fmt.Errorf("recover previous encryption key: %w", putErr)
			}
		} else if err != nil {
			return err
		}
		defer zeroRotationKey(oldKey)
		if err := config.ActivateStagedEncryptionKey(cfg.ConfigDir); err != nil {
			return err
		}
		cfg.Server.Security.EncryptionKey = append([]byte(nil), stagedKey...)
		cfg.Server.Security.EncryptionKeyVersion = stagedVersion
		if err := finishEncryptionKeyMigration(cfg, db, oldKey, stagedKey); err != nil {
			return err
		}
		return finishEncryptionRotationAudit(db, cfg.LogDir)
	}
	state, stateErr := readEncryptionRotationAudit(db)
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return stateErr
	}
	if stateErr == nil {
		switch state.State {
		case "prepared":
			return setEncryptionRotationAuditState(db, "aborted")
		case "aborted", "complete":
			return nil
		case "pending":
			if _, err := db.GetAppSecret("encryption_key_previous"); errors.Is(err, sql.ErrNoRows) {
				return finishEncryptionRotationAudit(db, cfg.LogDir)
			} else if err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown encryption key rotation audit state %q", state.State)
		}
	}
	oldKey, err := loadPreviousEncryptionKey(db, cfg.Server.Security.EncryptionKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	defer zeroRotationKey(oldKey)
	if err := finishEncryptionKeyMigration(cfg, db, oldKey, cfg.Server.Security.EncryptionKey); err != nil {
		return err
	}
	if stateErr == nil && state.State == "pending" {
		return finishEncryptionRotationAudit(db, cfg.LogDir)
	}
	return nil
}

func equalRotationKey(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

func persistEncryptionRotationState(cfg *config.Config, db *store.DB, values map[string]string, oldKey, newKey []byte, version int64) error {
	if db.Driver == "sqlite" {
		return db.PutAppSecretsAtomic(values)
	}
	return db.PutAppSecretsAndEncryptionKeyRotationAtomically(values, oldKey, newKey, version, cfg.Cluster.NodeID)
}

type persistedEncryptionRotationAudit struct {
	secretRotationAudit
	State string
}

func newEncryptionKeyRotationAudit(actor, ip, reason string, timestamp time.Time) (secretRotationAudit, error) {
	actor = strings.TrimSpace(actor)
	ip = strings.TrimSpace(ip)
	reason = strings.TrimSpace(reason)
	if actor == "" || ip == "" {
		return secretRotationAudit{}, fmt.Errorf("rotation audit actor and IP are required")
	}
	if err := validateRotationReason(reason); err != nil {
		return secretRotationAudit{}, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return secretRotationAudit{}, fmt.Errorf("generate encryption key rotation audit ID")
	}
	return secretRotationAudit{
		ID: hex.EncodeToString(id), Event: "security.encryption_key_rotated",
		Timestamp: timestamp.UTC().Format(time.RFC3339), Actor: actor, IP: ip, Reason: reason,
	}, nil
}

func persistEncryptionRotationAudit(db *store.DB, event secretRotationAudit, state string) error {
	if event.ID == "" || event.Actor == "" || event.IP == "" || event.Reason == "" || event.Event != "security.encryption_key_rotated" {
		return fmt.Errorf("encryption key rotation audit is incomplete")
	}
	return db.PutAppSecretsAtomic(map[string]string{
		rotationAuditPrefix + "id":        event.ID,
		rotationAuditPrefix + "event":     event.Event,
		rotationAuditPrefix + "timestamp": event.Timestamp,
		rotationAuditPrefix + "actor":     event.Actor,
		rotationAuditPrefix + "ip":        event.IP,
		rotationAuditPrefix + "reason":    event.Reason,
		rotationAuditStateKey:             state,
	})
}

func readEncryptionRotationAudit(db *store.DB) (persistedEncryptionRotationAudit, error) {
	state, err := db.GetAppSecret(rotationAuditStateKey)
	if err != nil {
		return persistedEncryptionRotationAudit{}, err
	}
	result := persistedEncryptionRotationAudit{State: state}
	fields := []struct {
		name string
		into *string
	}{
		{rotationAuditPrefix + "id", &result.ID},
		{rotationAuditPrefix + "event", &result.Event},
		{rotationAuditPrefix + "timestamp", &result.Timestamp},
		{rotationAuditPrefix + "actor", &result.Actor},
		{rotationAuditPrefix + "ip", &result.IP},
		{rotationAuditPrefix + "reason", &result.Reason},
	}
	for _, field := range fields {
		value, err := db.GetAppSecret(field.name)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return persistedEncryptionRotationAudit{}, err
		}
		*field.into = value
	}
	return result, nil
}

func ensureRecoveredEncryptionRotationAudit(db *store.DB) error {
	state, err := readEncryptionRotationAudit(db)
	if err == nil && (state.State == "prepared" || state.State == "pending") {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	event, err := newEncryptionKeyRotationAudit(
		"system:startup_recovery", "local", "recovered interrupted encryption key rotation", time.Now().UTC(),
	)
	if err != nil {
		return err
	}
	return persistEncryptionRotationAudit(db, event, "prepared")
}

func setEncryptionRotationAuditState(db *store.DB, state string) error {
	return db.PutAppSecretsAtomic(map[string]string{
		rotationAuditStateKey:          state,
		rotationAuditPrefix + "actor":  "",
		rotationAuditPrefix + "ip":     "",
		rotationAuditPrefix + "reason": "",
	})
}

func finishEncryptionRotationAudit(db *store.DB, logDir string) error {
	event, err := readEncryptionRotationAudit(db)
	if err != nil {
		return err
	}
	if event.State != "pending" {
		return nil
	}
	if err := appendSecretRotationAudit(logDir, event.secretRotationAudit); err != nil {
		return err
	}
	return setEncryptionRotationAuditState(db, "complete")
}

func finishEncryptionKeyMigration(cfg *config.Config, db *store.DB, oldKey, newKey []byte) error {
	if db.Driver != "sqlite" {
		if err := db.ReencryptClusterSecrets(oldKey, newKey, cfg.Cluster.NodeID); err != nil {
			return fmt.Errorf("re-encrypt shared cluster secrets: %w", err)
		}
	}
	if err := db.ReencryptTOTPSecrets(oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt TOTP secrets: %w", err)
	}
	if err := db.ReencryptPrivacyCleanupReferences(oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt privacy cleanup references: %w", err)
	}
	if err := reencryptSecurityReports(db, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt security reports: %w", err)
	}
	credentials, err := config.LoadDNSCredentials(cfg.ConfigDir, newKey)
	if err != nil {
		return fmt.Errorf("load rotated DNS credentials")
	}
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = credentials
	return nil
}

func reencryptSecurityReports(db *store.DB, oldKey, newKey []byte) error {
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		return err
	}
	lastID := ""
	for {
		rows, err := db.QueryR(`SELECT tracking_id,body_enc,body_alg,contact_enc FROM security_reports WHERE tracking_id > ? ORDER BY tracking_id LIMIT 100`, lastID)
		if err != nil {
			return err
		}
		type report struct {
			id, alg       string
			body, contact []byte
		}
		batch := make([]report, 0, 100)
		for rows.Next() {
			var item report
			if err := rows.Scan(&item.id, &item.body, &item.alg, &item.contact); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if len(batch) == 0 {
			return nil
		}
		for _, item := range batch {
			var body, contact []byte
			if item.alg == "aes-256-gcm" {
				body, err = reencryptPayload(item.body, oldKey, newKey)
				if err != nil {
					return fmt.Errorf("report %s body: %w", item.id, err)
				}
			}
			if len(item.contact) > 0 {
				contact, err = reencryptPayload(item.contact, oldKey, newKey)
				if err != nil {
					return fmt.Errorf("report %s contact: %w", item.id, err)
				}
			}
			if item.alg == "aes-256-gcm" && len(item.contact) > 0 {
				_, err = db.ExecR(`UPDATE security_reports SET body_enc = ?,contact_enc = ? WHERE tracking_id = ?`, body, contact, item.id)
			} else if item.alg == "aes-256-gcm" {
				_, err = db.ExecR(`UPDATE security_reports SET body_enc = ? WHERE tracking_id = ?`, body, item.id)
			} else if len(item.contact) > 0 {
				_, err = db.ExecR(`UPDATE security_reports SET contact_enc = ? WHERE tracking_id = ?`, contact, item.id)
			}
			if err != nil {
				return fmt.Errorf("update report %s: %w", item.id, err)
			}
			lastID = item.id
		}
	}
}

func reencryptPayload(payload, oldKey, newKey []byte) ([]byte, error) {
	if _, err := decryptRotationPayload(payload, newKey); err == nil {
		return append([]byte(nil), payload...), nil
	}
	plain, err := decryptRotationPayload(payload, oldKey)
	if err != nil {
		return nil, err
	}
	defer zeroRotationKey(plain)
	block, err := aes.NewCipher(newKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, plain, nil)...), nil
}

func decryptRotationPayload(payload, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(payload) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("encrypted payload is truncated")
	}
	return aead.Open(nil, payload[:aead.NonceSize()], payload[aead.NonceSize():], nil)
}

func ensureNoPreviousEncryptionKey(db *store.DB) error {
	for _, name := range []string{"encryption_key_previous", "encryption_key_previous_until"} {
		if _, err := db.GetAppSecret(name); err == nil {
			return fmt.Errorf("encryption key rotation is unavailable while a previous key is retained")
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read previous encryption key state: %w", err)
		}
	}
	return nil
}

func loadPreviousEncryptionKey(db *store.DB, currentKey []byte) ([]byte, error) {
	wrapped, err := db.GetAppSecret("encryption_key_previous")
	if err != nil {
		return nil, err
	}
	return unwrapPreviousEncryptionKey(currentKey, wrapped)
}

func wrapPreviousEncryptionKey(newKey, previousKey []byte) (string, error) {
	block, err := aes.NewCipher(newKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, previousKey, []byte("server.security.encryption_key_previous"))
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func unwrapPreviousEncryptionKey(currentKey []byte, value string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(value, "enc:v1:")
	if !ok {
		return nil, fmt.Errorf("previous encryption key is not wrapped")
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("previous encryption key is invalid")
	}
	block, err := aes.NewCipher(currentKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("previous encryption key is truncated")
	}
	previousKey, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte("server.security.encryption_key_previous"))
	if err != nil || len(previousKey) != 32 {
		return nil, fmt.Errorf("previous encryption key cannot be decrypted")
	}
	return previousKey, nil
}

func appendSecretRotationAudit(logDir string, event secretRotationAudit) error {
	if event.ID == "" || event.Actor == "" || event.IP == "" || event.Reason == "" {
		return fmt.Errorf("rotation audit ID, actor, IP, and reason are required")
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return fmt.Errorf("create audit directory")
	}
	path := filepath.Join(logDir, "audit.log")
	exists, err := rotationAuditEventExists(path, event.ID)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open audit log")
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(0600); err != nil {
		return fmt.Errorf("protect audit log")
	}
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode rotation audit event")
	}
	if _, err := file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write rotation audit event")
	}
	return file.Sync()
}

func rotationAuditEventExists(path, eventID string) (bool, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open audit log for rotation event check")
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		var existing secretRotationAudit
		if json.Unmarshal(scanner.Bytes(), &existing) == nil && existing.ID == eventID {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("read audit log for rotation event check")
	}
	return false, nil
}

func validateRotationReason(reason string) error {
	reason = strings.TrimSpace(reason)
	if len(reason) < 10 || len(reason) > 500 {
		return fmt.Errorf("reason must contain 10 to 500 characters")
	}
	return nil
}

func zeroRotationKey(key []byte) {
	for index := range key {
		key[index] = 0
	}
}

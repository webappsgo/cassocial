package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const installationSecretGracePeriod = 7 * 24 * time.Hour

const (
	installationSecretPreviousKey = "installation_secret_previous"
	installationSecretPreviousUntilKey = "installation_secret_previous_until"
	installationSecretCandidateKey = "installation_secret_rotation_candidate"
	installationSecretRotationStateKey = "installation_secret_rotation_state"
	installationSecretRotationAuditPrefix = "installation_secret_rotation_audit_"
	installationSecretPGPStage = "pgp.priv.installation-new.asc.enc"
)

// RotateInstallationSecret changes the cluster-wide HMAC root and re-encrypts
// the project PGP private key before completing the audit record.
func RotateInstallationSecret(configDir, logDir string, db *store.DB, actor, ip, reason string) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(logDir) == "" || db == nil {
		return fmt.Errorf("installation secret rotation is unavailable")
	}
	if err := validateRotationReason(reason); err != nil {
		return err
	}
	if err := checkSecretRotationCluster(db); err != nil {
		return err
	}
	return WithPGPKeypairLock(func() error {
		return rotateInstallationSecretLocked(configDir, logDir, db, actor, ip, reason, time.Now().UTC())
	})
}

func rotateInstallationSecretLocked(configDir, logDir string, db *store.DB, actor, ip, reason string, now time.Time) error {
	if err := ensureNoPreviousInstallationSecret(db); err != nil {
		return err
	}
	old, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		return fmt.Errorf("read installation secret")
	}
	defer zeroBytes(old)
	if len(old) != 32 {
		return fmt.Errorf("installation secret must contain 32 bytes")
	}
	if err := db.PutAppSecretsAtomic(map[string]string{
		installationSecretPreviousKey: base64.StdEncoding.EncodeToString(old),
		installationSecretPreviousUntilKey: now.Add(installationSecretGracePeriod).Format(time.RFC3339),
	}); err != nil {
		return fmt.Errorf("persist previous installation secret")
	}
	newSecret := make([]byte, 32)
	if _, err := rand.Read(newSecret); err != nil {
		return fmt.Errorf("generate installation secret")
	}
	defer zeroBytes(newSecret)
	audit, err := newInstallationSecretRotationAudit(actor, ip, reason, now)
	if err != nil {
		return err
	}
	if err := db.PutAppSecretsAtomic(installationSecretAuditValues(audit, "preparing", newSecret)); err != nil {
		return fmt.Errorf("persist installation secret rotation state")
	}
	stagedPrivate, err := stageInstallationPGPPrivateKey(configDir, old, newSecret)
	if err != nil {
		return err
	}
	defer zeroBytes(stagedPrivate)
	updates := map[string]string{
		"installation_secret": base64.StdEncoding.EncodeToString(newSecret),
		installationSecretRotationStateKey: "pending",
	}
	if len(stagedPrivate) > 0 && db.Driver != "sqlite" {
		version, err := nextPGPKeypairVersion(db)
		if err != nil {
			return err
		}
		updates["pgp_priv_enc"] = base64.StdEncoding.EncodeToString(stagedPrivate)
		updates["pgp_keypair_version"] = strconv.FormatUint(version, 10)
	}
	if err := db.PutAppSecretsAtomic(updates); err != nil {
		return fmt.Errorf("activate installation secret")
	}
	return finishInstallationSecretRotation(configDir, logDir, db)
}

// RecoverInstallationSecretRotation finishes an interrupted rotation before
// the server begins serving requests.
func RecoverInstallationSecretRotation(configDir, logDir string, db *store.DB) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(logDir) == "" || db == nil {
		return fmt.Errorf("installation secret recovery is unavailable")
	}
	return WithPGPKeypairLock(func() error {
		state, err := db.GetAppSecret(installationSecretRotationStateKey)
		if errors.Is(err, sql.ErrNoRows) {
			previous, until, hasPrevious, previousErr := readInstallationSecretGrace(db)
			if previousErr != nil {
				return previousErr
			}
			if !hasPrevious {
				return nil
			}
			defer zeroBytes(previous)
			current, currentErr := db.GetOrCreatePublicSecret("installation_secret")
			if currentErr != nil {
				return fmt.Errorf("read installation secret during recovery")
			}
			defer zeroBytes(current)
			if constantTimeBytesEqual(current, previous) || !until.After(time.Now().UTC()) {
				return clearInstallationSecretPrevious(db)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("read installation secret rotation state")
		}
		if state == "preparing" {
			current, err := db.GetOrCreatePublicSecret("installation_secret")
			if err != nil {
				return fmt.Errorf("read installation secret during recovery")
			}
			defer zeroBytes(current)
			candidate, err := readInstallationSecretValue(db, installationSecretCandidateKey)
			if err != nil {
				return err
			}
			defer zeroBytes(candidate)
			previous, err := readInstallationSecretValue(db, installationSecretPreviousKey)
			if err != nil {
				return err
			}
			defer zeroBytes(previous)
			if !constantTimeBytesEqual(current, previous) {
				return fmt.Errorf("installation secret rotation state is inconsistent")
			}
			stagedPrivate, err := stageInstallationPGPPrivateKey(configDir, current, candidate)
			if err != nil {
				return err
			}
			defer zeroBytes(stagedPrivate)
			updates := map[string]string{
				"installation_secret": base64.StdEncoding.EncodeToString(candidate),
				installationSecretRotationStateKey: "pending",
			}
			if len(stagedPrivate) > 0 && db.Driver != "sqlite" {
				version, err := nextPGPKeypairVersion(db)
				if err != nil {
					return err
				}
				updates["pgp_priv_enc"] = base64.StdEncoding.EncodeToString(stagedPrivate)
				updates["pgp_keypair_version"] = strconv.FormatUint(version, 10)
			}
			if err := db.PutAppSecretsAtomic(updates); err != nil {
				return fmt.Errorf("activate recovered installation secret")
			}
		} else if state != "pending" {
			return fmt.Errorf("unknown installation secret rotation state")
		}
		return finishInstallationSecretRotation(configDir, logDir, db)
	})
}

func finishInstallationSecretRotation(configDir, logDir string, db *store.DB) error {
	current, err := readInstallationSecretValue(db, "installation_secret")
	if err != nil {
		return err
	}
	defer zeroBytes(current)
	stage := filepath.Join(configDir, "security", installationSecretPGPStage)
	active := pgpPath(configDir, pgpPrivateFile)
	if _, err := os.Stat(stage); err == nil {
		if _, err := os.Stat(active); err == nil {
			oldPath := pgpPath(configDir, pgpPrivateOld)
			if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retain previous PGP private key")
			}
			if err := os.Rename(active, oldPath); err != nil {
				return fmt.Errorf("stage previous PGP private key")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect active PGP private key")
		}
		if err := os.Rename(stage, active); err != nil {
			return fmt.Errorf("activate re-encrypted PGP private key")
		}
		if err := syncPGPDirectory(configDir); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged PGP private key")
	} else if _, err := os.Stat(active); err == nil {
		if _, err := loadPGPEntity(configDir, current); err != nil {
			previous, previousErr := readInstallationSecretValue(db, installationSecretPreviousKey)
			if previousErr != nil {
				return fmt.Errorf("PGP private key is not readable with current or previous installation secret")
			}
			defer zeroBytes(previous)
			stagedPrivate, err := stageInstallationPGPPrivateKey(configDir, previous, current)
			if err != nil {
				return err
			}
			zeroBytes(stagedPrivate)
			return finishInstallationSecretRotation(configDir, logDir, db)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect active PGP private key")
	}
	audit, err := readInstallationSecretRotationAudit(db)
	if err != nil {
		return err
	}
	if err := appendSecretRotationAudit(logDir, audit); err != nil {
		return fmt.Errorf("write installation secret rotation audit")
	}
	return clearInstallationSecretRotationState(db)
}

func stageInstallationPGPPrivateKey(configDir string, oldSecret, newSecret []byte) ([]byte, error) {
	active := pgpPath(configDir, pgpPrivateFile)
	data, err := os.ReadFile(active)
	if errors.Is(err, os.ErrNotExist) {
		if _, publicErr := os.Stat(pgpPath(configDir, pgpPublicFile)); errors.Is(publicErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("PGP keypair files are incomplete")
	}
	if err != nil {
		return nil, fmt.Errorf("read encrypted PGP private key")
	}
	plain, err := decryptPGPPrivateKey(oldSecret, data)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plain)
	encrypted, err := encryptPGPPrivateKey(newSecret, plain)
	if err != nil {
		return nil, err
	}
	if err := writePGPFile(configDir, installationSecretPGPStage, encrypted, 0600); err != nil {
		zeroBytes(encrypted)
		return nil, err
	}
	return encrypted, nil
}

func nextPGPKeypairVersion(db *store.DB) (uint64, error) {
	value, err := db.GetAppSecret("pgp_keypair_version")
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read PGP keypair version")
	}
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version == ^uint64(0) {
		return 0, fmt.Errorf("invalid PGP keypair version")
	}
	return version + 1, nil
}

func checkSecretRotationCluster(db *store.DB) error {
	if db.Driver == "sqlite" {
		return nil
	}
	nodes, err := db.ListClusterNodes()
	if err != nil {
		return fmt.Errorf("secret rotation refused: cluster status is unavailable")
	}
	for _, node := range nodes {
		if node.Status != "healthy" {
			return fmt.Errorf("secret rotation refused: cluster node %s is %s", node.ID, node.Status)
		}
	}
	return nil
}

func ensureNoPreviousInstallationSecret(db *store.DB) error {
	for _, key := range []string{installationSecretPreviousKey, installationSecretPreviousUntilKey} {
		if _, err := db.GetAppSecret(key); err == nil {
			return fmt.Errorf("installation secret rotation is unavailable while a previous secret is retained")
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read previous installation secret state")
		}
	}
	return nil
}

func newInstallationSecretRotationAudit(actor, ip, reason string, at time.Time) (secretRotationAudit, error) {
	entry, err := newEncryptionKeyRotationAudit(actor, ip, reason, at)
	if err != nil {
		return secretRotationAudit{}, err
	}
	entry.Event = "security.installation_secret_rotated"
	return entry, nil
}

func installationSecretAuditValues(audit secretRotationAudit, state string, candidate []byte) map[string]string {
	values := map[string]string{
		installationSecretRotationStateKey: state,
		installationSecretRotationAuditPrefix + "id": audit.ID,
		installationSecretRotationAuditPrefix + "event": audit.Event,
		installationSecretRotationAuditPrefix + "timestamp": audit.Timestamp,
		installationSecretRotationAuditPrefix + "actor": audit.Actor,
		installationSecretRotationAuditPrefix + "ip": audit.IP,
		installationSecretRotationAuditPrefix + "reason": audit.Reason,
	}
	if len(candidate) > 0 {
		values[installationSecretCandidateKey] = base64.StdEncoding.EncodeToString(candidate)
	}
	return values
}

func readInstallationSecretRotationAudit(db *store.DB) (secretRotationAudit, error) {
	var audit secretRotationAudit
	fields := []struct { key string; value *string }{
		{"id", &audit.ID}, {"event", &audit.Event}, {"timestamp", &audit.Timestamp},
		{"actor", &audit.Actor}, {"ip", &audit.IP}, {"reason", &audit.Reason},
	}
	for _, field := range fields {
		value, err := db.GetAppSecret(installationSecretRotationAuditPrefix + field.key)
		if err != nil { return secretRotationAudit{}, fmt.Errorf("read installation secret rotation audit") }
		*field.value = value
	}
	return audit, nil
}

func clearInstallationSecretRotationState(db *store.DB) error {
	return deleteInstallationSecretRows(db, []string{
		installationSecretCandidateKey, installationSecretRotationStateKey,
		installationSecretRotationAuditPrefix + "id", installationSecretRotationAuditPrefix + "event",
		installationSecretRotationAuditPrefix + "timestamp", installationSecretRotationAuditPrefix + "actor",
		installationSecretRotationAuditPrefix + "ip", installationSecretRotationAuditPrefix + "reason",
	})
}

func clearInstallationSecretPrevious(db *store.DB) error {
	return deleteInstallationSecretRows(db, []string{installationSecretPreviousKey, installationSecretPreviousUntilKey})
}

func deleteInstallationSecretRows(db *store.DB, names []string) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		for _, name := range names {
			if _, err := tx.Exec(db.Rebind(`DELETE FROM app_secrets WHERE name = ?`), name); err != nil {
				return fmt.Errorf("clear installation secret rotation state")
			}
		}
		return nil
	})
}

func readInstallationSecretValue(db *store.DB, name string) ([]byte, error) {
	value, err := db.GetAppSecret(name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		return nil, fmt.Errorf("read installation secret rotation value")
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 { return nil, fmt.Errorf("invalid installation secret rotation value") }
	return decoded, nil
}

// InstallationSecretHMACKeys returns the current signing key and its unexpired
// predecessor, if the seven-day overlap is still active.
func InstallationSecretHMACKeys(db *store.DB, now time.Time) ([][]byte, error) {
	if db == nil {
		return nil, fmt.Errorf("installation secret storage is unavailable")
	}
	current, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		return nil, fmt.Errorf("read installation secret")
	}
	keys := [][]byte{current}
	previous, until, hasPrevious, err := readInstallationSecretGrace(db)
	if err != nil {
		zeroBytes(current)
		return nil, err
	}
	if !hasPrevious {
		return keys, nil
	}
	if now.UTC().Before(until) {
		keys = append(keys, previous)
	} else {
		zeroBytes(previous)
	}
	return keys, nil
}

func readInstallationSecretGrace(db *store.DB) ([]byte, time.Time, bool, error) {
	previous, err := readInstallationSecretValue(db, installationSecretPreviousKey)
	if errors.Is(err, sql.ErrNoRows) {
		if _, expiryErr := db.GetAppSecret(installationSecretPreviousUntilKey); errors.Is(expiryErr, sql.ErrNoRows) {
			return nil, time.Time{}, false, nil
		} else if expiryErr != nil {
			return nil, time.Time{}, false, fmt.Errorf("read previous installation secret expiry")
		}
		return nil, time.Time{}, false, fmt.Errorf("previous installation secret expiry has no matching value")
	}
	if err != nil {
		return nil, time.Time{}, false, err
	}
	expiryText, err := db.GetAppSecret(installationSecretPreviousUntilKey)
	if err != nil {
		zeroBytes(previous)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, time.Time{}, false, fmt.Errorf("previous installation secret is missing its expiry")
		}
		return nil, time.Time{}, false, fmt.Errorf("read previous installation secret expiry")
	}
	until, err := time.Parse(time.RFC3339, expiryText)
	if err != nil {
		zeroBytes(previous)
		return nil, time.Time{}, false, fmt.Errorf("invalid previous installation secret expiry")
	}
	return previous, until.UTC(), true, nil
}

func constantTimeBytesEqual(left, right []byte) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
}

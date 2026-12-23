package service

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func newEncryptionRotationTestDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure test database schema: %v", err)
	}
	return db
}

func TestRecoverEncryptionKeyRotationWritesPersistedAudit(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+encodeRotationKey(oldKey)+"\n    encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.StageEncryptionKey(configDir, oldKey, newKey, 2); err != nil {
		t.Fatalf("stage new encryption key: %v", err)
	}
	db := newEncryptionRotationTestDB(t)
	wrapped, err := wrapPreviousEncryptionKey(newKey, oldKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
	}
	event := secretRotationAudit{
		ID: "rotation-event-1", Event: "security.encryption_key_rotated",
		Timestamp: time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC).Format(time.RFC3339),
		Actor:     "admin@example.test", IP: "203.0.113.9", Reason: "scheduled key maintenance",
	}
	if err := persistEncryptionRotationAudit(db, event, "pending"); err != nil {
		t.Fatalf("persist pending audit: %v", err)
	}
	if err := db.PutAppSecretsAtomic(map[string]string{
		"encryption_key_previous":       wrapped,
		"encryption_key_previous_until": time.Now().UTC().Add(encryptionKeyGracePeriod).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("persist wrapped previous key: %v", err)
	}
	admin := &store.ServerAdmin{Username: "rotation-admin", Email: "rotation-admin@example.test", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create TOTP owner: %v", err)
	}
	totpID, err := db.StoreTOTPSecret("admin", admin.ID, "JBSWY3DPEHPK3PXP", "active", nil, oldKey, time.Now().UTC())
	if err != nil {
		t.Fatalf("store pre-rotation TOTP credential: %v", err)
	}
	cfg := &config.Config{
		ConfigDir: configDir,
		LogDir:    logDir,
	}
	cfg.Server.Security.EncryptionKey = append([]byte(nil), oldKey...)
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := RecoverEncryptionKeyRotation(cfg, db); err != nil {
		t.Fatalf("recover key rotation: %v", err)
	}
	if !bytes.Equal(cfg.Server.Security.EncryptionKey, newKey) || cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("recovery did not activate the staged encryption key")
	}
	credential, err := db.GetTOTPSecret(totpID, admin.ID, "admin", newKey)
	if err != nil || credential.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("rotated TOTP credential = %#v, err = %v", credential, err)
	}
	if _, err := db.GetTOTPSecret(totpID, admin.ID, "admin", oldKey); err == nil {
		t.Fatal("rotated TOTP credential still decrypts with the old key")
	}
	contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var audit secretRotationAudit
	if err := json.Unmarshal(bytes.TrimSpace(contents), &audit); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if audit.ID != event.ID || audit.Event != event.Event || audit.Actor != event.Actor || audit.IP != event.IP || audit.Reason != event.Reason || audit.Timestamp != event.Timestamp {
		t.Fatalf("recovered audit event = %#v, want %#v", audit, event)
	}
	state, err := readEncryptionRotationAudit(db)
	if err != nil || state.State != "complete" || state.Actor != "" || state.IP != "" || state.Reason != "" {
		t.Fatalf("completed audit state = %#v, err = %v", state, err)
	}
	if err := RecoverEncryptionKeyRotation(cfg, db); err != nil {
		t.Fatalf("repeat completed recovery: %v", err)
	}
	contents, err = os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log after repeat: %v", err)
	}
	if strings.Count(strings.TrimSpace(string(contents)), "\n") != 0 {
		t.Fatalf("recovery appended a duplicate audit event: %s", contents)
	}
}

func TestFinishEncryptionRotationAuditIsIdempotentAfterAppend(t *testing.T) {
	db := newEncryptionRotationTestDB(t)
	logDir := t.TempDir()
	event := secretRotationAudit{
		ID: "rotation-event-2", Event: "security.encryption_key_rotated",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Actor:     "cli:root", IP: "local", Reason: "operator requested key rotation",
	}
	if err := persistEncryptionRotationAudit(db, event, "pending"); err != nil {
		t.Fatalf("persist pending audit: %v", err)
	}
	if err := appendSecretRotationAudit(logDir, event); err != nil {
		t.Fatalf("append audit before simulated crash: %v", err)
	}
	if err := finishEncryptionRotationAudit(db, logDir); err != nil {
		t.Fatalf("finish audit after simulated crash: %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Count(strings.TrimSpace(string(contents)), "\n") != 0 {
		t.Fatalf("audit recovery appended a duplicate event: %s", contents)
	}
}

func TestRotateInstallationSecretReencryptsPGPAndKeepsSevenDayHMACOverlap(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	db := newEncryptionRotationTestDB(t)
	oldSecret, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(oldSecret)
	if _, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", oldSecret, db, time.Now().UTC()); err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	if err := RotateInstallationSecret(configDir, logDir, db, "operator", "local", "planned security key maintenance"); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	current, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(current)
	if constantTimeBytesEqual(current, oldSecret) {
		t.Fatal("installation secret did not change")
	}
	if _, err := loadPGPEntity(configDir, current); err != nil {
		t.Fatalf("PGP private key does not decrypt with new installation secret: %v", err)
	}
	keys, err := InstallationSecretHMACKeys(db, time.Now().UTC())
	if err != nil {
		t.Fatalf("load HMAC overlap keys: %v", err)
	}
	if len(keys) != 2 || !constantTimeBytesEqual(keys[0], current) || !constantTimeBytesEqual(keys[1], oldSecret) {
		t.Fatal("current and previous installation secrets are not both available during grace")
	}
	for _, key := range keys {
		zeroBytes(key)
	}
	if err := RotateInstallationSecret(configDir, logDir, db, "operator", "local", "another security key maintenance"); err == nil {
		t.Fatal("second installation secret rotation was allowed during grace")
	}
	if _, err := os.Stat(filepath.Join(logDir, "audit.log")); err != nil {
		t.Fatalf("rotation audit was not written: %v", err)
	}
}

func TestRecoverInstallationSecretRotationPromotesStagedPrivateKey(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	db := newEncryptionRotationTestDB(t)
	oldSecret, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(oldSecret)
	if _, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", oldSecret, db, time.Now().UTC()); err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	newSecret := bytes.Repeat([]byte{0x37}, 32)
	defer zeroBytes(newSecret)
	if err := db.PutAppSecretsAtomic(map[string]string{
		installationSecretPreviousKey:      base64.StdEncoding.EncodeToString(oldSecret),
		installationSecretPreviousUntilKey: time.Now().UTC().Add(installationSecretGracePeriod).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	audit, err := newInstallationSecretRotationAudit("cli:root", "local", "recovered staged secret rotation", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutAppSecretsAtomic(installationSecretAuditValues(audit, "preparing", newSecret)); err != nil {
		t.Fatal(err)
	}
	stagedPrivate, err := stageInstallationPGPPrivateKey(configDir, oldSecret, newSecret)
	if err != nil {
		t.Fatalf("stage re-encrypted PGP key: %v", err)
	}
	defer zeroBytes(stagedPrivate)
	if err := RecoverInstallationSecretRotation(configDir, logDir, db); err != nil {
		t.Fatalf("recover installation secret rotation: %v", err)
	}
	current, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(current)
	if !constantTimeBytesEqual(current, newSecret) {
		t.Fatal("recovery did not activate the candidate installation secret")
	}
	if _, err := loadPGPEntity(configDir, current); err != nil {
		t.Fatalf("recovered PGP key does not decrypt: %v", err)
	}
}

func TestRecoverInstallationSecretRotationWithoutBackedUpStageFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	db := newEncryptionRotationTestDB(t)
	oldSecret, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(oldSecret)
	if _, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", oldSecret, db, time.Now().UTC()); err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	newSecret := bytes.Repeat([]byte{0x62}, 32)
	defer zeroBytes(newSecret)
	audit, err := newInstallationSecretRotationAudit("cli:root", "local", "recover backup rotation state", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	values := installationSecretAuditValues(audit, "pending", newSecret)
	values["installation_secret"] = base64.StdEncoding.EncodeToString(newSecret)
	values[installationSecretPreviousKey] = base64.StdEncoding.EncodeToString(oldSecret)
	values[installationSecretPreviousUntilKey] = time.Now().UTC().Add(installationSecretGracePeriod).Format(time.RFC3339)
	if err := db.PutAppSecretsAtomic(values); err != nil {
		t.Fatal(err)
	}
	if err := RecoverInstallationSecretRotation(configDir, logDir, db); err != nil {
		t.Fatalf("recover database snapshot without stage file: %v", err)
	}
	if _, err := loadPGPEntity(configDir, newSecret); err != nil {
		t.Fatalf("recovered private key cannot be opened with restored current secret: %v", err)
	}
}

func TestRecoverInstallationSecretRotationAcceptsCompletedGraceRows(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	db := newEncryptionRotationTestDB(t)
	current, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(current)
	previous := bytes.Repeat([]byte{0x73}, 32)
	defer zeroBytes(previous)
	if err := db.PutAppSecretsAtomic(map[string]string{
		installationSecretPreviousKey:      base64.StdEncoding.EncodeToString(previous),
		installationSecretPreviousUntilKey: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := RecoverInstallationSecretRotation(configDir, logDir, db); err != nil {
		t.Fatalf("recover completed rotation during grace: %v", err)
	}
	if stored, err := db.GetAppSecret(installationSecretPreviousKey); err != nil || stored != base64.StdEncoding.EncodeToString(previous) {
		t.Fatalf("unexpired previous secret was not retained: value_present=%t error=%v", err == nil, err)
	}
}

func TestRecoverInstallationSecretRotationCleansEqualOrExpiredPreviousRows(t *testing.T) {
	for _, test := range []struct {
		name                 string
		useCurrentAsPrevious bool
		expiry               time.Time
	}{
		{name: "equal values", useCurrentAsPrevious: true, expiry: time.Now().UTC().Add(24 * time.Hour)},
		{name: "expired grace", expiry: time.Now().UTC().Add(-time.Second)},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			db := newEncryptionRotationTestDB(t)
			current, err := db.GetOrCreatePublicSecret("installation_secret")
			if err != nil {
				t.Fatal(err)
			}
			defer zeroBytes(current)
			previous := bytes.Repeat([]byte{0x74}, 32)
			if test.useCurrentAsPrevious {
				previous = append(previous[:0], current...)
			}
			defer zeroBytes(previous)
			if err := db.PutAppSecretsAtomic(map[string]string{
				installationSecretPreviousKey:      base64.StdEncoding.EncodeToString(previous),
				installationSecretPreviousUntilKey: test.expiry.Format(time.RFC3339),
			}); err != nil {
				t.Fatal(err)
			}
			if err := RecoverInstallationSecretRotation(filepath.Join(root, "config"), filepath.Join(root, "logs"), db); err != nil {
				t.Fatalf("recover previous secret state: %v", err)
			}
			if _, err := db.GetAppSecret(installationSecretPreviousKey); err != sql.ErrNoRows {
				t.Fatalf("previous secret remains after cleanup: err=%v", err)
			}
			if _, err := db.GetAppSecret(installationSecretPreviousUntilKey); err != sql.ErrNoRows {
				t.Fatalf("previous expiry remains after cleanup: err=%v", err)
			}
		})
	}
}

func TestInstallationSecretRecoveryFailsClosedForInvalidGraceRows(t *testing.T) {
	for _, test := range []struct {
		name   string
		values map[string]string
	}{
		{
			name:   "missing expiry",
			values: map[string]string{installationSecretPreviousKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x75}, 32))},
		},
		{
			name: "malformed expiry",
			values: map[string]string{
				installationSecretPreviousKey:      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x76}, 32)),
				installationSecretPreviousUntilKey: "not-a-time",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			db := newEncryptionRotationTestDB(t)
			if _, err := db.GetOrCreatePublicSecret("installation_secret"); err != nil {
				t.Fatal(err)
			}
			if err := db.PutAppSecretsAtomic(test.values); err != nil {
				t.Fatal(err)
			}
			if err := RecoverInstallationSecretRotation(filepath.Join(root, "config"), filepath.Join(root, "logs"), db); err == nil {
				t.Fatal("invalid grace state was accepted")
			}
			if _, err := InstallationSecretHMACKeys(db, time.Now().UTC()); err == nil {
				t.Fatal("HMAC verifier accepted invalid grace state")
			}
		})
	}
}

func encodeRotationKey(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

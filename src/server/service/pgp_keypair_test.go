package service

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func newPGPKeypairTestDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure test database schema: %v", err)
	}
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("ensure public security schema: %v", err)
	}
	return db
}

func TestGenerateExportImportAndDeletePGPKeypair(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	secret := bytes.Repeat([]byte{0x5a}, 32)
	defer zeroBytes(secret)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	metadata, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	if metadata.Fingerprint == "" || metadata.CreatedAt == "" || metadata.ExpiresAt == "" {
		t.Fatalf("generated metadata is incomplete: %#v", metadata)
	}
	if got, want := filepath.Base(pgpPath(configDir, pgpPrivateFile)), "pgp.priv.asc.enc"; got != want {
		t.Fatalf("private key filename = %q, want %q", got, want)
	}
	if info, err := os.Stat(pgpPath(configDir, pgpPrivateFile)); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private key permissions = %v, error = %v; want 0600", info, err)
	}
	public, err := ExportPGPPublicKey(configDir)
	if err != nil {
		t.Fatalf("export public key: %v", err)
	}
	private, err := ExportPGPPrivateKey(configDir, secret)
	if err != nil {
		t.Fatalf("export private key: %v", err)
	}
	defer zeroBytes(private)
	if !bytes.Contains(private, []byte("PRIVATE KEY")) || bytes.Contains(public, []byte("PRIVATE KEY")) {
		t.Fatal("public/private key exports have unexpected armor")
	}

	encoded, err := os.ReadFile(pgpPath(configDir, pgpPrivateFile))
	if err != nil {
		t.Fatalf("read encrypted private key: %v", err)
	}
	var profile encryptedPGPPrivateKey
	if err := json.Unmarshal(encoded, &profile); err != nil {
		t.Fatalf("decode encrypted key profile: %v", err)
	}
	if profile.KDF != "argon2id-v1.3" || profile.MemoryKiB != 64*1024 || profile.Passes != 3 || profile.Lanes != 4 {
		t.Fatalf("unexpected private key KDF profile: %#v", profile)
	}
	if err := ValidatePGPPrivateKey(configDir, bytes.Repeat([]byte{0x6b}, 32)); err == nil {
		t.Fatal("private key decrypted with the wrong installation secret")
	}

	if err := DeletePGPKeypair(configDir, db, now); err != nil {
		t.Fatalf("delete keypair: %v", err)
	}
	metadata, err = LoadPGPKeypairMetadata(db)
	if err != nil || !metadata.Revoked || metadata.Fingerprint == "" {
		t.Fatalf("deleted key metadata = %#v, error = %v; want retained revoked fingerprint", metadata, err)
	}
	if _, err := ExportPGPPublicKey(configDir); !errors.Is(err, ErrPGPKeypairMissing) {
		t.Fatalf("public key after deletion error = %v, want missing", err)
	}

	if _, mismatch, err := ImportPGPPrivateKey(configDir, secret, private, "Other Security", "security@example.test", false, db, now); err == nil || !mismatch {
		t.Fatalf("import identity mismatch = mismatch %t, error %v; want mismatch error", mismatch, err)
	}
	imported, mismatch, err := ImportPGPPrivateKey(configDir, secret, private, "Cassocial Security", "security@example.test", false, db, now.Add(time.Minute))
	if err != nil || mismatch || imported.Fingerprint != metadata.Fingerprint {
		t.Fatalf("import matching key = %#v, mismatch %t, error %v", imported, mismatch, err)
	}
}

func TestPGPMetadataUsesDedicatedTableAndMigratesLegacySecrets(t *testing.T) {
	db := newPGPKeypairTestDB(t)
	createdAt := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC).Format(time.RFC3339)
	expiresAt := time.Date(2028, 12, 24, 12, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if err := db.PutAppSecretsAtomic(map[string]string{
		"pgp_fingerprint":     "0123456789ABCDEF0123456789ABCDEF01234567",
		"pgp_created_at":      createdAt,
		"pgp_expires_at":      expiresAt,
		"pgp_last_rotated_at": "",
		"pgp_revoked":         "false",
	}); err != nil {
		t.Fatal(err)
	}
	metadata, err := LoadPGPKeypairMetadata(db)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Fingerprint != "0123456789ABCDEF0123456789ABCDEF01234567" || metadata.CreatedAt != createdAt || metadata.ExpiresAt != expiresAt {
		t.Fatalf("migrated metadata = %+v", metadata)
	}
	var rowCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM security_pgp_key_metadata WHERE id = 1`).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != 1 {
		t.Fatalf("dedicated metadata rows = %d, want 1", rowCount)
	}
	for _, name := range []string{"pgp_fingerprint", "pgp_created_at", "pgp_expires_at", "pgp_last_rotated_at", "pgp_revoked"} {
		if _, err := db.GetAppSecret(name); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("legacy metadata %q remains in app_secrets: %v", name, err)
		}
	}
}

func TestAdoptPGPKeypairMetadataReadsExistingPublicKey(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	secret := bytes.Repeat([]byte{0x49}, 32)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	want, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`DELETE FROM security_pgp_key_metadata WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := AdoptPGPKeypairMetadata(configDir, db, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPGPKeypairMetadata(db)
	if err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint != want.Fingerprint || got.CreatedAt != want.CreatedAt || got.ExpiresAt != want.ExpiresAt {
		t.Fatalf("adopted metadata = %+v, want %+v", got, want)
	}
}

func TestPGPKeypairRejectsSecondGenerationAndPersistsActionLimit(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	secret := bytes.Repeat([]byte{0x31}, 32)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if _, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now); err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	if _, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now); !errors.Is(err, ErrPGPKeypairExists) {
		t.Fatalf("second generation error = %v, want ErrPGPKeypairExists", err)
	}
	for index := 0; index < 2; index++ {
		if err := RecordPGPSensitiveAction(db, "admin-1", "private_export", now.Add(time.Duration(index)*time.Minute), 1, time.Hour); err != nil {
			if index == 0 {
				t.Fatalf("first private export limit record: %v", err)
			}
			if !errors.Is(err, ErrPGPRateLimited) {
				t.Fatalf("second private export error = %v, want ErrPGPRateLimited", err)
			}
		}
	}
}

func TestRotatePGPKeypairRetainsPriorEncryptedKeyAndActivatesNewFingerprint(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	first, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	second, err := RotatePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("rotate keypair: %v", err)
	}
	if second.Fingerprint == first.Fingerprint || second.LastRotatedAt == "" {
		t.Fatalf("rotation metadata = %#v; expected a new fingerprint and rotation time", second)
	}
	oldKeyInfo, err := os.Stat(pgpPath(configDir, pgpPrivateOld))
	if err != nil {
		t.Fatalf("previous encrypted private key was not retained: %v", err)
	}
	if oldKeyInfo.ModTime().Before(time.Now().Add(-30 * 24 * time.Hour)) {
		t.Fatalf("previous private key retention clock was not reset: %s", oldKeyInfo.ModTime())
	}
	public, err := ExportPGPPublicKey(configDir)
	if err != nil {
		t.Fatalf("export rotated public key: %v", err)
	}
	if got := pgpFingerprintRaw(public); got != second.Fingerprint {
		t.Fatalf("active public fingerprint = %q, want %q", got, second.Fingerprint)
	}
	if err := ValidatePGPPrivateKey(configDir, secret); err != nil {
		t.Fatalf("rotated private key cannot be opened: %v", err)
	}
}

func TestSecurityReportBodyAESFallbackAndPGPKeyRotation(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	installationSecret := bytes.Repeat([]byte{0x42}, 32)
	encryptionKey := bytes.Repeat([]byte{0x24}, 32)
	defer zeroBytes(installationSecret)
	defer zeroBytes(encryptionKey)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	plaintext := []byte(`{"summary":"Sensitive finding","steps_to_reproduce":"Private steps"}`)

	aesBody, algorithm, err := EncryptSecurityReportBody(configDir, installationSecret, encryptionKey, plaintext)
	if err != nil || algorithm != "aes-256-gcm" {
		t.Fatalf("AES fallback encryption algorithm=%q error=%v", algorithm, err)
	}
	if decrypted, err := DecryptSecurityReportBody(configDir, installationSecret, encryptionKey, algorithm, aesBody); err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("AES fallback decryption=%q error=%v", decrypted, err)
	}

	first, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", installationSecret, db, now)
	if err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	pgpBody, algorithm, err := EncryptSecurityReportBody(configDir, installationSecret, encryptionKey, plaintext)
	if err != nil || algorithm != "pgp" {
		t.Fatalf("PGP encryption algorithm=%q error=%v", algorithm, err)
	}
	if bytes.Contains(pgpBody, plaintext) {
		t.Fatal("PGP-encrypted body contains plaintext")
	}
	if err := db.StoreSecurityReport("sec_pgpbody0011223344", 1, "high", "api", algorithm, pgpBody, []byte("contact-ciphertext"), "en", "no", "", false, "token-hash", now); err != nil {
		t.Fatalf("store PGP-encrypted report: %v", err)
	}
	if err := db.StoreSecurityReport("sec_aesbody0011223344", 1, "medium", "api", "aes-256-gcm", aesBody, []byte("contact-ciphertext"), "en", "no", "", false, "token-hash-2", now); err != nil {
		t.Fatalf("store AES-encrypted report: %v", err)
	}
	second, err := RotatePGPKeypair(configDir, "Cassocial", "security@example.test", installationSecret, db, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("rotate PGP keypair: %v", err)
	}
	if first.Fingerprint == second.Fingerprint {
		t.Fatal("rotation did not change the PGP fingerprint")
	}
	stored, err := db.GetAdminSecurityReport("sec_pgpbody0011223344")
	if err != nil {
		t.Fatalf("read rotated report: %v", err)
	}
	if stored.BodyAlgorithm != "pgp" || bytes.Equal(stored.BodyEncrypted, pgpBody) {
		t.Fatal("PGP report ciphertext was not re-encrypted during rotation")
	}
	decrypted, err := DecryptSecurityReportBody(configDir, installationSecret, encryptionKey, stored.BodyAlgorithm, stored.BodyEncrypted)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypt rotated report=%q error=%v", decrypted, err)
	}
	storedAES, err := db.GetAdminSecurityReport("sec_aesbody0011223344")
	if err != nil {
		t.Fatalf("read AES report: %v", err)
	}
	if storedAES.BodyAlgorithm != "aes-256-gcm" || !bytes.Equal(storedAES.BodyEncrypted, aesBody) {
		t.Fatal("PGP rotation changed the AES-fallback report")
	}
}

func TestPGPKeyRotationRollsBackMetadataAndFilesWhenReportCannotDecrypt(t *testing.T) {
	configDir := t.TempDir()
	db := newPGPKeypairTestDB(t)
	secret := bytes.Repeat([]byte{0x51}, 32)
	defer zeroBytes(secret)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	first, err := GeneratePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now)
	if err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	validBody, algorithm, err := EncryptSecurityReportBody(configDir, secret, bytes.Repeat([]byte{0x23}, 32), []byte(`{"summary":"valid"}`))
	if err != nil || algorithm != "pgp" {
		t.Fatalf("encrypt valid report for rollback test: algorithm=%q error=%v", algorithm, err)
	}
	if err := db.StoreSecurityReport("sec_0011223344556677", 1, "high", "api", algorithm, validBody, nil, "en", "no", "", false, "token-hash-valid", now); err != nil {
		t.Fatalf("store valid report: %v", err)
	}
	if err := db.StoreSecurityReport("sec_badbody0011223344", 1, "critical", "api", "pgp", []byte("not PGP ciphertext"), nil, "en", "no", "", false, "token-hash", now); err != nil {
		t.Fatalf("store malformed PGP report: %v", err)
	}
	if _, err := RotatePGPKeypair(configDir, "Cassocial", "security@example.test", secret, db, now.Add(time.Minute)); err == nil {
		t.Fatal("key rotation accepted an undecryptable report")
	}
	metadata, err := LoadPGPKeypairMetadata(db)
	if err != nil || metadata.Fingerprint != first.Fingerprint {
		t.Fatalf("metadata after failed rotation=%#v error=%v; want original fingerprint", metadata, err)
	}
	public, err := ExportPGPPublicKey(configDir)
	if err != nil || pgpFingerprintRaw(public) != first.Fingerprint {
		t.Fatalf("public key after failed rotation fingerprint=%q error=%v", pgpFingerprintRaw(public), err)
	}
	stored, err := db.GetAdminSecurityReport("sec_0011223344556677")
	if err != nil || !bytes.Equal(stored.BodyEncrypted, validBody) {
		t.Fatalf("valid report after failed rotation changed=%t error=%v", !bytes.Equal(stored.BodyEncrypted, validBody), err)
	}
	if _, err := os.Stat(pgpPath(configDir, pgpPrivateNew)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged private key after rollback error=%v; want missing", err)
	}
}

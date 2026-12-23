package service

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestComplianceConfigRequiresEncryptedBackups(t *testing.T) {
	service := &BackupService{config: &config.Config{Server: config.ServerConfig{Compliance: config.ComplianceConfig{GDPR: true}}}}
	if err := service.checkComplianceMode(""); err == nil {
		t.Fatal("checkComplianceMode accepted an unencrypted backup with GDPR enabled")
	}
	if err := service.checkComplianceMode("encryption-password"); err != nil {
		t.Fatalf("checkComplianceMode rejected an encrypted backup: %v", err)
	}
}

func TestEncryptBackupUsesAuthenticatedBKUP1Header(t *testing.T) {
	plain := []byte("backup archive payload")
	encoded, err := encryptBackup(plain, "correct horse battery staple")
	if err != nil {
		t.Fatalf("encryptBackup: %v", err)
	}
	if len(encoded) < backupHeaderSize || !bytes.Equal(encoded[:5], backupHeaderMagic) {
		t.Fatalf("encrypted archive header = %x, want BKUP1 and %d-byte header", encoded[:min(len(encoded), 5)], backupHeaderSize)
	}
	if got := binary.BigEndian.Uint16(encoded[53:55]); got != 0 {
		t.Fatalf("full backup base length = %d, want 0", got)
	}
	decoded, err := decryptBackup(encoded, "correct horse battery staple")
	if err != nil {
		t.Fatalf("decryptBackup: %v", err)
	}
	if !bytes.Equal(decoded, plain) {
		t.Fatalf("decrypted payload = %q, want %q", decoded, plain)
	}
	if _, err := decryptBackup(encoded, "wrong password"); err == nil {
		t.Fatal("decryptBackup accepted a wrong password")
	}
}

func TestDecryptBackupRejectsMalformedHeaderAndKDFBounds(t *testing.T) {
	encoded, err := encryptBackup([]byte("payload"), "password")
	if err != nil {
		t.Fatalf("encryptBackup: %v", err)
	}
	if _, err := decryptBackup(encoded[:backupHeaderSize-1], "password"); err == nil {
		t.Fatal("decryptBackup accepted a truncated header")
	}
	badMagic := append([]byte(nil), encoded...)
	badMagic[0] = 'X'
	if _, err := decryptBackup(badMagic, "password"); err == nil {
		t.Fatal("decryptBackup accepted invalid magic")
	}
	badMemory := append([]byte(nil), encoded...)
	binary.BigEndian.PutUint32(badMemory[21:25], backupArgonMinMem-1)
	if _, err := decryptBackup(badMemory, "password"); err == nil {
		t.Fatal("decryptBackup accepted an out-of-range memory parameter")
	}
	badBaseLength := append([]byte(nil), encoded...)
	binary.BigEndian.PutUint16(badBaseLength[53:55], 256)
	if _, err := decryptBackup(badBaseLength, "password"); err == nil {
		t.Fatal("decryptBackup accepted an oversized base name")
	}
}

func TestDecryptBackupAuthenticatesHeader(t *testing.T) {
	encoded, err := encryptBackup([]byte("payload"), "password")
	if err != nil {
		t.Fatalf("encryptBackup: %v", err)
	}
	encoded[10] ^= 1
	if _, err := decryptBackup(encoded, "password"); err == nil {
		t.Fatal("decryptBackup accepted a modified authenticated header")
	}
}

func TestEncryptBackupWithBaseAuthenticatesSafeBaseName(t *testing.T) {
	plain := []byte("incremental payload")
	baseName := "cassocial_backup_2026-11-26.tar.gz.enc"
	encoded, err := encryptBackupWithBase(plain, "password", baseName)
	if err != nil {
		t.Fatalf("encryptBackupWithBase: %v", err)
	}
	gotBase, err := backupBaseName(encoded)
	if err != nil {
		t.Fatalf("backupBaseName: %v", err)
	}
	if gotBase != baseName {
		t.Fatalf("backupBaseName() = %q, want %q", gotBase, baseName)
	}
	decoded, err := decryptBackup(encoded, "password")
	if err != nil {
		t.Fatalf("decryptBackup: %v", err)
	}
	if !bytes.Equal(decoded, plain) {
		t.Fatalf("decrypted payload = %q, want %q", decoded, plain)
	}

	tampered := append([]byte(nil), encoded...)
	tampered[backupHeaderSize] ^= 1
	if _, err := decryptBackup(tampered, "password"); err == nil {
		t.Fatal("decryptBackup accepted a modified base name")
	}
}

func TestEncryptBackupWithBaseRejectsUnsafeNames(t *testing.T) {
	for _, name := range []string{"../backup.tar.gz", `folder\\backup.tar.gz`, "..", string([]byte{0xff})} {
		if _, err := encryptBackupWithBase([]byte("payload"), "password", name); err == nil {
			t.Errorf("encryptBackupWithBase accepted unsafe base name %q", name)
		}
	}
}

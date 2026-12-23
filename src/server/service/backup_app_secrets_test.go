package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestBackupIncludesRemoteApplicationSecretsAndVerifiesPGPKeypair(t *testing.T) {
	svc := newTestBackupService(t)
	svc.config.Database.Driver = "postgres"
	secret, err := svc.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatalf("create installation secret: %v", err)
	}
	defer zeroBytes(secret)
	svc.config.Cassocial.SiteName = "Cassocial"
	svc.config.Server.Contact.Security.Email = "security@cassocial.invalid"
	if _, err := GeneratePGPKeypair(svc.config.ConfigDir, "Cassocial", "security@cassocial.invalid", secret, svc.db, time.Now().UTC()); err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}

	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := svc.addDatabaseToBackup(writer); err != nil {
		t.Fatalf("add remote database backup contents: %v", err)
	}
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc"} {
		path := filepath.Join(svc.config.ConfigDir, "security", name)
		if err := addFileToTar(writer, path, "config/security/"+name); err != nil {
			t.Fatalf("add PGP key %q: %v", name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close backup tar: %v", err)
	}
	entries, err := readBackupTarEntries(archive.Bytes())
	if err != nil {
		t.Fatalf("read backup tar: %v", err)
	}
	if _, ok := entries["app_secrets.json"]; !ok {
		t.Fatal("remote database backup is missing app_secrets.json")
	}
	if err := verifyPGPBackupIntegrity(archive.Bytes()); err != nil {
		t.Fatalf("verify matching PGP keypair: %v", err)
	}
	backup, err := svc.CreateBackup("manual")
	if err != nil {
		t.Fatalf("create backup with PGP keypair: %v", err)
	}
	if _, err := svc.VerifyBackup(backup.Filename, ""); err != nil {
		t.Fatalf("verify backup with PGP keypair: %v", err)
	}
	entries["config/security/pgp.pub.asc"] = backupTarEntry{header: &tar.Header{Name: "config/security/pgp.pub.asc", Typeflag: tar.TypeReg}, data: []byte("invalid key")}
	if err := verifyPGPBackupIntegrity(backupTarBytes(t, entries)); err == nil {
		t.Fatal("PGP verification accepted an invalid public key")
	}
}

func TestEncryptedRestoreStoresScheduledBackupPassword(t *testing.T) {
	svc := newTestBackupService(t)
	svc.config.Server.Security.EncryptionKey = bytes.Repeat([]byte{0x5a}, 32)
	if err := os.MkdirAll(filepath.Join(svc.config.DataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	backup, err := svc.CreateBackupEncrypted("manual", "archive-password")
	if err != nil {
		t.Fatalf("create encrypted backup: %v", err)
	}
	if err := svc.RestoreBackupWithPasswords(backup.Filename, "archive-password", "next-backup-password"); err != nil {
		t.Fatalf("restore encrypted backup: %v", err)
	}
	stored, err := config.LoadBackupEncryptionPassword(svc.config.ConfigDir, svc.config.Server.Security.EncryptionKey)
	if err != nil || stored != "next-backup-password" {
		t.Fatalf("stored scheduled-backup password = %q, %v", stored, err)
	}
}

func TestRestoreApplicationSecretsSQLiteAndRemoteRules(t *testing.T) {
	for _, test := range []struct {
		name       string
		driver     string
		existing   bool
		wantSecret string
	}{
		{name: "sqlite replaces current values", driver: "sqlite", existing: true, wantSecret: "restored"},
		{name: "remote database keeps existing values", driver: "postgres", existing: true, wantSecret: "current"},
		{name: "remote database seeds an empty secret table", driver: "postgres", wantSecret: "restored"},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc := newTestBackupService(t)
			svc.config.Database.Driver = test.driver
			if test.existing {
				if err := svc.db.SetAppSecret("installation_secret", "current"); err != nil {
					t.Fatalf("seed existing secret: %v", err)
				}
			}
			archive := backupTarBytes(t, map[string]backupTarEntry{
				"app_secrets.json": {header: &tar.Header{Name: "app_secrets.json", Typeflag: tar.TypeReg}, data: []byte(`{"installation_secret":"restored"}`)},
			})
			if err := svc.extractAndInstallRestore(archive); err != nil {
				t.Fatalf("restore application secrets: %v", err)
			}
			value, err := svc.db.GetAppSecret("installation_secret")
			if err != nil || value != test.wantSecret {
				t.Fatalf("restored installation_secret = %q, %v; want %q", value, err, test.wantSecret)
			}
			if _, err := os.Stat(filepath.Join(svc.config.DataDir, "app_secrets.json")); !os.IsNotExist(err) {
				t.Fatalf("app_secrets.json was installed as a regular data file: %v", err)
			}
		})
	}
}

func readBackupContentEntries(t *testing.T, svc *BackupService, filename string) map[string]backupTarEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(svc.backupDir(), filename))
	if err != nil {
		t.Fatalf("read backup archive: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("open compressed backup: %v", err)
	}
	tarData, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		t.Fatalf("read compressed backup: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close compressed backup: %v", closeErr)
	}
	entries, err := readBackupTarEntries(tarData)
	if err != nil {
		t.Fatalf("read backup entries: %v", err)
	}
	return entries
}

func backupTarBytes(t *testing.T, entries map[string]backupTarEntry) []byte {
	t.Helper()
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for name, entry := range entries {
		header := *entry.header
		header.Name = name
		header.Size = int64(len(entry.data))
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatalf("write backup entry header: %v", err)
		}
		if _, err := writer.Write(entry.data); err != nil {
			t.Fatalf("write backup entry: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close backup archive: %v", err)
	}
	return archive.Bytes()
}

func TestAppSecretsBackupJSONIsStableAndComplete(t *testing.T) {
	svc := newTestBackupService(t)
	if err := svc.db.SetAppSecret("installation_secret", "secret-value"); err != nil {
		t.Fatalf("set app secret: %v", err)
	}
	if err := svc.db.SetAppSecret("installation_secret", "rotated-secret-value"); err != nil {
		t.Fatalf("rotate app secret: %v", err)
	}
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := svc.addAppSecretsToBackup(writer); err != nil {
		t.Fatalf("add app secrets: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close archive: %v", err)
	}
	entries, err := readBackupTarEntries(archive.Bytes())
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	var archived appSecretsBackup
	if err := json.Unmarshal(entries["app_secrets.json"].data, &archived); err != nil {
		t.Fatalf("decode app secrets JSON: %v", err)
	}
	if archived.FormatVersion != 1 || len(archived.Rows) != 1 {
		t.Fatalf("archived app secrets = %+v", archived)
	}
	row := archived.Rows[0]
	if row.Name != "installation_secret" || row.Value != "rotated-secret-value" || row.Version != 2 || row.UpdatedAt == "" {
		t.Fatalf("archived installation secret row = %+v", row)
	}
}

func TestRestoreAppSecretRowsPreservesVersionAndTimestamp(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			svc := newTestBackupService(t)
			svc.config.Database.Driver = driver
			rows := []store.AppSecretRow{{
				Name: "installation_secret", Value: "restored", Version: 7,
				UpdatedAt: "2026-12-20T12:30:45Z",
			}}
			archive, err := json.Marshal(appSecretsBackup{FormatVersion: 1, Rows: rows})
			if err != nil {
				t.Fatal(err)
			}
			contents := backupTarBytes(t, map[string]backupTarEntry{
				"app_secrets.json": {header: &tar.Header{Name: "app_secrets.json", Typeflag: tar.TypeReg}, data: archive},
			})
			if err := svc.extractAndInstallRestore(contents); err != nil {
				t.Fatalf("restore application secrets: %v", err)
			}
			actual, err := svc.db.ListAppSecretRows()
			if err != nil || len(actual) != 1 {
				t.Fatalf("restored rows = %+v, %v", actual, err)
			}
			if actual[0] != rows[0] {
				t.Fatalf("restored row = %+v, want %+v", actual[0], rows[0])
			}
		})
	}
}

func TestBackupVerificationExtractsAndHashesEveryContentFile(t *testing.T) {
	archive := backupTarBytes(t, map[string]backupTarEntry{
		"config/server.yml":       {header: &tar.Header{Name: "config/server.yml", Typeflag: tar.TypeReg}, data: []byte("server: {}\n")},
		"data/uploads/avatar.png": {header: &tar.Header{Name: "data/uploads/avatar.png", Typeflag: tar.TypeReg}, data: []byte("image-data")},
	})
	files, _, _, err := manifestTarContents(archive)
	if err != nil {
		t.Fatalf("read archive manifest contents: %v", err)
	}
	if err := verifyExtractedBackupContents(archive, files); err != nil {
		t.Fatalf("verify extracted archive content: %v", err)
	}
	files[0].SHA256 = "invalid"
	if err := verifyExtractedBackupContents(archive, files); err == nil {
		t.Fatal("extracted content passed with an incorrect manifest hash")
	}
}

func TestBackupTestChecksDefaultFullAndPresentIncrementals(t *testing.T) {
	svc := newTestBackupService(t)
	for _, name := range []string{
		"cassocial_backup_2026-12-06.tar.gz",
		"cassocial-daily.tar.gz",
		"cassocial-hourly.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(svc.backupDir(), name), []byte("invalid archive"), 0600); err != nil {
			t.Fatalf("write test archive %q: %v", name, err)
		}
	}
	results, err := svc.TestBackup("", "")
	if err == nil {
		t.Fatal("TestBackup() accepted corrupt default archives")
	}
	if len(results) != 3 {
		t.Fatalf("TestBackup() returned %d results, want one for full and both incrementals: %#v", len(results), results)
	}
	for _, result := range results {
		if result.Passed || result.Reason == "" {
			t.Errorf("TestBackup() result for %q = %#v, want reported failure", result.Filename, result)
		}
	}
	named, namedErr := svc.TestBackup("cassocial-daily.tar.gz", "")
	if namedErr == nil || len(named) != 1 || named[0].Filename != "cassocial-daily.tar.gz" {
		t.Fatalf("named TestBackup() = %#v, %v; want only named archive failure", named, namedErr)
	}
}

func TestBackupTestChecksReportFileAndIntegrityStages(t *testing.T) {
	checks := backupTestChecks("cassocial_backup_2026-12-06.tar.gz.enc", []BackupTestFileResult{
		{Path: "db/server.db", Passed: true},
		{Path: "config/security/pgp.pub.asc", Passed: true},
	}, nil)
	want := map[string]string{
		"decrypt": "passed", "manifest": "passed", "content_extraction": "passed",
		"database_integrity": "passed", "pgp_keypair": "passed",
	}
	for _, check := range checks {
		if status, ok := want[check.Name]; !ok || check.Status != status {
			t.Errorf("check %q = %q, want %q", check.Name, check.Status, status)
		}
		delete(want, check.Name)
	}
	if len(want) > 0 {
		t.Errorf("missing checks: %#v", want)
	}
}

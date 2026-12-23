package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server/store"
)

// manifestSchemaVersion is the manifest.json schema version (distinct from
// the running application's version, which is stored in Manifest.AppVersion).
const manifestSchemaVersion = "1.0.0"

// manifestFilename is the well-known archive entry holding backup metadata
// (AI.md PART 22 "Backup Format").
const manifestFilename = "manifest.json"

// Argon2id parameters for backup-encryption key derivation (OWASP 2023
// params, matching src/server/password_hash.go's password-hashing profile).
const (
	backupArgonTime    = 3
	backupArgonMemory  = 64 * 1024
	backupArgonThreads = 4
	backupArgonKeyLen  = 32
	backupArgonSaltLen = 16
	backupArgonMinMem  = 8192
	backupArgonMaxMem  = 1048576
	backupArgonMinTime = 1
	backupArgonMaxTime = 10
	backupArgonMinP    = 1
	backupArgonMaxP    = 16
	backupHeaderSize   = 55
)

var backupHeaderMagic = []byte("BKUP1")

// BackupService handles backup and restore operations
type BackupService struct {
	config *config.Config
	db     *store.DB
	// AppVersion is the running application's build-info version, embedded
	// into every backup's manifest.json and compared on restore (AI.md
	// PART 22 "Restore Verification" — version mismatch is a warning only).
	// Left unset by NewBackupService; callers (e.g. src/cli_ops.go) assign
	// it after construction so this constructor's signature stays stable.
	AppVersion string
}

var backupDirectoryLocks sync.Map

func (s *BackupService) lockBackupDirectory() func() {
	return lockBackupDirectoryPath(s.backupDir())
}

func lockBackupDirectoryPath(path string) func() {
	directory, err := filepath.Abs(path)
	if err != nil {
		directory = filepath.Clean(path)
	}
	lock, _ := backupDirectoryLocks.LoadOrStore(directory, &sync.Mutex{})
	mutex := lock.(*sync.Mutex)
	mutex.Lock()
	return mutex.Unlock
}

// NewBackupService creates a new backup service
func NewBackupService(cfg *config.Config, db *store.DB) *BackupService {
	return &BackupService{
		config: cfg,
		db:     db,
	}
}

func (s *BackupService) backupDir() string {
	if s.config.BackupDir != "" {
		return s.config.BackupDir
	}
	return filepath.Join(s.config.DataDir, "backup")
}

// Backup represents a backup archive
type Backup struct {
	ID        string    `json:"id"`
	Filename  string    `json:"filename"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	Type      string    `json:"type"`
}

type BackupTestResult struct {
	Filename string                  `json:"filename"`
	Passed   bool                    `json:"passed"`
	Reason   string                  `json:"reason,omitempty"`
	Checks   []BackupTestCheckResult `json:"checks"`
	Files    []BackupTestFileResult  `json:"files,omitempty"`
}

type BackupTestCheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type BackupTestFileResult struct {
	Path   string `json:"path"`
	Passed bool   `json:"passed"`
	Reason string `json:"reason,omitempty"`
}

type BackupOptions struct {
	IncludeSSL  bool
	IncludeData bool
}

// Manifest describes a backup archive's contents and integrity metadata,
// stored as the archive's final entry (manifest.json). Field names and
// shape follow AI.md PART 22 "Backup Format" exactly.
type Manifest struct {
	Version          string         `json:"version"`
	CreatedAt        string         `json:"created_at"`
	CreatedBy        string         `json:"created_by"`
	AppVersion       string         `json:"app_version"`
	Contents         []string       `json:"contents"`
	Encrypted        bool           `json:"encrypted"`
	EncryptionMethod string         `json:"encryption_method,omitempty"`
	Type             string         `json:"type"`
	SnapshotAt       string         `json:"snapshot_at"`
	Files            []ManifestFile `json:"files"`
	SHA256           string         `json:"sha256"`
	BaseBackup       string         `json:"base_backup,omitempty"`
	BaseSHA256       string         `json:"base_sha256,omitempty"`
	Deleted          []string       `json:"deleted,omitempty"`
}

// ManifestFile records the content and source metadata for one archived file.
type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type backupTarEntry struct {
	header *tar.Header
	data   []byte
}

func readBackupTarEntries(tarData []byte) (map[string]backupTarEntry, error) {
	entries := make(map[string]backupTarEntry)
	reader := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if header.Name == manifestFilename {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unsupported backup entry %q", header.Name)
		}
		if _, exists := entries[header.Name]; exists {
			return nil, fmt.Errorf("duplicate backup entry %q", header.Name)
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		if int64(len(content)) != header.Size {
			return nil, fmt.Errorf("backup entry %q size mismatch", header.Name)
		}
		headerCopy := *header
		entries[header.Name] = backupTarEntry{header: &headerCopy, data: content}
	}
	return entries, nil
}

func changedBackupTarEntries(baseTar, currentTar []byte) ([]backupTarEntry, []string, error) {
	baseEntries, err := readBackupTarEntries(baseTar)
	if err != nil {
		return nil, nil, fmt.Errorf("read base backup contents: %w", err)
	}
	currentEntries, err := readBackupTarEntries(currentTar)
	if err != nil {
		return nil, nil, fmt.Errorf("read current backup contents: %w", err)
	}
	changed := make([]backupTarEntry, 0)
	deleted := make([]string, 0)
	for name, current := range currentEntries {
		base, exists := baseEntries[name]
		if !exists || !sameBackupTarEntry(base, current) {
			changed = append(changed, current)
		}
	}
	for name := range baseEntries {
		if _, exists := currentEntries[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].header.Name < changed[j].header.Name })
	sort.Strings(deleted)
	return changed, deleted, nil
}

func sameBackupTarEntry(left, right backupTarEntry) bool {
	if left.header.Size != right.header.Size || left.header.ModTime.Unix() != right.header.ModTime.Unix() {
		return false
	}
	leftHash := sha256.Sum256(left.data)
	rightHash := sha256.Sum256(right.data)
	return hmac.Equal(leftHash[:], rightHash[:])
}

// CreateBackup creates a full backup using the configured scheduled encryption password when present.
func (s *BackupService) CreateBackup(backupType string) (*Backup, error) {
	if s.config.Server.Backup.Encryption.Enabled && s.config.Server.Backup.Encryption.Password != "" {
		return s.CreateBackupEncrypted(backupType, s.config.Server.Backup.Encryption.Password)
	}
	return s.createBackup(backupType, "", "", BackupOptions{})
}

// CreateBackupTo creates a full backup at the requested path. An empty path
// uses the configured backup directory and canonical generated filename.
func (s *BackupService) CreateBackupTo(backupType, filename string) (*Backup, error) {
	password := ""
	if s.config.Server.Backup.Encryption.Enabled {
		password = s.config.Server.Backup.Encryption.Password
	}
	return s.createBackup(backupType, password, filename, BackupOptions{})
}

// CreateBackupEncrypted creates a full backup encrypted with the given
// password (AES-256-GCM, Argon2id key derivation — AI.md PART 22 "Backup
// Encryption"). The unencrypted archive is built entirely in memory and
// never touches disk.
func (s *BackupService) CreateBackupEncrypted(backupType, password string) (*Backup, error) {
	if password == "" {
		return nil, fmt.Errorf("encryption password is required")
	}
	return s.createBackup(backupType, password, "", BackupOptions{})
}

// CreateBackupEncryptedTo creates an encrypted full backup at the requested
// path. An empty path uses the configured backup directory.
func (s *BackupService) CreateBackupEncryptedTo(backupType, password, filename string) (*Backup, error) {
	if password == "" {
		return nil, fmt.Errorf("encryption password is required")
	}
	return s.createBackup(backupType, password, filename, BackupOptions{})
}

// CreateBackupWithOptions creates a full backup with optional SSL and data
// directory content while preserving the default configuration directory.
func (s *BackupService) CreateBackupWithOptions(backupType, password, filename string, options BackupOptions) (*Backup, error) {
	if password == "" && s.config.Server.Backup.Encryption.Enabled {
		password = s.config.Server.Backup.Encryption.Password
	}
	return s.createBackup(backupType, password, filename, options)
}

// createBackup builds and writes a backup archive. When password is
// non-empty the archive is AES-256-GCM encrypted before the single disk
// write; when empty the archive is written as plain tar.gz.
func (s *BackupService) createBackup(backupType, password, requestedPath string, options BackupOptions) (*Backup, error) {
	outputDir := s.backupDir()
	filename := ""
	customDestination := requestedPath != ""
	if customDestination {
		absolutePath, err := filepath.Abs(requestedPath)
		if err != nil {
			return nil, fmt.Errorf("resolve backup destination: %w", err)
		}
		outputDir = filepath.Dir(absolutePath)
		filename = filepath.Base(absolutePath)
		if filename == "." || filename == string(filepath.Separator) || strings.ContainsAny(filename, `/\\`) {
			return nil, fmt.Errorf("invalid backup destination filename")
		}
		if password != "" && !strings.HasSuffix(filename, ".tar.gz.enc") {
			return nil, fmt.Errorf("encrypted backup destination must end in .tar.gz.enc")
		}
		if password == "" && !strings.HasSuffix(filename, ".tar.gz") {
			return nil, fmt.Errorf("backup destination must end in .tar.gz")
		}
	}
	unlock := lockBackupDirectoryPath(outputDir)
	defer unlock()
	if err := s.checkComplianceMode(password); err != nil {
		return nil, err
	}
	if backupType != "manual" && backupType != "auto" {
		return nil, fmt.Errorf("unsupported backup type %q", backupType)
	}

	now := time.Now().UTC()
	ext := "tar.gz"
	if password != "" {
		ext = "tar.gz.enc"
	}
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create backup directory: %w", err)
	}

	backupPath := ""
	var err error
	if customDestination {
		backupPath = filepath.Join(outputDir, filename)
	} else {
		base := appPaths.InternalName() + "_backup_" + now.Format("2006-01-02")
		if backupType == "manual" {
			base += "_" + now.Format("150405")
		} else if _, err := os.Stat(filepath.Join(outputDir, base+"."+ext)); err == nil {
			base += "_" + now.Format("150405")
		}
		filename, backupPath, err = availableBackupPath(outputDir, base, ext)
		if err != nil {
			return nil, err
		}
	}

	log.Printf("Creating backup: %s", backupPath)

	// Build the tar archive in memory so its checksum can be computed and
	// a manifest.json entry appended before compression/encryption.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)

	// Backup database files
	if err := s.addDatabaseToBackup(tw); err != nil {
		return nil, fmt.Errorf("failed to backup database: %w", err)
	}

	// Backup configuration
	if err := s.addConfigToBackup(tw, options.IncludeSSL); err != nil {
		return nil, fmt.Errorf("failed to backup config: %w", err)
	}

	if options.IncludeData {
		if err := s.addDataToBackup(tw); err != nil {
			return nil, fmt.Errorf("failed to backup data: %w", err)
		}
	}

	if err := tw.Flush(); err != nil {
		return nil, fmt.Errorf("failed to flush backup archive: %w", err)
	}

	// File hashes and the canonical checksum cover content entries, never the
	// manifest itself (AI.md PART 22 "Backup Format").
	files, contents, checksum, err := manifestTarContents(tarBuf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("failed to describe backup contents: %w", err)
	}
	snapshotAt := now.UTC().Format(time.RFC3339)

	manifest := Manifest{
		Version:    manifestSchemaVersion,
		CreatedAt:  snapshotAt,
		CreatedBy:  "steward",
		AppVersion: s.AppVersion,
		Contents:   contents,
		Encrypted:  password != "",
		Type:       "full",
		SnapshotAt: snapshotAt,
		Files:      files,
		SHA256:     checksum,
	}
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}

	manifestBytes, err := json.MarshalIndent(&manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal backup manifest: %w", err)
	}
	if err := addBytesToTar(tw, manifestBytes, manifestFilename); err != nil {
		return nil, fmt.Errorf("failed to add manifest to backup: %w", err)
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("failed to close backup archive: %w", err)
	}

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if _, err := gzw.Write(tarBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("failed to compress backup: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return nil, fmt.Errorf("failed to finalize backup compression: %w", err)
	}

	output := gzBuf.Bytes()
	if password != "" {
		encrypted, err := encryptBackup(output, password)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt backup: %w", err)
		}
		output = encrypted
	}
	if err := s.verifyBackupPayload(filename, output, password); err != nil {
		return nil, fmt.Errorf("verify backup before writing: %w", err)
	}

	// The unencrypted archive never touches disk, and the final filename only
	// appears after the complete encrypted or compressed payload is durable.
	if err := writeBackupAtomically(outputDir, backupPath, output); err != nil {
		return nil, fmt.Errorf("failed to write backup file: %w", err)
	}
	if err := s.verifyPublishedBackup(backupPath, filename, password); err != nil {
		if removeErr := os.Remove(backupPath); removeErr != nil && !os.IsNotExist(removeErr) {
			return nil, fmt.Errorf("verify written backup: %v; remove failed archive: %w", err, removeErr)
		}
		return nil, fmt.Errorf("verify written backup: %w", err)
	}

	// Get file info
	info, err := os.Stat(backupPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat backup file: %w", err)
	}

	backup := &Backup{
		ID:        filename,
		Filename:  filename,
		Size:      info.Size(),
		CreatedAt: time.Now(),
		Type:      backupType,
	}

	log.Printf("Backup created: %s (size: %d bytes)", filename, info.Size())

	// Rotate old backups
	if !customDestination {
		if err := s.rotateBackups(outputDir); err != nil {
			log.Printf("Warning: Failed to rotate backups: %v", err)
		}
	}

	return backup, nil
}

// CreateScheduledBackups writes the daily differential first and then a full
// archive from the same captured content set (AI.md PART 22).
func (s *BackupService) CreateScheduledBackups() ([]*Backup, error) {
	unlock := s.lockBackupDirectory()
	defer unlock()
	password := ""
	if s.config.Server.Backup.Encryption.Enabled {
		password = s.config.Server.Backup.Encryption.Password
	}
	if err := s.checkComplianceMode(password); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	contentTar, err := s.captureBackupContents(BackupOptions{})
	if err != nil {
		return nil, err
	}
	backupDir := s.backupDir()
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create backup directory: %w", err)
	}
	archives := make([]*Backup, 0, 2)
	if base, err := s.NewestFullBackup(); err == nil {
		limits := restoreArchiveLimits(s.config.Server.Restore)
		baseRaw, readErr := readRegularFileBounded(filepath.Join(backupDir, base.Filename), limits.maxArchiveSize)
		if readErr != nil {
			log.Printf("Warning: daily incremental skipped because base backup %q cannot be read: %v", base.Filename, readErr)
		} else if compatible, valid, checkErr := backupPasswordMatches(baseRaw, strings.HasSuffix(base.Filename, ".enc"), password); checkErr != nil || !valid {
			log.Printf("Warning: daily incremental skipped because base backup %q has an invalid encryption header: %v", base.Filename, checkErr)
		} else if !compatible {
			log.Printf("Info: daily incremental skipped because the backup encryption password changed from base %q", base.Filename)
		} else {
			baseTar, baseManifest, decodeErr := decodeVerifiedFullBackup(baseRaw, strings.HasSuffix(base.Filename, ".enc"), password, s.config.Server.Restore)
			if decodeErr != nil {
				log.Printf("Warning: daily incremental skipped because base backup %q is corrupt: %v", base.Filename, decodeErr)
			} else {
				incremental, buildErr := buildIncrementalTar(baseTar, contentTar, base.Filename, baseManifest, now, s.AppVersion, password != "")
				if buildErr != nil {
					return nil, fmt.Errorf("build daily incremental: %w", buildErr)
				}
				incremental, buildErr = compressAndEncryptBackup(incremental, password, base.Filename)
				if buildErr != nil {
					return nil, fmt.Errorf("encode daily incremental: %w", buildErr)
				}
				name := appPaths.InternalName() + "-daily.tar.gz"
				if password != "" {
					name += ".enc"
				}
				if err := s.verifyBackupPayload(name, incremental, password); err != nil {
					return nil, fmt.Errorf("verify daily incremental before writing: %w", err)
				}
				if err := replaceBackupAtomically(backupDir, filepath.Join(backupDir, name), incremental); err != nil {
					return nil, fmt.Errorf("write daily incremental: %w", err)
				}
				oldExtension := ".tar.gz"
				if password != "" {
					oldExtension += ".enc"
				}
				otherExtension := ".tar.gz"
				if oldExtension == ".tar.gz" {
					otherExtension += ".enc"
				}
				if err := os.Remove(filepath.Join(backupDir, appPaths.InternalName()+"-daily"+otherExtension)); err != nil && !os.IsNotExist(err) {
					log.Printf("Warning: remove previous encryption-format daily incremental: %v", err)
				}
				if info, err := os.Stat(filepath.Join(backupDir, name)); err == nil {
					archives = append(archives, &Backup{ID: name, Filename: name, Size: info.Size(), CreatedAt: now, Type: "incremental"})
				}
			}
		}
	} else if !os.IsNotExist(err) && !strings.Contains(err.Error(), "no full backups") {
		log.Printf("Warning: daily incremental skipped because existing full backups could not be listed: %v", err)
	}

	fullTar, err := buildFullTar(contentTar, now, s.AppVersion, password != "")
	if err != nil {
		return nil, err
	}
	fullTar, err = compressAndEncryptBackup(fullTar, password, "")
	if err != nil {
		return nil, err
	}
	ext := "tar.gz"
	if password != "" {
		ext += ".enc"
	}
	if err := s.verifyBackupPayload(appPaths.InternalName()+"_backup_"+now.Format("2006-01-02")+"."+ext, fullTar, password); err != nil {
		return nil, fmt.Errorf("verify scheduled full backup before writing: %w", err)
	}
	baseName := appPaths.InternalName() + "_backup_" + now.Format("2006-01-02")
	if _, err := os.Lstat(filepath.Join(backupDir, baseName+"."+ext)); err == nil {
		baseName += "_" + now.Format("150405")
	}
	filename, path, err := availableBackupPath(backupDir, baseName, ext)
	if err != nil {
		return nil, err
	}
	if err := writeBackupAtomically(backupDir, path, fullTar); err != nil {
		return nil, fmt.Errorf("write scheduled full backup: %w", err)
	}
	if err := s.verifyPublishedBackup(path, filename, password); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return nil, fmt.Errorf("verify scheduled full backup: %v; remove failed archive: %w", err, removeErr)
		}
		return nil, fmt.Errorf("verify scheduled full backup: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	archives = append(archives, &Backup{ID: filename, Filename: filename, Size: info.Size(), CreatedAt: now, Type: "auto"})
	if err := s.rotateBackups(backupDir); err != nil {
		log.Printf("Warning: Failed to rotate backups: %v", err)
	}
	return archives, nil
}

// CreateHourlyIncrementalBackup writes one cumulative differential against
// the newest full archive. It is a no-op until a full backup exists.
func (s *BackupService) CreateHourlyIncrementalBackup() (*Backup, error) {
	unlock := s.lockBackupDirectory()
	defer unlock()
	password := ""
	if s.config.Server.Backup.Encryption.Enabled {
		password = s.config.Server.Backup.Encryption.Password
	}
	if err := s.checkComplianceMode(password); err != nil {
		return nil, err
	}
	base, err := s.NewestFullBackup()
	if err != nil {
		log.Printf("Hourly incremental skipped: %v", err)
		return nil, nil
	}
	backupDir := s.backupDir()
	limits := restoreArchiveLimits(s.config.Server.Restore)
	baseRaw, err := readRegularFileBounded(filepath.Join(backupDir, base.Filename), limits.maxArchiveSize)
	if err != nil {
		log.Printf("Warning: hourly incremental skipped because base backup %q cannot be read: %v", base.Filename, err)
		return nil, nil
	}
	compatible, valid, err := backupPasswordMatches(baseRaw, strings.HasSuffix(base.Filename, ".enc"), password)
	if err != nil || !valid {
		log.Printf("Warning: hourly incremental skipped because base backup %q has an invalid encryption header: %v", base.Filename, err)
		return nil, nil
	}
	if !compatible {
		log.Printf("Info: hourly incremental skipped because the backup encryption password changed from base %q", base.Filename)
		return nil, nil
	}
	baseTar, baseManifest, err := decodeVerifiedFullBackup(baseRaw, strings.HasSuffix(base.Filename, ".enc"), password, s.config.Server.Restore)
	if err != nil {
		log.Printf("Warning: hourly incremental skipped because base backup %q is corrupt: %v", base.Filename, err)
		return nil, nil
	}
	currentTar, err := s.captureBackupContents(BackupOptions{})
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	incremental, err := buildIncrementalTar(baseTar, currentTar, base.Filename, baseManifest, now, s.AppVersion, password != "")
	if err != nil {
		return nil, fmt.Errorf("build hourly incremental: %w", err)
	}
	incremental, err = compressAndEncryptBackup(incremental, password, base.Filename)
	if err != nil {
		return nil, fmt.Errorf("encode hourly incremental: %w", err)
	}
	name := appPaths.InternalName() + "-hourly.tar.gz"
	if password != "" {
		name += ".enc"
	}
	if err := s.verifyBackupPayload(name, incremental, password); err != nil {
		return nil, fmt.Errorf("verify hourly incremental before writing: %w", err)
	}
	if err := replaceBackupAtomically(backupDir, filepath.Join(backupDir, name), incremental); err != nil {
		return nil, fmt.Errorf("write hourly incremental: %w", err)
	}
	otherExtension := ".tar.gz.enc"
	if password != "" {
		otherExtension = ".tar.gz"
	}
	if err := os.Remove(filepath.Join(backupDir, appPaths.InternalName()+"-hourly"+otherExtension)); err != nil && !os.IsNotExist(err) {
		log.Printf("Warning: remove previous encryption-format hourly incremental: %v", err)
	}
	info, err := os.Stat(filepath.Join(backupDir, name))
	if err != nil {
		return nil, err
	}
	if err := s.rotateBackups(backupDir); err != nil {
		log.Printf("Warning: Failed to rotate backups: %v", err)
	}
	return &Backup{ID: name, Filename: name, Size: info.Size(), CreatedAt: now, Type: "incremental"}, nil
}

func (s *BackupService) captureBackupContents(options BackupOptions) ([]byte, error) {
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	if err := s.addDatabaseToBackup(writer); err != nil {
		return nil, fmt.Errorf("failed to backup database: %w", err)
	}
	if err := s.addConfigToBackup(writer, options.IncludeSSL); err != nil {
		return nil, fmt.Errorf("failed to backup config: %w", err)
	}
	if options.IncludeData {
		if err := s.addDataToBackup(writer); err != nil {
			return nil, fmt.Errorf("failed to backup data: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finalize backup contents: %w", err)
	}
	return buffer.Bytes(), nil
}

func buildFullTar(contentTar []byte, snapshot time.Time, appVersion string, encrypted bool) ([]byte, error) {
	files, contents, checksum, err := manifestTarContents(contentTar)
	if err != nil {
		return nil, fmt.Errorf("describe backup contents: %w", err)
	}
	snapshotAt := snapshot.UTC().Format(time.RFC3339)
	manifest := Manifest{Version: manifestSchemaVersion, CreatedAt: snapshotAt, CreatedBy: "steward", AppVersion: appVersion, Contents: contents, Encrypted: encrypted, Type: "full", SnapshotAt: snapshotAt, Files: files, SHA256: checksum}
	if encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	return appendManifest(contentTar, manifest)
}

func buildIncrementalTar(baseTar, currentTar []byte, baseName string, baseManifest *Manifest, snapshot time.Time, appVersion string, encrypted bool) ([]byte, error) {
	if baseManifest == nil || baseManifest.Type != "full" || baseManifest.SHA256 == "" {
		return nil, fmt.Errorf("base backup manifest is invalid")
	}
	changed, deleted, err := changedBackupTarEntries(baseTar, currentTar)
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range changed {
		if err := writer.WriteHeader(entry.header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	files, contents, checksum, err := manifestTarContents(buffer.Bytes())
	if err != nil {
		return nil, err
	}
	snapshotAt := snapshot.UTC().Format(time.RFC3339)
	manifest := Manifest{Version: manifestSchemaVersion, CreatedAt: snapshotAt, CreatedBy: "steward", AppVersion: appVersion, Contents: contents, Encrypted: encrypted, Type: "incremental", SnapshotAt: snapshotAt, Files: files, SHA256: checksum, BaseBackup: baseName, BaseSHA256: baseManifest.SHA256, Deleted: deleted}
	if encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	return appendManifest(buffer.Bytes(), manifest)
}

func combineIncrementalTar(baseTar, incrementalTar []byte, deleted []string) ([]byte, error) {
	entries, err := readBackupTarEntries(baseTar)
	if err != nil {
		return nil, fmt.Errorf("read base contents: %w", err)
	}
	changed, err := readBackupTarEntries(incrementalTar)
	if err != nil {
		return nil, fmt.Errorf("read incremental contents: %w", err)
	}
	for _, name := range deleted {
		if err := validateRestoreEntryName(name); err != nil {
			return nil, err
		}
		if _, exists := changed[name]; exists {
			return nil, fmt.Errorf("path %q is both changed and deleted", name)
		}
		if _, exists := entries[name]; !exists {
			return nil, fmt.Errorf("deleted path %q is absent from base", name)
		}
		delete(entries, name)
	}
	for name, entry := range changed {
		entries[name] = entry
	}
	var combined bytes.Buffer
	writer := tar.NewWriter(&combined)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry := entries[name]
		if err := writer.WriteHeader(entry.header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return combined.Bytes(), nil
}

func appendManifest(contentTar []byte, manifest Manifest) ([]byte, error) {
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	entries, err := readBackupTarEntries(contentTar)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry := entries[name]
		if err := writer.WriteHeader(entry.header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := addBytesToTar(writer, manifestBytes, manifestFilename); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func compressAndEncryptBackup(tarData []byte, password, baseName string) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(tarData); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if password == "" {
		return compressed.Bytes(), nil
	}
	return encryptBackupWithBase(compressed.Bytes(), password, baseName)
}

func backupPasswordMatches(data []byte, encrypted bool, password string) (matches, valid bool, err error) {
	if !encrypted {
		return password == "", true, nil
	}
	if len(data) < backupHeaderSize || !hmac.Equal(data[:5], backupHeaderMagic) {
		return false, false, fmt.Errorf("missing or invalid BKUP1 header")
	}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < backupHeaderSize+baseLen {
		return false, false, fmt.Errorf("invalid BKUP1 base filename")
	}
	if err := validateBackupBaseName(string(data[backupHeaderSize : backupHeaderSize+baseLen])); err != nil {
		return false, false, err
	}
	memory := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	parallelism := binary.BigEndian.Uint32(data[29:33])
	if memory < backupArgonMinMem || memory > backupArgonMaxMem || iterations < backupArgonMinTime || iterations > backupArgonMaxTime || parallelism < backupArgonMinP || parallelism > backupArgonMaxP || memory < 8*parallelism {
		return false, false, fmt.Errorf("invalid BKUP1 Argon2id parameters")
	}
	if password == "" {
		return false, true, nil
	}
	key := deriveBackupKeyWithParams(password, data[5:21], memory, iterations, parallelism)
	return hmac.Equal(data[45:53], backupKeyID(key)), true, nil
}

func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path is not a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file exceeds configured size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds configured size limit")
	}
	return data, nil
}

func decodeVerifiedFullBackup(raw []byte, encrypted bool, password string, restore config.RestoreConfig) ([]byte, *Manifest, error) {
	encoded := raw
	if encrypted {
		decrypted, err := decryptBackup(raw, password)
		if err != nil {
			return nil, nil, err
		}
		encoded = decrypted
	}
	limits := restoreArchiveLimits(restore)
	reader, err := gzip.NewReader(bytes.NewReader(encoded))
	if err != nil {
		return nil, nil, err
	}
	tarData, readErr := io.ReadAll(io.LimitReader(reader, limits.maxExpandedSize+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, nil, readErr
	}
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if int64(len(tarData)) > limits.maxExpandedSize {
		return nil, nil, fmt.Errorf("base backup exceeds expanded size limit")
	}
	if ratioExceeded(int64(len(tarData)), int64(len(encoded)), limits.maxRatio) {
		return nil, nil, fmt.Errorf("base backup exceeds compression ratio limit")
	}
	if err := validateRestoreTar(tarData, limits); err != nil {
		return nil, nil, err
	}
	_, _, manifest, err := hashTarContents(tarData, manifestFilename)
	if err != nil {
		return nil, nil, fmt.Errorf("base backup manifest is invalid: %w", err)
	}
	if manifest == nil {
		return nil, nil, fmt.Errorf("base backup manifest is missing")
	}
	files, contents, checksum, err := manifestTarContents(tarData)
	if err != nil || manifest.Type != "full" || manifest.Encrypted != encrypted || manifest.SnapshotAt == "" || !strings.EqualFold(checksum, manifest.SHA256) || !sameManifestFiles(files, manifest.Files) || !sameStrings(contents, manifest.Contents) {
		return nil, nil, fmt.Errorf("base backup checksum or manifest is invalid")
	}
	return tarData, manifest, nil
}

func (s *BackupService) verifyBackupPayload(filename string, raw []byte, password string) error {
	encrypted := strings.HasSuffix(filename, ".enc")
	encoded := raw
	if encrypted {
		decrypted, err := decryptBackup(raw, password)
		if err != nil {
			return fmt.Errorf("decrypt archive: %w", err)
		}
		encoded = decrypted
	}
	limits := restoreArchiveLimits(s.config.Server.Restore)
	reader, err := gzip.NewReader(bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("read compressed archive: %w", err)
	}
	tarData, readErr := io.ReadAll(io.LimitReader(reader, limits.maxExpandedSize+1))
	closeErr := reader.Close()
	if readErr != nil {
		return fmt.Errorf("read archive contents: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close compressed archive: %w", closeErr)
	}
	if int64(len(tarData)) > limits.maxExpandedSize || ratioExceeded(int64(len(tarData)), int64(len(encoded)), limits.maxRatio) {
		return fmt.Errorf("archive exceeds restore expansion limits")
	}
	if err := validateRestoreTar(tarData, limits); err != nil {
		return fmt.Errorf("validate archive contents: %w", err)
	}
	_, _, manifest, err := hashTarContents(tarData, manifestFilename)
	if err != nil {
		return fmt.Errorf("read archive manifest: %w", err)
	}
	if manifest == nil {
		return fmt.Errorf("archive manifest is missing")
	}
	files, contents, checksum, err := manifestTarContents(tarData)
	if err != nil {
		return fmt.Errorf("verify archive manifest: %w", err)
	}
	if manifest.Encrypted != encrypted || manifest.SnapshotAt == "" || !strings.EqualFold(checksum, manifest.SHA256) || !sameManifestFiles(files, manifest.Files) || !sameStrings(contents, manifest.Contents) {
		return fmt.Errorf("archive checksum or manifest is invalid")
	}
	if err := verifyExtractedBackupContents(tarData, files); err != nil {
		return fmt.Errorf("verify extracted archive contents: %w", err)
	}
	if manifest.Type == "full" {
		if manifest.BaseBackup != "" || manifest.BaseSHA256 != "" || len(manifest.Deleted) != 0 {
			return fmt.Errorf("full archive has incremental metadata")
		}
		if encrypted {
			baseName, err := backupBaseName(raw)
			if err != nil || baseName != "" {
				return fmt.Errorf("full archive has an invalid encryption header")
			}
		}
		if err := verifySQLiteIntegrity(tarData); err != nil {
			return err
		}
		return verifyPGPBackupIntegrity(tarData)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup == "" || manifest.BaseSHA256 == "" || validateBackupBaseName(manifest.BaseBackup) != nil {
		return fmt.Errorf("incremental archive has invalid base metadata")
	}
	if encrypted {
		baseName, err := backupBaseName(raw)
		if err != nil || baseName != manifest.BaseBackup {
			return fmt.Errorf("incremental header and manifest base names differ")
		}
	}
	baseRaw, err := readRegularFileBounded(filepath.Join(s.backupDir(), manifest.BaseBackup), limits.maxArchiveSize)
	if err != nil {
		return fmt.Errorf("verify incremental base %q: %w", manifest.BaseBackup, err)
	}
	baseTar, baseManifest, err := decodeVerifiedFullBackup(baseRaw, strings.HasSuffix(manifest.BaseBackup, ".enc"), password, s.config.Server.Restore)
	if err != nil {
		return fmt.Errorf("verify incremental base: %w", err)
	}
	if baseManifest.Encrypted != encrypted || !strings.EqualFold(baseManifest.SHA256, manifest.BaseSHA256) {
		return fmt.Errorf("incremental base checksum or encryption does not match")
	}
	if int64(len(baseTar)) > limits.maxExpandedSize-int64(len(tarData)) {
		return fmt.Errorf("combined archive expansion exceeds restore limit")
	}
	combined, err := combineIncrementalTar(baseTar, tarData, manifest.Deleted)
	if err != nil {
		return fmt.Errorf("apply incremental archive: %w", err)
	}
	if err := validateRestoreTar(combined, limits); err != nil {
		return fmt.Errorf("validate combined archive: %w", err)
	}
	combinedFiles, _, _, err := manifestTarContents(combined)
	if err != nil {
		return fmt.Errorf("read combined archive contents: %w", err)
	}
	if err := verifyExtractedBackupContents(combined, combinedFiles); err != nil {
		return fmt.Errorf("verify extracted combined archive contents: %w", err)
	}
	if err := verifySQLiteIntegrity(combined); err != nil {
		return err
	}
	return verifyPGPBackupIntegrity(combined)
}

func (s *BackupService) verifyPublishedBackup(path, filename, password string) error {
	limits := restoreArchiveLimits(s.config.Server.Restore)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect backup file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limits.maxArchiveSize {
		return fmt.Errorf("written backup is not a non-empty regular file within the archive size limit")
	}
	raw, err := readRegularFileBounded(path, limits.maxArchiveSize)
	if err != nil {
		return fmt.Errorf("read written backup: %w", err)
	}
	if err := s.verifyBackupPayload(filename, raw, password); err != nil {
		return fmt.Errorf("verify written archive contents: %w", err)
	}
	return nil
}

func verifyExtractedBackupContents(tarData []byte, expected []ManifestFile) error {
	tempRoot := filepath.Join(os.TempDir(), appPaths.InternalOrg())
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return fmt.Errorf("create verification temp directory: %w", err)
	}
	tempDir, err := os.MkdirTemp(tempRoot, appPaths.InternalName()+"-backup-test-")
	if err != nil {
		return fmt.Errorf("create verification workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	want := make(map[string]ManifestFile, len(expected))
	for _, file := range expected {
		want[file.Path] = file
	}
	reader := tar.NewReader(bytes.NewReader(tarData))
	seen := 0
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read verification archive: %w", err)
		}
		if header.Name == manifestFilename {
			continue
		}
		file, ok := want[header.Name]
		if !ok || header.Typeflag != tar.TypeReg || header.Size != file.Size {
			return fmt.Errorf("unexpected extracted file %q", header.Name)
		}
		destination := filepath.Join(tempDir, filepath.FromSlash(header.Name))
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return fmt.Errorf("create extracted directory for %q: %w", header.Name, err)
		}
		output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("extract %q: %w", header.Name, err)
		}
		written, copyErr := io.CopyN(output, reader, header.Size)
		closeErr := output.Close()
		if copyErr != nil {
			return fmt.Errorf("extract %q: %w", header.Name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close extracted file %q: %w", header.Name, closeErr)
		}
		if written != file.Size {
			return fmt.Errorf("extracted file %q has unexpected size", header.Name)
		}
		extracted, err := os.Open(destination)
		if err != nil {
			return fmt.Errorf("read extracted file %q: %w", header.Name, err)
		}
		hash := sha256.New()
		_, copyErr = io.Copy(hash, extracted)
		closeErr = extracted.Close()
		if copyErr != nil {
			return fmt.Errorf("hash extracted file %q: %w", header.Name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close extracted file %q: %w", header.Name, closeErr)
		}
		if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), file.SHA256) {
			return fmt.Errorf("extracted file %q failed its SHA-256 check", header.Name)
		}
		seen++
	}
	if seen != len(expected) {
		return fmt.Errorf("extracted %d files, expected %d", seen, len(expected))
	}
	return nil
}

func verifySQLiteIntegrity(tarData []byte) error {
	tempRoot := filepath.Join(os.TempDir(), appPaths.InternalOrg())
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return fmt.Errorf("create database verification temp directory: %w", err)
	}
	tempDir, err := os.MkdirTemp(tempRoot, appPaths.InternalName()+"-")
	if err != nil {
		return fmt.Errorf("create database verification workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	reader := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read database verification archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg || !strings.HasPrefix(filepath.ToSlash(header.Name), "db/") || !strings.HasSuffix(strings.ToLower(header.Name), ".db") {
			continue
		}
		if header.Size < 0 || header.Size > 1<<30 {
			return fmt.Errorf("database %q exceeds verification size limit", header.Name)
		}
		data, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
		if err != nil {
			return fmt.Errorf("read database %q for integrity verification: %w", header.Name, err)
		}
		if int64(len(data)) != header.Size {
			return fmt.Errorf("database %q size changed during integrity verification", header.Name)
		}
		path := filepath.Join(tempDir, filepath.Base(header.Name))
		if err := os.WriteFile(path, data, 0600); err != nil {
			return fmt.Errorf("stage database %q for integrity verification: %w", header.Name, err)
		}
		database, err := sql.Open("sqlite", path)
		if err != nil {
			return fmt.Errorf("open database %q for integrity verification: %w", header.Name, err)
		}
		var result string
		queryErr := database.QueryRow("PRAGMA integrity_check").Scan(&result)
		closeErr := database.Close()
		if queryErr != nil {
			return fmt.Errorf("check database %q integrity: %w", header.Name, queryErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close database %q after integrity verification: %w", header.Name, closeErr)
		}
		if !strings.EqualFold(result, "ok") {
			return fmt.Errorf("database %q integrity check failed: %s", header.Name, result)
		}
	}
}

func replaceBackupAtomically(directory, destination string, data []byte) error {
	temporary, err := os.CreateTemp(directory, ".cassocial-incremental-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	previous := temporaryPath + ".previous"
	defer func() { _ = os.Remove(previous) }()
	if _, err := os.Lstat(destination); err == nil {
		if err := os.Rename(destination, previous); err != nil {
			return err
		} else if err := os.Rename(temporaryPath, destination); err != nil {
			_ = os.Rename(previous, destination)
			return err
		}
		return os.Remove(previous)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(temporaryPath, destination)
}

// checkComplianceMode blocks unencrypted backups when compliance mode is
// enabled and no password was supplied (AI.md PART 22 "Compliance Mode
// Enforcement"). The server.compliance standards are authoritative; the
// database flag is retained for compatibility with existing installations.
func (s *BackupService) checkComplianceMode(password string) error {
	if s.config.Server.Compliance.Enabled() {
		if password == "" {
			return fmt.Errorf("compliance mode is enabled: an encryption password is required for backups")
		}
		return nil
	}
	raw, err := s.db.GetSetting("backup_compliance_enabled")
	if err != nil {
		return nil
	}
	enabled, err := config.ParseBool(raw, false)
	if err != nil {
		return nil
	}
	if enabled && password == "" {
		return fmt.Errorf("compliance mode is enabled: an encryption password is required for backups")
	}
	return nil
}

// RestoreBackup restores from an unencrypted backup archive.
func (s *BackupService) RestoreBackup(backupFilename string) error {
	return s.restoreBackup(backupFilename, "")
}

// RestoreBackupWithPassword restores from a backup archive, decrypting it
// first if it is AES-256-GCM encrypted (`.tar.gz.enc`).
func (s *BackupService) RestoreBackupWithPassword(backupFilename, password string) error {
	return s.restoreBackup(backupFilename, password)
}

// RestoreBackupWithPasswords restores an archive and sets the encrypted
// scheduled-backup password required when the archive itself is encrypted.
func (s *BackupService) RestoreBackupWithPasswords(backupFilename, archivePassword, scheduledPassword string) error {
	encrypted := strings.HasSuffix(backupFilename, ".enc")
	if encrypted && scheduledPassword == "" {
		return fmt.Errorf("encrypted backup restore requires a scheduled-backup password")
	}
	if encrypted {
		if _, err := s.VerifyBackup(backupFilename, archivePassword); err != nil {
			return err
		}
	}
	if err := s.restoreBackup(backupFilename, archivePassword); err != nil {
		return err
	}
	if encrypted {
		if err := config.SaveBackupEncryptionPassword(s.config.ConfigDir, s.config.Server.Security.EncryptionKey, scheduledPassword); err != nil {
			return fmt.Errorf("save scheduled-backup password: %w", err)
		}
		s.config.Server.Backup.Encryption.Password = scheduledPassword
	}
	return nil
}

// restoreBackup runs the full AI.md PART 22 "Restore Verification" pipeline
// — file exists, file readable, format valid, decrypt test, checksum valid,
// manifest valid, version compatible — and only extracts once every check
// passes.
func (s *BackupService) restoreBackup(backupFilename, password string) error {
	unlock := s.lockBackupDirectory()
	defer unlock()
	if backupFilename == "" || filepath.Base(backupFilename) != backupFilename || strings.ContainsAny(backupFilename, `/\\`) {
		return fmt.Errorf("invalid backup filename")
	}
	backupPath := filepath.Join(s.backupDir(), backupFilename)

	log.Printf("Restoring from backup: %s", backupPath)

	// 1. File exists
	info, err := os.Lstat(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("backup file does not exist: %s", backupFilename)
		}
		return fmt.Errorf("failed to stat backup file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("backup path is not a regular file: %s", backupFilename)
	}
	limits := restoreArchiveLimits(s.config.Server.Restore)
	if info.Size() > limits.maxArchiveSize {
		return fmt.Errorf("backup archive exceeds the configured size limit")
	}

	// 2. File readable
	archive, err := os.Open(backupPath)
	if err != nil {
		return fmt.Errorf("backup file is not readable: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(archive, limits.maxArchiveSize+1))
	closeErr := archive.Close()
	if readErr != nil {
		return fmt.Errorf("backup file is not readable: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close backup file: %w", closeErr)
	}
	if int64(len(raw)) > limits.maxArchiveSize {
		return fmt.Errorf("backup archive exceeds the configured size limit")
	}

	// 3. Decrypt test (only applicable to .tar.gz.enc archives)
	gzData := raw
	if strings.HasSuffix(backupFilename, ".enc") {
		if password == "" {
			return fmt.Errorf("backup is encrypted: a password is required to restore it")
		}
		decrypted, err := decryptBackup(raw, password)
		if err != nil {
			return fmt.Errorf("failed to decrypt backup (wrong password?): %w", err)
		}
		gzData = decrypted
	}

	// 4. Format valid (gzip layer)
	gzr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return fmt.Errorf("invalid backup format: %w", err)
	}
	limited := io.LimitReader(gzr, limits.maxExpandedSize+1)
	tarData, err := io.ReadAll(limited)
	if err != nil {
		_ = gzr.Close()
		return fmt.Errorf("invalid backup format: %w", err)
	}
	if err := gzr.Close(); err != nil {
		return fmt.Errorf("invalid backup format: closing gzip stream: %w", err)
	}
	if int64(len(tarData)) > limits.maxExpandedSize {
		return fmt.Errorf("expanded backup exceeds the configured size limit")
	}
	if ratioExceeded(int64(len(tarData)), int64(len(gzData)), limits.maxRatio) {
		return fmt.Errorf("backup exceeds the configured compression ratio limit")
	}
	if err := validateRestoreTar(tarData, limits); err != nil {
		return err
	}

	// 4b. Format valid (tar layer) + 6. manifest valid + 5. checksum valid
	_, _, manifest, err := hashTarContents(tarData, manifestFilename)
	if err != nil {
		return fmt.Errorf("invalid backup format: %w", err)
	}
	if manifest == nil {
		return fmt.Errorf("backup is missing manifest.json — cannot verify integrity")
	}
	files, contents, checksum, err := manifestTarContents(tarData)
	if err != nil {
		return fmt.Errorf("invalid backup format: %w", err)
	}
	if (manifest.Type != "full" && manifest.Type != "incremental") || manifest.SnapshotAt == "" || manifest.SHA256 == "" {
		return fmt.Errorf("backup manifest is missing required backup metadata")
	}
	if !strings.EqualFold(checksum, manifest.SHA256) || !sameManifestFiles(files, manifest.Files) || !sameStrings(contents, manifest.Contents) {
		return fmt.Errorf("backup checksum mismatch — archive may be corrupted or tampered with")
	}
	restoreTar := tarData
	if manifest.Type == "full" {
		if manifest.BaseBackup != "" || manifest.BaseSHA256 != "" || len(manifest.Deleted) != 0 {
			return fmt.Errorf("full backup manifest contains incremental-only metadata")
		}
		if strings.HasSuffix(backupFilename, ".enc") {
			baseName, err := backupBaseName(raw)
			if err != nil || baseName != "" {
				return fmt.Errorf("full backup has an invalid incremental base name")
			}
		}
	} else {
		if err := validateBackupBaseName(manifest.BaseBackup); err != nil || manifest.BaseBackup == "" || manifest.BaseSHA256 == "" {
			return fmt.Errorf("ERR_BASE_CORRUPT: incremental backup has invalid base metadata")
		}
		if strings.HasSuffix(backupFilename, ".enc") {
			headerBase, err := backupBaseName(raw)
			if err != nil || headerBase != manifest.BaseBackup {
				return fmt.Errorf("ERR_BASE_CORRUPT: incremental header and manifest base names differ")
			}
		}
		basePath := filepath.Join(s.backupDir(), manifest.BaseBackup)
		baseInfo, err := os.Lstat(basePath)
		if os.IsNotExist(err) {
			return fmt.Errorf("ERR_BASE_MISSING: base backup %q does not exist", manifest.BaseBackup)
		}
		if err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: inspect base backup: %w", err)
		}
		if !baseInfo.Mode().IsRegular() || baseInfo.Size() > limits.maxArchiveSize {
			return fmt.Errorf("ERR_BASE_CORRUPT: base backup is not a regular file or exceeds the archive size limit")
		}
		baseRaw, err := readRegularFileBounded(basePath, limits.maxArchiveSize)
		if err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: read base backup: %w", err)
		}
		baseEncrypted := strings.HasSuffix(manifest.BaseBackup, ".enc")
		baseTar, baseManifest, err := decodeVerifiedFullBackup(baseRaw, baseEncrypted, password, s.config.Server.Restore)
		if err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: verify base backup: %w", err)
		}
		if baseManifest.Encrypted != manifest.Encrypted || !strings.EqualFold(baseManifest.SHA256, manifest.BaseSHA256) {
			return fmt.Errorf("ERR_BASE_CORRUPT: base backup checksum or encryption does not match incremental")
		}
		if strings.HasSuffix(manifest.BaseBackup, ".enc") {
			baseName, err := backupBaseName(baseRaw)
			if err != nil || baseName != "" {
				return fmt.Errorf("ERR_BASE_CORRUPT: full backup has an invalid incremental base name")
			}
		}
		if int64(len(baseTar)) > limits.maxExpandedSize-int64(len(tarData)) {
			return fmt.Errorf("combined base and incremental expansion exceeds the configured size limit")
		}
		restoreTar, err = combineIncrementalTar(baseTar, tarData, manifest.Deleted)
		if err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: apply incremental backup: %w", err)
		}
		if err := validateRestoreTar(restoreTar, limits); err != nil {
			return err
		}
	}
	if err := verifySQLiteIntegrity(restoreTar); err != nil {
		return err
	}
	if err := verifyPGPBackupIntegrity(restoreTar); err != nil {
		return err
	}

	// 7. Version compatible — a mismatch is a warning only, never a hard
	// failure (AI.md PART 22 "Restore Verification").
	if manifest.AppVersion != "" && s.AppVersion != "" && manifest.AppVersion != s.AppVersion {
		log.Printf("Warning: backup app_version %q does not match running version %q", manifest.AppVersion, s.AppVersion)
	}

	// All verification checks passed — stage every output, then install with
	// rollback copies so a failed restore does not leave a partially replaced set.
	if err := s.extractAndInstallRestore(restoreTar); err != nil {
		return err
	}

	log.Println("Backup restored successfully")
	return nil
}

// ListBackups lists available backups
func (s *BackupService) ListBackups() ([]*Backup, error) {
	backupDir := s.backupDir()

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []*Backup{}, nil
		}
		return nil, fmt.Errorf("failed to read backup directory: %w", err)
	}

	backups := make([]*Backup, 0)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc")) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}

		backupType := "manual"
		if strings.HasPrefix(name, appPaths.InternalName()+"_backup_") {
			backupType = "auto"
		} else if name == appPaths.InternalName()+"-daily.tar.gz" || name == appPaths.InternalName()+"-daily.tar.gz.enc" || name == appPaths.InternalName()+"-hourly.tar.gz" || name == appPaths.InternalName()+"-hourly.tar.gz.enc" {
			backupType = "incremental"
		}

		backups = append(backups, &Backup{
			ID:        name,
			Filename:  name,
			Size:      info.Size(),
			CreatedAt: info.ModTime(),
			Type:      backupType,
		})
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].CreatedAt.After(backups[j].CreatedAt) })

	return backups, nil
}

// NewestFullBackup selects the full archive with the latest UTC date in its
// filename; modification time breaks ties when a date has multiple fulls.
func (s *BackupService) NewestFullBackup() (*Backup, error) {
	entries, err := os.ReadDir(s.backupDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no full backups are available")
		}
		return nil, fmt.Errorf("read backup directory: %w", err)
	}
	prefix := appPaths.InternalName() + "_backup_"
	var selected *Backup
	var selectedDate time.Time
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc")) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		date, ok := fullBackupFilenameDate(name, prefix)
		if !ok {
			continue
		}
		createdAt := info.ModTime()
		if selected == nil || date.After(selectedDate) || (date.Equal(selectedDate) && (createdAt.After(selected.CreatedAt) || (createdAt.Equal(selected.CreatedAt) && name > selected.Filename))) {
			selectedDate = date
			selected = &Backup{ID: name, Filename: name, Size: info.Size(), CreatedAt: createdAt, Type: "full"}
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("no full backups are available")
	}
	return selected, nil
}

func fullBackupFilenameDate(name, prefix string) (time.Time, bool) {
	ext := strings.TrimSuffix(strings.TrimSuffix(name, ".enc"), ".tar.gz")
	if strings.HasPrefix(name, prefix) {
		stem := strings.TrimPrefix(ext, prefix)
		if len(stem) == 10 {
			date, err := time.Parse("2006-01-02", stem)
			return date, err == nil
		}
		if len(stem) == 17 && stem[10] == '_' {
			date, err := time.Parse("2006-01-02_150405", stem)
			return date, err == nil
		}
		return time.Time{}, false
	}
	// Accept the previous release's full-backup names so upgrades can restore
	// archives created before the AI.md canonical naming change.
	legacyPrefix := appPaths.InternalName() + "-backup-"
	if !strings.HasPrefix(ext, legacyPrefix) {
		return time.Time{}, false
	}
	parts := strings.Split(strings.TrimPrefix(ext, legacyPrefix), "-")
	if len(parts) != 3 || (parts[0] != "manual" && parts[0] != "auto") || len(parts[2]) != 6 {
		return time.Time{}, false
	}
	date, err := time.Parse("20060102", parts[1])
	return date, err == nil
}

// VerifyBackup validates a full or incremental archive without installing any
// of its contents. An empty filename selects the newest full backup.
func (s *BackupService) VerifyBackup(filename, password string) (*Backup, error) {
	unlock := s.lockBackupDirectory()
	defer unlock()
	if filename == "" {
		newest, err := s.NewestFullBackup()
		if err != nil {
			return nil, err
		}
		filename = newest.Filename
	}
	if filepath.Base(filename) != filename || strings.ContainsAny(filename, `/\\`) {
		return nil, fmt.Errorf("invalid backup filename")
	}
	if !strings.HasSuffix(filename, ".tar.gz") && !strings.HasSuffix(filename, ".tar.gz.enc") {
		return nil, fmt.Errorf("unsupported backup filename")
	}
	limits := restoreArchiveLimits(s.config.Server.Restore)
	path := filepath.Join(s.backupDir(), filename)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect backup file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limits.maxArchiveSize {
		return nil, fmt.Errorf("backup file is not regular, is empty, or exceeds the configured size limit")
	}
	raw, err := readRegularFileBounded(path, limits.maxArchiveSize)
	if err != nil {
		return nil, fmt.Errorf("read backup file: %w", err)
	}
	if err := s.verifyBackupPayload(filename, raw, password); err != nil {
		return nil, fmt.Errorf("verify backup %q: %w", filename, err)
	}
	return &Backup{ID: filename, Filename: filename, Size: info.Size(), CreatedAt: info.ModTime(), Type: "verified"}, nil
}

func (s *BackupService) TestBackup(filename, password string) ([]BackupTestResult, error) {
	filenames := []string{}
	if filename != "" {
		filenames = append(filenames, filename)
	} else {
		newest, err := s.NewestFullBackup()
		if err != nil {
			return nil, err
		}
		filenames = append(filenames, newest.Filename)
		backups, err := s.ListBackups()
		if err != nil {
			return nil, err
		}
		for _, backup := range backups {
			if backup.Filename == appPaths.InternalName()+"-daily.tar.gz" || backup.Filename == appPaths.InternalName()+"-daily.tar.gz.enc" || backup.Filename == appPaths.InternalName()+"-hourly.tar.gz" || backup.Filename == appPaths.InternalName()+"-hourly.tar.gz.enc" {
				filenames = append(filenames, backup.Filename)
			}
		}
	}
	results := make([]BackupTestResult, 0, len(filenames))
	var failures []string
	for _, name := range filenames {
		_, err := s.VerifyBackup(name, password)
		result := BackupTestResult{Filename: name, Passed: err == nil}
		if err == nil {
			result.Files, err = s.verifiedBackupFileResults(name, password)
			result.Passed = err == nil
		}
		result.Checks = backupTestChecks(name, result.Files, err)
		if err != nil {
			result.Reason = err.Error()
			if strings.HasSuffix(name, ".enc") && strings.Contains(err.Error(), "decrypt archive") {
				result.Reason = "password_mismatch"
			}
			failures = append(failures, name+": "+result.Reason)
		}
		results = append(results, result)
	}
	if len(failures) > 0 {
		return results, fmt.Errorf("backup verification failed: %s", strings.Join(failures, "; "))
	}
	return results, nil
}

func backupTestChecks(filename string, files []BackupTestFileResult, failure error) []BackupTestCheckResult {
	checks := []BackupTestCheckResult{
		{Name: "decrypt", Status: "not_applicable"},
		{Name: "manifest", Status: "not_run"},
		{Name: "content_extraction", Status: "not_run"},
		{Name: "database_integrity", Status: "not_applicable"},
		{Name: "pgp_keypair", Status: "not_applicable"},
	}
	if strings.HasSuffix(filename, ".enc") {
		checks[0].Status = "passed"
	}
	if failure == nil {
		checks[1].Status = "passed"
		checks[2].Status = "passed"
		for _, file := range files {
			if strings.HasSuffix(strings.ToLower(file.Path), ".db") {
				checks[3].Status = "passed"
			}
			if strings.HasSuffix(file.Path, "pgp.pub.asc") || strings.HasSuffix(file.Path, "pgp.priv.asc.enc") {
				checks[4].Status = "passed"
			}
		}
		return checks
	}
	reason := failure.Error()
	failed := 1
	switch {
	case strings.Contains(reason, "decrypt archive"):
		failed = 0
	case strings.Contains(reason, "extract"):
		failed = 2
	case strings.Contains(reason, "SQLite"), strings.Contains(reason, "database"):
		failed = 3
	case strings.Contains(reason, "PGP"), strings.Contains(reason, "keypair"), strings.Contains(reason, "fingerprint"):
		failed = 4
	}
	checks[failed] = BackupTestCheckResult{Name: checks[failed].Name, Status: "failed", Reason: reason}
	return checks
}

func (s *BackupService) verifiedBackupFileResults(filename, password string) ([]BackupTestFileResult, error) {
	limits := restoreArchiveLimits(s.config.Server.Restore)
	raw, err := readRegularFileBounded(filepath.Join(s.backupDir(), filename), limits.maxArchiveSize)
	if err != nil {
		return nil, fmt.Errorf("read verified archive: %w", err)
	}
	encrypted := strings.HasSuffix(filename, ".enc")
	encoded := raw
	if encrypted {
		encoded, err = decryptBackup(raw, password)
		if err != nil {
			return nil, fmt.Errorf("decrypt verified archive: %w", err)
		}
	}
	reader, err := gzip.NewReader(bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("read verified archive compression: %w", err)
	}
	tarData, readErr := io.ReadAll(io.LimitReader(reader, limits.maxExpandedSize+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read verified archive contents: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close verified archive: %w", closeErr)
	}
	_, _, manifest, err := hashTarContents(tarData, manifestFilename)
	if err != nil {
		return nil, fmt.Errorf("read verified archive manifest: %w", err)
	}
	if manifest == nil {
		return nil, fmt.Errorf("verified archive manifest is missing")
	}
	if manifest.Type == "incremental" {
		baseRaw, err := readRegularFileBounded(filepath.Join(s.backupDir(), manifest.BaseBackup), limits.maxArchiveSize)
		if err != nil {
			return nil, fmt.Errorf("read verified incremental base: %w", err)
		}
		baseTar, _, err := decodeVerifiedFullBackup(baseRaw, strings.HasSuffix(manifest.BaseBackup, ".enc"), password, s.config.Server.Restore)
		if err != nil {
			return nil, fmt.Errorf("decode verified incremental base: %w", err)
		}
		tarData, err = combineIncrementalTar(baseTar, tarData, manifest.Deleted)
		if err != nil {
			return nil, fmt.Errorf("combine verified incremental contents: %w", err)
		}
	}
	files, _, _, err := manifestTarContents(tarData)
	if err != nil {
		return nil, fmt.Errorf("list verified content files: %w", err)
	}
	results := make([]BackupTestFileResult, 0, len(files))
	for _, file := range files {
		results = append(results, BackupTestFileResult{Path: file.Path, Passed: true})
	}
	return results, nil
}

// addDatabaseToBackup adds database files to backup
func (s *BackupService) addDatabaseToBackup(tw *tar.Writer) error {
	if err := s.addAppSecretsToBackup(tw); err != nil {
		return err
	}
	driver := strings.ToLower(strings.TrimSpace(s.config.Database.Driver))
	if driver != "" && driver != "sqlite" {
		return nil
	}
	if driver == "sqlite" {
		databasePath := s.config.Database.ConnectionString()
		if databasePath == "" || databasePath == ":memory:" {
			return nil
		}
		info, err := os.Lstat(databasePath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect SQLite database: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("SQLite database path is not a regular file")
		}
		if s.db == nil {
			return fmt.Errorf("SQLite database connection is unavailable for online snapshot")
		}
		snapshot, cleanup, err := s.snapshotSQLiteDatabase(databasePath)
		if err != nil {
			return err
		}
		defer cleanup()
		return addFileToTar(tw, snapshot, "db/"+filepath.Base(databasePath))
	}

	dbDir := filepath.Join(s.config.DataDir, "db")
	if _, err := os.Stat(dbDir); os.IsNotExist(err) {
		return nil
	}
	return filepath.Walk(dbDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		// Get relative path
		relPath, err := filepath.Rel(s.config.DataDir, path)
		if err != nil {
			return err
		}

		// Add to tar
		return addFileToTar(tw, path, relPath)
	})
}

func (s *BackupService) addAppSecretsToBackup(tw *tar.Writer) error {
	if s.db == nil {
		return fmt.Errorf("application secret database is unavailable")
	}
	rows, err := s.db.ListAppSecretRows()
	if err != nil {
		return fmt.Errorf("read application secrets for backup: %w", err)
	}
	encoded, err := json.Marshal(appSecretsBackup{FormatVersion: 1, Rows: rows})
	if err != nil {
		return fmt.Errorf("encode application secrets for backup: %w", err)
	}
	return addBytesToTar(tw, encoded, "app_secrets.json")
}

func verifyPGPBackupIntegrity(tarData []byte) error {
	entries, err := readBackupTarEntries(tarData)
	if err != nil {
		return fmt.Errorf("read PGP backup entries: %w", err)
	}
	publicKey, hasPublic := entries["config/security/pgp.pub.asc"]
	privateKey, hasPrivate := entries["config/security/pgp.priv.asc.enc"]
	if !hasPublic && !hasPrivate {
		return nil
	}
	if !hasPublic || !hasPrivate {
		return fmt.Errorf("backup contains an incomplete PGP keypair")
	}
	secretEntry, ok := entries["app_secrets.json"]
	if !ok {
		return fmt.Errorf("backup is missing application secrets required to verify the PGP keypair")
	}
	secrets, err := parseAppSecretsBackup(secretEntry.data)
	if err != nil {
		return fmt.Errorf("backup application secrets are invalid: %w", err)
	}
	encodedSecret := ""
	for _, secret := range secrets {
		if secret.Name == "installation_secret" {
			encodedSecret = secret.Value
			break
		}
	}
	installationSecret, err := base64.StdEncoding.DecodeString(encodedSecret)
	if err != nil || len(installationSecret) != 32 {
		return fmt.Errorf("backup installation secret is missing or invalid")
	}
	defer zeroBytes(installationSecret)
	decrypted, err := decryptPGPPrivateKey(installationSecret, privateKey.data)
	if err != nil {
		return fmt.Errorf("backup PGP private key cannot be decrypted")
	}
	defer zeroBytes(decrypted)
	privateEntity, err := readPGPEntity(decrypted)
	if err != nil || privateEntity.PrivateKey == nil {
		return fmt.Errorf("backup PGP private key is invalid")
	}
	publicEntity, err := readPGPEntity(publicKey.data)
	if err != nil || publicEntity.PrimaryKey == nil {
		return fmt.Errorf("backup PGP public key is invalid")
	}
	if pgpFingerprint(privateEntity) != pgpFingerprint(publicEntity) {
		return fmt.Errorf("backup PGP public and private keys do not match")
	}
	return nil
}

func (s *BackupService) snapshotSQLiteDatabase(databasePath string) (string, func(), error) {
	tempRoot := filepath.Join(os.TempDir(), appPaths.InternalOrg())
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return "", func() {}, fmt.Errorf("create SQLite snapshot temp root: %w", err)
	}
	tempDir, err := os.MkdirTemp(tempRoot, appPaths.InternalName()+"-")
	if err != nil {
		return "", func() {}, fmt.Errorf("create SQLite snapshot workspace: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tempDir) }
	temporary, err := os.CreateTemp(tempDir, "server-db-*.sqlite")
	if err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("create SQLite snapshot file: %w", err)
	}
	snapshotPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("close SQLite snapshot file: %w", err)
	}
	if err := os.Remove(snapshotPath); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("prepare SQLite snapshot path: %w", err)
	}
	if err := store.SnapshotSQLiteFile(databasePath, snapshotPath); err != nil {
		cleanup()
		return "", func() {}, err
	}
	if err := os.Chmod(snapshotPath, 0600); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("restrict SQLite snapshot permissions: %w", err)
	}
	return snapshotPath, cleanup, nil
}

// addConfigToBackup adds configuration to backup
func (s *BackupService) addConfigToBackup(tw *tar.Writer, includeSSL bool) error {
	for _, name := range []string{"server.yml", "secrets.yml"} {
		configFile := filepath.Join(s.config.ConfigDir, name)
		info, err := os.Lstat(configFile)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect config file %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("config file %q is not a regular file", name)
		}
		if name == "secrets.yml" {
			if err := addRedactedSecretsToTar(tw, configFile); err != nil {
				return err
			}
			continue
		}
		if err := addFileToTar(tw, configFile, "config/"+name); err != nil {
			return err
		}
	}
	directories := []string{"yaml.d", "server.d", "assets", "template"}
	if includeSSL {
		directories = append(directories, "ssl")
	}
	for _, directory := range directories {
		root := filepath.Join(s.config.ConfigDir, directory)
		info, err := os.Lstat(root)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect config directory %q: %w", directory, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("config path %q is not a regular directory", directory)
		}
		err = filepath.Walk(root, func(path string, entry os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Mode().IsRegular() {
				return fmt.Errorf("config asset %q is not a regular file", path)
			}
			relative, err := filepath.Rel(s.config.ConfigDir, path)
			if err != nil {
				return err
			}
			return addFileToTar(tw, path, "config/"+filepath.ToSlash(relative))
		})
		if err != nil {
			return fmt.Errorf("backup config directory %q: %w", directory, err)
		}
	}
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc", "keyservers.state"} {
		path := filepath.Join(s.config.ConfigDir, "security", name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect security backup file %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("security backup path %q is not a regular file", name)
		}
		if err := addFileToTar(tw, path, "config/security/"+name); err != nil {
			return fmt.Errorf("backup security file %q: %w", name, err)
		}
	}
	return nil
}

func (s *BackupService) addDataToBackup(tw *tar.Writer) error {
	root, err := filepath.Abs(s.config.DataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	backupDir, err := filepath.Abs(s.backupDir())
	if err != nil {
		return fmt.Errorf("resolve backup directory: %w", err)
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if absolute == backupDir {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		relative, err := filepath.Rel(root, absolute)
		if err != nil {
			return err
		}
		if relative == "db" || strings.HasPrefix(relative, "db"+string(filepath.Separator)) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("data path %q is not a regular file", path)
		}
		return addFileToTar(tw, path, "data/"+filepath.ToSlash(relative))
	})
}

func addRedactedSecretsToTar(tw *tar.Writer, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read secrets file for backup: %w", err)
	}
	values := make(map[string]interface{})
	if err := yaml.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("parse secrets file for backup: %w", err)
	}
	server, _ := values["server"].(map[string]interface{})
	if server != nil {
		if _, exists := server["token"]; exists {
			server["token"] = ""
		}
		backup, _ := server["backup"].(map[string]interface{})
		if backup != nil {
			if _, exists := backup["encryption_password"]; exists {
				backup["encryption_password"] = ""
			}
		}
	}
	redacted, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("marshal redacted secrets file: %w", err)
	}
	return addBytesToTar(tw, redacted, "config/secrets.yml")
}

// addUploadsToBackup adds uploaded files to backup
func (s *BackupService) addUploadsToBackup(tw *tar.Writer) error {
	uploadsDir := filepath.Join(s.config.DataDir, "uploads")

	if _, err := os.Stat(uploadsDir); err != nil {
		return nil // Uploads directory doesn't exist
	}

	return filepath.Walk(uploadsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}

		relPath, err := filepath.Rel(s.config.DataDir, path)
		if err != nil {
			return err
		}

		return addFileToTar(tw, path, relPath)
	})
}

// rotateBackups applies the retention policy stored in server.backup.retention.
func (s *BackupService) rotateBackups(backupDir string) error {
	backups, err := s.ListBackups()
	if err != nil {
		return err
	}
	retention := s.config.Server.Backup.Retention
	fullBackups := make([]*Backup, 0, len(backups))
	keep := make(map[string]bool, len(backups))
	protectedBases := make(map[string]bool)
	for _, backup := range backups {
		if backup.Type != "incremental" {
			fullBackups = append(fullBackups, backup)
			continue
		}
		keep[backup.Filename] = true
		if baseName, err := incrementalBaseName(filepath.Join(backupDir, backup.Filename), backup.Filename); err == nil && baseName != "" {
			protectedBases[baseName] = true
		}
	}
	maxBackups := retention.MaxBackups
	if maxBackups < 1 {
		maxBackups = 1
	}
	selectCategory := func(matches func(time.Time) bool, count int) {
		for _, backup := range fullBackups {
			if count == 0 {
				return
			}
			if !keep[backup.Filename] && matches(backup.CreatedAt) {
				keep[backup.Filename] = true
				count--
			}
		}
	}
	selectCategory(func(created time.Time) bool { return created.Month() == time.January && created.Day() == 1 }, retention.KeepYearly)
	selectCategory(func(created time.Time) bool { return created.Day() == 1 }, retention.KeepMonthly)
	selectCategory(func(created time.Time) bool { return created.Weekday() == time.Sunday }, retention.KeepWeekly)
	selectCategory(func(time.Time) bool { return true }, maxBackups)
	for baseName := range protectedBases {
		keep[baseName] = true
	}

	var totalSize int64
	for _, backup := range backups {
		if keep[backup.Filename] {
			totalSize += backup.Size
		}
	}
	maxTotalSize, hasTotalLimit := s.backupTotalSizeLimit(backupDir, retention.MaxTotalSize)
	if hasTotalLimit {
		for index := len(fullBackups) - 1; totalSize > maxTotalSize && index >= 0; index-- {
			backup := fullBackups[index]
			if !keep[backup.Filename] || protectedBases[backup.Filename] {
				continue
			}
			keep[backup.Filename] = false
			totalSize -= backup.Size
		}
		if totalSize > maxTotalSize {
			log.Printf("WARN backup.cap_exceeded_protected_base: total backup size %d exceeds cap %d because an incremental base is retained", totalSize, maxTotalSize)
		}
	}
	for _, backup := range backups {
		if keep[backup.Filename] {
			continue
		}
		backupPath := filepath.Join(backupDir, backup.Filename)
		log.Printf("Rotating old backup: %s", backup.Filename)
		if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove expired backup %q: %w", backup.Filename, err)
		}
	}
	return nil
}

func incrementalBaseName(path, filename string) (string, error) {
	if strings.HasSuffix(filename, ".enc") {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer func() { _ = file.Close() }()
		header := make([]byte, backupHeaderSize+255)
		n, err := io.ReadFull(file, header)
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return "", err
		}
		return backupBaseName(header[:n])
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	limits := restoreArchiveLimits(config.RestoreConfig{})
	tarData, readErr := io.ReadAll(io.LimitReader(reader, limits.maxExpandedSize+1))
	closeErr := reader.Close()
	if readErr != nil {
		return "", readErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if int64(len(tarData)) > limits.maxExpandedSize {
		return "", fmt.Errorf("incremental archive exceeds expanded size limit")
	}
	_, _, manifest, err := hashTarContents(tarData, manifestFilename)
	if err != nil {
		return "", err
	}
	if manifest == nil || manifest.Type != "incremental" || manifest.BaseBackup == "" {
		return "", fmt.Errorf("incremental manifest has no base backup")
	}
	if err := validateBackupBaseName(manifest.BaseBackup); err != nil {
		return "", err
	}
	return manifest.BaseBackup, nil
}

func (s *BackupService) backupTotalSizeLimit(backupDir, configured string) (int64, bool) {
	configured = strings.TrimSpace(configured)
	switch strings.ToLower(configured) {
	case "", "0", "false", "no", "none", "disable", "disabled", "off":
		return 0, false
	}
	if strings.HasSuffix(configured, "%") {
		percentage, err := strconv.Atoi(strings.TrimSuffix(configured, "%"))
		if err != nil || percentage < 1 || percentage > 100 {
			log.Printf("Warning: invalid backup.max_total_size %q; ignoring size cap", configured)
			return 0, false
		}
		totalBytes, err := diskTotalBytes(backupDir)
		if err != nil {
			log.Printf("Warning: cannot determine backup volume capacity: %v", err)
			return 0, false
		}
		return totalBytes/100*int64(percentage) + totalBytes%100*int64(percentage)/100, true
	}
	limit, err := parseArchiveSize(configured)
	if err != nil {
		log.Printf("Warning: invalid backup.max_total_size %q; ignoring size cap", configured)
		return 0, false
	}
	return limit, true
}

// addFileToTar adds a file to a tar archive
func addFileToTar(tw *tar.Writer, filePath, archivePath string) (retErr error) {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); retErr == nil && err != nil {
			retErr = fmt.Errorf("close backup source %q: %w", filePath, err)
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return err
	}

	header := &tar.Header{
		Name:    archivePath,
		Size:    info.Size(),
		Mode:    int64(info.Mode()),
		ModTime: info.ModTime(),
	}

	if err := tw.WriteHeader(header); err != nil {
		return err
	}

	if _, err := io.Copy(tw, file); err != nil {
		return err
	}

	return nil
}

// addBytesToTar writes an in-memory byte slice as a tar entry (used for
// manifest.json, which has no on-disk source file).
func addBytesToTar(tw *tar.Writer, data []byte, archivePath string) error {
	header := &tar.Header{
		Name:    archivePath,
		Size:    int64(len(data)),
		Mode:    0644,
		ModTime: time.Now(),
	}
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// hashTarContents reads every entry of a tar archive and returns a SHA-256
// checksum computed over the body bytes of all entries except skip (in
// archive order), the names of those entries, and — if an entry named skip
// is present — its JSON-decoded Manifest. It is used both to compute a
// backup's checksum/content-list at creation time (skip == "", no manifest
// entry exists yet) and to verify a backup's checksum/manifest at restore
// time (skip == manifestFilename) — AI.md PART 22 "Restore Verification".
func hashTarContents(tarData []byte, skip string) (checksum string, names []string, manifest *Manifest, err error) {
	h := sha256.New()
	tr := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return "", nil, nil, terr
		}

		if skip != "" && header.Name == skip {
			data, rerr := io.ReadAll(tr)
			if rerr != nil {
				return "", nil, nil, rerr
			}
			var m Manifest
			if jerr := json.Unmarshal(data, &m); jerr == nil {
				manifest = &m
			}
			continue
		}

		names = append(names, header.Name)
		if _, cerr := io.Copy(h, tr); cerr != nil {
			return "", nil, nil, cerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), names, manifest, nil
}

func manifestTarContents(tarData []byte) ([]ManifestFile, []string, string, error) {
	files := make([]ManifestFile, 0)
	contents := make([]string, 0)
	tr := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, "", err
		}
		if header.Name == manifestFilename || header.Typeflag != tar.TypeReg {
			continue
		}
		h := sha256.New()
		if _, err := io.Copy(h, tr); err != nil {
			return nil, nil, "", err
		}
		files = append(files, ManifestFile{Path: header.Name, Size: header.Size, MTime: header.ModTime.Unix(), SHA256: hex.EncodeToString(h.Sum(nil))})
		contents = append(contents, header.Name)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.Strings(contents)
	h := sha256.New()
	for _, file := range files {
		_, _ = fmt.Fprintf(h, "%s  %s\n", file.SHA256, file.Path)
	}
	return files, contents, hex.EncodeToString(h.Sum(nil)), nil
}

func sameManifestFiles(left, right []ManifestFile) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// encryptBackup encrypts plaintext using the authenticated BKUP1 envelope
// specified in AI.md PART 22. A full backup has a zero-length base name.
func encryptBackup(plaintext []byte, password string) ([]byte, error) {
	return encryptBackupWithBase(plaintext, password, "")
}

func encryptBackupWithBase(plaintext []byte, password, baseName string) ([]byte, error) {
	if err := validateBackupBaseName(baseName); err != nil {
		return nil, err
	}
	salt := make([]byte, backupArgonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	key := deriveBackupKeyWithParams(password, salt, backupArgonMemory, backupArgonTime, backupArgonThreads)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	header := make([]byte, backupHeaderSize+len(baseName))
	copy(header[:5], backupHeaderMagic)
	copy(header[5:21], salt)
	binary.BigEndian.PutUint32(header[21:25], backupArgonMemory)
	binary.BigEndian.PutUint32(header[25:29], backupArgonTime)
	binary.BigEndian.PutUint32(header[29:33], backupArgonThreads)
	copy(header[33:45], nonce)
	copy(header[45:53], backupKeyID(key))
	binary.BigEndian.PutUint16(header[53:55], uint16(len(baseName)))
	copy(header[backupHeaderSize:], baseName)
	ciphertext := gcm.Seal(nil, nonce, plaintext, header)
	out := append(header, ciphertext...)
	return out, nil
}

// decryptBackup validates attacker-controlled KDF parameters before Argon2id,
// then authenticates the complete header as GCM additional data.
func decryptBackup(data []byte, password string) ([]byte, error) {
	if len(data) < backupHeaderSize || !hmac.Equal(data[:5], backupHeaderMagic) {
		return nil, fmt.Errorf("encrypted backup header is invalid or truncated")
	}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < backupHeaderSize+baseLen {
		return nil, fmt.Errorf("encrypted backup base name is invalid or truncated")
	}
	if err := validateBackupBaseName(string(data[backupHeaderSize : backupHeaderSize+baseLen])); err != nil {
		return nil, err
	}
	mem := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	parallelism := binary.BigEndian.Uint32(data[29:33])
	if mem < backupArgonMinMem || mem > backupArgonMaxMem || iterations < backupArgonMinTime || iterations > backupArgonMaxTime || parallelism < backupArgonMinP || parallelism > backupArgonMaxP || mem < 8*parallelism {
		return nil, fmt.Errorf("encrypted backup KDF parameters exceed supported bounds")
	}
	salt := data[5:21]
	key := deriveBackupKeyWithParams(password, salt, mem, iterations, parallelism)
	if !hmac.Equal(data[45:53], backupKeyID(key)) {
		return nil, fmt.Errorf("encrypted backup key identifier mismatch")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	if len(data) < backupHeaderSize+gcm.Overhead() {
		return nil, fmt.Errorf("encrypted backup is too short")
	}
	nonce := data[33:45]
	ciphertext := data[backupHeaderSize+baseLen:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, data[:backupHeaderSize+baseLen])
	if err != nil {
		return nil, fmt.Errorf("decryption failed (wrong password?): %w", err)
	}
	return plaintext, nil
}

func backupBaseName(data []byte) (string, error) {
	if len(data) < backupHeaderSize || !hmac.Equal(data[:5], backupHeaderMagic) {
		return "", fmt.Errorf("encrypted backup header is invalid or truncated")
	}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < backupHeaderSize+baseLen {
		return "", fmt.Errorf("encrypted backup base name is invalid or truncated")
	}
	name := string(data[backupHeaderSize : backupHeaderSize+baseLen])
	if err := validateBackupBaseName(name); err != nil {
		return "", err
	}
	return name, nil
}

func validateBackupBaseName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 255 || !utf8.ValidString(name) || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return fmt.Errorf("encrypted backup base name is invalid")
	}
	return nil
}

func deriveBackupKeyWithParams(password string, salt []byte, memory, iterations, parallelism uint32) []byte {
	return argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), backupArgonKeyLen)
}

func backupKeyID(key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return []byte(hex.EncodeToString(mac.Sum(nil))[:8])
}

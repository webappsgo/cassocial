package service

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

type restoreReplacement struct {
	target string
	backup string
}

type appSecretsBackup struct {
	FormatVersion int                  `json:"format_version"`
	Rows          []store.AppSecretRow `json:"rows"`
}

func (s *BackupService) extractAndInstallRestore(tarData []byte) error {
	stage, err := os.MkdirTemp(s.config.DataDir, ".cassocial-restore-*")
	if err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := os.Chmod(stage, 0700); err != nil {
		return fmt.Errorf("secure restore staging directory: %w", err)
	}

	var files []string
	reader := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read verified backup tar: %w", err)
		}
		if header.Name == manifestFilename {
			continue
		}
		stagePath := filepath.Join(stage, filepath.FromSlash(header.Name))
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(stagePath, 0700); err != nil {
				return fmt.Errorf("create staged directory: %w", err)
			}
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("refusing to restore unsupported archive entry %q", header.Name)
		}
		if err := os.MkdirAll(filepath.Dir(stagePath), 0700); err != nil {
			return fmt.Errorf("create staged file directory: %w", err)
		}
		file, err := os.OpenFile(stagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("create staged restore file: %w", err)
		}
		written, copyErr := io.CopyN(file, reader, header.Size)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("write staged restore file %q: %w", header.Name, copyErr)
		}
		if written != header.Size {
			return fmt.Errorf("write staged restore file %q: wrote %d of %d bytes", header.Name, written, header.Size)
		}
		if closeErr != nil {
			return fmt.Errorf("close staged restore file %q: %w", header.Name, closeErr)
		}
		files = append(files, header.Name)
	}

	installed := make([]restoreReplacement, 0, len(files))
	for _, name := range files {
		if name == "app_secrets.json" {
			continue
		}
		replacement, err := s.installRestoreFile(stage, name)
		if err != nil {
			if rollbackErr := rollbackRestore(installed); rollbackErr != nil {
				return fmt.Errorf("install restored file %q: %v; rollback failed: %w", name, err, rollbackErr)
			}
			return fmt.Errorf("install restored file %q: %w", name, err)
		}
		installed = append(installed, replacement)
	}
	if err := s.applyRestoredAppSecrets(filepath.Join(stage, "app_secrets.json")); err != nil {
		if rollbackErr := rollbackRestore(installed); rollbackErr != nil {
			return fmt.Errorf("restore application secrets: %v; rollback failed: %w", err, rollbackErr)
		}
		return fmt.Errorf("restore application secrets: %w", err)
	}
	for _, item := range installed {
		if item.backup != "" {
			if err := os.Remove(item.backup); err != nil {
				log.Printf("Warning: remove restore rollback file %q: %v", item.backup, err)
			}
		}
	}
	return nil
}

func (s *BackupService) applyRestoredAppSecrets(path string) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := parseAppSecretsBackup(raw)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	if s.db == nil {
		return fmt.Errorf("application secret database is unavailable")
	}
	driver := strings.ToLower(strings.TrimSpace(s.config.Database.Driver))
	if driver != "" && driver != "sqlite" {
		if _, err := s.db.SeedAppSecretRowsIfEmpty(rows); err != nil {
			return fmt.Errorf("seed restored application secrets: %w", err)
		}
		return nil
	}
	if err := s.db.ReplaceAppSecretRows(rows); err != nil {
		return fmt.Errorf("replace restored application secrets: %w", err)
	}
	return nil
}

func parseAppSecretsBackup(raw []byte) ([]store.AppSecretRow, error) {
	var archive appSecretsBackup
	if err := json.Unmarshal(raw, &archive); err != nil {
		return nil, fmt.Errorf("parse application secrets: %w", err)
	}
	if archive.FormatVersion != 0 || archive.Rows != nil {
		if archive.FormatVersion != 1 || archive.Rows == nil {
			return nil, fmt.Errorf("unsupported application secret backup version %d", archive.FormatVersion)
		}
		return archive.Rows, nil
	}
	var legacy map[string]string
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, fmt.Errorf("parse legacy application secrets: %w", err)
	}
	rows := make([]store.AppSecretRow, 0, len(legacy))
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	for name, value := range legacy {
		rows = append(rows, store.AppSecretRow{Name: name, Value: value, Version: 1, UpdatedAt: updatedAt})
	}
	return rows, nil
}

func (s *BackupService) installRestoreFile(stage, name string) (restoreReplacement, error) {
	root := s.config.DataDir
	relative := filepath.FromSlash(name)
	if strings.HasPrefix(name, "config/") {
		root = s.config.ConfigDir
		relative = filepath.FromSlash(strings.TrimPrefix(name, "config/"))
	} else if strings.HasPrefix(name, "data/") {
		relative = filepath.FromSlash(strings.TrimPrefix(name, "data/"))
	}
	if root == "" || relative == "" || filepath.IsAbs(relative) {
		return restoreReplacement{}, fmt.Errorf("invalid restore destination")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return restoreReplacement{}, err
	}
	target := filepath.Join(root, relative)
	confined, err := filepath.Rel(root, target)
	if err != nil || confined == ".." || strings.HasPrefix(confined, ".."+string(filepath.Separator)) {
		return restoreReplacement{}, fmt.Errorf("restore destination escapes its configured directory")
	}
	parent := filepath.Dir(target)
	if err := ensureRestoreDirectory(root, parent); err != nil {
		return restoreReplacement{}, err
	}

	stagePath := filepath.Join(stage, filepath.FromSlash(name))
	source, err := os.Open(stagePath)
	if err != nil {
		return restoreReplacement{}, err
	}
	temporary, err := os.CreateTemp(parent, ".cassocial-restore-file-*")
	if err != nil {
		_ = source.Close()
		return restoreReplacement{}, err
	}
	temporaryPath := temporary.Name()
	cleanupTemporary := func() { _ = os.Remove(temporaryPath) }
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		_ = source.Close()
		cleanupTemporary()
		return restoreReplacement{}, err
	}
	_, copyErr := io.Copy(temporary, source)
	sourceCloseErr := source.Close()
	temporaryCloseErr := temporary.Close()
	if copyErr != nil || sourceCloseErr != nil || temporaryCloseErr != nil {
		cleanupTemporary()
		if copyErr != nil {
			return restoreReplacement{}, copyErr
		}
		if sourceCloseErr != nil {
			return restoreReplacement{}, sourceCloseErr
		}
		return restoreReplacement{}, temporaryCloseErr
	}

	replacement := restoreReplacement{target: target}
	info, err := os.Lstat(target)
	if err == nil {
		if !info.Mode().IsRegular() {
			cleanupTemporary()
			return restoreReplacement{}, fmt.Errorf("refusing to replace non-regular destination")
		}
		backupFile, err := os.CreateTemp(parent, ".cassocial-restore-rollback-*")
		if err != nil {
			cleanupTemporary()
			return restoreReplacement{}, err
		}
		replacement.backup = backupFile.Name()
		if err := backupFile.Close(); err != nil {
			cleanupTemporary()
			_ = os.Remove(replacement.backup)
			return restoreReplacement{}, err
		}
		if err := os.Remove(replacement.backup); err != nil {
			cleanupTemporary()
			return restoreReplacement{}, err
		}
		if err := os.Rename(target, replacement.backup); err != nil {
			cleanupTemporary()
			return restoreReplacement{}, err
		}
	} else if !os.IsNotExist(err) {
		cleanupTemporary()
		return restoreReplacement{}, err
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		cleanupTemporary()
		if replacement.backup != "" {
			if restoreErr := os.Rename(replacement.backup, target); restoreErr != nil {
				return restoreReplacement{}, fmt.Errorf("%v; restore previous file: %w", err, restoreErr)
			}
		}
		return restoreReplacement{}, err
	}
	return replacement, nil
}

func ensureRestoreDirectory(root, target string) error {
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("restore parent escapes configured directory")
	}
	current := root
	if relative == "." {
		return nil
	}
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0700); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restore parent contains a non-directory or symlink")
		}
	}
	return nil
}

func rollbackRestore(installed []restoreReplacement) error {
	var firstErr error
	for index := len(installed) - 1; index >= 0; index-- {
		item := installed[index]
		if err := os.Remove(item.target); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
		if item.backup != "" {
			if err := os.Rename(item.backup, item.target); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

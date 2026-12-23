package service

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"log"
	"path"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
)

type restoreLimits struct {
	maxArchiveSize  int64
	maxExpandedSize int64
	maxFiles        int
	maxFileSize     int64
	maxRatio        int
}

func restoreArchiveLimits(cfg config.RestoreConfig) restoreLimits {
	limits := restoreLimits{maxArchiveSize: 1 << 30, maxExpandedSize: 4 << 30, maxFiles: 10000, maxFileSize: 512 << 20, maxRatio: 100}
	if cfg.MaxArchiveSize != "" {
		if value, err := parseArchiveSize(cfg.MaxArchiveSize); err == nil {
			limits.maxArchiveSize = value
		} else {
			log.Printf("Warning: invalid restore.max_archive_size %q; using 1G", cfg.MaxArchiveSize)
		}
	}
	if cfg.MaxExpandedSize != "" {
		if value, err := parseArchiveSize(cfg.MaxExpandedSize); err == nil {
			limits.maxExpandedSize = value
		} else {
			log.Printf("Warning: invalid restore.max_expanded_size %q; using 4G", cfg.MaxExpandedSize)
		}
	}
	if cfg.MaxFiles > 0 {
		limits.maxFiles = cfg.MaxFiles
	} else if cfg.MaxFiles < 0 {
		log.Printf("Warning: invalid restore.max_files %d; using 10000", cfg.MaxFiles)
	}
	if cfg.MaxFileSize != "" {
		if value, err := parseArchiveSize(cfg.MaxFileSize); err == nil {
			limits.maxFileSize = value
		} else {
			log.Printf("Warning: invalid restore.max_file_size %q; using 512M", cfg.MaxFileSize)
		}
	}
	if cfg.MaxRatio > 0 {
		limits.maxRatio = cfg.MaxRatio
	} else if cfg.MaxRatio < 0 {
		log.Printf("Warning: invalid restore.max_ratio %d; using 100", cfg.MaxRatio)
	}
	return limits
}

func parseArchiveSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return 0, fmt.Errorf("size limit is empty")
	}
	unit := int64(1)
	for _, suffix := range []struct {
		name string
		base int64
	}{
		{"TIB", 1 << 40}, {"TB", 1 << 40}, {"T", 1 << 40},
		{"GIB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MIB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KIB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10}, {"B", 1},
	} {
		if strings.HasSuffix(value, suffix.name) {
			unit = suffix.base
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number <= 0 || number > ((1<<63-1)-1)/unit {
		return 0, fmt.Errorf("invalid size limit")
	}
	return number * unit, nil
}

func ratioExceeded(expanded, compressed int64, maxRatio int) bool {
	if compressed <= 0 || maxRatio <= 0 {
		return true
	}
	if compressed > (1<<63-1)/int64(maxRatio) {
		return false
	}
	return expanded > compressed*int64(maxRatio)
}

func validateRestoreTar(data []byte, limits restoreLimits) error {
	reader := tar.NewReader(bytes.NewReader(data))
	files := 0
	var expanded int64
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid backup tar archive: %w", err)
		}
		name := header.Name
		if err := validateRestoreEntryName(name); err != nil {
			return err
		}
		if header.Mode&06000 != 0 {
			return fmt.Errorf("refusing to restore backup: privileged file mode on %q", name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return fmt.Errorf("refusing to restore backup: unsupported archive entry %q", name)
		}
		files++
		if files > limits.maxFiles {
			return fmt.Errorf("backup archive exceeds the configured file count limit")
		}
		if header.Size < 0 || header.Size > limits.maxFileSize {
			return fmt.Errorf("backup archive file %q exceeds the configured size limit", name)
		}
		if expanded > limits.maxExpandedSize-header.Size {
			return fmt.Errorf("expanded backup exceeds the configured size limit")
		}
		expanded += header.Size
	}
}

func validateRestoreEntryName(name string) error {
	if name == "" || strings.Contains(name, "\\") || path.IsAbs(name) || (len(name) >= 2 && ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')) && name[1] == ':') {
		return fmt.Errorf("refusing to restore backup: invalid archive path %q", name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("refusing to restore backup: invalid archive path %q", name)
	}
	for _, component := range strings.Split(name, "/") {
		if component == ".." {
			return fmt.Errorf("refusing to restore backup: parent traversal in %q", name)
		}
	}
	return nil
}

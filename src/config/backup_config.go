package config

import (
	"log"
	"strconv"
	"strings"
)

func (cfg *Config) normalizeBackupConfig() {
	retention := &cfg.Server.Backup.Retention
	if retention.MaxBackups <= 0 {
		log.Printf("Warning: server.backup.retention.max_backups must be at least 1; using 1")
		retention.MaxBackups = 1
	}
	if retention.KeepWeekly < 0 {
		log.Printf("Warning: server.backup.retention.keep_weekly cannot be negative; using 0")
		retention.KeepWeekly = 0
	}
	if retention.KeepMonthly < 0 {
		log.Printf("Warning: server.backup.retention.keep_monthly cannot be negative; using 0")
		retention.KeepMonthly = 0
	}
	if retention.KeepYearly < 0 {
		log.Printf("Warning: server.backup.retention.keep_yearly cannot be negative; using 0")
		retention.KeepYearly = 0
	}
	if retention.MaxBackups > 7 {
		log.Printf("Warning: server.backup.retention.max_backups=%d exceeds the recommended 7", retention.MaxBackups)
	}
	if retention.KeepWeekly > 8 {
		log.Printf("Warning: server.backup.retention.keep_weekly=%d exceeds the recommended 8", retention.KeepWeekly)
	}
	if retention.KeepMonthly > 12 {
		log.Printf("Warning: server.backup.retention.keep_monthly=%d exceeds the recommended 12", retention.KeepMonthly)
	}
	if retention.KeepYearly > 2 {
		log.Printf("Warning: server.backup.retention.keep_yearly=%d exceeds the recommended 2", retention.KeepYearly)
	}
	if !validBackupStorageLimit(retention.MaxTotalSize, true) {
		log.Printf("Warning: invalid server.backup.retention.max_total_size %q; using 10%%", retention.MaxTotalSize)
		retention.MaxTotalSize = "10%"
	}

	restore := &cfg.Server.Restore
	if !validBackupStorageLimit(restore.MaxArchiveSize, false) {
		log.Printf("Warning: invalid server.restore.max_archive_size %q; using 1G", restore.MaxArchiveSize)
		restore.MaxArchiveSize = "1G"
	}
	if !validBackupStorageLimit(restore.MaxExpandedSize, false) {
		log.Printf("Warning: invalid server.restore.max_expanded_size %q; using 4G", restore.MaxExpandedSize)
		restore.MaxExpandedSize = "4G"
	}
	if restore.MaxFiles <= 0 {
		log.Printf("Warning: server.restore.max_files must be positive; using 10000")
		restore.MaxFiles = 10000
	}
	if !validBackupStorageLimit(restore.MaxFileSize, false) {
		log.Printf("Warning: invalid server.restore.max_file_size %q; using 512M", restore.MaxFileSize)
		restore.MaxFileSize = "512M"
	}
	if restore.MaxRatio <= 0 {
		log.Printf("Warning: server.restore.max_ratio must be positive; using 100")
		restore.MaxRatio = 100
	}
}

func validBackupStorageLimit(value string, allowPercent bool) bool {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	if allowPercent {
		switch value {
		case "0", "FALSE", "NO", "NONE", "DISABLE", "DISABLED", "OFF":
			return true
		}
		if strings.HasSuffix(value, "%") {
			percentage, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
			return err == nil && percentage >= 1 && percentage <= 100
		}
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
	return err == nil && number > 0 && number <= ((1<<63-1)-1)/unit
}

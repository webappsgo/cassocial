package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	appServer "github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

var errUpdateRecoveryRequired = errors.New("update recovery is required before startup")

type updatePendingRecord struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
}

func updatePendingPath(binaryPath string) string { return binaryPath + ".update-pending.json" }

func updateMarkerPath(dataDir, version, suffix string) string {
	return filepath.Join(dataDir, "update", version+suffix)
}

func updateVersionsMatch(left, right string) bool {
	return strings.TrimPrefix(strings.TrimSpace(left), "v") == strings.TrimPrefix(strings.TrimSpace(right), "v")
}

func readUpdatePending(binaryPath string) (updatePendingRecord, error) {
	file, err := os.Open(updatePendingPath(binaryPath))
	if err != nil {
		return updatePendingRecord{}, err
	}
	defer func() { _ = file.Close() }()
	var record updatePendingRecord
	if err := json.NewDecoder(io.LimitReader(file, 16<<10)).Decode(&record); err != nil {
		return updatePendingRecord{}, fmt.Errorf("decode pending update record: %w", err)
	}
	if strings.TrimSpace(record.PreviousVersion) == "" || strings.TrimSpace(record.AttemptedVersion) == "" || filepath.Clean(record.InstallPath) != filepath.Clean(binaryPath) {
		return updatePendingRecord{}, errors.New("pending update record is invalid")
	}
	return record, nil
}

func writeUpdatePending(binaryPath string, record updatePendingRecord) error {
	if strings.TrimSpace(record.PreviousVersion) == "" || strings.TrimSpace(record.AttemptedVersion) == "" {
		return errors.New("pending update versions must be set")
	}
	record.InstallPath = binaryPath
	parent := filepath.Dir(binaryPath)
	file, err := os.CreateTemp(parent, ".cassocial-update-pending-*")
	if err != nil {
		return fmt.Errorf("create pending update record: %w", err)
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect pending update record: %w", err)
	}
	encodeErr := json.NewEncoder(file).Encode(record)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(encodeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write pending update record: %w", err)
	}
	if err := os.Rename(tempPath, updatePendingPath(binaryPath)); err != nil {
		return fmt.Errorf("install pending update record: %w", err)
	}
	return nil
}

func writeUpdateMarker(path, version string) error {
	if strings.TrimSpace(version) == "" {
		return errors.New("update marker version must be set")
	}
	if err := createUpdateMarkerFile(path, []byte(version+"\n")); err != nil {
		return fmt.Errorf("write update marker: %w", err)
	}
	return nil
}

func consumeWindowsUpdateAttempt(binaryPath, dataDir, version string) (bool, error) {
	record, err := readUpdatePending(binaryPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if record.Attempt != record.AttemptedVersion || !updateVersionsMatch(record.AttemptedVersion, version) {
		return false, nil
	}
	marker := updateMarkerPath(dataDir, record.AttemptedVersion, ".attempt")
	content, err := readUpdateMarkerFile(marker, 256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !updateVersionsMatch(strings.TrimSpace(string(content)), record.AttemptedVersion) {
		return false, errors.New("update attempt marker version does not match")
	}
	if err := renameUpdateMarkerFile(marker, updateMarkerPath(dataDir, record.AttemptedVersion, ".attempt.consumed")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("consume update attempt marker: %w", err)
	}
	return true, nil
}

func writeUpdateReady(dataDir, version string) error {
	return writeUpdateMarker(updateMarkerPath(dataDir, version, ".ready"), version)
}

func waitForUpdateReady(dataDir, version string, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready, err := updateMarkerMatches(updateMarkerPath(dataDir, version, ".ready"), version)
		if err == nil && ready {
			return true
		}
		select {
		case <-deadline.C:
			return false
		case <-ticker.C:
		}
	}
}

func updateMarkerMatches(path, version string) (bool, error) {
	content, err := readUpdateMarkerFile(path, 256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return updateVersionsMatch(strings.TrimSpace(string(content)), version), nil
}

func windowsUpdateAttemptState(binaryPath, dataDir, version string) (bool, error) {
	record, err := readUpdatePending(binaryPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !updateVersionsMatch(record.AttemptedVersion, version) || record.Attempt != record.AttemptedVersion {
		return false, nil
	}
	ready, err := updateMarkerMatches(updateMarkerPath(dataDir, record.AttemptedVersion, ".ready"), record.AttemptedVersion)
	if err != nil || ready {
		return false, err
	}
	consumed, err := updateMarkerMatches(updateMarkerPath(dataDir, record.AttemptedVersion, ".attempt.consumed"), record.AttemptedVersion)
	return consumed, err
}

func detectUpdateAttempt(binaryPath, dataDir, version string, windowsService bool) (string, error) {
	if windowsService {
		consumed, err := consumeWindowsUpdateAttempt(binaryPath, dataDir, version)
		if err != nil || consumed {
			if consumed {
				record, recordErr := readUpdatePending(binaryPath)
				if recordErr != nil {
					return "", recordErr
				}
				return record.AttemptedVersion, nil
			}
			return "", err
		}
		failed, err := windowsUpdateAttemptState(binaryPath, dataDir, version)
		if err != nil {
			return "", err
		}
		if failed {
			return "", errors.New("the previous Windows update attempt did not become ready; elevated recovery is required")
		}
		return "", nil
	}
	if attempt := os.Getenv("CASSOCIAL_UPDATE_ATTEMPT"); updateVersionsMatch(attempt, version) && attempt != "" {
		return attempt, nil
	}
	return "", nil
}

func recoverPendingUpdate(binaryPath, dataDir, version, activeAttempt string, cfg *config.Config) error {
	record, err := readUpdatePending(binaryPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if updateVersionsMatch(activeAttempt, record.AttemptedVersion) && activeAttempt != "" {
		return nil
	}
	ready, err := updateMarkerMatches(updateMarkerPath(dataDir, record.AttemptedVersion, ".ready"), record.AttemptedVersion)
	if err != nil {
		return err
	}
	if !ready && updateVersionsMatch(version, record.PreviousVersion) {
		if err := removeUpdateState(binaryPath, dataDir, record.AttemptedVersion); err != nil {
			return fmt.Errorf("finish rolled-back update cleanup: %w", err)
		}
		if err := recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": record.PreviousVersion, "attempted_version": record.AttemptedVersion, "failure_stage": "readiness", "reason": "ready_marker_missing"}, true); err != nil {
			log.Printf("Could not notify administrators about completed update rollback: %v", err)
		}
		return nil
	}
	if !ready {
		if err := recordUpdateEvent(cfg, "update.rollback_started", map[string]string{"previous_version": record.PreviousVersion, "attempted_version": record.AttemptedVersion, "failure_stage": "readiness", "reason": "ready_marker_missing"}, false); err != nil {
			log.Printf("Could not record update rollback start: %v", err)
		}
		if err := restorePreviousBinary(binaryPath); err != nil {
			if auditErr := recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": record.PreviousVersion, "attempted_version": record.AttemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true); auditErr != nil {
				log.Printf("Could not record failed update recovery: %v", auditErr)
			}
			return fmt.Errorf("restore previous binary; pending record and backup retained: %w", err)
		}
		if err := removeUpdateState(binaryPath, dataDir, record.AttemptedVersion); err != nil {
			return fmt.Errorf("remove rolled-back update state: %w", err)
		}
		if err := recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": record.PreviousVersion, "attempted_version": record.AttemptedVersion, "failure_stage": "readiness", "reason": "ready_marker_missing"}, true); err != nil {
			log.Printf("Could not notify administrators about update rollback: %v", err)
		}
		return fmt.Errorf("update %s failed readiness and was rolled back to %s", record.AttemptedVersion, record.PreviousVersion)
	}
	if err := removeUpdateState(binaryPath, dataDir, record.AttemptedVersion); err != nil {
		return fmt.Errorf("finalize ready update: %w", err)
	}
	if err := recordUpdateEvent(cfg, "update.installed", map[string]string{"previous_version": record.PreviousVersion, "new_version": record.AttemptedVersion}, false); err != nil {
		log.Printf("Could not record installed update: %v", err)
	}
	return nil
}

func recordUpdateEvent(cfg *config.Config, action string, details map[string]string, notifyFailure bool) error {
	if cfg == nil {
		return errors.New("update event cannot be recorded without configuration")
	}
	if err := os.MkdirAll(cfg.LogDir, 0755); err != nil {
		return fmt.Errorf("create audit directory: %w", err)
	}
	extra := make(map[string]interface{}, len(details))
	for key, value := range details {
		extra[key] = value
	}
	audit := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "level": "audit", "message": action + " on server.update", "extra": extra}
	data, err := json.Marshal(audit)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(cfg.LogDir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	_, writeErr := file.Write(append(data, '\n'))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write update audit event: %w", err)
	}
	if !notifyFailure {
		return nil
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
	if err != nil {
		return fmt.Errorf("open notification database: %w", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("initialize notification database: %w", err)
	}
	mailer := (*service.Mailer)(nil)
	if cfg.Server.Notifications.Email.Events["update_failed"] {
		siteURL, _ := config.BuildStartupURL(cfg, "")
		mailer = appServer.NewMailerFromConfig(cfg, cfg.Cassocial.SiteName, siteURL)
	}
	version := details["attempted_version"]
	message := appServer.UpdateFailureMessage(details["previous_version"], version, details["failure_stage"], details["reason"])
	link := "/server/" + cfg.Server.AdminPath + "/{username}/notifications"
	if err := appServer.DispatchAdminNotificationEvent(cfg, db, mailer, "update_failed", "update-failed-"+version, "Update Failed", message, link); err != nil {
		return fmt.Errorf("dispatch update failure notification: %w", err)
	}
	return nil
}

func removeUpdateState(binaryPath, dataDir, version string) error {
	for _, path := range []string{
		updateMarkerPath(dataDir, version, ".attempt"),
		updateMarkerPath(dataDir, version, ".attempt.consumed"),
		updateMarkerPath(dataDir, version, ".ready"),
	} {
		if err := removeUpdateMarkerFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove update state: %w", err)
		}
	}
	if err := os.Remove(updatePendingPath(binaryPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove pending update record: %w", err)
	}
	if err := os.Remove(binaryPath + ".previous"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove completed update state: %w", err)
	}
	return nil
}

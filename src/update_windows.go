//go:build windows

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsUpdateReadinessTimeout = 90 * time.Second
	windowsDirectoryAddFile       = windows.FILE_WRITE_DATA
	windowsDirectoryDeleteChild   = 0x00000040
	windowsGenericWrite           = 0x40000000
	windowsGenericAll             = 0x10000000
)

func canReplaceCurrentBinary() bool {
	executable, err := os.Executable()
	if err != nil {
		return false
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return false
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if platformIsElevated() {
		return true
	}
	userSID, err := currentUserSID()
	if err != nil || !windowsObjectOwnedBy(executable, userSID, windows.FILE_WRITE_DATA|windows.DELETE) {
		return false
	}
	directory := filepath.Dir(executable)
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return windowsObjectOwnedBy(directory, userSID, windowsDirectoryAddFile|windowsDirectoryDeleteChild)
}

func currentUserSID() (*windows.SID, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func windowsObjectOwnedBy(name string, userSID *windows.SID, required uint32) bool {
	descriptor, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(userSID) {
		return false
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return false
	}
	var granted uint32
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(userSID) {
			continue
		}
		mask := uint32(ace.Mask)
		if mask&windowsGenericAll != 0 {
			mask = ^uint32(0)
		} else if mask&windowsGenericWrite != 0 {
			mask |= uint32(windows.FILE_GENERIC_WRITE)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			if mask&required != 0 {
				return false
			}
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			granted |= mask
		default:
			return false
		}
	}
	return granted&required == required
}

func openStagedUpdate(path string) (*os.File, error) {
	return nil, errors.New("automatic Windows staging is disabled")
}

func openStagedUpdateAt(*os.File, string) (*os.File, error) {
	return nil, errors.New("automatic Windows staging is disabled")
}

func reexecUpdateCandidate(string, string) error {
	return errors.New("Windows update candidates are started through the Service Control Manager")
}

func setManualStagedUpdateOwner(string, ...string) error {
	return errors.New("automatic Windows staging is disabled")
}

func replaceBinary(currentPath, newBinaryPath string) error {
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return fmt.Errorf("previous update backup already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(currentPath, previousPath); err != nil {
		return err
	}
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		rollbackErr := os.Rename(previousPath, currentPath)
		return errors.Join(err, rollbackErr)
	}
	return nil
}

func installWindowsUserUpdate(cfg *config.Config, currentPath, stagedPath, dataDir, previousVersion, attemptedVersion string) error {
	if platformIsElevated() || windowsServiceActive() || !canReplaceCurrentBinary() {
		return errors.New("user-owned Windows updates require a non-elevated, owner-writable install")
	}
	if _, err := os.Lstat(updatePendingPath(currentPath)); err == nil {
		return errors.New("a server update is already pending")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect pending user update: %w", err)
	}
	if err := removeUpdateMarkerFile(updateMarkerPath(dataDir, attemptedVersion, ".ready")); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("clear stale user update readiness marker: %w", err)
	}
	if err := writeUpdatePending(currentPath, updatePendingRecord{
		PreviousVersion:  previousVersion,
		AttemptedVersion: attemptedVersion,
	}); err != nil {
		return err
	}
	if err := replaceBinary(currentPath, stagedPath); err != nil {
		if _, backupErr := os.Lstat(currentPath + ".previous"); backupErr == nil {
			_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "replacement", "reason": "restore_failed"}, true)
			return errors.Join(errUpdateRecoveryRequired, fmt.Errorf("replace user-owned Windows binary: %w", err))
		}
		_ = os.Remove(updatePendingPath(currentPath))
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "replacement", "reason": "binary_replacement_failed"}, true)
		return fmt.Errorf("replace user-owned Windows binary: %w", err)
	}
	command := exec.Command(currentPath, windowsUserUpdateArgs(os.Args[1:])...)
	command.Env = updateAttemptEnvironment(os.Environ(), attemptedVersion)
	if err := command.Start(); err != nil {
		_ = recordUpdateEvent(cfg, "update.rollback_started", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "startup", "reason": "candidate_start_failed"}, false)
		if rollbackErr := restorePreviousBinary(currentPath); rollbackErr != nil {
			_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true)
			return errors.Join(errUpdateRecoveryRequired, fmt.Errorf("start user-owned Windows update candidate: %w", err), rollbackErr)
		}
		cleanupErr := removeUpdateState(currentPath, dataDir, attemptedVersion)
		_ = recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "startup", "reason": "candidate_start_failed"}, true)
		return errors.Join(fmt.Errorf("start user-owned Windows update candidate: %w", err), cleanupErr)
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	ready := waitForUpdateReady(dataDir, attemptedVersion, windowsUpdateReadinessTimeout)
	if ready {
		if err := removeUpdateState(currentPath, dataDir, attemptedVersion); err != nil {
			return fmt.Errorf("finalize user-owned Windows update: %w", err)
		}
		if err := recordUpdateEvent(cfg, "update.installed", map[string]string{"previous_version": previousVersion, "new_version": attemptedVersion}, false); err != nil {
			log.Printf("Could not record installed user-owned Windows update: %v", err)
		}
		return nil
	}
	select {
	case <-waited:
	default:
		_ = command.Process.Kill()
		<-waited
	}
	_ = recordUpdateEvent(cfg, "update.rollback_started", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "readiness", "reason": "startup_timeout"}, false)
	if err := restorePreviousBinary(currentPath); err != nil {
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true)
		return fmt.Errorf("updated Windows server did not become ready; previous binary retained for recovery: %w", err)
	}
	if err := removeUpdateState(currentPath, dataDir, attemptedVersion); err != nil {
		return fmt.Errorf("clean up rolled-back user update: %w", err)
	}
	_ = recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "readiness", "reason": "startup_timeout"}, true)
	return errors.New("updated Windows server did not become ready within 90 seconds; previous version restored")
}

func windowsUserUpdateArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--update" {
			if index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
				index++
			}
			continue
		}
		if strings.HasPrefix(arg, "--update=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}

func updateAttemptEnvironment(environment []string, version string) []string {
	updated := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if !strings.HasPrefix(value, "CASSOCIAL_UPDATE_ATTEMPT=") {
			updated = append(updated, value)
		}
	}
	return append(updated, "CASSOCIAL_UPDATE_ATTEMPT="+version)
}

func installWindowsServerUpdate(cfg *config.Config, currentPath, stagedPath, dataDir, previousVersion, attemptedVersion string) error {
	if !platformIsElevated() {
		return errors.New("Windows server updates require an elevated updater")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(path.InternalName())
	if err != nil {
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "service_unavailable"}, true)
		return fmt.Errorf("open Windows service: %w", err)
	}
	defer service.Close()
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return errors.New("a server update is already pending")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check pending update: %w", err)
	}
	if err := removeUpdateMarkerFile(updateMarkerPath(dataDir, attemptedVersion, ".ready")); err != nil && !os.IsNotExist(err) {
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "stale_readiness_marker_invalid"}, true)
		return fmt.Errorf("clear stale Windows update readiness marker: %w", err)
	}

	marker := updateMarkerPath(dataDir, attemptedVersion, ".attempt")
	if err := writeUpdatePending(currentPath, updatePendingRecord{
		PreviousVersion:  previousVersion,
		AttemptedVersion: attemptedVersion,
		Attempt:          attemptedVersion,
	}); err != nil {
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "pending_record_write_failed"}, true)
		return err
	}
	if err := writeUpdateMarker(marker, attemptedVersion); err != nil {
		_ = os.Remove(updatePendingPath(currentPath))
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "attempt_marker_write_failed"}, true)
		return fmt.Errorf("write Windows update attempt marker: %w", err)
	}
	if err := setUpdateMarkerOwner(marker, "NT SERVICE\\"+path.InternalName()); err != nil {
		cleanupErr := removeAttemptRecordAndMarker(currentPath, dataDir, attemptedVersion)
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "attempt_marker_owner_failed"}, true)
		return errors.Join(errors.New("set update attempt marker owner to the Windows service account"), err, cleanupErr)
	}

	if err := stopWindowsService(service); err != nil {
		cleanupErr := removeAttemptRecordAndMarker(currentPath, dataDir, attemptedVersion)
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "handoff", "reason": "service_stop_failed"}, true)
		return errors.Join(err, cleanupErr)
	}
	if err := replaceBinary(currentPath, stagedPath); err != nil {
		_, previousErr := os.Lstat(currentPath + ".previous")
		_, currentErr := os.Lstat(currentPath)
		if previousErr == nil && currentErr != nil {
			_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true)
			return errors.Join(errUpdateRecoveryRequired, fmt.Errorf("replace Windows server binary: %w", err))
		}
		startErr := startWindowsService(service)
		cleanupErr := removeAttemptRecordAndMarker(currentPath, dataDir, attemptedVersion)
		_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "replacement", "reason": "binary_replacement_failed"}, true)
		return errors.Join(fmt.Errorf("replace Windows server binary: %w", err), startErr, cleanupErr)
	}
	if err := startWindowsService(service); err != nil {
		_ = recordUpdateEvent(cfg, "update.rollback_started", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "startup", "reason": "service_start_failed"}, false)
		if rollbackErr := rollbackWindowsUpdate(service, currentPath, dataDir, attemptedVersion); rollbackErr != nil {
			_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true)
			return errors.Join(fmt.Errorf("start updated Windows service: %w", err), rollbackErr)
		}
		_ = recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "startup", "reason": "service_start_failed"}, true)
		return fmt.Errorf("start updated Windows service: %w", err)
	}

	deadline := time.NewTimer(windowsUpdateReadinessTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	readyPath := updateMarkerPath(dataDir, attemptedVersion, ".ready")
	for {
		ready, err := updateMarkerMatches(readyPath, attemptedVersion)
		if err == nil && ready {
			if err := removeUpdateState(currentPath, dataDir, attemptedVersion); err != nil {
				return fmt.Errorf("finalize Windows server update: %w", err)
			}
			if err := recordUpdateEvent(cfg, "update.installed", map[string]string{"previous_version": previousVersion, "new_version": attemptedVersion}, false); err != nil {
				log.Printf("Could not record installed Windows update: %v", err)
			}
			return nil
		}
		select {
		case <-deadline.C:
			_ = recordUpdateEvent(cfg, "update.rollback_started", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "readiness", "reason": "startup_timeout"}, false)
			if rollbackErr := rollbackWindowsUpdate(service, currentPath, dataDir, attemptedVersion); rollbackErr != nil {
				_ = recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "rollback", "reason": "restore_failed"}, true)
				return fmt.Errorf("updated Windows service did not become ready; rollback failed: %w", rollbackErr)
			}
			_ = recordUpdateEvent(cfg, "update.rolled_back", map[string]string{"previous_version": previousVersion, "attempted_version": attemptedVersion, "failure_stage": "readiness", "reason": "startup_timeout"}, true)
			return errors.New("updated Windows service did not become ready within 90 seconds; previous version restored")
		case <-ticker.C:
		}
	}
}

func removeAttemptRecordAndMarker(binaryPath, dataDir, version string) error {
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		if err := removeUpdateMarkerFile(updateMarkerPath(dataDir, version, suffix)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove Windows update attempt marker: %w", err)
		}
	}
	if err := os.Remove(updatePendingPath(binaryPath)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove Windows pending update record: %w", err)
	}
	return nil
}

func stopWindowsService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service: %w", err)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if _, err := service.Control(svc.Stop); err != nil {
		return fmt.Errorf("stop Windows service: %w", err)
	}
	return waitWindowsServiceState(service, svc.Stopped)
}

func startWindowsService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service: %w", err)
	}
	if status.State == svc.Running {
		return nil
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start Windows service: %w", err)
	}
	return waitWindowsServiceState(service, svc.Running)
}

func waitWindowsServiceState(service *mgr.Service, target svc.State) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w", err)
		}
		if status.State == target {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("Windows service did not reach state %d", target)
}

func rollbackWindowsUpdate(service *mgr.Service, currentPath, dataDir, version string) error {
	if err := stopWindowsService(service); err != nil {
		return err
	}
	failedPath := filepath.Join(filepath.Dir(currentPath), ".cassocial-failed-update.exe")
	if err := os.Rename(currentPath, failedPath); err != nil {
		return fmt.Errorf("move failed candidate aside: %w", err)
	}
	if err := os.Rename(currentPath+".previous", currentPath); err != nil {
		_ = os.Rename(failedPath, currentPath)
		return fmt.Errorf("restore previous Windows binary: %w", err)
	}
	if err := os.Remove(failedPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove failed Windows binary: %w", err)
	}
	if err := removeUpdateState(currentPath, dataDir, version); err != nil {
		return err
	}
	return startWindowsService(service)
}

func restorePreviousBinary(currentPath string) error {
	if !platformIsElevated() {
		return restoreWindowsBinaryWithoutService(currentPath)
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(path.InternalName())
	if err != nil {
		return fmt.Errorf("open Windows service for update recovery: %w", err)
	}
	defer service.Close()
	if err := stopWindowsService(service); err != nil {
		return err
	}
	failedPath := filepath.Join(filepath.Dir(currentPath), ".cassocial-failed-update.exe")
	if err := os.Rename(currentPath, failedPath); err != nil {
		return fmt.Errorf("move failed candidate aside: %w", err)
	}
	if err := os.Rename(currentPath+".previous", currentPath); err != nil {
		_ = os.Rename(failedPath, currentPath)
		return fmt.Errorf("restore previous Windows binary: %w", err)
	}
	if err := os.Remove(failedPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove failed Windows binary: %w", err)
	}
	return startWindowsService(service)
}

func restoreWindowsBinaryWithoutService(currentPath string) error {
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err != nil {
		return fmt.Errorf("inspect previous user-owned Windows binary: %w", err)
	}
	failedPath := currentPath + ".failed-update"
	if _, err := os.Lstat(failedPath); err == nil {
		return errors.New("failed user-owned Windows binary backup already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(currentPath, failedPath); err != nil {
		return fmt.Errorf("move failed user-owned Windows candidate aside: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		_ = os.Rename(failedPath, currentPath)
		return fmt.Errorf("restore previous user-owned Windows binary: %w", err)
	}
	if err := os.Remove(failedPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove failed user-owned Windows candidate: %w", err)
	}
	return nil
}

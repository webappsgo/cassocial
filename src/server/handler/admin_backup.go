package handler

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/webappsgo/cassocial/src/common/format"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
)

type adminBackupPageData struct {
	BaseTemplateData
	Backups              []backupView
	BackupTestResults    []service.BackupTestResult
	DailyEnabled         bool
	DailySchedule        string
	HourlyEnabled        bool
	Retention            config.BackupRetentionConfig
	RestoreLimits        config.RestoreConfig
	EncryptionActive     bool
	ConfirmHighRetention bool
}

type backupView struct {
	ID          string
	Filename    string
	Size        int64
	SizeDisplay string
	CreatedAt   time.Time
	Type        string
}

func (rt *Router) backupByID(id string) (string, *service.Backup, error) {
	backups, err := rt.backupService.ListBackups()
	if err != nil {
		return "", nil, err
	}
	for _, backup := range backups {
		if backup.ID == id {
			return filepath.Join(rt.backupServiceDirectory(), backup.Filename), backup, nil
		}
	}
	return "", nil, os.ErrNotExist
}

func (rt *Router) backupServiceDirectory() string {
	if rt.cfg.BackupDir != "" {
		return rt.cfg.BackupDir
	}
	return filepath.Join(rt.cfg.DataDir, "backup")
}

func (rt *Router) serveAdminBackup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	data, ok := rt.adminBackupPageData(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("created") == "1" {
		data.FlashSuccess = data.T("admin.backup.created")
	}
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.backup.saved")
	}
	if r.URL.Query().Get("verified") == "1" {
		data.FlashSuccess = data.T("admin.backup.verified")
	}
	renderTemplate(w, "admin_backup", data)
}

func (rt *Router) adminBackupPageData(w http.ResponseWriter, r *http.Request) (adminBackupPageData, bool) {
	backups, err := rt.backupService.ListBackups()
	if err != nil {
		http.Error(w, "Could not load backups", http.StatusInternalServerError)
		return adminBackupPageData{}, false
	}
	data := adminBackupPageData{BaseTemplateData: newBaseData(rt, r)}
	data.MetaTitle = data.T("admin.backup.title")
	data.ActiveNav = "backup"
	daily := rt.cfg.Server.Scheduler.Tasks["backup_daily"]
	data.DailyEnabled = daily.Enabled
	data.DailySchedule = daily.Schedule
	data.HourlyEnabled = rt.cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled
	data.Retention = rt.cfg.Server.Backup.Retention
	data.RestoreLimits = rt.cfg.Server.Restore
	data.EncryptionActive = rt.cfg.Server.Backup.Encryption.Password != ""
	if data.DailySchedule == "" {
		data.DailySchedule = "0 2 * * *"
	}
	for _, backup := range backups {
		data.Backups = append(data.Backups, backupView{
			ID:          backup.ID,
			Filename:    backup.Filename,
			Size:        backup.Size,
			SizeDisplay: commonformat.Size(uint64(max(backup.Size, 0)), data.Lang, commonformat.Translate(data.T)),
			CreatedAt:   backup.CreatedAt,
			Type:        backup.Type,
		})
	}
	return data, true
}

func (rt *Router) createAdminBackup(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("action") == "save" {
		rt.saveAdminBackupSettings(w, r)
		return
	}
	if r.FormValue("action") == "verify" {
		rt.verifyAdminBackup(w, r)
		return
	}
	if _, err := rt.backupService.CreateBackup("manual"); err != nil {
		http.Error(w, "Could not create backup", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/backup?created=1", http.StatusSeeOther)
}

func (rt *Router) verifyAdminBackup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.verify_failed")
		return
	}
	filename := strings.TrimSpace(r.FormValue("backup_filename"))
	password := r.FormValue("backup_password")
	requiresPassword, checkErr := rt.backupTestRequiresPassword(filename)
	if checkErr != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.verify_failed")
		return
	}
	if requiresPassword && password == "" {
		rt.renderAdminBackupError(w, r, "admin.backup.password_required_for_test")
		return
	}
	results, err := rt.backupService.TestBackup(filename, password)
	data, ok := rt.adminBackupPageData(w, r)
	if !ok {
		return
	}
	data.BackupTestResults = results
	if err != nil {
		log.Printf("backup verification failed: %v", err)
		data.FlashError = data.T("admin.backup.verify_failed")
	} else {
		data.FlashSuccess = data.T("admin.backup.verified")
	}
	renderTemplate(w, "admin_backup", data)
}

func (rt *Router) backupTestRequiresPassword(filename string) (bool, error) {
	if filename != "" {
		return strings.HasSuffix(filename, ".enc"), nil
	}
	newest, err := rt.backupService.NewestFullBackup()
	if err != nil {
		return false, err
	}
	if strings.HasSuffix(newest.Filename, ".enc") {
		return true, nil
	}
	backups, err := rt.backupService.ListBackups()
	if err != nil {
		return false, err
	}
	for _, backup := range backups {
		if backup.Type == "incremental" && strings.HasSuffix(backup.Filename, ".enc") {
			return true, nil
		}
	}
	return false, nil
}

func (rt *Router) testBackupAPI(w http.ResponseWriter, r *http.Request) {
	var request struct {
		BackupFile string `json:"backup_file"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid backup test request")
		return
	}
	request.BackupFile = strings.TrimSpace(request.BackupFile)
	requiresPassword, err := rt.backupTestRequiresPassword(request.BackupFile)
	if err != nil {
		respondAPIError(w, http.StatusBadRequest, "BACKUP_NOT_FOUND", err.Error())
		return
	}
	if requiresPassword && request.Password == "" {
		respondAPIError(w, http.StatusBadRequest, "PASSWORD_REQUIRED", "Enter the backup password")
		return
	}
	results, err := rt.backupService.TestBackup(request.BackupFile, request.Password)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "data": map[string]any{"results": results}, "error": map[string]string{"code": "BACKUP_VERIFICATION_FAILED", "message": err.Error()}})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"results": results}})
}

func (rt *Router) saveAdminBackupSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	dailySchedule := strings.TrimSpace(r.FormValue("daily_schedule"))
	if err := scheduler.ValidateSchedule(dailySchedule); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid_schedule")
		return
	}
	retention := config.BackupRetentionConfig{}
	var err error
	if retention.MaxBackups, err = backupSettingInt(r, "max_backups", 1, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	if retention.KeepWeekly, err = backupSettingInt(r, "keep_weekly", 0, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	if retention.KeepMonthly, err = backupSettingInt(r, "keep_monthly", 0, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	if retention.KeepYearly, err = backupSettingInt(r, "keep_yearly", 0, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	retention.MaxTotalSize = strings.TrimSpace(r.FormValue("max_total_size"))
	if !validBackupSizeLimit(retention.MaxTotalSize, true) {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	restore := config.RestoreConfig{MaxArchiveSize: strings.TrimSpace(r.FormValue("max_archive_size")), MaxExpandedSize: strings.TrimSpace(r.FormValue("max_expanded_size")), MaxFileSize: strings.TrimSpace(r.FormValue("max_file_size"))}
	if !validBackupSizeLimit(restore.MaxArchiveSize, false) || !validBackupSizeLimit(restore.MaxExpandedSize, false) || !validBackupSizeLimit(restore.MaxFileSize, false) {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	if restore.MaxFiles, err = backupSettingInt(r, "max_files", 1, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	if restore.MaxRatio, err = backupSettingInt(r, "max_ratio", 1, int(^uint(0)>>1)); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	password := r.FormValue("encryption_password")
	if password != r.FormValue("encryption_password_confirm") {
		rt.renderAdminBackupError(w, r, "admin.backup.password_mismatch")
		return
	}
	encryptionEnabled, err := config.ParseBool(r.FormValue("encryption_enabled"), false)
	if err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	dailyEnabled, err := config.ParseBool(r.FormValue("daily_enabled"), false)
	if err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	hourlyEnabled, err := config.ParseBool(r.FormValue("hourly_enabled"), false)
	if err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	confirmHigh, err := config.ParseBool(r.FormValue("confirm_high"), false)
	if err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.invalid")
		return
	}
	oldPassword := rt.cfg.Server.Backup.Encryption.Password
	if encryptionEnabled && password == "" && oldPassword == "" {
		rt.renderAdminBackupError(w, r, "admin.backup.password_required")
		return
	}
	if !encryptionEnabled {
		if rt.cfg.Server.Compliance.Enabled() {
			rt.renderAdminBackupError(w, r, "admin.backup.encryption_required")
			return
		}
		if compliance, err := rt.db.GetSetting("backup_compliance_enabled"); err == nil {
			if required, parseErr := config.ParseBool(compliance, false); parseErr == nil && required {
				rt.renderAdminBackupError(w, r, "admin.backup.encryption_required")
				return
			}
		}
	}
	if backupRetentionNeedsConfirmation(retention) && !confirmHigh {
		rt.renderBackupRetentionConfirmation(w, r, retention)
		return
	}
	newPassword := oldPassword
	if password != "" {
		newPassword = password
	}
	if !encryptionEnabled {
		newPassword = ""
	}
	if newPassword != oldPassword {
		if err := config.SaveBackupEncryptionPassword(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey, newPassword); err != nil {
			rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
			return
		}
	}

	oldTask, hadTask := rt.cfg.Server.Scheduler.Tasks["backup_daily"]
	oldHourlyTask, hadHourlyTask := rt.cfg.Server.Scheduler.Tasks["backup_hourly"]
	oldRetention, oldRestore := rt.cfg.Server.Backup.Retention, rt.cfg.Server.Restore
	oldEncryption := rt.cfg.Server.Backup.Encryption
	if rt.cfg.Server.Scheduler.Tasks == nil {
		rt.cfg.Server.Scheduler.Tasks = make(map[string]config.SchedulerTaskConfig)
	}
	task := rt.cfg.Server.Scheduler.Tasks["backup_daily"]
	task.Enabled = dailyEnabled
	task.Schedule = dailySchedule
	rt.cfg.Server.Scheduler.Tasks["backup_daily"] = task
	hourlyTask := rt.cfg.Server.Scheduler.Tasks["backup_hourly"]
	if hourlyTask.Schedule == "" {
		hourlyTask.Schedule = "@hourly"
	}
	hourlyTask.Enabled = hourlyEnabled
	rt.cfg.Server.Scheduler.Tasks["backup_hourly"] = hourlyTask
	rt.cfg.Server.Backup.Retention = retention
	rt.cfg.Server.Restore = restore
	rt.cfg.Server.Backup.Encryption.Password = newPassword
	rt.cfg.Server.Backup.Encryption.Enabled = newPassword != ""
	if err := rt.cfg.Save(); err != nil {
		rt.rollbackAdminBackupSettings(oldTask, hadTask, oldHourlyTask, hadHourlyTask, oldRetention, oldRestore, oldEncryption, oldPassword)
		rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
		return
	}
	if rt.taskScheduler != nil {
		if err := rt.taskScheduler.UpdateTaskSchedule("backup_daily", dailySchedule); err != nil {
			rt.rollbackAdminBackupSettings(oldTask, hadTask, oldHourlyTask, hadHourlyTask, oldRetention, oldRestore, oldEncryption, oldPassword)
			_ = rt.cfg.Save()
			rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
			return
		}
		if task.Enabled {
			err = rt.taskScheduler.EnableTask("backup_daily")
		} else {
			err = rt.taskScheduler.DisableTask("backup_daily")
		}
		if err != nil {
			rt.rollbackAdminBackupSettings(oldTask, hadTask, oldHourlyTask, hadHourlyTask, oldRetention, oldRestore, oldEncryption, oldPassword)
			_ = rt.cfg.Save()
			rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
			return
		}
		if err := rt.taskScheduler.UpdateTaskSchedule("backup_hourly", hourlyTask.Schedule); err != nil {
			rt.rollbackAdminBackupSettings(oldTask, hadTask, oldHourlyTask, hadHourlyTask, oldRetention, oldRestore, oldEncryption, oldPassword)
			_ = rt.cfg.Save()
			rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
			return
		}
		if hourlyTask.Enabled {
			err = rt.taskScheduler.EnableTask("backup_hourly")
		} else {
			err = rt.taskScheduler.DisableTask("backup_hourly")
		}
		if err != nil {
			rt.rollbackAdminBackupSettings(oldTask, hadTask, oldHourlyTask, hadHourlyTask, oldRetention, oldRestore, oldEncryption, oldPassword)
			_ = rt.cfg.Save()
			rt.renderAdminBackupError(w, r, "admin.backup.save_failed")
			return
		}
	}
	http.Redirect(w, r, rt.adminBase()+"/backup?saved=1", http.StatusSeeOther)
}

func backupRetentionNeedsConfirmation(retention config.BackupRetentionConfig) bool {
	return retention.MaxBackups > 7 || retention.KeepWeekly > 8 || retention.KeepMonthly > 12 || retention.KeepYearly > 2
}

func (rt *Router) renderBackupRetentionConfirmation(w http.ResponseWriter, r *http.Request, retention config.BackupRetentionConfig) {
	data, ok := rt.adminBackupPageData(w, r)
	if !ok {
		return
	}
	data.DailyEnabled = config.IsTruthy(r.FormValue("daily_enabled"))
	data.HourlyEnabled = config.IsTruthy(r.FormValue("hourly_enabled"))
	data.DailySchedule = strings.TrimSpace(r.FormValue("daily_schedule"))
	data.Retention = retention
	data.RestoreLimits = config.RestoreConfig{
		MaxArchiveSize:  strings.TrimSpace(r.FormValue("max_archive_size")),
		MaxExpandedSize: strings.TrimSpace(r.FormValue("max_expanded_size")),
		MaxFiles:        parseBackupFormInt(r, "max_files"), MaxFileSize: strings.TrimSpace(r.FormValue("max_file_size")),
		MaxRatio: parseBackupFormInt(r, "max_ratio"),
	}
	data.EncryptionActive = config.IsTruthy(r.FormValue("encryption_enabled"))
	data.ConfirmHighRetention = true
	data.FlashError = data.T("admin.backup.confirm_retention")
	renderTemplate(w, "admin_backup", data)
}

func parseBackupFormInt(r *http.Request, name string) int {
	value, _ := strconv.Atoi(r.FormValue(name))
	return value
}

func (rt *Router) rollbackAdminBackupSettings(task config.SchedulerTaskConfig, hadTask bool, hourlyTask config.SchedulerTaskConfig, hadHourlyTask bool, retention config.BackupRetentionConfig, restore config.RestoreConfig, encryption config.BackupEncryptionConfig, password string) {
	if !hadTask {
		delete(rt.cfg.Server.Scheduler.Tasks, "backup_daily")
	} else {
		rt.cfg.Server.Scheduler.Tasks["backup_daily"] = task
	}
	if hadHourlyTask {
		rt.cfg.Server.Scheduler.Tasks["backup_hourly"] = hourlyTask
	} else {
		delete(rt.cfg.Server.Scheduler.Tasks, "backup_hourly")
	}
	rt.cfg.Server.Backup.Retention = retention
	rt.cfg.Server.Restore = restore
	rt.cfg.Server.Backup.Encryption = encryption
	if err := config.SaveBackupEncryptionPassword(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey, password); err != nil {
		log.Printf("could not restore prior backup encryption secret after config save failure: %v", err)
	}
	if rt.taskScheduler != nil && hadTask {
		if err := rt.taskScheduler.UpdateTaskSchedule("backup_daily", task.Schedule); err != nil {
			log.Printf("could not restore prior daily backup schedule: %v", err)
		}
		if task.Enabled {
			if err := rt.taskScheduler.EnableTask("backup_daily"); err != nil {
				log.Printf("could not restore prior daily backup enabled state: %v", err)
			}
		} else if err := rt.taskScheduler.DisableTask("backup_daily"); err != nil {
			log.Printf("could not restore prior daily backup enabled state: %v", err)
		}
		if hourlyTask.Schedule != "" {
			if err := rt.taskScheduler.UpdateTaskSchedule("backup_hourly", hourlyTask.Schedule); err != nil {
				log.Printf("could not restore prior hourly backup schedule: %v", err)
			}
		}
		if hourlyTask.Enabled {
			if err := rt.taskScheduler.EnableTask("backup_hourly"); err != nil {
				log.Printf("could not restore prior hourly backup enabled state: %v", err)
			}
		} else if err := rt.taskScheduler.DisableTask("backup_hourly"); err != nil {
			log.Printf("could not restore prior hourly backup enabled state: %v", err)
		}
	}
}

func (rt *Router) renderAdminBackupError(w http.ResponseWriter, r *http.Request, key string) {
	rt.renderAdminBackupErrorStatus(w, r, key, http.StatusBadRequest)
}

func (rt *Router) renderAdminBackupErrorStatus(w http.ResponseWriter, r *http.Request, key string, status int) {
	w.WriteHeader(status)
	data, ok := rt.adminBackupPageData(w, r)
	if !ok {
		return
	}
	data.FlashError = data.T(key)
	renderTemplate(w, "admin_backup", data)
}

func backupSettingInt(r *http.Request, name string, minimum, maximum int) (int, error) {
	value, err := strconv.Atoi(r.FormValue(name))
	if err != nil || value < minimum || value > maximum {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return value, nil
}

func validBackupSizeLimit(value string, allowPercent bool) bool {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	if allowPercent {
		switch value {
		case "0", "FALSE", "NO", "NONE", "DISABLE", "DISABLED", "OFF":
			return true
		}
	}
	if value == "0" && allowPercent {
		return true
	}
	if allowPercent && strings.HasSuffix(value, "%") {
		percentage, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
		return err == nil && percentage >= 1 && percentage <= 100
	}
	for _, suffix := range []string{"TIB", "TB", "T", "GIB", "GB", "G", "MIB", "MB", "M", "KIB", "KB", "K", "B"} {
		if strings.HasSuffix(value, suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	return err == nil && number > 0
}

func (rt *Router) adminBase() string {
	return "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
}

func (rt *Router) listBackupsAPI(w http.ResponseWriter, r *http.Request) {
	backups, err := rt.backupService.ListBackups()
	if err != nil {
		http.Error(w, "Could not list backups", http.StatusInternalServerError)
		return
	}
	respondJSON(w, http.StatusOK, backups)
}

func (rt *Router) createBackupAPI(w http.ResponseWriter, r *http.Request) {
	backup, err := rt.backupService.CreateBackup("manual")
	if err != nil {
		http.Error(w, "Could not create backup", http.StatusInternalServerError)
		return
	}
	respondJSON(w, http.StatusCreated, backup)
}

func (rt *Router) getBackupAPI(w http.ResponseWriter, r *http.Request) {
	_, backup, err := rt.backupByID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	respondJSON(w, http.StatusOK, backup)
}

func (rt *Router) deleteBackupAPI(w http.ResponseWriter, r *http.Request) {
	path, _, err := rt.backupByID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := os.Remove(path); err != nil {
		http.Error(w, "Could not delete backup", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) downloadBackupAPI(w http.ResponseWriter, r *http.Request) {
	path, backup, err := rt.backupByID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+strings.ReplaceAll(backup.Filename, "\"", "")+"\"")
	http.ServeFile(w, r, path)
}

func (rt *Router) restoreBackupAPI(w http.ResponseWriter, r *http.Request) {
	var request struct {
		BackupFile              string `json:"backup_file"`
		Confirmation            string `json:"confirm"`
		Password                string `json:"password"`
		ScheduledBackupPassword string `json:"scheduled_backup_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil {
		message := rt.i18n.Translate("admin.backup.restore.invalid_request", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", message)
		return
	}
	if request.Confirmation != "RESTORE" {
		message := rt.i18n.Translate("admin.backup.restore.confirm", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", message)
		return
	}
	if request.BackupFile == "" {
		message := rt.i18n.Translate("admin.backup.restore.invalid_request", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", message)
		return
	}
	if _, _, err := rt.backupByID(request.BackupFile); err != nil {
		message := rt.i18n.Translate("errors.page.404", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", message)
		return
	}
	if strings.HasSuffix(request.BackupFile, ".enc") && request.Password == "" {
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Encrypted backup requires password")
		return
	}
	if strings.HasSuffix(request.BackupFile, ".enc") && request.ScheduledBackupPassword == "" {
		respondAPIError(w, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "Encrypted backup restore requires a scheduled-backup password")
		return
	}
	if _, err := rt.backupService.VerifyBackup(request.BackupFile, request.Password); err != nil {
		message := rt.i18n.Translate("admin.backup.restore.invalid_request", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", message)
		return
	}
	if rt.requestRestore == nil {
		message := rt.i18n.Translate("errors.page.503", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusServiceUnavailable, "MAINTENANCE", message)
		return
	}
	if err := rt.enterRestoreMaintenance(); err != nil {
		message := rt.i18n.Translate("errors.page.500", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", message)
		return
	}
	if err := rt.requestRestore(request.BackupFile, request.Password, request.ScheduledBackupPassword); err != nil {
		rt.leaveRestoreMaintenance()
		message := rt.i18n.Translate("errors.page.503", rt.i18n.DetectLanguage(r))
		respondAPIError(w, http.StatusServiceUnavailable, "MAINTENANCE", message)
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"status": "accepted"}})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (rt *Router) SetRestoreRequester(request func(filename, password, scheduledPassword string) error) {
	rt.requestRestore = request
}

func (rt *Router) restoreBackupWeb(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.invalid_request")
		return
	}
	filename := strings.TrimSpace(r.FormValue("backup_file"))
	if r.FormValue("confirm") != "RESTORE" || filename == "" {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.confirm")
		return
	}
	if _, _, err := rt.backupByID(filename); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.invalid_request")
		return
	}
	password := r.FormValue("password")
	scheduledPassword := r.FormValue("scheduled_backup_password")
	if strings.HasSuffix(filename, ".enc") && password == "" {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.invalid_request")
		return
	}
	if strings.HasSuffix(filename, ".enc") && scheduledPassword == "" {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.invalid_request")
		return
	}
	if _, err := rt.backupService.VerifyBackup(filename, password); err != nil {
		rt.renderAdminBackupError(w, r, "admin.backup.restore.invalid_request")
		return
	}
	if rt.requestRestore == nil {
		rt.renderAdminBackupErrorStatus(w, r, "errors.page.503", http.StatusServiceUnavailable)
		return
	}
	if err := rt.enterRestoreMaintenance(); err != nil {
		rt.renderAdminBackupErrorStatus(w, r, "errors.page.500", http.StatusInternalServerError)
		return
	}
	if err := rt.requestRestore(filename, password, scheduledPassword); err != nil {
		rt.leaveRestoreMaintenance()
		rt.renderAdminBackupErrorStatus(w, r, "errors.page.503", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	data, ok := rt.adminBackupPageData(w, r)
	if !ok {
		return
	}
	data.FlashSuccess = data.T("admin.backup.restore.accepted")
	renderTemplate(w, "admin_backup", data)
}

func (rt *Router) enterRestoreMaintenance() error {
	maintenance := server.NewMaintenanceMode(rt.db)
	if err := maintenance.Enable("Backup restore in progress"); err != nil {
		return err
	}
	if err := rt.db.SetSetting("maintenance_reason", "backup_restore"); err != nil {
		_ = maintenance.Disable()
		return err
	}
	if err := rt.db.SetSetting("maintenance_since", time.Now().UTC().Format(time.RFC3339)); err != nil {
		_ = maintenance.Disable()
		return err
	}
	rt.maintenanceActive.Store(true)
	return nil
}

func (rt *Router) leaveRestoreMaintenance() {
	_ = server.NewMaintenanceMode(rt.db).Disable()
	rt.maintenanceActive.Store(false)
}

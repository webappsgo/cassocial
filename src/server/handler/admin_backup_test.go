package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	commonformat "github.com/webappsgo/cassocial/src/common/format"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
)

func TestAdminBackupPageRendersCreateAndExistingBackups(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/server/administration/backup", nil)
	response := httptest.NewRecorder()
	router.serveAdminBackup(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Backups", "Create backup", backup.Filename, "Available backups"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("backup page missing %q", expected)
		}
	}
	if backup.Size <= 0 {
		t.Fatalf("created backup has invalid size %d", backup.Size)
	}
	base := newBaseData(router, request)
	expectedSize := commonformat.Size(uint64(backup.Size), base.Lang, commonformat.Translate(base.T))
	if !strings.Contains(response.Body.String(), `data-size-bytes="`+strconv.FormatInt(backup.Size, 10)+`">`+expectedSize+`</td>`) {
		t.Fatalf("backup page did not render the localized size %q", expectedSize)
	}
	for _, expected := range []string{`action="/server/administration/backup/restore"`, `name="backup_file"`, `name="password"`, `name="scheduled_backup_password"`, `name="confirm"`, `name="csrf_token"`, `pattern="RESTORE"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("backup page restore form missing %q", expected)
		}
	}
}

func TestAdminBackupPageVerifiesBackupWithoutRestoring(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"verify"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.createAdminBackup(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "Backup verification passed.") || !strings.Contains(response.Body.String(), backup.Filename) {
		t.Fatalf("verify response did not report the selected backup: %s", response.Body.String())
	}
}

func TestAdminBackupPageRequiresPasswordForEncryptedVerification(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := router.backupService.CreateBackupEncrypted("manual", "backup test secret")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"verify"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.createAdminBackup(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Enter the backup password") {
		t.Fatalf("verify status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestBackupAPICreatesAndListsRealBackup(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	created := httptest.NewRecorder()
	router.createBackupAPI(created, httptest.NewRequest("POST", "/api/v1/server/administration/backup", nil))
	if created.Code != 201 {
		t.Fatalf("create status = %d, body = %s", created.Code, created.Body.String())
	}
	var backup service.Backup
	if err := json.Unmarshal(created.Body.Bytes(), &backup); err != nil {
		t.Fatal(err)
	}
	if backup.ID == "" || backup.ID != backup.Filename {
		t.Fatalf("backup ID = %q, filename = %q", backup.ID, backup.Filename)
	}
	listed := httptest.NewRecorder()
	router.listBackupsAPI(listed, httptest.NewRequest("GET", "/api/v1/server/administration/backup", nil))
	if listed.Code != 200 || !strings.Contains(listed.Body.String(), backup.ID) {
		t.Fatalf("list status = %d, body = %s", listed.Code, listed.Body.String())
	}
}

func TestBackupTestAPIReportsVerificationResultsAndRequiresEncryptedPassword(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"backup_file": backup.Filename})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/test", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	router.testBackupAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"passed":true`) || !strings.Contains(response.Body.String(), `"checks":[`) || !strings.Contains(response.Body.String(), `"files":[`) || !strings.Contains(response.Body.String(), backup.Filename) {
		t.Fatalf("backup test API response = %d %s", response.Code, response.Body.String())
	}

	encrypted, err := router.backupService.CreateBackupEncrypted("manual", "backup test secret")
	if err != nil {
		t.Fatal(err)
	}
	body, err = json.Marshal(map[string]string{"backup_file": encrypted.Filename})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/test", strings.NewReader(string(body)))
	response = httptest.NewRecorder()
	router.testBackupAPI(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "PASSWORD_REQUIRED") {
		t.Fatalf("encrypted backup test without password = %d %s", response.Code, response.Body.String())
	}
}

func TestRestoreBackupAPIValidatesAndQueuesLiveRestore(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	var queued server.RestoreRequest
	router.SetRestoreRequester(func(filename, password, scheduledPassword string) error {
		queued = server.RestoreRequest{Filename: filename, Password: password}
		queued.ScheduledBackupPassword = scheduledPassword
		return nil
	})
	body, err := json.Marshal(map[string]string{"backup_file": backup.Filename, "confirm": "RESTORE"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	router.restoreBackupAPI(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restore status = %d, body = %s", response.Code, response.Body.String())
	}
	if queued.Filename != backup.Filename || queued.Password != "" || queued.ScheduledBackupPassword != "" {
		t.Fatalf("queued restore = %#v", queued)
	}
	if !strings.Contains(response.Body.String(), `"status":"accepted"`) {
		t.Fatalf("restore response = %s, want accepted state", response.Body.String())
	}
	if enabled, err := router.db.GetSetting("maintenance_mode"); err != nil || !config.IsTruthy(enabled) {
		t.Fatalf("maintenance mode = %q, err=%v; want enabled", enabled, err)
	}
	router.leaveRestoreMaintenance()
	if enabled, err := router.db.GetSetting("maintenance_mode"); err != nil || config.IsTruthy(enabled) || router.maintenanceActive.Load() {
		t.Fatalf("maintenance mode after restore cleanup = %q, active=%v, err=%v", enabled, router.maintenanceActive.Load(), err)
	}
}

func TestRestoreBackupAPIRejectsMissingTypedConfirmation(t *testing.T) {
	router := newTestRouter(t)
	body := `{"backup_file":"backup.tar.gz","confirm":"restore"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(body))
	response := httptest.NewRecorder()
	router.restoreBackupAPI(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("restore response = %d %s, want typed-confirmation validation error", response.Code, response.Body.String())
	}
}

func TestSaveAdminBackupSettingsPersistsValidatedConfiguration(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"backup_daily": {Enabled: true, Schedule: "0 2 * * *"},
	}
	runtimeScheduler := scheduler.New()
	if err := runtimeScheduler.RegisterTask("backup_daily", "0 2 * * *", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := runtimeScheduler.RegisterTask("backup_hourly", "@hourly", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	router.SetScheduler(runtimeScheduler)
	form := url.Values{
		"action": {"save"}, "daily_enabled": {"on"}, "hourly_enabled": {"on"}, "daily_schedule": {"15 3 * * *"},
		"max_backups": {"3"}, "keep_weekly": {"2"}, "keep_monthly": {"4"}, "keep_yearly": {"1"}, "max_total_size": {"25%"},
		"max_archive_size": {"2G"}, "max_expanded_size": {"8G"}, "max_files": {"12000"}, "max_file_size": {"1G"}, "max_ratio": {"120"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminBackupSettings(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, body = %s", response.Code, response.Body.String())
	}
	if got := router.cfg.Server.Scheduler.Tasks["backup_daily"]; got.Schedule != "15 3 * * *" || !got.Enabled {
		t.Fatalf("daily task config = %+v", got)
	}
	if got := router.cfg.Server.Scheduler.Tasks["backup_hourly"]; got.Schedule != "@hourly" || !got.Enabled {
		t.Fatalf("hourly task config = %+v", got)
	}
	gotHourly, err := runtimeScheduler.GetTaskStatus("backup_hourly")
	if err != nil {
		t.Fatal(err)
	}
	if !gotHourly.Enabled {
		t.Fatal("runtime hourly task remained disabled")
	}
	if router.cfg.Server.Backup.Retention.MaxBackups != 3 || router.cfg.Server.Backup.Retention.KeepWeekly != 2 || router.cfg.Server.Restore.MaxRatio != 120 {
		t.Fatalf("saved backup/restore config = %+v / %+v", router.cfg.Server.Backup.Retention, router.cfg.Server.Restore)
	}
	data, err := os.ReadFile(filepath.Join(router.cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "max_backups: 3") || !strings.Contains(string(data), "max_archive_size: 2G") {
		t.Fatalf("server.yml did not persist backup settings: %s", data)
	}
}

func TestSaveAdminBackupSettingsStoresEncryptionPasswordOnlyInSecrets(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true, Schedule: "0 2 * * *"}}
	form := url.Values{
		"action": {"save"}, "daily_enabled": {"on"}, "daily_schedule": {"0 2 * * *"},
		"max_backups": {"1"}, "keep_weekly": {"0"}, "keep_monthly": {"0"}, "keep_yearly": {"0"}, "max_total_size": {"10%"},
		"max_archive_size": {"1G"}, "max_expanded_size": {"4G"}, "max_files": {"10000"}, "max_file_size": {"512M"}, "max_ratio": {"100"},
		"encryption_enabled": {"on"}, "encryption_password": {"secret backup password"}, "encryption_password_confirm": {"secret backup password"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminBackupSettings(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, body = %s", response.Code, response.Body.String())
	}
	password, err := config.LoadBackupEncryptionPassword(router.cfg.ConfigDir, router.cfg.Server.Security.EncryptionKey)
	if err != nil || password != "secret backup password" {
		t.Fatalf("loaded backup password = %q, err = %v", password, err)
	}
	for _, filename := range []string{"server.yml", "secrets.yml"} {
		data, err := os.ReadFile(filepath.Join(router.cfg.ConfigDir, filename))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), password) {
			t.Fatalf("%s contains plaintext backup password", filename)
		}
	}
}

func TestHighBackupRetentionRequiresExplicitConfirmation(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true, Schedule: "0 2 * * *"}}
	form := url.Values{
		"action": {"save"}, "daily_enabled": {"on"}, "daily_schedule": {"0 2 * * *"},
		"max_backups": {"8"}, "keep_weekly": {"0"}, "keep_monthly": {"0"}, "keep_yearly": {"0"}, "max_total_size": {"10%"},
		"max_archive_size": {"1G"}, "max_expanded_size": {"4G"}, "max_files": {"10000"}, "max_file_size": {"512M"}, "max_ratio": {"100"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminBackupSettings(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="confirm_high"`) || !strings.Contains(response.Body.String(), `value="8"`) {
		t.Fatalf("high retention confirmation response = %d, body = %s", response.Code, response.Body.String())
	}
	if router.cfg.Server.Backup.Retention.MaxBackups == 8 {
		t.Fatal("high retention setting was persisted before confirmation")
	}
	form.Set("confirm_high", "on")
	request = httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	router.saveAdminBackupSettings(response, request)
	if response.Code != http.StatusSeeOther || router.cfg.Server.Backup.Retention.MaxBackups != 8 {
		t.Fatalf("confirmed high retention = %d, status = %d", router.cfg.Server.Backup.Retention.MaxBackups, response.Code)
	}
}

func TestBackupAPIRetrievesDownloadsAndDeletesBackup(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	getRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/"+backup.ID, nil)
	getRequest.SetPathValue("id", backup.ID)
	getResponse := httptest.NewRecorder()
	router.getBackupAPI(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), backup.Filename) {
		t.Fatalf("get backup status = %d, body = %s", getResponse.Code, getResponse.Body.String())
	}
	downloadRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/"+backup.ID+"/download", nil)
	downloadRequest.SetPathValue("id", backup.ID)
	downloadResponse := httptest.NewRecorder()
	router.downloadBackupAPI(downloadResponse, downloadRequest)
	if downloadResponse.Code != http.StatusOK || downloadResponse.Header().Get("Content-Disposition") == "" || downloadResponse.Body.Len() == 0 {
		t.Fatalf("download status = %d, disposition = %q, bytes = %d", downloadResponse.Code, downloadResponse.Header().Get("Content-Disposition"), downloadResponse.Body.Len())
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/backup/"+backup.ID, nil)
	deleteRequest.SetPathValue("id", backup.ID)
	deleteResponse := httptest.NewRecorder()
	router.deleteBackupAPI(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	if _, err := os.Stat(filepath.Join(router.backupServiceDirectory(), backup.Filename)); !os.IsNotExist(err) {
		t.Fatalf("deleted backup still exists, stat err = %v", err)
	}
}

func TestRestoreBackupWebValidatesAndQueuesLiveRestore(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackup("manual")
	if err != nil {
		t.Fatal(err)
	}
	var queuedFilename string
	router.SetRestoreRequester(func(filename, password, scheduledPassword string) error {
		queuedFilename = filename
		if password != "" {
			t.Errorf("unexpected restore password %q", password)
		}
		return nil
	})
	form := url.Values{"backup_file": {backup.Filename}, "confirm": {"RESTORE"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.restoreBackupWeb(response, request)
	if response.Code != http.StatusAccepted || queuedFilename != backup.Filename {
		t.Fatalf("web restore status = %d, queued = %q, body = %s", response.Code, queuedFilename, response.Body.String())
	}
	if enabled, err := router.db.GetSetting("maintenance_mode"); err != nil || !config.IsTruthy(enabled) {
		t.Fatalf("maintenance mode = %q, err=%v; want enabled", enabled, err)
	}
}

func TestRollbackAdminBackupSettingsRestoresSchedulerAndLimits(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	router.cfg.Server.Security.EncryptionKey = make([]byte, 32)
	daily := config.SchedulerTaskConfig{Enabled: true, Schedule: "15 3 * * *"}
	hourly := config.SchedulerTaskConfig{Enabled: true, Schedule: "0 * * * *"}
	retention := config.BackupRetentionConfig{MaxBackups: 4, KeepWeekly: 2, MaxTotalSize: "10G"}
	restore := config.RestoreConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 1000, MaxFileSize: "512M", MaxRatio: 100}
	encryption := config.BackupEncryptionConfig{Enabled: true, Password: "old-password"}
	router.cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"backup_daily": {Schedule: "changed"}, "backup_hourly": {Schedule: "changed"},
	}
	router.rollbackAdminBackupSettings(daily, true, hourly, true, retention, restore, encryption, "prior-secret")
	if router.cfg.Server.Scheduler.Tasks["backup_daily"] != daily || router.cfg.Server.Scheduler.Tasks["backup_hourly"] != hourly {
		t.Fatalf("scheduler tasks were not restored: %#v", router.cfg.Server.Scheduler.Tasks)
	}
	if router.cfg.Server.Backup.Retention != retention || router.cfg.Server.Restore != restore || router.cfg.Server.Backup.Encryption != encryption {
		t.Fatal("backup retention, restore limits, or encryption settings were not restored")
	}
	router.rollbackAdminBackupSettings(daily, false, hourly, false, retention, restore, encryption, "")
	if _, exists := router.cfg.Server.Scheduler.Tasks["backup_daily"]; exists {
		t.Fatal("daily task was not removed when no prior task existed")
	}
	if _, exists := router.cfg.Server.Scheduler.Tasks["backup_hourly"]; exists {
		t.Fatal("hourly task was not removed when no prior task existed")
	}
}

func TestRestoreBackupAPIRejectsInvalidRequestsAndUnavailableRestore(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	encrypted, err := router.backupService.CreateBackupEncrypted("manual", "backup-test-password")
	if err != nil {
		t.Fatal(err)
	}
	encode := func(file, confirm, password string) string {
		body := map[string]string{"backup_file": file, "confirm": confirm, "password": password}
		if password != "" {
			body["scheduled_backup_password"] = "scheduled-test-password"
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	tests := []struct {
		name      string
		body      string
		requester func(string, string, string) error
		status    int
		corrupt   bool
	}{
		{name: "malformed JSON", body: "{", status: http.StatusBadRequest},
		{name: "missing confirmation", body: encode(encrypted.Filename, "", ""), status: http.StatusBadRequest},
		{name: "missing filename", body: encode("", "RESTORE", ""), status: http.StatusBadRequest},
		{name: "unknown backup", body: encode("missing", "RESTORE", ""), status: http.StatusNotFound},
		{name: "encrypted backup without password", body: encode(encrypted.Filename, "RESTORE", ""), status: http.StatusBadRequest},
		{name: "encrypted backup without scheduled password", body: `{"backup_file":"` + encrypted.Filename + `","confirm":"RESTORE","password":"backup-test-password"}`, status: http.StatusBadRequest},
		{name: "restore requester unavailable", body: encode(encrypted.Filename, "RESTORE", "backup-test-password"), status: http.StatusServiceUnavailable},
		{name: "restore requester fails", body: encode(encrypted.Filename, "RESTORE", "backup-test-password"), requester: func(string, string, string) error { return errors.New("restore unavailable") }, status: http.StatusServiceUnavailable},
		{name: "corrupt backup", body: encode(encrypted.Filename, "RESTORE", "backup-test-password"), status: http.StatusBadRequest, corrupt: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router.requestRestore = test.requester
			if test.corrupt {
				if err := os.WriteFile(filepath.Join(router.backupServiceDirectory(), encrypted.Filename), []byte("invalid archive"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			router.restoreBackupAPI(response, request)
			if response.Code != test.status {
				t.Fatalf("restore status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestRestoreBackupWebRejectsInvalidRequestsAndUnavailableRestore(t *testing.T) {
	router := newTestRouter(t)
	if err := os.MkdirAll(filepath.Join(router.cfg.DataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := router.backupService.CreateBackupEncrypted("manual", "backup-test-password")
	if err != nil {
		t.Fatal(err)
	}
	form := func(filename, confirmation, password string) string {
		values := url.Values{"backup_file": {filename}, "confirm": {confirmation}, "password": {password}}
		if password != "" {
			values.Set("scheduled_backup_password", "scheduled-test-password")
		}
		return values.Encode()
	}
	tests := []struct {
		name      string
		body      string
		requester func(string, string, string) error
		status    int
		corrupt   bool
	}{
		{name: "malformed form", body: "backup_file=%zz", status: http.StatusBadRequest},
		{name: "missing confirmation", body: form(backup.Filename, "", ""), status: http.StatusBadRequest},
		{name: "unknown backup", body: form("missing", "RESTORE", ""), status: http.StatusBadRequest},
		{name: "encrypted backup without password", body: form(backup.Filename, "RESTORE", ""), status: http.StatusBadRequest},
		{name: "restore requester unavailable", body: form(backup.Filename, "RESTORE", "backup-test-password"), status: http.StatusServiceUnavailable},
		{name: "restore requester fails", body: form(backup.Filename, "RESTORE", "backup-test-password"), requester: func(string, string, string) error { return errors.New("restore unavailable") }, status: http.StatusServiceUnavailable},
		{name: "corrupt backup", body: form(backup.Filename, "RESTORE", "backup-test-password"), status: http.StatusBadRequest, corrupt: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router.requestRestore = test.requester
			if test.corrupt {
				if err := os.WriteFile(filepath.Join(router.backupServiceDirectory(), backup.Filename), []byte("invalid archive"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			request := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			router.restoreBackupWeb(response, request)
			if response.Code != test.status {
				t.Fatalf("web restore status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

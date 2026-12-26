package scheduler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

// newTestDB creates an in-memory SQLite DB for testing.
func newTestDB(t *testing.T) *store.DB {
	t.Helper()
	tmp := t.TempDir()
	db, err := store.ConnectWithDBDir("sqlite", filepath.Join(tmp, "test.db"), "", "", filepath.Join(tmp, "backup"))
	if err != nil {
		t.Fatalf("store.Connect() failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func createSchedulerTestUser(t *testing.T, db *store.DB, username string) string {
	t.Helper()
	user := &store.User{Username: username, Email: username + "@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return user.ID
}

// newTestConfig creates a minimal config suitable for scheduler task tests.
func newTestConfig() *config.Config {
	cfg := &config.Config{}
	cfg.SSL.Enabled = false
	cfg.SSL.LetsEncrypt = false
	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"backup_daily": {Enabled: true, Schedule: "0 2 * * *"},
	}
	return cfg
}

func configureRequiredTaskHandlers(tasks *Tasks) {
	for _, name := range []string{"keyserver_retry", "contact_webhook_retry", "cve_update", "update_check", "ip_block_cleanup", "public_ip_refresh", "log_rotation", "healthcheck_self", "health_probe", "notification_queue"} {
		tasks.SetTaskHandler(name, func() error { return nil })
	}
}

// ---- NewTasks ----

func TestNewTasks_ReturnsNonNil(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()

	tasks := NewTasks(cfg, db)
	if tasks == nil {
		t.Fatal("NewTasks() returned nil")
	}
	if tasks.config != cfg {
		t.Error("NewTasks() did not store config reference")
	}
	if tasks.db != db {
		t.Error("NewTasks() did not store db reference")
	}
}

// ---- RegisterAllTasks ----

func TestRegisterAllTasks_RegistersRequiredTasks(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)
	s := New()

	if err := tasks.RegisterAllTasks(s); err != nil {
		t.Fatalf("RegisterAllTasks() returned error: %v", err)
	}

	listed := s.ListTasks()
	if len(listed) != 19 {
		t.Errorf("RegisterAllTasks() registered %d tasks, want 19", len(listed))
	}
	for _, task := range listed {
		if task.Name == "notification_queue" {
			if task.Schedule != "@every 1m" || task.TaskType != "global" {
				t.Fatalf("breach notification delivery task = %#v", task)
			}
			return
		}
	}
	t.Fatal("notification queue task was not registered")
}

func TestRegisterAllTasksAddsClusterPruneAsGlobalTask(t *testing.T) {
	tasks := NewTasks(newTestConfig(), newTestDB(t))
	configureRequiredTaskHandlers(tasks)
	tasks.SetTaskHandler("cluster_prune", func() error { return nil })
	scheduler := New()
	if err := tasks.RegisterAllTasks(scheduler); err != nil {
		t.Fatalf("RegisterAllTasks: %v", err)
	}
	for _, task := range scheduler.ListTasks() {
		if task.Name == "cluster_prune" {
			if task.Schedule != "@every 1m" || task.TaskType != "global" {
				t.Fatalf("cluster prune task = %#v", task)
			}
			return
		}
	}
	t.Fatal("cluster_prune task was not registered")
}

func TestRegisterAllTasksAddsClusterConfigSyncEveryFiveMinutes(t *testing.T) {
	tasks := NewTasks(newTestConfig(), newTestDB(t))
	configureRequiredTaskHandlers(tasks)
	tasks.SetTaskHandler("cluster_config_sync", func() error { return nil })
	scheduler := New()
	if err := tasks.RegisterAllTasks(scheduler); err != nil {
		t.Fatalf("RegisterAllTasks: %v", err)
	}
	for _, task := range scheduler.ListTasks() {
		if task.Name == "cluster_config_sync" {
			if task.Schedule != "@every 5m" || task.TaskType != "local" {
				t.Fatalf("cluster config sync task = %#v", task)
			}
			return
		}
	}
	t.Fatal("cluster_config_sync task was not registered")
}

func TestRegisterAllTasks_TaskNamesPresent(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)
	s := New()

	if err := tasks.RegisterAllTasks(s); err != nil {
		t.Fatalf("RegisterAllTasks() returned error: %v", err)
	}

	wantNames := []string{
		"ssl_renewal",
		"geoip_update",
		"security_cleanup",
		"keyserver_retry",
		"contact_webhook_retry",
		"cve_update",
		"update_check",
		"ip_block_cleanup",
		"public_ip_refresh",
		"log_rotation",
		"backup_daily",
		"backup_hourly",
		"session_cleanup",
		"token_cleanup",
		"privacy_request_cleanup",
		"privacy_request_worker",
		"notification_queue",
		"healthcheck_self",
		"health_probe",
	}
	for _, name := range wantNames {
		if _, err := s.GetTaskStatus(name); err != nil {
			t.Errorf("task %q not registered: %v", name, err)
		}
	}
	for _, name := range []string{"session_cleanup", "token_cleanup", "keyserver_retry"} {
		task, err := s.GetTaskStatus(name)
		if err != nil {
			continue
		}
		if task.Schedule != "@every 15m" {
			t.Errorf("task %q schedule = %q, want @every 15m", name, task.Schedule)
		}
	}
}

func TestProcessPrivacyRequestsBuildsExportAndDeletesAccount(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	exportUserID := createSchedulerTestUser(t, db, "privacy-worker-export")
	deleteUserID := createSchedulerTestUser(t, db, "privacy-worker-delete")
	for _, profile := range []struct{ id, owner, slug string }{
		{"privacy-profile-delete", deleteUserID, "privacy-delete"},
		{"privacy-profile-retain", exportUserID, "privacy-retain"},
	} {
		if _, err := db.ExecR(`INSERT INTO profiles (id, user_id, slug) VALUES (?, ?, ?)`, profile.id, profile.owner, profile.slug); err != nil {
			t.Fatal(err)
		}
		linkID := profile.id + "-link"
		if _, err := db.ExecR(`INSERT INTO links (id, profile_id, title, url, position) VALUES (?, ?, ?, ?, 0)`, linkID, profile.id, "Example", "https://example.invalid"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecR(`INSERT INTO profile_views (profile_id) VALUES (?)`, profile.id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecR(`INSERT INTO link_clicks (link_id) VALUES (?)`, linkID); err != nil {
			t.Fatal(err)
		}
	}
	cfg := newTestConfig()
	cfg.DataDir = t.TempDir()
	cfg.Server.Security.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	tasks := NewTasks(cfg, db)
	now := time.Now().UTC()
	proof := store.NewUUID()
	if err := db.SaveUserReauthenticationProof(proof, exportUserID, "export-binding", now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	export, err := db.RequestUserDataExport(context.Background(), exportUserID, proof, "export-binding", now)
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-26 * time.Hour)
	proof = store.NewUUID()
	if err := db.SaveUserReauthenticationProof(proof, deleteUserID, "delete-binding", old.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	deletion, err := db.RequestUserDataDeletion(context.Background(), deleteUserID, proof, "delete-binding", old)
	if err != nil {
		t.Fatal(err)
	}
	audited := make(map[string]store.UserDataRequest)
	auditEvents := make(map[string]string)
	tasks.SetPrivacyAudit(func(request store.UserDataRequest, event string) error {
		audited[request.ID] = request
		auditEvents[request.ID] = event
		return nil
	})
	if err := tasks.ProcessPrivacyRequests(); err != nil {
		t.Fatalf("ProcessPrivacyRequests: %v", err)
	}
	ready, err := db.GetUserDataRequest(export.Request.ID, exportUserID)
	if err != nil || ready == nil || ready.Status != store.UserDataRequestReady {
		t.Fatalf("export status=%#v err=%v", ready, err)
	}
	plaintext, err := service.ReadEncryptedUserPrivacyExport(cfg.DataDir, cfg.Server.Security.EncryptionKey, ready.ID, ready.FilePath)
	if err != nil || !strings.Contains(string(plaintext), "privacy-worker-export") {
		t.Fatalf("read privacy export: err=%v payload=%s", err, plaintext)
	}
	var remaining int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, deleteUserID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted account count=%d err=%v", remaining, err)
	}
	for _, table := range []string{"profiles", "links", "profile_views", "link_clicks"} {
		if err := db.QueryRowR(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE %s = ?`, table, map[string]string{"profiles": "id", "links": "profile_id", "profile_views": "profile_id", "link_clicks": "link_id"}[table]), map[string]string{"profiles": "privacy-profile-delete", "links": "privacy-profile-delete", "profile_views": "privacy-profile-delete", "link_clicks": "privacy-profile-delete-link"}[table]).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("deleted account %s count=%d err=%v", table, remaining, err)
		}
	}
	if err := db.QueryRowR(`SELECT COUNT(*) FROM profiles WHERE id = ?`, "privacy-profile-retain").Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("other user's profile count=%d err=%v", remaining, err)
	}
	result, consumed, err := db.ConsumeUserDeletionStatusCapability(context.Background(), deletion.Request.ID, deletion.Capability, now.Add(time.Second))
	if err != nil || !consumed || result == nil || result.Status != store.UserDataRequestCompleted {
		t.Fatalf("deletion result=%#v consumed=%t err=%v", result, consumed, err)
	}
	if auditEvents[export.Request.ID] != "compliance.data_export_completed" || auditEvents[deletion.Request.ID] != "compliance.data_deletion_completed" {
		t.Fatalf("privacy audit events=%v", auditEvents)
	}
	if audited[deletion.Request.ID].DeletedCount < 1 || audited[deletion.Request.ID].AnonymizedCount != 0 {
		t.Fatalf("privacy deletion audit counts=%#v", audited[deletion.Request.ID])
	}
}

// ---- CheckCertificateRenewal ----

func TestCheckCertificateRenewal_SSLDisabled(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	cfg.SSL.Enabled = false
	tasks := NewTasks(cfg, db)

	if err := tasks.CheckCertificateRenewal(); err != nil {
		t.Errorf("CheckCertificateRenewal(disabled) returned error: %v", err)
	}
}

func TestCheckCertificateRenewal_SSLEnabled(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	cfg.Server.SSL.Enabled = true
	tasks := NewTasks(cfg, db)
	called := false
	tasks.SetSSLRenewer(func() error { called = true; return nil })
	if err := tasks.CheckCertificateRenewal(); err != nil || !called {
		t.Errorf("CheckCertificateRenewal(enabled) returned error: %v", err)
	}
}

// ---- CleanupDatabase ----

func TestCleanupDatabase_WithMemoryDB(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	// Should not panic; may log an error if table doesn't exist yet.
	_ = tasks.CleanupDatabase()
}

func TestCleanupPrivacyRequestsRemovesExpiredExportBeforeMarkingIt(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	userID := createSchedulerTestUser(t, db, "cleanup-user")
	root := t.TempDir()
	cfg := newTestConfig()
	cfg.DataDir = root
	tasks := NewTasks(cfg, db)
	createdAt := time.Now().UTC().Add(-10 * 24 * time.Hour)
	if err := db.SaveUserReauthenticationProof("cleanup-proof", userID, "cleanup-binding", createdAt.Add(time.Hour)); err != nil {
		t.Fatalf("SaveUserReauthenticationProof: %v", err)
	}
	creation, err := db.RequestUserDataExport(context.Background(), userID, "cleanup-proof", "cleanup-binding", createdAt)
	if err != nil {
		t.Fatalf("RequestUserDataExport: %v", err)
	}
	claimed, err := db.ClaimPrivacyRequests(context.Background(), "cleanup-worker", createdAt.Add(time.Minute), 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimPrivacyRequests: jobs=%d err=%v", len(claimed), err)
	}
	exportDir := filepath.Join(root, "privacy", "exports")
	if err := os.MkdirAll(exportDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	exportPath := filepath.Join(exportDir, creation.Request.ID+".enc")
	if err := os.WriteFile(exportPath, []byte("encrypted export"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := db.MarkUserExportReady(context.Background(), creation.Request.ID, "cleanup-worker", exportPath, 16, createdAt.Add(2*time.Minute)); err != nil {
		t.Fatalf("MarkUserExportReady: %v", err)
	}
	if err := tasks.CleanupPrivacyRequests(); err != nil {
		t.Fatalf("CleanupPrivacyRequests: %v", err)
	}
	if _, err := os.Lstat(exportPath); !os.IsNotExist(err) {
		t.Fatalf("expired export remains or could not be inspected: %v", err)
	}
	request, err := db.GetUserDataRequest(creation.Request.ID, userID)
	if err != nil || request.Status != store.UserDataRequestExpired || request.FilePath != "" {
		t.Fatalf("expired request=%+v err=%v", request, err)
	}
}

// ---- CreateBackup ----

func TestCreateBackup_NoError(t *testing.T) {
	root := t.TempDir()
	cfg := newTestConfig()
	cfg.DataDir = filepath.Join(root, "data")
	cfg.ConfigDir = filepath.Join(root, "config")
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := store.Connect("sqlite", filepath.Join(cfg.DataDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tasks := NewTasks(cfg, db)

	if err := tasks.CreateBackup(); err != nil {
		t.Errorf("CreateBackup() returned error: %v", err)
	}
	backups, err := filepath.Glob(filepath.Join(cfg.DataDir, "backup", "cassocial_backup_????-??-??.tar.gz"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("automated backups = %v, err=%v; want one archive", backups, err)
	}
}

func TestCleanupSecurityReportsRemovesExpiredPreMigrationSnapshots(t *testing.T) {
	root := t.TempDir()
	backupDir := filepath.Join(root, "backup")
	db, err := store.ConnectWithDBDir("sqlite", filepath.Join(root, "server.db"), "", "", backupDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppSecret("cleanup-fixture", "value"); err != nil {
		t.Fatal(err)
	}
	cfg := newTestConfig()
	cfg.ConfigDir = root
	cfg.BackupDir = backupDir
	directory := filepath.Join(backupDir, "premigration")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	oldTimestamp := time.Now().UTC().Add(-8 * 24 * time.Hour).Format("20060102T150405Z")
	snapshotPath := filepath.Join(directory, "users.db."+oldTimestamp+".db")
	if err := os.WriteFile(snapshotPath, []byte("snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NewTasks(cfg, db).CleanupSecurityReports(); err != nil {
		t.Fatalf("CleanupSecurityReports: %v", err)
	}
	if _, err := os.Stat(snapshotPath); !os.IsNotExist(err) {
		t.Fatalf("expired pre-migration snapshot still exists, stat error=%v", err)
	}
}

// ---- CleanupSessions ----

func TestCleanupSessions_WithMemoryDB(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)

	// Should not panic; may return an error if table isn't migrated yet.
	_ = tasks.CleanupSessions()
}

func TestCleanupSessions_Success(t *testing.T) {
	tmp := t.TempDir()
	db, err := store.ConnectWithDBDir("sqlite", filepath.Join(tmp, "sessions.db"), "", "", filepath.Join(tmp, "backup"))
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	session := &store.WebSession{ID: "expired-session-row", Token: "expired-session-token", SubjectID: "user-1", SubjectType: "user", Username: "user", Role: "user", CreatedAt: time.Now().UTC().Add(-2 * time.Hour), ExpiresAt: time.Now().UTC().Add(-time.Hour), LastActivity: time.Now().UTC().Add(-2 * time.Hour)}
	if err := db.CreateWebSession(session); err != nil {
		t.Fatalf("CreateWebSession: %v", err)
	}

	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)

	if taskErr := tasks.CleanupSessions(); taskErr != nil {
		t.Errorf("CleanupSessions() with sessions table should return nil, got: %v", taskErr)
	}
	if _, err := db.GetWebSession(session.Token, session.SubjectType); err == nil {
		t.Fatal("CleanupSessions left the expired user session in the database")
	}
}

// ---- UpdateGeoIPDatabase ----

func TestUpdateGeoIPDatabase_InvokesConfiguredUpdater(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	called := false
	tasks.SetGeoIPUpdater(func() error { called = true; return nil })

	if err := tasks.UpdateGeoIPDatabase(); err != nil {
		t.Errorf("UpdateGeoIPDatabase() returned error: %v", err)
	}
	if !called {
		t.Fatal("GeoIP update handler did not invoke updater")
	}
}

func TestUpdateBlocklists_InvokesConfiguredUpdater(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	cfg.Server.Security.Blocklists.Enabled = true
	cfg.Server.Security.Blocklists.AutoUpdate = true
	tasks := NewTasks(cfg, db)
	called := false
	tasks.SetBlocklistUpdater(func() error { called = true; return nil })
	if err := tasks.UpdateBlocklists(); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("blocklist update handler did not invoke updater")
	}
	cfg.Server.Security.Blocklists.Enabled = false
	called = false
	if err := tasks.UpdateBlocklists(); err != nil || called {
		t.Fatalf("disabled blocklist update called=%v err=%v", called, err)
	}
}

// ---- RegisterAllTasks — error propagation ----

// errAfterN is a TaskRegistrar that succeeds for the first n calls then fails.
type errAfterN struct {
	n       int
	calls   int
	realSch *Scheduler
}

func (e *errAfterN) RegisterTask(name, schedule string, handler func() error) error {
	e.calls++
	if e.calls > e.n {
		return fmt.Errorf("injected error on call %d", e.calls)
	}
	return e.realSch.RegisterTask(name, schedule, handler)
}

// TestRegisterAllTasks_ErrorOnFirstTask verifies error propagation when the
// first RegisterTask call fails.
func TestRegisterAllTasks_ErrorOnFirstTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 0, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when first RegisterTask fails")
	}
}

// TestRegisterAllTasks_ErrorOnSecondTask verifies error propagation on the
// second RegisterTask call.
func TestRegisterAllTasks_ErrorOnSecondTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 1, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when second RegisterTask fails")
	}
}

// TestRegisterAllTasks_ErrorOnThirdTask verifies error propagation on call 3.
func TestRegisterAllTasks_ErrorOnThirdTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 2, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when third RegisterTask fails")
	}
}

// TestRegisterAllTasks_ErrorOnFourthTask verifies error propagation on call 4.
func TestRegisterAllTasks_ErrorOnFourthTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 3, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when fourth RegisterTask fails")
	}
}

// TestRegisterAllTasks_ErrorOnFifthTask verifies error propagation on call 5.
func TestRegisterAllTasks_ErrorOnFifthTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 4, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when fifth RegisterTask fails")
	}
}

// TestRegisterAllTasks_ErrorOnSixthTask verifies error propagation on call 6.
func TestRegisterAllTasks_ErrorOnSixthTask(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)

	mock := &errAfterN{n: 5, realSch: New()}
	err := tasks.RegisterAllTasks(mock)
	if err == nil {
		t.Error("RegisterAllTasks should return error when sixth RegisterTask fails")
	}
}

// ---- CleanupSessions — error path ----

func TestCleanupSessions_ErrorPath(t *testing.T) {
	// Use a fresh DB without schema initialization so the sessions table does not
	// exist, causing CleanupExpiredSessions to return a "no such table" error.
	tmp := t.TempDir()
	db, err := store.Connect("sqlite", tmp+"/noschema.db")
	if err != nil {
		t.Fatalf("store.Connect() failed: %v", err)
	}
	defer func() { _ = db.Close() }()
	// Deliberately do NOT call db.EnsureSchema() — sessions table absent.

	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)

	taskErr := tasks.CleanupSessions()
	if taskErr == nil {
		t.Error("CleanupSessions() with missing sessions table should return an error")
	}
}

// ---- CleanupDatabase propagates failures ----

func TestCleanupDatabase_ClosedDB_ReturnsError(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	_ = db.Close()

	err := tasks.CleanupDatabase()
	if err == nil {
		t.Error("CleanupDatabase() with closed DB should propagate the storage failure")
	}
}

// ---- GetTaskStatistics ----

func TestGetTaskStatistics_EmptyScheduler(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	s := New()

	stats := tasks.GetTaskStatistics(s)
	if stats == nil {
		t.Fatal("GetTaskStatistics() returned nil")
	}
	total, ok := stats["total_tasks"]
	if !ok {
		t.Fatal("GetTaskStatistics() missing 'total_tasks' key")
	}
	if total != 0 {
		t.Errorf("total_tasks = %v, want 0 for empty scheduler", total)
	}
}

func TestGetTaskStatistics_WithTasks(t *testing.T) {
	db := newTestDB(t)
	cfg := newTestConfig()
	tasks := NewTasks(cfg, db)
	configureRequiredTaskHandlers(tasks)
	s := New()

	if err := tasks.RegisterAllTasks(s); err != nil {
		t.Fatalf("RegisterAllTasks() failed: %v", err)
	}

	stats := tasks.GetTaskStatistics(s)
	if stats == nil {
		t.Fatal("GetTaskStatistics() returned nil")
	}

	total, ok := stats["total_tasks"]
	if !ok {
		t.Fatal("GetTaskStatistics() missing 'total_tasks' key")
	}
	if total.(int) != 19 {
		t.Errorf("total_tasks = %v, want 19", total)
	}

	taskList, ok := stats["tasks"]
	if !ok {
		t.Fatal("GetTaskStatistics() missing 'tasks' key")
	}
	taskSlice, ok := taskList.([]map[string]interface{})
	if !ok {
		t.Fatal("GetTaskStatistics() 'tasks' value is not []map[string]interface{}")
	}
	if len(taskSlice) != 19 {
		t.Errorf("tasks slice length = %d, want 19", len(taskSlice))
	}

	// Verify required fields are present in each task stat
	for i, task := range taskSlice {
		for _, field := range []string{"name", "schedule", "enabled", "last_run", "next_run", "run_count", "error_count", "last_error"} {
			if _, ok := task[field]; !ok {
				t.Errorf("task[%d] missing field %q", i, field)
			}
		}
	}
}

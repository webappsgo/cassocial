package scheduler

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

// Tasks holds all scheduled task implementations
type Tasks struct {
	config               *config.Config
	db                   *store.DB
	geoIPUpdater         func() error
	blocklistUpdater     func() error
	additionalHandlers   map[string]func() error
	sslRenewal           func() error
	privacyAudit         func(store.UserDataRequest, string) error
	moderationPurgeAudit func(string)
}

// SetGeoIPUpdater connects the scheduled update to the server-owned GeoIP service.
func (t *Tasks) SetGeoIPUpdater(updater func() error) { t.geoIPUpdater = updater }

// SetBlocklistUpdater connects the daily task to the server-owned blocklist state.
func (t *Tasks) SetBlocklistUpdater(updater func() error) { t.blocklistUpdater = updater }

// SetTaskHandler connects a task whose implementation is owned by another service.
func (t *Tasks) SetTaskHandler(name string, handler func() error) {
	if t.additionalHandlers == nil {
		t.additionalHandlers = make(map[string]func() error)
	}
	t.additionalHandlers[name] = handler
}

// SetSSLRenewer connects the scheduler to the server-owned certificate renewal manager.
func (t *Tasks) SetSSLRenewer(renewer func() error) { t.sslRenewal = renewer }

// SetPrivacyAudit connects privacy job completion events to the append-only audit log.
func (t *Tasks) SetPrivacyAudit(audit func(store.UserDataRequest, string) error) {
	t.privacyAudit = audit
}

func (t *Tasks) SetModerationPurgeAudit(audit func(string)) { t.moderationPurgeAudit = audit }

// NewTasks creates a new tasks instance
func NewTasks(cfg *config.Config, db *store.DB) *Tasks {
	return &Tasks{
		config: cfg,
		db:     db,
	}
}

// TaskRegistrar is the interface required by RegisterAllTasks.
// *Scheduler satisfies this interface; tests may substitute a mock.
type TaskRegistrar interface {
	RegisterTask(name, schedule string, handler func() error) error
}

// RegisterAllTasks registers all scheduled tasks
func (t *Tasks) RegisterAllTasks(scheduler TaskRegistrar) error {
	definitions := []struct {
		name, schedule, taskType string
		handler                  func() error
		skippable                bool
		register                 bool
	}{
		{"ssl_renewal", "0 3 * * *", "global", t.CheckCertificateRenewal, false, true},
		{"geoip_update", "0 3 * * 0", "global", t.UpdateGeoIPDatabase, true, true},
		{"blocklist_update", "0 4 * * *", "global", t.UpdateBlocklists, true, t.config.Server.Security.Blocklists.Enabled},
		{"security_cleanup", "30 3 * * *", "local", t.CleanupSecurityReports, false, true},
		{"keyserver_retry", "@every 15m", "global", t.additionalHandlers["keyserver_retry"], false, true},
		{"contact_webhook_retry", "@every 1m", "global", t.additionalHandlers["contact_webhook_retry"], false, true},
		{"cve_update", "0 5 * * *", "global", t.additionalHandlers["cve_update"], true, true},
		{"update_check", "0 6 * * *", "global", t.additionalHandlers["update_check"], true, true},
		{"session_cleanup", "@every 15m", "local", t.CleanupSessions, false, true},
		{"ip_block_cleanup", "@every 1m", "local", t.additionalHandlers["ip_block_cleanup"], false, true},
		{"token_cleanup", "@every 15m", "local", t.CleanupTokens, false, true},
		{"privacy_request_cleanup", "45 3 * * *", "global", t.CleanupPrivacyRequests, false, true},
		{"privacy_request_worker", "@every 1m", "global", t.ProcessPrivacyRequests, false, true},
		{"compliance_report_worker", "@every 1m", "global", t.additionalHandlers["compliance_report_worker"], false, t.additionalHandlers["compliance_report_worker"] != nil},
		{"notification_queue", "@every 1m", "global", t.additionalHandlers["notification_queue"], false, true},
		{"public_ip_refresh", "@every 12h", "global", t.additionalHandlers["public_ip_refresh"], true, true},
		{"custom_domain_ssl_renewal", "0 4 * * *", "global", t.additionalHandlers["custom_domain_ssl_renewal"], true, t.additionalHandlers["custom_domain_ssl_renewal"] != nil},
		{"custom_domain_verification", "*/15 * * * *", "global", t.additionalHandlers["custom_domain_verification"], true, t.additionalHandlers["custom_domain_verification"] != nil},
		{"custom_domain_cleanup", "0 5 * * *", "global", t.additionalHandlers["custom_domain_cleanup"], true, t.additionalHandlers["custom_domain_cleanup"] != nil},
		{"log_rotation", "0 0 * * *", "local", t.additionalHandlers["log_rotation"], false, true},
		{"backup_daily", "0 2 * * *", "local", t.CreateBackup, true, true},
		{"backup_hourly", "@hourly", "local", t.CreateHourlyBackup, true, true},
		{"healthcheck_self", "@every 5m", "local", t.additionalHandlers["healthcheck_self"], false, true},
		{"health_probe", "@every 30s", "local", t.additionalHandlers["health_probe"], false, true},
		{"tor_health", "@every 10m", "local", t.additionalHandlers["tor_health"], false, t.additionalHandlers["tor_health"] != nil},
		{"i2p_health", "@every 10m", "local", t.additionalHandlers["i2p_health"], false, t.config.Server.I2P.Enabled},
		{"cluster_heartbeat", "@every 30s", "local", t.additionalHandlers["cluster_heartbeat"], false, t.additionalHandlers["cluster_heartbeat"] != nil},
		{"cluster_config_sync", "@every 5m", "local", t.additionalHandlers["cluster_config_sync"], false, t.additionalHandlers["cluster_config_sync"] != nil},
		{"cluster_prune", "@every 1m", "global", t.additionalHandlers["cluster_prune"], false, t.additionalHandlers["cluster_prune"] != nil},
	}
	for _, definition := range definitions {
		if !definition.register {
			continue
		}
		if definition.handler == nil {
			return fmt.Errorf("required scheduler task %s has no handler", definition.name)
		}
		if err := t.registerConfiguredTask(scheduler, definition.name, definition.schedule, definition.taskType, definition.skippable, definition.handler); err != nil {
			return err
		}
	}
	return nil
}

// ProcessPrivacyRequests recovers abandoned claims and builds encrypted exports.
func (t *Tasks) ProcessPrivacyRequests() error {
	if t.config == nil || t.config.DataDir == "" || len(t.config.Server.Security.EncryptionKey) != 32 {
		return fmt.Errorf("privacy export storage is not configured")
	}
	now := time.Now().UTC()
	cleanupRows, err := t.db.ListDuePrivacyCleanup(context.Background(), now, 100)
	if err != nil {
		return fmt.Errorf("list due privacy cleanup: %w", err)
	}
	var cleanupErr error
	for _, item := range cleanupRows {
		_, err := t.db.ProcessPrivacyCleanupItem(context.Background(), item, t.config.Server.Security.EncryptionKey, now)
		if err != nil {
			if cleanupErr == nil {
				cleanupErr = err
			}
			continue
		}
	}
	if err := t.flushPrivacyDeletionAudits(); err != nil {
		return err
	}
	if _, err := t.db.RecoverAbandonedPrivacyRequests(context.Background(), time.Now().UTC()); err != nil {
		return fmt.Errorf("recover abandoned privacy requests: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "cassocial"
	}
	workerID := fmt.Sprintf("%s:%d", hostname, os.Getpid())
	requests, err := t.db.ClaimPrivacyRequests(context.Background(), workerID, time.Now().UTC(), 10)
	if err != nil {
		return fmt.Errorf("claim privacy requests: %w", err)
	}
	for _, request := range requests {
		if request.Kind == store.UserDataRequestDeletion {
			now := time.Now().UTC()
			err := t.db.CompleteUserDataDeletion(context.Background(), request.ID, workerID, func(tx *sql.Tx) (int64, error) {
				return t.db.DeleteUserOwnedRecordsTxWithCount(tx, request.UserID, request.ID)
			}, t.config.Server.Security.EncryptionKey, now)
			if err != nil {
				return fmt.Errorf("complete privacy deletion: %w", err)
			}
			continue
		}
		if request.Kind != store.UserDataRequestExport {
			return fmt.Errorf("unsupported privacy request kind")
		}
		payload, err := t.db.BuildUserPrivacyExport(request.UserID, time.Now().UTC())
		if err != nil {
			return fmt.Errorf("build privacy export: %w", err)
		}
		path, size, err := service.WriteEncryptedUserPrivacyExport(t.config.DataDir, t.config.Server.Security.EncryptionKey, request.ID, payload)
		if err != nil {
			return fmt.Errorf("write privacy export: %w", err)
		}
		if err := t.db.MarkUserExportReady(context.Background(), request.ID, workerID, path, size, time.Now().UTC()); err != nil {
			return fmt.Errorf("mark privacy export ready: %w", err)
		}
		request.Status = store.UserDataRequestReady
		request.FileSize = size
		request.UpdatedAt = time.Now().UTC()
		if t.privacyAudit != nil {
			if err := t.privacyAudit(request, "compliance.data_export_completed"); err != nil {
				return fmt.Errorf("audit user export completion: %w", err)
			}
		}
	}
	if err := t.flushPrivacyDeletionAudits(); err != nil {
		return err
	}
	return cleanupErr
}

func (t *Tasks) flushPrivacyDeletionAudits() error {
	if t.privacyAudit == nil {
		return nil
	}
	requests, err := t.db.PendingPrivacyDeletionAudits(100)
	if err != nil {
		return fmt.Errorf("list pending privacy deletion audit events: %w", err)
	}
	for _, request := range requests {
		if err := t.privacyAudit(request, "compliance.data_deletion_completed"); err != nil {
			return fmt.Errorf("write privacy deletion audit event: %w", err)
		}
		if err := t.db.MarkPrivacyDeletionAuditComplete(context.Background(), request.ID); err != nil {
			return err
		}
	}
	return nil
}

type taskPolicyRegistrar interface {
	SetTaskType(string, string) error
	SetTaskSkippable(string, bool) error
	SetTaskRetry(string, bool, time.Duration) error
	SetTaskTimeout(string, time.Duration) error
}

func (t *Tasks) registerConfiguredTask(registrar TaskRegistrar, name, defaultSchedule, taskType string, skippable bool, handler func() error) error {
	settings, configured := t.config.Server.Scheduler.Tasks[name]
	schedule := settings.Schedule
	if schedule == "" {
		schedule = defaultSchedule
	}
	if err := registrar.RegisterTask(name, schedule, handler); err != nil {
		return fmt.Errorf("register scheduler task %s: %w", name, err)
	}
	policy, supportsPolicy := registrar.(taskPolicyRegistrar)
	if supportsPolicy {
		if err := policy.SetTaskType(name, taskType); err != nil {
			return err
		}
		if err := policy.SetTaskSkippable(name, skippable); err != nil {
			return err
		}
		timeout := time.Hour
		if settings.Timeout != "" {
			parsed, err := time.ParseDuration(settings.Timeout)
			if err != nil || parsed <= 0 {
				return fmt.Errorf("scheduler task %s has an invalid timeout", name)
			}
			timeout = parsed
		}
		if err := policy.SetTaskTimeout(name, timeout); err != nil {
			return err
		}
		retryDelay := 5 * time.Minute
		if settings.RetryDelay != "" {
			parsed, err := time.ParseDuration(settings.RetryDelay)
			if err != nil || parsed <= 0 {
				return fmt.Errorf("scheduler task %s has an invalid retry delay", name)
			}
			retryDelay = parsed
		}
		if err := policy.SetTaskRetry(name, settings.RetryOnFail, retryDelay); err != nil {
			return err
		}
	}
	if skippable && configured && !settings.Enabled {
		if disabler, ok := registrar.(interface{ DisableTask(string) error }); ok {
			if err := disabler.DisableTask(name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Tasks) UpdateBlocklists() error {
	if !t.config.Server.Security.Blocklists.Enabled || !t.config.Server.Security.Blocklists.AutoUpdate || t.blocklistUpdater == nil {
		return nil
	}
	return t.blocklistUpdater()
}

// CheckCertificateRenewal checks if SSL certificates need renewal
func (t *Tasks) CheckCertificateRenewal() error {
	if !t.config.Server.SSL.Enabled {
		return nil
	}
	if t.sslRenewal == nil {
		return fmt.Errorf("SSL renewal manager is not configured")
	}
	return t.sslRenewal()
}

// CleanupDatabase performs database cleanup operations
func (t *Tasks) CleanupDatabase() error {
	if err := t.db.DeleteExpiredShortlinks(); err != nil {
		return fmt.Errorf("delete expired short links: %w", err)
	}
	if err := t.db.CleanupLearnedOrigins(time.Now()); err != nil {
		return fmt.Errorf("clean learned origins: %w", err)
	}
	return nil
}

// CreateBackup creates an automated backup
func (t *Tasks) CreateBackup() error {
	if _, err := service.NewBackupService(t.config, t.db).CreateScheduledBackups(); err != nil {
		return fmt.Errorf("create automated backup: %w", err)
	}
	return nil
}

func (t *Tasks) CreateHourlyBackup() error {
	if _, err := service.NewBackupService(t.config, t.db).CreateHourlyIncrementalBackup(); err != nil {
		return fmt.Errorf("create hourly incremental backup: %w", err)
	}
	return nil
}

// CleanupSessions removes expired sessions
func (t *Tasks) CleanupSessions() error {
	if err := t.db.CleanupExpiredSessions(); err != nil {
		return fmt.Errorf("failed to cleanup sessions: %w", err)
	}
	return nil
}

// CleanupTokens removes expired API credentials, CAPTCHA challenges, and delivery views.
func (t *Tasks) CleanupTokens() error {
	if _, err := t.db.CleanupExpiredTokens(context.Background(), time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to cleanup expired tokens and CAPTCHA challenges: %w", err)
	}
	if _, err := t.db.DeleteExpiredDeliveryViews(context.Background(), time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to cleanup expired delivery views: %w", err)
	}
	return nil
}

// CleanupPrivacyRequests removes expired encrypted exports before updating
// their state, then removes terminal request metadata past its retention.
func (t *Tasks) CleanupPrivacyRequests() error {
	if t.config == nil || t.config.DataDir == "" {
		return fmt.Errorf("cannot clean privacy exports: data directory is empty")
	}
	now := time.Now().UTC()
	exportDir := filepath.Join(t.config.DataDir, "privacy", "exports")
	for {
		exports, err := t.db.ListExpiredUserExports(now, 1000)
		if err != nil {
			return fmt.Errorf("list expired privacy exports: %w", err)
		}
		for _, export := range exports {
			if export.RequestID == "" || filepath.Clean(export.FilePath) != filepath.Join(exportDir, export.RequestID+".enc") {
				return fmt.Errorf("refusing to remove privacy export outside its managed path")
			}
			info, err := os.Lstat(export.FilePath)
			if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("inspect expired privacy export: %w", err)
			}
			if err == nil {
				if !info.Mode().IsRegular() {
					return fmt.Errorf("refusing to remove non-regular privacy export")
				}
				if err := os.Remove(export.FilePath); err != nil {
					return fmt.Errorf("remove expired privacy export: %w", err)
				}
			}
			if err := t.db.MarkUserExportExpired(context.Background(), export.RequestID, now); err != nil {
				return fmt.Errorf("mark privacy export expired: %w", err)
			}
		}
		if len(exports) < 1000 {
			break
		}
	}
	if _, err := t.db.DeleteTerminalUserDataRequests(context.Background(), now); err != nil {
		return fmt.Errorf("remove expired privacy request metadata: %w", err)
	}
	if err := t.db.DeleteExpiredUserActivity(now); err != nil {
		return fmt.Errorf("remove expired user activity: %w", err)
	}
	purged, err := t.db.PurgeModeratedUsers(now, 1000)
	if err != nil {
		return fmt.Errorf("purge moderated users: %w", err)
	}
	if t.moderationPurgeAudit != nil {
		for _, userID := range purged {
			t.moderationPurgeAudit(userID)
		}
	}
	return nil
}

// CleanupSecurityReports removes disclosed or rejected reports after the
// configured retention period; open reports are never purged.
func (t *Tasks) CleanupSecurityReports() error {
	if err := t.db.CheckDatabaseHealth(); err != nil {
		return fmt.Errorf("failed to check active database integrity and schema: %w", err)
	}
	if _, err := t.db.DeleteExpiredComplianceReports(context.Background(), time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to cleanup expired compliance reports: %w", err)
	}
	if err := t.db.CleanupPremigrationSnapshots(time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to cleanup pre-migration snapshots: %w", err)
	}
	if err := t.db.CleanupExpiredPreviousSecrets(time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to cleanup retired secret values: %w", err)
	}
	retentionDays := t.config.Server.Security.Reports.RetentionDays
	if retentionDays == 0 {
		retentionDays = 365
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	if err := t.db.DeleteExpiredSecurityReports(cutoff); err != nil {
		return fmt.Errorf("failed to cleanup expired security reports: %w", err)
	}
	if t.config.ConfigDir == "" {
		return fmt.Errorf("cannot clean retired PGP key: configuration directory is empty")
	}
	retiredKeyPath := filepath.Join(t.config.ConfigDir, "security", "pgp.priv.old.asc.enc")
	keyInfo, err := os.Lstat(retiredKeyPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect retired PGP key: %w", err)
	}
	if !keyInfo.Mode().IsRegular() {
		return fmt.Errorf("retired PGP key is not a regular file")
	}
	retiredAfter := time.Now().UTC().Add(-30 * 24 * time.Hour)
	if keyInfo.ModTime().After(retiredAfter) {
		return nil
	}
	if err := os.Remove(retiredKeyPath); err != nil {
		return fmt.Errorf("delete retired PGP key: %w", err)
	}
	return nil
}

// UpdateGeoIPDatabase downloads and updates GeoIP database
func (t *Tasks) UpdateGeoIPDatabase() error {
	if t.geoIPUpdater == nil {
		return fmt.Errorf("GeoIP updater is not configured")
	}
	return t.geoIPUpdater()
}

// GetTaskStatistics returns statistics about scheduled tasks
func (t *Tasks) GetTaskStatistics(scheduler *Scheduler) map[string]interface{} {
	tasks := scheduler.ListTasks()

	stats := make([]map[string]interface{}, 0, len(tasks))
	for _, task := range tasks {
		stats = append(stats, map[string]interface{}{
			"name":        task.Name,
			"schedule":    task.Schedule,
			"enabled":     task.Enabled,
			"last_run":    task.LastRun.Format(time.RFC3339),
			"next_run":    task.NextRun.Format(time.RFC3339),
			"run_count":   task.RunCount,
			"error_count": task.ErrorCount,
			"last_error":  task.LastError,
		})
	}

	return map[string]interface{}{
		"total_tasks": len(tasks),
		"tasks":       stats,
	}
}

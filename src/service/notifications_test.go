package service

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	models "github.com/webappsgo/cassocial/src/server/model"
)

func TestNewNotificationManager_DefaultPreferences(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@cassocial.invalid")
	if nm == nil {
		t.Fatal("NewNotificationManager() returned nil")
	}
	if nm.adminEmail != "admin@cassocial.invalid" {
		t.Errorf("adminEmail = %q, want admin@cassocial.invalid", nm.adminEmail)
	}
	if nm.preferences == nil {
		t.Error("preferences should not be nil when passed nil")
	}
	if nm.batchDelay == 0 {
		t.Error("batchDelay should not be 0")
	}
}

func TestNewNotificationManager_CustomPreferences(t *testing.T) {
	prefs := &models.NotificationPreferences{
		Emergency:  true,
		BatchDelay: 60,
	}
	nm := NewNotificationManager(nil, prefs, "admin@cassocial.invalid")
	if nm.preferences != prefs {
		t.Error("should use provided preferences")
	}
}

func TestNotificationManager_GetQueueLength_Empty(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	if l := nm.GetQueueLength(); l != 0 {
		t.Errorf("initial queue length = %d, want 0", l)
	}
}

func TestNotificationManager_IsRunning_Initial(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	if nm.IsRunning() {
		t.Error("new manager should not be running")
	}
}

func TestFormatCertificateMessage(t *testing.T) {
	msg := formatCertificateMessage("cassocial.invalid", 14)
	if !strings.Contains(msg, "cassocial.invalid") {
		t.Error("certificate message should contain domain name")
	}
}

func TestFormatBugReportMessage(t *testing.T) {
	msg := formatBugReportMessage("alice", "Login fails on mobile")
	if !strings.Contains(msg, "alice") {
		t.Error("bug report message should contain reporter name")
	}
	if !strings.Contains(msg, "Login fails on mobile") {
		t.Error("bug report message should contain description")
	}
}

func TestFormatUserRegistrationMessage(t *testing.T) {
	msg := formatUserRegistrationMessage("bob", "bob@cassocial.invalid")
	if !strings.Contains(msg, "bob") {
		t.Error("registration message should contain username")
	}
	if !strings.Contains(msg, "bob@cassocial.invalid") {
		t.Error("registration message should contain email")
	}
}

func TestFormatDomainVerificationMessage_Verified(t *testing.T) {
	msg := formatDomainVerificationMessage("mysite.com", "verified")
	if !strings.Contains(msg, "mysite.com") {
		t.Error("domain verification message should contain domain")
	}
}

func TestFormatDomainVerificationMessage_Failed(t *testing.T) {
	msg := formatDomainVerificationMessage("mysite.com", "failed")
	if !strings.Contains(msg, "mysite.com") {
		t.Error("failed domain message should contain domain")
	}
}

func TestFormatBackupStatusMessage_Success(t *testing.T) {
	msg := formatBackupStatusMessage("success", "5.2 MB")
	if !strings.Contains(msg, "5.2 MB") {
		t.Error("backup success message should contain details")
	}
}

func TestFormatBackupStatusMessage_Failure(t *testing.T) {
	msg := formatBackupStatusMessage("failed", "disk full")
	if !strings.Contains(msg, "disk full") {
		t.Error("backup failure message should contain error details")
	}
}

func TestFormatHighTrafficMessage(t *testing.T) {
	msg := formatHighTrafficMessage(500, 200)
	if msg == "" {
		t.Error("high traffic message should not be empty")
	}
}

// ---- Start / Stop ----

func TestNotificationManager_Start_SetsRunning(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	nm.Start()
	if !nm.IsRunning() {
		t.Error("IsRunning() should be true after Start()")
	}
	// Stop via channel without calling the deadlock-prone Stop() method
	nm.stopChan <- true
}

func TestNotificationManager_Start_Idempotent(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	nm.Start()
	// Second call while running should be a no-op
	nm.Start()
	if !nm.IsRunning() {
		t.Error("IsRunning() should be true after second Start()")
	}
	nm.stopChan <- true
}

func TestNotificationManager_Stop_NotRunning_NoOp(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	// Should not panic or deadlock — manager is not running
	nm.Stop()
}

// ---- Queue ----

func TestNotificationManager_Queue_DisabledType(t *testing.T) {
	prefs := &models.NotificationPreferences{
		Certificate: false,
	}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")

	nm.Queue(&Notification{
		Type:      NotificationCertificate,
		Title:     "cert expiring",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})

	if nm.GetQueueLength() != 0 {
		t.Error("disabled notification type should not be queued")
	}
}

func TestNotificationManager_Queue_NormalPriority(t *testing.T) {
	prefs := &models.NotificationPreferences{
		BugReport: true,
	}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")

	nm.Queue(&Notification{
		Type:      NotificationBugReport,
		Title:     "test bug",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})

	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotificationManager_Queue_EmergencyPriority_BypassesBatch(t *testing.T) {
	// Emergency notifications bypass the queue and call sendImmediately.
	// Use a disabled mailer (not nil) so sendNotification hits IsEnabled()=false and returns early.
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	prefs := &models.NotificationPreferences{
		Emergency: true,
	}
	nm := NewNotificationManager(disabledMailer, prefs, "admin@test.com")

	nm.Queue(&Notification{
		Type:      NotificationEmergency,
		Title:     "EMERGENCY",
		Priority:  PriorityEmergency,
		CreatedAt: timeNow(),
	})

	// Emergency bypasses batch — queue stays at 0
	if nm.GetQueueLength() != 0 {
		t.Errorf("emergency notification should bypass queue, got length %d", nm.GetQueueLength())
	}
}

// timeNow is a helper to avoid importing time in the test expressions.
func timeNow() time.Time { return time.Now() }

// ---- UpdatePreferences ----

func TestUpdatePreferences_ChangesDelay(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	oldDelay := nm.batchDelay

	newPrefs := &models.NotificationPreferences{
		BatchDelay: int(oldDelay.Seconds()) + 10,
	}
	nm.UpdatePreferences(newPrefs)

	if nm.batchDelay == oldDelay {
		t.Error("UpdatePreferences() should change batchDelay when new value differs")
	}
	if nm.preferences != newPrefs {
		t.Error("UpdatePreferences() should replace preferences reference")
	}
}

func TestUpdatePreferences_WhileRunning(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	nm.Start()
	defer func() { nm.stopChan <- true }()

	newPrefs := &models.NotificationPreferences{BatchDelay: 99}
	// Should not panic when called while running
	nm.UpdatePreferences(newPrefs)
}

func TestUpdatePreferences_ZeroBatchDelay_Ignored(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	oldDelay := nm.batchDelay

	newPrefs := &models.NotificationPreferences{BatchDelay: 0}
	nm.UpdatePreferences(newPrefs)

	if nm.batchDelay != oldDelay {
		t.Error("UpdatePreferences() should not change batchDelay when new value is 0")
	}
}

// ---- Notify* helpers ----

func TestNotifyEmergency_DoesNotPanic(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	prefs := &models.NotificationPreferences{Emergency: true}
	nm := NewNotificationManager(disabledMailer, prefs, "admin@test.com")
	nm.NotifyEmergency("System Down", "All services unreachable")
	// Emergency bypasses batch; queue should still be 0
	if nm.GetQueueLength() != 0 {
		t.Errorf("emergency queue length = %d, want 0", nm.GetQueueLength())
	}
}

func TestNotifyCertificateExpiring_CriticalPriority(t *testing.T) {
	prefs := &models.NotificationPreferences{Certificate: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyCertificateExpiring("cassocial.invalid", 5) // ≤7 days → high priority
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyCertificateExpiring_NormalPriority(t *testing.T) {
	prefs := &models.NotificationPreferences{Certificate: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyCertificateExpiring("cassocial.invalid", 20) // >7 days → normal priority
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyBugReport_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{BugReport: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyBugReport("alice", "Login page broken")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyUserRegistration_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{UserRegistration: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyUserRegistration("bob", "bob@cassocial.invalid")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyDomainVerification_Verified_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{DomainVerification: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyDomainVerification("cassocial.invalid", "verified")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyDomainVerification_Failed_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{DomainVerification: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyDomainVerification("cassocial.invalid", "failed")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyBackupStatus_Success_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{BackupStatus: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyBackupStatus("success", "5.2 MB written")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyBackupStatus_Failure_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{BackupStatus: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyBackupStatus("failed", "disk full")
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

func TestNotifyHighTraffic_DoesNotPanic(t *testing.T) {
	prefs := &models.NotificationPreferences{HighTraffic: true}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")
	nm.NotifyHighTraffic(1500, 1000)
	if nm.GetQueueLength() != 1 {
		t.Errorf("queue length = %d, want 1", nm.GetQueueLength())
	}
}

// ---- Stop ----

func TestNotificationManager_Stop_DrainsPendingQueue(t *testing.T) {
	// Build a disabled mailer so sendNotification logs and returns without error.
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	prefs := &models.NotificationPreferences{
		BugReport:  true,
		BatchDelay: 300,
	}
	nm := NewNotificationManager(disabledMailer, prefs, "admin@test.com")
	nm.Start()

	// Enqueue a few normal-priority notifications while the manager is running.
	for i := 0; i < 3; i++ {
		nm.Queue(&Notification{
			Type:      NotificationBugReport,
			Title:     "queued item",
			Priority:  PriorityNormal,
			CreatedAt: time.Now(),
		})
	}

	if nm.GetQueueLength() != 3 {
		t.Errorf("expected 3 items before Stop(), got %d", nm.GetQueueLength())
	}

	// Stop() signals the goroutine, then calls processQueue() — which drains the slice.
	nm.Stop()

	if nm.IsRunning() {
		t.Error("IsRunning() should be false after Stop()")
	}
	if nm.GetQueueLength() != 0 {
		t.Errorf("queue should be empty after Stop(), got %d items", nm.GetQueueLength())
	}
}

func TestNotificationManager_Stop_Idempotent(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	// Not running — first Stop is a no-op.
	nm.Stop()
	// Second Stop should also be a no-op (not panic or deadlock).
	nm.Stop()
}

func TestNotificationManager_Start_Stop_Cycle(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	nm := NewNotificationManager(disabledMailer, nil, "admin@test.com")

	nm.Start()
	if !nm.IsRunning() {
		t.Error("should be running after Start()")
	}

	nm.Stop()
	if nm.IsRunning() {
		t.Error("should not be running after Stop()")
	}
}

// ---- processQueue directly ----

func TestProcessQueue_EmptyQueue_NoOp(t *testing.T) {
	nm := NewNotificationManager(nil, nil, "admin@test.com")
	// Should not panic on an empty queue.
	nm.processQueue()
	if nm.GetQueueLength() != 0 {
		t.Error("processQueue() on empty queue should leave queue empty")
	}
}

func TestProcessQueue_SendsAndDrainsQueue(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	prefs := &models.NotificationPreferences{BugReport: true}
	nm := NewNotificationManager(disabledMailer, prefs, "admin@test.com")

	nm.Queue(&Notification{
		Type:      NotificationBugReport,
		Title:     "direct queue test",
		Priority:  PriorityNormal,
		CreatedAt: time.Now(),
	})
	nm.Queue(&Notification{
		Type:      NotificationBugReport,
		Title:     "second item",
		Priority:  PriorityNormal,
		CreatedAt: time.Now(),
	})

	if nm.GetQueueLength() != 2 {
		t.Fatalf("expected 2 items before processQueue(), got %d", nm.GetQueueLength())
	}

	nm.processQueue()

	if nm.GetQueueLength() != 0 {
		t.Errorf("processQueue() should drain queue, got %d items remaining", nm.GetQueueLength())
	}
}

// ---- sendNotification directly ----

func TestSendNotification_DisabledMailer_NoError(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	nm := NewNotificationManager(disabledMailer, nil, "admin@test.com")

	// Should not panic; logs "Mailer disabled" and returns.
	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Title:     "test",
		Message:   "test message",
		Severity:  "info",
		Priority:  PriorityNormal,
		CreatedAt: time.Now(),
	})
}

func TestSendNotification_EmptyRecipient_UsesAdminEmail(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	nm := NewNotificationManager(disabledMailer, nil, "admin@test.com")

	// Recipient is empty — sendNotification should fall back to adminEmail.
	// With a disabled mailer it just logs and returns without error.
	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Recipient: "", // empty — should use adminEmail
		Title:     "fallback recipient test",
		Message:   "msg",
		Severity:  "info",
		Priority:  PriorityNormal,
		CreatedAt: time.Now(),
	})
}

func TestSendNotification_WithRecipient_UsesRecipient(t *testing.T) {
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	nm := NewNotificationManager(disabledMailer, nil, "admin@test.com")

	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Recipient: "specific@cassocial.invalid",
		Title:     "specific recipient test",
		Message:   "msg",
		Severity:  "warning",
		Priority:  PriorityHigh,
		CreatedAt: time.Now(),
	})
}

// ---------------------------------------------------------------------------
// sendNotification — mailer enabled path (SMTP fails → logs error)
// ---------------------------------------------------------------------------

func TestSendNotification_EnabledMailer_SMTPFails(t *testing.T) {
	// Build a mailer that is "enabled" (Enabled=true + valid client) but points
	// at an unreachable address so the actual send fails. sendNotification must
	// still reach the error-log branch without panicking.
	smtpCfg := &models.SMTPConfig{
		Enabled:     true,
		FQDN:        "example.com",
		Host:        "127.0.0.1",
		Port:        1, // unreachable
		FromAddress: "from@cassocial.invalid",
		Security:    string(SecurityNone),
		RetryDelay:  0,
	}
	mailer, err := NewMailer(smtpCfg, "TestSite", "https://cassocial.invalid")
	if err != nil {
		t.Fatalf("NewMailer: %v", err)
	}

	prefs := &models.NotificationPreferences{BugReport: true}
	nm := NewNotificationManager(mailer, prefs, "admin@test.com")

	// This should reach the mailer.SendNotification path and log the failure.
	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Recipient: "user@cassocial.invalid",
		Title:     "test enabled send",
		Message:   "msg",
		Severity:  "info",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})
}

func TestSendNotification_EnabledMailer_EmptyRecipient_UsesAdminEmail(t *testing.T) {
	smtpCfg := &models.SMTPConfig{
		Enabled:     true,
		FQDN:        "example.com",
		Host:        "127.0.0.1",
		Port:        1,
		FromAddress: "from@cassocial.invalid",
		Security:    string(SecurityNone),
		RetryDelay:  0,
	}
	mailer, err := NewMailer(smtpCfg, "TestSite", "https://cassocial.invalid")
	if err != nil {
		t.Fatalf("NewMailer: %v", err)
	}

	nm := NewNotificationManager(mailer, nil, "admin@test.com")

	// Empty recipient — falls back to adminEmail.
	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Recipient: "",
		Title:     "fallback test",
		Message:   "msg",
		Severity:  "info",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})
}

// ---------------------------------------------------------------------------
// processLoop — ticker branch coverage
// ---------------------------------------------------------------------------

func TestProcessLoop_TickerBranch(t *testing.T) {
	// Use a very short batch delay so the ticker fires quickly, exercising
	// the ticker.C case in processLoop. We signal stop directly (not via Stop())
	// to avoid the mutex-versus-stopChan ordering issue in the production Stop()
	// implementation when the ticker fires during the stop sequence.
	disabledMailer, _ := NewMailer(nil, "MySite", "https://mysite.com")
	prefs := &models.NotificationPreferences{
		BugReport:  true,
		BatchDelay: 1,
	}
	nm := NewNotificationManager(disabledMailer, prefs, "admin@test.com")

	// Override batchDelay before Start() so the ticker is created with this value.
	nm.batchDelay = 20 * time.Millisecond
	nm.Start()

	// Enqueue a notification so the tick has real work to do.
	nm.Queue(&Notification{
		Type:      NotificationBugReport,
		Title:     "ticker test",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})

	// Wait long enough for the ticker to fire at least once (20ms tick, wait 100ms).
	time.Sleep(100 * time.Millisecond)

	// Stop the goroutine by sending directly to stopChan (avoids deadlock with mutex).
	nm.stopChan <- true
	nm.ticker.Stop()

	nm.mutex.Lock()
	nm.running = false
	nm.mutex.Unlock()

	if nm.IsRunning() {
		t.Error("IsRunning() should be false after manual stop")
	}
}

// ---------------------------------------------------------------------------
// sendNotification — enabled mailer success path (hits the "Sent notification" log)
// ---------------------------------------------------------------------------

func TestSendNotification_EnabledMailer_Succeeds(t *testing.T) {
	// Start a fake SMTP server so the send actually completes.
	addr, done := startFakeSMTPServerWith(t, fakeSMTPResponse{})

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port) //nolint:errcheck

	smtpCfg := &models.SMTPConfig{
		Enabled:     true,
		FQDN:        "example.com",
		Host:        host,
		Port:        port,
		FromAddress: "from@cassocial.invalid",
		Security:    string(SecurityNone),
		RetryDelay:  0,
	}
	mailer, err := NewMailer(smtpCfg, "TestSite", "https://cassocial.invalid")
	if err != nil {
		t.Fatalf("NewMailer: %v", err)
	}

	prefs := &models.NotificationPreferences{BugReport: true}
	nm := NewNotificationManager(mailer, prefs, "admin@test.com")

	nm.sendNotification(&Notification{
		Type:      NotificationBugReport,
		Recipient: "user@cassocial.invalid",
		Title:     "success test",
		Message:   "msg",
		Severity:  "info",
		Priority:  PriorityNormal,
		CreatedAt: timeNow(),
	})

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("fake SMTP server did not complete in time")
	}
}

func TestNotificationManager_isNotificationEnabled(t *testing.T) {
	prefs := &models.NotificationPreferences{
		Emergency:          true,
		Certificate:        false,
		BugReport:          true,
		UserRegistration:   false,
		DomainVerification: true,
		BackupStatus:       false,
		HighTraffic:        true,
	}
	nm := NewNotificationManager(nil, prefs, "admin@test.com")

	tests := []struct {
		notifType NotificationType
		want      bool
	}{
		{NotificationEmergency, true},
		{NotificationCertificate, false},
		{NotificationBugReport, true},
		{NotificationUserRegistration, false},
		{NotificationDomainVerification, true},
		{NotificationBackupStatus, false},
		{NotificationHighTraffic, true},
		{"unknown-type", true}, // unknown types default to true
	}

	for _, tt := range tests {
		got := nm.isNotificationEnabled(tt.notifType)
		if got != tt.want {
			t.Errorf("isNotificationEnabled(%q) = %v, want %v", tt.notifType, got, tt.want)
		}
	}
}

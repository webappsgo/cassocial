package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

func TestBreachNotificationContentUsesTranslatedActionsAndLateDeadline(t *testing.T) {
	discovered := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	breach := &store.Breach{
		ID: "breach-email-test", Summary: "Unexpected access", Type: "unauthorized_access",
		DiscoveredAt: discovered, NotifyDeadline: discovered.Add(24 * time.Hour), Compliance: []string{"gdpr", "hipaa", "ccpa"},
		AffectedData: []string{"email"}, Timeline: []store.BreachEvent{
			{Event: "status_changed", Details: map[string]any{"status": "investigating"}},
			{Event: "status_changed", Details: map[string]any{"status": "contained"}},
			{Event: "status_changed", Details: map[string]any{"status": "remediated"}},
		},
	}
	recipient := store.BreachNotificationRecipient{Username: "usuario", Email: "user@example.invalid"}
	title, body := breachNotificationContent("es", "Cassocial", recipient, breach, "https://cassocial.invalid", "DPO dpo@example.invalid", "security@example.invalid", discovered.Add(25*time.Hour))
	if !strings.Contains(title, "Aviso de seguridad importante") || !strings.Contains(body, "user@example.invalid") || !strings.Contains(body, "Unexpected access") {
		t.Fatalf("translated breach notification is incomplete: title=%q body=%q", title, body)
	}
	for _, expected := range []string{
		"después del plazo de 24 horas", "El incidente está bajo investigación", "El incidente ha sido contenido",
		"corregido la causa", "Correo electrónico", "dpo@example.invalid", "security@example.invalid",
		"https://cassocial.invalid/server/auth/password/forgot", "https://cassocial.invalid/users/security/2fa",
		"Reglamento General de Protección de Datos", "HIPAA Breach Notification Rule", "California Consumer Privacy Act",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("translated breach notification does not contain %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "%!") || strings.Contains(body, "authority was notified") || strings.Contains(body, "security was enhanced") || strings.Contains(body, " at /server/auth/password/forgot") {
		t.Fatalf("breach notification has a formatting error or unsupported claim: %s", body)
	}
}

func TestBreachRegulatoryNoticeIncludesAllEnabledApplicableStandards(t *testing.T) {
	got := breachRegulatoryNotice("en", []string{"gdpr", "hipaa", "ccpa", "lgpd", "pipeda", "appi", "pdpa", "gdpr", "soc2"})
	for _, expected := range []string{"Article 34", "HIPAA Breach Notification Rule", "California Consumer Privacy Act", "Lei Geral de Proteção de Dados", "PIPEDA", "Act on the Protection of Personal Information", "Singapore's Personal Data Protection Act"} {
		if !strings.Contains(got, expected) {
			t.Errorf("regulatory notice does not contain %q: %s", expected, got)
		}
	}
	if strings.Count(got, "Article 34") != 1 {
		t.Fatalf("duplicate GDPR regulatory notice: %s", got)
	}
}

func TestBreachNotificationContentReportsImmediateDeadline(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	breach := &store.Breach{ID: "breach-immediate-test", DiscoveredAt: now, NotifyDeadline: now}
	_, body := breachNotificationContent("en", "Cassocial", store.BreachNotificationRecipient{}, breach, "https://cassocial.invalid", "Not configured.", "security@example.invalid", now)
	if !strings.Contains(body, "Notification deadline: immediate.") {
		t.Fatalf("immediate notice deadline missing from email: %s", body)
	}
}

func TestBreachNotificationContentFormatsEverySupportedLocale(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	breach := &store.Breach{ID: "breach-locale-test", Summary: "A test incident", Type: "data_exposure", DiscoveredAt: now, NotifyDeadline: now.Add(24 * time.Hour), AffectedData: []string{"email"}}
	recipient := store.BreachNotificationRecipient{Username: "test-user", Email: "test@example.invalid"}
	for _, language := range commonI18n.LanguageCodes() {
		title, body := breachNotificationContent(language, "Cassocial", recipient, breach, "https://cassocial.invalid", "Not configured.", "security@example.invalid", now)
		if strings.Contains(title, "%!") || strings.Contains(body, "%!") {
			t.Errorf("locale %s has a malformed email template: title=%q body=%q", language, title, body)
		}
	}
}

func TestDeliverQueuedBreachNotificationsOverSMTP(t *testing.T) {
	auth := newTestAuth(t)
	user := registerTestUser(t, auth, "breach-smtp-user", "breach-smtp@example.invalid", "StrongPass123!")
	if _, err := auth.db.ExecR(`UPDATE users SET email_verified = ? WHERE id = ?`, true, user.ID); err != nil {
		t.Fatalf("verify test user's email: %v", err)
	}
	listener, messages := startBreachTestSMTP(t)
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("SMTP listener address type = %T, want *net.TCPAddr", listener.Addr())
	}
	now := time.Now().UTC()
	breach, err := auth.db.CreateBreach(context.Background(), store.CreateBreachInput{
		Severity: store.SeverityHigh, Type: "data_exposure", Summary: "Unexpected account access",
		Description: "A test incident requiring a user notice.", OccurredAt: now, DiscoveredAt: now,
		DetectedBy: "integration test", DetectionMethod: "manual", AffectedData: []string{"email"},
		AffectedCount: 1, NotifyDeadline: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	if queued, err := auth.db.SnapshotBreachNotifications(context.Background(), breach.ID, now); err != nil || queued != 1 {
		t.Fatalf("snapshot breach notification recipients = %d, err=%v; want one queued notice", queued, err)
	}
	cfg := &config.Config{
		Cassocial: config.CassocialConfig{SiteName: "Cassocial"},
		Server: config.ServerConfig{
			I18N:          config.I18NConfig{DefaultLanguage: "en"},
			Notifications: config.NotificationsConfig{Email: config.EmailNotificationsConfig{Events: map[string]bool{"breach_notification": true}}},
			Contact:       config.ContactConfig{Security: config.ContactRoleConfig{Email: "security@example.invalid"}},
		},
	}
	app := &Server{config: cfg, db: auth.db}
	mailer, err := service.NewMailer(&model.SMTPConfig{
		FQDN: "cassocial.invalid", Host: "127.0.0.1", Port: address.Port, Security: "none",
		FromAddress: "notices@cassocial.invalid", Enabled: true,
	}, cfg.Cassocial.SiteName, "https://cassocial.invalid")
	if err != nil || !mailer.IsEnabled() {
		t.Fatalf("create enabled test mailer: enabled=%t err=%v", mailer != nil && mailer.IsEnabled(), err)
	}
	if err := app.deliverQueuedBreachNotifications(context.Background(), mailer, "https://cassocial.invalid"); err != nil {
		t.Fatalf("deliver queued breach notification: %v", err)
	}
	select {
	case message := <-messages:
		if !strings.Contains(message, "To: breach-smtp@example.invalid") {
			t.Fatalf("delivered SMTP message is missing the recipient: %s", message)
		}
		body, err := decodeBreachSMTPMessage(message)
		if err != nil {
			t.Fatalf("decode delivered SMTP message: %v", err)
		}
		if !strings.Contains(body, breach.ID) || !strings.Contains(body, "https://cassocial.invalid/users/security/2fa") {
			t.Fatalf("delivered SMTP message is missing recipient or breach content: %s", message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP server did not receive the breach notification")
	}
	summary, err := auth.db.GetBreachAffectedSummary(breach.ID)
	if err != nil || summary.Notifications.Sent != 1 || summary.Notifications.Queued != 0 || summary.Notifications.Failed != 0 {
		t.Fatalf("persisted breach notification result = %#v, err=%v", summary, err)
	}
}

func decodeBreachSMTPMessage(raw string) (string, error) {
	message, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return "", err
	}
	mediaType, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
		return string(body), err
	}
	reader := multipart.NewReader(message.Body, params["boundary"])
	var body strings.Builder
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			return body.String(), nil
		}
		if err != nil {
			return "", err
		}
		decoded, err := io.ReadAll(quotedprintable.NewReader(part))
		_ = part.Close()
		if err != nil {
			return "", err
		}
		body.Write(decoded)
	}
}

func startBreachTestSMTP(t *testing.T) (net.Listener, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for test SMTP: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = fmt.Fprint(connection, "220 cassocial test SMTP\r\n")
		reader := bufio.NewScanner(connection)
		var message strings.Builder
		readingData := false
		for reader.Scan() {
			line := reader.Text()
			if readingData {
				if line == "." {
					readingData = false
					messages <- message.String()
					message.Reset()
					_, _ = fmt.Fprint(connection, "250 message accepted\r\n")
					continue
				}
				message.WriteString(line + "\r\n")
				continue
			}
			command := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
			switch command {
			case "EHLO":
				_, _ = fmt.Fprint(connection, "250-cassocial test SMTP\r\n250 8BITMIME\r\n")
			case "HELO", "MAIL", "RCPT", "RSET", "NOOP":
				_, _ = fmt.Fprint(connection, "250 command accepted\r\n")
			case "DATA":
				readingData = true
				_, _ = fmt.Fprint(connection, "354 send message data\r\n")
			case "QUIT":
				_, _ = fmt.Fprint(connection, "221 goodbye\r\n")
				return
			default:
				_, _ = fmt.Fprint(connection, "500 unsupported command\r\n")
			}
		}
	}()
	return listener, messages
}

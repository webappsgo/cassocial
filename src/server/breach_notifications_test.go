package server

import (
	"strings"
	"testing"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/server/store"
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

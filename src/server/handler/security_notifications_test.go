package handler

import (
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestSecurityEmailTextUsesStoredLocaleAndSafeFields(t *testing.T) {
	rt := &Router{i18n: server.NewI18N("", "en")}
	body := rt.securityEmailText("fr", "security.notification.status.body", map[string]string{
		"tracking_id": "sec_1234567890abcdef",
		"status":      rt.Translate("security.report.status.triaged", "fr"),
	})
	if !strings.Contains(body, "sec_1234567890abcdef") || !strings.Contains(body, "Évalué") {
		t.Fatalf("localized status email body = %q", body)
	}
	if strings.Contains(body, "{") || strings.Contains(body, "}") || strings.Contains(body, "report body") {
		t.Fatalf("status email retained a placeholder or report content: %q", body)
	}
}

func TestSecurityEmailTranslationsExistForEveryEmbeddedLocale(t *testing.T) {
	rt := &Router{i18n: server.NewI18N("", "en")}
	for _, language := range []string{"ar", "de", "en", "es", "fr", "it", "ja", "zh"} {
		for _, key := range []string{
			"security.notification.ack.subject",
			"security.notification.ack.body",
			"security.notification.status.subject",
			"security.notification.status.body",
			"security.notification.cve.subject",
			"security.notification.cve.body",
			"security.notification.form_received",
			"security.notification.confirmation_sent",
		} {
			if translated := rt.Translate(key, language); translated == key {
				t.Errorf("%s has no translation for %s", language, key)
			}
		}
	}
}

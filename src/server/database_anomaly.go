package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func (s *Server) handleDatabaseAnomaly(anomaly store.DatabaseAnomaly) {
	if s.databaseAnomalyApplier != nil {
		s.databaseAnomalyApplier.SetDatabaseAnomaly(anomaly)
	}
	log.Printf("CRITICAL: database anomaly detected; database=%s signal=%s code=%s; writes to the affected database are rejected", anomaly.Database, anomaly.Signal, anomaly.Code)
	if s.db == nil || s.config == nil {
		return
	}
	now := anomaly.DetectedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	standards := databaseComplianceStandards(s.config.Server.Compliance)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityCritical, standards)
	if err != nil {
		log.Printf("ERROR: could not calculate database anomaly notification deadline")
		return
	}
	breach, err := s.db.CreateBreach(context.Background(), store.CreateBreachInput{
		ID: store.NewUUID(), Severity: store.SeverityCritical, Type: "database_anomaly",
		Summary:     "A required database integrity or schema check failed",
		Description: "A structured database integrity, foreign-key, schema, or storage-engine check failed. Writes to the affected database were rejected and the service entered maintenance.",
		OccurredAt:  now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated",
		Trigger: "database_anomaly", AffectedData: []string{"database"}, Compliance: standards,
		NotifyDeadline: deadline, Actor: "system", At: now,
	})
	if err != nil {
		log.Printf("ERROR: could not persist the database anomaly breach; administrator notification will still be attempted")
	} else {
		s.notifyDatabaseAnomalyAdmins(breach, now)
	}
	if !s.config.Server.Notifications.Email.Events["breach_admin_alert"] {
		return
	}
	mailer := NewMailerFromConfig(s.config, s.config.Cassocial.SiteName, "")
	if mailer == nil || !mailer.IsEnabled() {
		return
	}
	recipient := strings.TrimSpace(s.config.Server.Contact.Admin.Email)
	if recipient == "" {
		log.Printf("ERROR: database anomaly could not be emailed because contact.admin.email is empty")
		return
	}
	subject := "Critical database anomaly detected"
	body := "Cassocial entered read-only maintenance after a required database check failed. Review the maintenance diagnostics and repair the affected database."
	if breach != nil {
		body += fmt.Sprintf("\nBreach ID: %s", breach.ID)
	}
	if err := mailer.SendPlainText([]string{recipient}, subject, body); err != nil {
		log.Printf("ERROR: database anomaly administrator email failed")
	}
}

func (s *Server) notifyDatabaseAnomalyAdmins(breach *store.Breach, now time.Time) {
	admins, err := s.db.ListServerAdmins()
	if err != nil {
		log.Printf("ERROR: could not list Server Admins for the database anomaly breach")
		return
	}
	language := s.config.Server.I18N.DefaultLanguage
	if language == "" {
		language = "en"
	}
	title := fmt.Sprintf(commonI18n.Translate(language, "admin.breaches.alert_title"), "CRITICAL")
	message := fmt.Sprintf(commonI18n.Translate(language, "admin.breaches.alert_message"), "database_anomaly", breach.Summary)
	adminPath := strings.Trim(s.config.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "admin"
	}
	for _, admin := range admins {
		id := "database-anomaly-" + breach.ID + "-" + admin.ID
		if err := s.db.AddAdminNotification(admin.ID, &store.WebNotification{
			ID: id, Type: "security", Title: title, Message: message,
			Link: "/server/" + adminPath + "/compliance/breaches/" + breach.ID, CreatedAt: now,
		}); err != nil {
			log.Printf("ERROR: could not write a Server Admin database anomaly notification")
		}
	}
}

func databaseComplianceStandards(value config.ComplianceConfig) []string {
	standards := make([]string, 0, 11)
	for _, item := range []struct {
		name    string
		enabled bool
	}{
		{"gdpr", value.GDPR}, {"ccpa", value.CCPA}, {"hipaa", value.HIPAA}, {"soc2", value.SOC2},
		{"pci_dss", value.PCIDSS}, {"iso27001", value.ISO27001}, {"fedramp", value.FedRAMP}, {"lgpd", value.LGPD},
		{"pipeda", value.PIPEDA}, {"appi", value.APPI}, {"pdpa", value.PDPA},
	} {
		if item.enabled {
			standards = append(standards, item.name)
		}
	}
	return standards
}

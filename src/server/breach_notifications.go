package server

import (
	"context"
	"fmt"
	"html"
	"log"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

func (s *Server) deliverQueuedBreachNotifications(ctx context.Context, mailer *service.Mailer, siteURL string) error {
	if s.db == nil {
		return fmt.Errorf("breach notification store is unavailable")
	}
	if err := s.db.ReconcileBreachNotificationMarkers(ctx); err != nil {
		return err
	}
	if mailer == nil || !mailer.IsEnabled() || !s.config.Server.Notifications.Email.Events["breach_notification"] {
		return nil
	}
	recipients, err := s.db.ListQueuedBreachNotifications(100)
	if err != nil {
		return err
	}
	for _, recipient := range recipients {
		breach, err := s.db.GetBreach(recipient.BreachID)
		if err != nil {
			return fmt.Errorf("load queued breach notification record: %w", err)
		}
		language := s.config.Server.I18N.DefaultLanguage
		dpo := strings.TrimSpace(s.config.Server.Contact.DPO.Name)
		if email := strings.TrimSpace(s.config.Server.Contact.DPO.Email); email != "" {
			if dpo != "" {
				dpo += " (" + email + ")"
			} else {
				dpo = email
			}
		}
		if dpo == "" {
			dpo = commonI18n.Translate(language, "email.breach_notification.dpo_not_configured")
		}
		contact := strings.TrimSpace(s.config.Server.Contact.Security.Email)
		if contact == "" {
			contact = strings.TrimSpace(s.config.Server.Contact.General.Email)
		}
		if contact == "" {
			contact = strings.TrimSpace(s.config.Server.Notifications.Email.From.Email)
		}
		if contact == "" {
			contact = commonI18n.Translate(language, "email.breach_notification.contact_not_configured")
		}
		now := time.Now().UTC()
		title, body := breachNotificationContent(language, s.config.Cassocial.SiteName, recipient, breach, siteURL, dpo, contact, now)
		var deliveryErr error
		if strings.TrimSpace(siteURL) == "" {
			deliveryErr = fmt.Errorf("public application URL is unavailable for breach notice links")
		} else {
			deliveryErr = mailer.SendNotification(recipient.Email, html.EscapeString(recipient.Username), html.EscapeString(title), html.EscapeString(body), "warning", 3)
		}
		if err := s.db.RecordBreachNotificationAttempt(ctx, recipient.BreachID, recipient.UserID, deliveryErr, now); err != nil {
			return fmt.Errorf("record breach notification delivery: %w", err)
		}
		if deliveryErr != nil {
			log.Printf("WARN: breach notification delivery failed for breach %s; retry will run on the next scheduler interval", recipient.BreachID)
		}
	}
	return nil
}

func breachNotificationContent(language, siteName string, recipient store.BreachNotificationRecipient, breach *store.Breach, siteURL, dpo, contact string, now time.Time) (string, string) {
	language = strings.TrimSpace(language)
	if language == "" {
		language = "en"
	}
	summary := strings.TrimSpace(breach.Summary)
	if summary == "" {
		summary = commonI18n.Translate(language, "email.breach_notification.no_summary")
	}
	affectedCategories := make([]string, 0, len(breach.AffectedData))
	for _, category := range breach.AffectedData {
		key := "admin.breaches.data_" + category
		translated := commonI18n.Translate(language, key)
		if translated == key {
			translated = category
		}
		affectedCategories = append(affectedCategories, translated)
	}
	affected := strings.Join(affectedCategories, ", ")
	actions := make([]string, 0, 3)
	seen := make(map[string]bool)
	for _, event := range breach.Timeline {
		if event.Event != "status_changed" {
			continue
		}
		status, _ := event.Details["status"].(string)
		key := ""
		switch store.BreachStatus(status) {
		case store.BreachInvestigating:
			key = "email.breach_notification.action_investigating"
		case store.BreachContained:
			key = "email.breach_notification.action_contained"
		case store.BreachRemediated:
			key = "email.breach_notification.action_remediated"
		}
		if key != "" && !seen[key] {
			actions = append(actions, commonI18n.Translate(language, key))
			seen[key] = true
		}
	}
	if len(actions) == 0 {
		actions = append(actions, commonI18n.Translate(language, "email.breach_notification.action_none"))
	}
	deadline := breach.NotifyDeadline.Sub(breach.DiscoveredAt)
	deadlineText := commonI18n.Translate(language, "email.breach_notification.deadline_immediate")
	if deadline > 0 {
		deadlineText = fmt.Sprintf(commonI18n.Translate(language, "email.breach_notification.deadline_within"), int(deadline.Round(time.Hour)/time.Hour))
	}
	if now.After(breach.NotifyDeadline) {
		deadlineText = fmt.Sprintf(commonI18n.Translate(language, "email.breach_notification.deadline_late"), int(deadline.Round(time.Hour)/time.Hour))
	}
	title := fmt.Sprintf(commonI18n.Translate(language, "email.breach_notification.subject"), siteName)
	body := fmt.Sprintf(commonI18n.Translate(language, "email.breach_notification.body"), recipient.Username, recipient.Email, siteName,
		breach.ID, breach.DiscoveredAt.UTC().Format(time.RFC3339), breach.Type, summary, affected, strings.Join(actions, "; "), deadlineText, dpo, contact,
		strings.TrimRight(siteURL, "/"))
	baseURL := strings.TrimRight(siteURL, "/")
	body = strings.ReplaceAll(body, "/server/auth/password/forgot", baseURL+"/server/auth/password/forgot")
	body = strings.ReplaceAll(body, "/users/security", baseURL+"/users/security")
	if baseURL != "" {
		regulatory := breachRegulatoryNotice(language, breach.Compliance)
		section := "\n\nEnable two-factor authentication: " + baseURL + "/users/security/2fa\n"
		if regulatory != "" {
			section += "\n" + regulatory
		}
		if index := strings.LastIndex(body, baseURL); index >= 0 {
			body = body[:index] + section + "\n" + body[index:]
		}
	}
	return title, body
}

func breachRegulatoryNotice(language string, standards []string) string {
	notices := make([]string, 0, len(standards))
	seen := make(map[string]bool, len(standards))
	for _, standard := range standards {
		key := "email.breach_notification.regulatory_" + strings.ToLower(strings.TrimSpace(standard))
		translated := commonI18n.Translate(language, key)
		if translated == key || seen[key] {
			continue
		}
		seen[key] = true
		notices = append(notices, translated)
	}
	return strings.Join(notices, "\n\n")
}

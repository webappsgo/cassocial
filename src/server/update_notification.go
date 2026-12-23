package server

import (
	"errors"
	"fmt"
	"html"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

func UpdateFailureMessage(previousVersion, attemptedVersion, stage, reason string) string {
	if stage == "rollback" && reason == "restore_failed" {
		return fmt.Sprintf("Cassocial update %s failed during rollback (%s). Startup is blocked while protected recovery data is retained. Previous version: %s.", attemptedVersion, reason, previousVersion)
	}
	return fmt.Sprintf("Cassocial update %s failed while %s (%s). Previous version: %s remains active.", attemptedVersion, stage, reason, previousVersion)
}

func DispatchAdminNotificationEvent(cfg *config.Config, db *store.DB, mailer *service.Mailer, event, id, title, message, link string) error {
	if cfg == nil || db == nil {
		return errors.New("admin notification dispatch requires configuration and database")
	}
	if strings.TrimSpace(event) == "" || strings.TrimSpace(id) == "" || strings.TrimSpace(title) == "" || strings.TrimSpace(message) == "" {
		return errors.New("admin notification event fields are required")
	}
	admins, err := db.ListServerAdmins()
	if err != nil {
		return fmt.Errorf("list server administrators for %s: %w", event, err)
	}
	var deliveryErrors []error
	emailEnabled := cfg.Server.Notifications.Email.Events[event]
	notificationType, severity := "warning", "warning"
	if event == "update_failed" {
		notificationType, severity = "error", "critical"
	}
	for _, admin := range admins {
		adminLink := strings.ReplaceAll(link, "{username}", admin.Username)
		adminNotificationID := id + "-" + admin.ID
		found, err := db.HasAdminNotification(admin.ID, adminNotificationID)
		if err != nil {
			deliveryErrors = append(deliveryErrors, fmt.Errorf("check %s notification history for administrator: %w", event, err))
			continue
		}
		if found {
			continue
		}
		if err := db.AddAdminNotification(admin.ID, &store.WebNotification{ID: adminNotificationID, Type: notificationType, Title: title, Message: message, Link: adminLink}); err != nil {
			deliveryErrors = append(deliveryErrors, fmt.Errorf("store %s notification for administrator: %w", event, err))
			continue
		}
		if !emailEnabled || mailer == nil || !mailer.IsEnabled() || strings.TrimSpace(admin.Email) == "" {
			continue
		}
		if err := mailer.SendNotification(admin.Email, admin.Username, title, html.EscapeString(message), severity, 3); err != nil {
			deliveryErrors = append(deliveryErrors, fmt.Errorf("send %s email to administrator: %w", event, err))
		}
	}
	return errors.Join(deliveryErrors...)
}

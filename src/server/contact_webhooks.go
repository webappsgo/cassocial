package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/notify"
	"github.com/webappsgo/cassocial/src/server/store"
)

// QueueContactWebhooks resolves the configured role fallback for each
// transport and stores one privacy-safe event per resolved destination.
func QueueContactWebhooks(db *store.DB, cfg *config.Config, event notify.WebhookEvent, now time.Time) (int, error) {
	if db == nil || cfg == nil || event.Role == "" || event.Event == "" {
		return 0, fmt.Errorf("contact webhook queue is unavailable")
	}
	roleNames := webhookFallbackRoles(event.Role)
	transports := make(map[string]struct{})
	for _, name := range roleNames {
		for transport := range contactWebhookRole(cfg, name).Webhooks {
			transports[transport] = struct{}{}
		}
	}
	queued := 0
	for transport := range transports {
		resolvedRole := ""
		var target config.ContactRoleConfig
		for _, name := range roleNames {
			candidate := contactWebhookRole(cfg, name)
			if strings.TrimSpace(candidate.Webhooks[transport]) == "" {
				continue
			}
			resolvedRole, target = name, candidate
			break
		}
		if resolvedRole == "" {
			continue
		}
		secret := target.Secrets[transport]
		if len(secret) < 32 {
			return queued, fmt.Errorf("signing secret for %s.%s is unavailable", resolvedRole, transport)
		}
		resolvedEvent := event
		resolvedEvent.Role = resolvedRole
		payload, err := notify.EncodeWebhookEvent(resolvedEvent)
		if err != nil {
			return queued, err
		}
		if _, err := db.QueueContactWebhook(resolvedRole, transport, resolvedEvent.Event, payload, now); err != nil {
			return queued, err
		}
		queued++
	}
	return queued, nil
}

func webhookFallbackRoles(role string) []string {
	switch role {
	case "security":
		return []string{"security", "admin"}
	case "abuse":
		return []string{"abuse", "general", "admin"}
	case "general":
		return []string{"general", "admin"}
	case "admin":
		return []string{"admin"}
	default:
		return nil
	}
}

func contactWebhookRole(cfg *config.Config, role string) config.ContactRoleConfig {
	switch role {
	case "admin":
		return cfg.Server.Contact.Admin
	case "security":
		return cfg.Server.Contact.Security
	case "abuse":
		return cfg.Server.Contact.Abuse
	case "general":
		return cfg.Server.Contact.General
	default:
		return config.ContactRoleConfig{}
	}
}

func (s *Server) retryContactWebhooks() error {
	now := time.Now().UTC()
	deliveries, err := s.db.ClaimContactWebhooks(now, 45*time.Second, 25)
	if err != nil {
		return err
	}
	for _, delivery := range deliveries {
		role := contactWebhookRole(s.config, delivery.Role)
		secret := role.Secrets[delivery.Transport]
		var event notify.WebhookEvent
		if secret == "" || json.Unmarshal(delivery.Payload, &event) != nil {
			if failErr := s.db.FailContactWebhook(delivery.ID, delivery.Attempt, "configuration or queued payload unavailable"); failErr != nil {
				log.Printf("notify.webhook_state_error role=%s transport=%s", delivery.Role, delivery.Transport)
			}
			continue
		}
		result := notify.DispatchWebhook(context.Background(), notify.WebhookTarget{
			Role: delivery.Role, Transport: delivery.Transport,
			URL: role.Webhooks[delivery.Transport], Secret: []byte(secret), ID: delivery.ID,
		}, event)
		if result.Delivered {
			if err := s.db.CompleteContactWebhook(delivery.ID, delivery.Attempt); err != nil {
				s.logWebhookFailure(delivery.Role, delivery.Transport, "delivery state update failed", now)
			}
			continue
		}
		safeError := "delivery failed"
		if result.StatusCode != 0 {
			safeError = fmt.Sprintf("http status %d", result.StatusCode)
		} else if result.Err != nil {
			safeError = "connection or configuration error"
		}
		if result.Retryable {
			if delay, retry := notify.NextWebhookRetry(delivery.Attempt, result.RetryAfter); retry {
				if err := s.db.RetryContactWebhook(delivery.ID, delivery.Attempt, safeError, now.Add(delay)); err != nil {
					s.logWebhookFailure(delivery.Role, delivery.Transport, "retry state update failed", now)
					continue
				}
			} else if err := s.db.FailContactWebhook(delivery.ID, delivery.Attempt, safeError); err != nil {
				s.logWebhookFailure(delivery.Role, delivery.Transport, "failure state update failed", now)
				continue
			}
		} else if err := s.db.FailContactWebhook(delivery.ID, delivery.Attempt, safeError); err != nil {
			s.logWebhookFailure(delivery.Role, delivery.Transport, "failure state update failed", now)
			continue
		}
		s.logWebhookFailure(delivery.Role, delivery.Transport, safeError, now)
	}
	return nil
}

func (s *Server) logWebhookFailure(role, transport, reason string, now time.Time) {
	if s.webhookFailureGate != nil && s.webhookFailureGate.Allow(role, transport, now) {
		log.Printf("notify.webhook_failed role=%s transport=%s reason=%q", role, transport, reason)
	}
}

package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/notify"
)

// ContactWebhookDelivery is one durable event/transport pair. Payload contains
// summary fields only; endpoint URLs and signing secrets remain in secrets.yml.
type ContactWebhookDelivery struct {
	ID            string
	Role          string
	Transport     string
	Event         string
	Payload       []byte
	CreatedAt     time.Time
	NextAttemptAt time.Time
	Attempt       int
	LeaseUntil    *time.Time
	Status        string
	LastError     string
}

// EnsureContactWebhookSchema creates the durable outbound delivery queue.
func (db *DB) EnsureContactWebhookSchema() error {
	return ensureSchemaPhases(db.ensureContactWebhookSchemaPhase)
}

func (db *DB) ensureContactWebhookSchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseIndexes {
		return db.ensureContactWebhookIndexes()
	}
	if phase != schemaPhaseTables {
		return nil
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS contact_webhook_outbox (
			id VARCHAR(36) PRIMARY KEY,
			role VARCHAR(32) NOT NULL,
			transport VARCHAR(64) NOT NULL,
			event_type VARCHAR(128) NOT NULL,
			payload BLOB NOT NULL,
			created_at BIGINT NOT NULL,
			next_attempt_at BIGINT NOT NULL,
			attempt_count INTEGER NOT NULL DEFAULT 0,
			lease_until BIGINT,
			status VARCHAR(16) NOT NULL DEFAULT 'pending',
			last_error VARCHAR(512) NOT NULL DEFAULT ''
		)`,
	}
	for _, statement := range statements {
		if db.Driver == "pgx" || db.Driver == "postgres" {
			statement = strings.ReplaceAll(statement, "BLOB", "BYTEA")
		}
		if db.Driver == "mysql" {
			statement = strings.ReplaceAll(statement, "BLOB", "LONGBLOB")
		}
		if db.Driver == "sqlserver" {
			statement = strings.ReplaceAll(statement, "BLOB", "VARBINARY(MAX)")
		}
		if _, err := db.Exec(statement); err != nil {
			return fmt.Errorf("create contact webhook outbox: %w", err)
		}
	}
	return nil
}

func (db *DB) ensureContactWebhookIndexes() error {
	index := `CREATE INDEX IF NOT EXISTS idx_contact_webhook_due ON contact_webhook_outbox(status, next_attempt_at, lease_until)`
	if db.Driver == "sqlserver" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, db.tableName("contact_webhook_outbox"), "idx_contact_webhook_due").Scan(&count); err != nil {
			return fmt.Errorf("check contact webhook outbox index: %w", err)
		}
		if count == 0 {
			if _, err := db.Exec(fmt.Sprintf(`CREATE INDEX idx_contact_webhook_due ON %s(status, next_attempt_at, lease_until)`, db.tableName("contact_webhook_outbox"))); err != nil {
				return fmt.Errorf("create contact webhook outbox index: %w", err)
			}
		}
		return nil
	}
	if db.Driver == "mysql" {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, db.tableName("contact_webhook_outbox"), "idx_contact_webhook_due").Scan(&count); err != nil {
			return fmt.Errorf("check contact webhook outbox index: %w", err)
		}
		if count == 0 {
			if _, err := db.Exec(`CREATE INDEX idx_contact_webhook_due ON contact_webhook_outbox(status, next_attempt_at, lease_until)`); err != nil {
				return fmt.Errorf("create contact webhook outbox index: %w", err)
			}
		}
	} else if _, err := db.Exec(index); err != nil {
		return fmt.Errorf("create contact webhook outbox index: %w", err)
	}
	return nil
}

// QueueContactWebhook inserts one event/transport pair into the durable queue.
func (db *DB) QueueContactWebhook(role, transport, event string, payload []byte, now time.Time) (string, error) {
	if strings.TrimSpace(role) == "" || strings.TrimSpace(transport) == "" || strings.TrimSpace(event) == "" || len(payload) == 0 || len(payload) > 64*1024 || !json.Valid(payload) {
		return "", errors.New("contact webhook role, transport, event, and a payload up to 64 KiB are required")
	}
	var notification notify.WebhookEvent
	if err := json.Unmarshal(payload, &notification); err != nil || notification.Role != role || notification.Event != event {
		return "", errors.New("contact webhook payload must match its role and event")
	}
	var err error
	payload, err = notify.EncodeWebhookEvent(notification)
	if err != nil {
		return "", fmt.Errorf("encode contact webhook summary: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	id, err := webhookUUIDv7(now)
	if err != nil {
		return "", err
	}
	_, err = db.ExecR(`INSERT INTO contact_webhook_outbox
		(id, role, transport, event_type, payload, created_at, next_attempt_at, attempt_count, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'pending')`, id, role, transport, event, payload, now.UTC().Unix(), now.UTC().Unix())
	if err != nil {
		return "", fmt.Errorf("queue contact webhook: %w", err)
	}
	return id, nil
}

// ClaimContactWebhooks claims due queue entries. Expired leases are reclaimed;
// the attempt counter advances before returning so a crash still counts as an
// at-least-once attempt.
func (db *DB) ClaimContactWebhooks(now time.Time, lease time.Duration, limit int) ([]ContactWebhookDelivery, error) {
	if now.IsZero() || lease <= 0 {
		return nil, errors.New("contact webhook claim requires a time and positive lease")
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	query := `SELECT id, role, transport, event_type, payload, created_at, next_attempt_at, attempt_count, lease_until, status, last_error
		FROM contact_webhook_outbox WHERE status='pending' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?)
		ORDER BY next_attempt_at, created_at, id LIMIT ?`
	args := []any{now.UTC().Unix(), now.UTC().Unix(), limit}
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (?) id, role, transport, event_type, payload, created_at, next_attempt_at, attempt_count, lease_until, status, last_error
			FROM contact_webhook_outbox WHERE status='pending' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?)
			ORDER BY next_attempt_at, created_at, id`
		args = []any{limit, now.UTC().Unix(), now.UTC().Unix()}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list due contact webhooks: %w", err)
	}
	type candidate struct{ id string }
	candidates := make([]candidate, 0, limit)
	for rows.Next() {
		var item candidate
		var ignoredRole, ignoredTransport, ignoredEvent, ignoredStatus, ignoredError string
		var ignoredPayload []byte
		var ignoredCreated, ignoredNext, ignoredAttempt int64
		var ignoredLease sql.NullInt64
		if err := rows.Scan(&item.id, &ignoredRole, &ignoredTransport, &ignoredEvent, &ignoredPayload, &ignoredCreated, &ignoredNext, &ignoredAttempt, &ignoredLease, &ignoredStatus, &ignoredError); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan due contact webhook: %w", err)
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate due contact webhooks: %w", err)
	}
	_ = rows.Close()
	claimed := make([]ContactWebhookDelivery, 0, len(candidates))
	for _, candidate := range candidates {
		result, err := db.ExecR(`UPDATE contact_webhook_outbox SET lease_until=?, attempt_count=attempt_count+1
			WHERE id=? AND status='pending' AND next_attempt_at<=? AND (lease_until IS NULL OR lease_until<=?)`,
			now.UTC().Add(lease).Unix(), candidate.id, now.UTC().Unix(), now.UTC().Unix())
		if err != nil {
			return nil, fmt.Errorf("claim contact webhook: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("check claimed contact webhook: %w", err)
		}
		if count != 1 {
			continue
		}
		item, err := db.getContactWebhook(candidate.id)
		if err != nil {
			return nil, err
		}
		claimed = append(claimed, item)
	}
	return claimed, nil
}

func (db *DB) getContactWebhook(id string) (ContactWebhookDelivery, error) {
	var item ContactWebhookDelivery
	var created, next int64
	var lease sql.NullInt64
	err := db.QueryRowR(`SELECT id, role, transport, event_type, payload, created_at, next_attempt_at, attempt_count, lease_until, status, last_error
		FROM contact_webhook_outbox WHERE id=?`, id).Scan(&item.ID, &item.Role, &item.Transport, &item.Event, &item.Payload, &created, &next, &item.Attempt, &lease, &item.Status, &item.LastError)
	if err != nil {
		return ContactWebhookDelivery{}, fmt.Errorf("read contact webhook %s: %w", id, err)
	}
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.NextAttemptAt = time.Unix(next, 0).UTC()
	if lease.Valid {
		value := time.Unix(lease.Int64, 0).UTC()
		item.LeaseUntil = &value
	}
	return item, nil
}

// CompleteContactWebhook marks a delivery as successful.
func (db *DB) CompleteContactWebhook(id string, attempt int) error {
	return db.finishContactWebhook(id, attempt, "delivered", "")
}

// FailContactWebhook permanently drops a delivery and records a redacted error.
func (db *DB) FailContactWebhook(id string, attempt int, safeError string) error {
	return db.finishContactWebhook(id, attempt, "failed", safeError)
}

// RetryContactWebhook reschedules a claimed delivery with the supplied delay.
func (db *DB) RetryContactWebhook(id string, attempt int, safeError string, next time.Time) error {
	if next.IsZero() || attempt < 1 {
		return errors.New("contact webhook retry requires a next attempt time")
	}
	result, err := db.ExecR(`UPDATE contact_webhook_outbox SET next_attempt_at=?, lease_until=NULL, last_error=?
		WHERE id=? AND status='pending' AND attempt_count=?`, next.UTC().Unix(), truncateWebhookError(safeError), id, attempt)
	if err != nil {
		return fmt.Errorf("reschedule contact webhook: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check rescheduled contact webhook: %w", err)
	}
	if count != 1 {
		return errors.New("contact webhook lease is no longer current")
	}
	return nil
}

func (db *DB) finishContactWebhook(id string, attempt int, status, safeError string) error {
	if attempt < 1 {
		return errors.New("contact webhook completion requires a positive attempt")
	}
	result, err := db.ExecR(`UPDATE contact_webhook_outbox SET status=?, lease_until=NULL, last_error=? WHERE id=? AND status='pending' AND attempt_count=?`,
		status, truncateWebhookError(safeError), id, attempt)
	if err != nil {
		return fmt.Errorf("finish contact webhook: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check finished contact webhook: %w", err)
	}
	if count != 1 {
		return errors.New("contact webhook lease is no longer current")
	}
	return nil
}

func truncateWebhookError(value string) string {
	value = strings.Map(func(char rune) rune {
		if char == '\r' || char == '\n' || char == '\t' {
			return ' '
		}
		return char
	}, value)
	if len(value) > 512 {
		return value[:512]
	}
	return value
}

func webhookUUIDv7(now time.Time) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("generate webhook delivery ID: %w", err)
	}
	millis := uint64(now.UTC().UnixMilli())
	raw[0] = byte(millis >> 40)
	raw[1] = byte(millis >> 32)
	raw[2] = byte(millis >> 24)
	raw[3] = byte(millis >> 16)
	raw[4] = byte(millis >> 8)
	raw[5] = byte(millis)
	raw[6] = raw[6]&0x0f | 0x70
	raw[8] = raw[8]&0x3f | 0x80
	encoded := make([]byte, 36)
	hex.Encode(encoded[0:8], raw[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], raw[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], raw[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], raw[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], raw[10:16])
	return string(encoded), nil
}

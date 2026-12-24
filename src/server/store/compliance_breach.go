package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidBreach  = errors.New("invalid breach")
	ErrBreachNotFound = errors.New("breach not found")
	ErrBreachConflict = errors.New("breach changed concurrently")
)

type BreachStatus string

const (
	BreachDetected      BreachStatus = "detected"
	BreachInvestigating BreachStatus = "investigating"
	BreachContained     BreachStatus = "contained"
	BreachNotifying     BreachStatus = "notifying"
	BreachRemediated    BreachStatus = "remediated"
	BreachResolved      BreachStatus = "resolved"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Breach is a compliance incident record. Timeline details must not contain PII.
type Breach struct {
	ID              string        `json:"id"`
	Status          BreachStatus  `json:"status"`
	Severity        Severity      `json:"severity"`
	Type            string        `json:"type"`
	Summary         string        `json:"summary"`
	Description     string        `json:"description"`
	OccurredAt      time.Time     `json:"occurred_at"`
	DiscoveredAt    time.Time     `json:"discovered_at"`
	DetectedBy      string        `json:"detected_by"`
	DetectionMethod string        `json:"detection_method"`
	AffectedData    []string      `json:"affected_data"`
	AffectedCount   int           `json:"affected_count"`
	ContainedAt     *time.Time    `json:"contained_at,omitempty"`
	NotifiedAt      *time.Time    `json:"notified_at,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	RootCause       string        `json:"root_cause,omitempty"`
	Remediation     string        `json:"remediation,omitempty"`
	Containment     string        `json:"containment,omitempty"`
	Timeline        []BreachEvent `json:"timeline"`
	Compliance      []string      `json:"compliance"`
	NotifyDeadline  time.Time     `json:"notify_deadline"`
}

// BreachEvent is an append-only timeline record.
type BreachEvent struct {
	ID       int64          `json:"id"`
	BreachID string         `json:"breach_id"`
	At       time.Time      `json:"at"`
	Event    string         `json:"event"`
	Actor    string         `json:"actor"`
	Details  map[string]any `json:"details"`
}

// CreateBreachInput contains the fields accepted when reporting an incident.
type CreateBreachInput struct {
	ID              string
	Severity        Severity
	Type            string
	Summary         string
	Description     string
	OccurredAt      time.Time
	DiscoveredAt    time.Time
	DetectedBy      string
	DetectionMethod string
	Trigger         string
	AffectedData    []string
	AffectedCount   int
	Containment     string
	Compliance      []string
	NotifyDeadline  time.Time
	Actor           string
	At              time.Time
}

// BreachUpdate is a partial update. Nil fields are left untouched.
type BreachUpdate struct {
	Status      *BreachStatus
	Containment *string
	RootCause   *string
	Remediation *string
}

type BreachListFilter struct {
	Status BreachStatus
	Limit  int
	Offset int
}

type BreachNotificationCounts struct {
	Queued int `json:"queued"`
	Sent   int `json:"sent"`
	Failed int `json:"failed"`
}

type BreachAffectedSummary struct {
	AffectedCount int                      `json:"affected_count"`
	AffectedData  []string                 `json:"affected_data"`
	Notifications BreachNotificationCounts `json:"notifications"`
}

// BreachNotificationRecipient is returned only to the notification worker.
type BreachNotificationRecipient struct {
	BreachID string
	UserID   string
	Username string
	Email    string
}

// CalculateBreachNotifyDeadline applies the strictest enabled notification
// window to the severity deadline, all measured from discovery.
func CalculateBreachNotifyDeadline(discovered time.Time, severity Severity, standards []string) (time.Time, error) {
	if discovered.IsZero() {
		return time.Time{}, ErrInvalidBreach
	}
	window := time.Duration(0)
	switch severity {
	case SeverityCritical:
		window = 0
	case SeverityHigh:
		window = 24 * time.Hour
	case SeverityMedium:
		window = 72 * time.Hour
	case SeverityLow:
		window = 7 * 24 * time.Hour
	default:
		return time.Time{}, ErrInvalidBreach
	}
	for _, standard := range standards {
		var standardWindow time.Duration
		switch strings.ToLower(strings.TrimSpace(standard)) {
		case "gdpr", "pdpa":
			standardWindow = 72 * time.Hour
		case "hipaa":
			standardWindow = 60 * 24 * time.Hour
		default:
			continue
		}
		if standardWindow < window {
			window = standardWindow
		}
	}
	return discovered.UTC().Add(window), nil
}

const breachSelect = `SELECT id, status, severity, type, summary, description, occurred_at, discovered_at, detected_by, detection_method, affected_data, affected_count, containment, root_cause, remediation, contained_at, notified_at, resolved_at, compliance, notify_deadline FROM compliance_breaches`

// CreateBreach records a breach and its created timeline event atomically.
func (db *DB) CreateBreach(ctx context.Context, input CreateBreachInput) (*Breach, error) {
	if err := validateCreateBreach(input); err != nil {
		return nil, err
	}
	if input.ID == "" {
		var err error
		input.ID, err = newBreachID()
		if err != nil {
			return nil, fmt.Errorf("generate breach ID: %w", err)
		}
	}
	if input.At.IsZero() {
		input.At = time.Now().UTC()
	}
	if input.Actor == "" {
		input.Actor = input.DetectedBy
	}
	dataJSON, err := json.Marshal(input.AffectedData)
	if err != nil {
		return nil, fmt.Errorf("encode affected data: %w", err)
	}
	complianceJSON, err := json.Marshal(input.Compliance)
	if err != nil {
		return nil, fmt.Errorf("encode compliance standards: %w", err)
	}
	now := input.At.UTC().Unix()
	breach := &Breach{ID: input.ID, Status: BreachDetected, Severity: input.Severity, Type: input.Type, Summary: input.Summary, Description: input.Description, OccurredAt: input.OccurredAt.UTC(), DiscoveredAt: input.DiscoveredAt.UTC(), DetectedBy: input.DetectedBy, DetectionMethod: input.DetectionMethod, AffectedData: append([]string{}, input.AffectedData...), AffectedCount: input.AffectedCount, Containment: input.Containment, Compliance: append([]string{}, input.Compliance...), NotifyDeadline: input.NotifyDeadline.UTC(), Timeline: []BreachEvent{}}
	return breach, db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(`INSERT INTO compliance_breaches (id, status, severity, type, summary, description, occurred_at, discovered_at, detected_by, detection_method, affected_data, affected_count, containment, compliance, notify_deadline, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), breach.ID, breach.Status, breach.Severity, breach.Type, breach.Summary, breach.Description, breach.OccurredAt.Unix(), breach.DiscoveredAt.Unix(), breach.DetectedBy, breach.DetectionMethod, string(dataJSON), breach.AffectedCount, breach.Containment, string(complianceJSON), breach.NotifyDeadline.Unix(), now, now)
		if err != nil {
			return fmt.Errorf("insert breach: %w", err)
		}
		trigger := input.Trigger
		if trigger == "" {
			trigger = input.DetectionMethod
		}
		return insertBreachEvent(db, tx, breach.ID, input.At, "created", input.Actor, map[string]any{"status": string(BreachDetected), "trigger": trigger})
	})
}

// GetBreach returns a breach with its complete timeline.
func (db *DB) GetBreach(id string) (*Breach, error) {
	if !validBreachID(id) {
		return nil, ErrInvalidBreach
	}
	row := db.QueryRowR(breachSelect+` WHERE id = ?`, id)
	breach, err := scanBreach(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBreachNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read breach: %w", err)
	}
	breach.Timeline, err = db.ListBreachEvents(id)
	if err != nil {
		return nil, err
	}
	return breach, nil
}

// ListBreaches returns breach records in newest-discovered-first order.
func (db *DB) ListBreaches(filter BreachListFilter) ([]Breach, error) {
	if filter.Status != "" && !validBreachStatus(filter.Status) {
		return nil, ErrInvalidBreach
	}
	if filter.Limit == 0 {
		filter.Limit = 100
	}
	if filter.Limit < 1 || filter.Limit > 500 || filter.Offset < 0 {
		return nil, ErrInvalidBreach
	}
	query := breachSelect
	args := []any{}
	if filter.Status != "" {
		query += ` WHERE status = ?`
		args = append(args, filter.Status)
	}
	query += ` ORDER BY discovered_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list breaches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	breaches := make([]Breach, 0)
	for rows.Next() {
		breach, err := scanBreach(rows)
		if err != nil {
			return nil, fmt.Errorf("scan breach: %w", err)
		}
		breaches = append(breaches, *breach)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read breaches: %w", err)
	}
	return breaches, nil
}

// UpdateBreach applies a forward-only compare-and-set update and records its event in the same transaction.
func (db *DB) UpdateBreach(ctx context.Context, id string, expected BreachStatus, update BreachUpdate, actor string, at time.Time) error {
	if !validBreachID(id) || !validBreachStatus(expected) || strings.TrimSpace(actor) == "" || !validBreachUpdate(update) {
		return ErrInvalidBreach
	}
	if expected == BreachResolved && (update.Containment != nil || update.RootCause != nil || update.Remediation != nil) {
		return ErrInvalidBreach
	}
	if update.Status != nil && (!validBreachStatus(*update.Status) || breachStatusRank(*update.Status) < breachStatusRank(expected)) {
		return ErrInvalidBreach
	}
	for _, value := range []*string{update.Containment, update.RootCause, update.Remediation} {
		if value != nil && len([]rune(*value)) > 4000 {
			return ErrInvalidBreach
		}
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	set := []string{"updated_at = ?"}
	args := []any{at.UTC().Unix()}
	changed := make([]string, 0, 4)
	if update.Status != nil {
		set = append(set, "status = ?")
		args = append(args, *update.Status)
		changed = append(changed, "status")
	}
	if update.Containment != nil {
		set = append(set, "containment = ?")
		args = append(args, *update.Containment)
		changed = append(changed, "containment")
	}
	if update.RootCause != nil {
		set = append(set, "root_cause = ?")
		args = append(args, *update.RootCause)
		changed = append(changed, "root_cause")
	}
	if update.Remediation != nil {
		set = append(set, "remediation = ?")
		args = append(args, *update.Remediation)
		changed = append(changed, "remediation")
	}
	sort.Strings(changed)
	args = append(args, id, expected)
	return db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(`UPDATE compliance_breaches SET `+strings.Join(set, ", ")+` WHERE id = ? AND status = ?`), args...)
		if err != nil {
			return fmt.Errorf("update breach: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check breach update: %w", err)
		}
		if n == 0 {
			return breachCASFailure(db, tx, id)
		}
		details := map[string]any{"changed_fields": changed}
		event := "updated"
		if update.Status != nil {
			details["old_status"] = string(expected)
			details["new_status"] = string(*update.Status)
			event = "status_changed"
			if *update.Status == BreachResolved {
				event = "resolved"
			}
			if *update.Status == BreachContained {
				setTime := `UPDATE compliance_breaches SET contained_at = ? WHERE id = ? AND status = ?`
				if _, err := tx.Exec(db.Rebind(setTime), at.UTC().Unix(), id, *update.Status); err != nil {
					return fmt.Errorf("set breach contained time: %w", err)
				}
			}
			if *update.Status == BreachResolved {
				if _, err := tx.Exec(db.Rebind(`UPDATE compliance_breaches SET resolved_at = ? WHERE id = ? AND status = ?`), at.UTC().Unix(), id, *update.Status); err != nil {
					return fmt.Errorf("set breach resolved time: %w", err)
				}
			}
		}
		return insertBreachEvent(db, tx, id, at, event, actor, details)
	})
}

// ListBreachEvents returns the append-only timeline in chronological order.
func (db *DB) ListBreachEvents(breachID string) ([]BreachEvent, error) {
	if !validBreachID(breachID) {
		return nil, ErrInvalidBreach
	}
	rows, err := db.QueryR(`SELECT id, breach_id, at, event, actor, details FROM compliance_breach_events WHERE breach_id = ? ORDER BY at, id`, breachID)
	if err != nil {
		return nil, fmt.Errorf("list breach events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	events := make([]BreachEvent, 0)
	for rows.Next() {
		var event BreachEvent
		var at int64
		var details string
		if err := rows.Scan(&event.ID, &event.BreachID, &at, &event.Event, &event.Actor, &details); err != nil {
			return nil, fmt.Errorf("scan breach event: %w", err)
		}
		event.At = time.Unix(at, 0).UTC()
		event.Details = make(map[string]any)
		if err := json.Unmarshal([]byte(details), &event.Details); err != nil {
			return nil, fmt.Errorf("decode breach event: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read breach events: %w", err)
	}
	return events, nil
}

// GetBreachAffectedSummary exposes only the estimate, category names and notification aggregates.
func (db *DB) GetBreachAffectedSummary(breachID string) (*BreachAffectedSummary, error) {
	if !validBreachID(breachID) {
		return nil, ErrInvalidBreach
	}
	var count int
	var categoriesJSON string
	if err := db.QueryRowR(`SELECT affected_count, affected_data FROM compliance_breaches WHERE id = ?`, breachID).Scan(&count, &categoriesJSON); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBreachNotFound
	} else if err != nil {
		return nil, fmt.Errorf("read breach affected summary: %w", err)
	}
	var categories []string
	if err := json.Unmarshal([]byte(categoriesJSON), &categories); err != nil {
		return nil, fmt.Errorf("decode affected data: %w", err)
	}
	rows, err := db.QueryR(`SELECT status, COUNT(*) FROM breach_notifications WHERE breach_id = ? GROUP BY status`, breachID)
	if err != nil {
		return nil, fmt.Errorf("count breach notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()
	summary := &BreachAffectedSummary{AffectedCount: count, AffectedData: categories}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, fmt.Errorf("scan breach notification counts: %w", err)
		}
		switch status {
		case "queued":
			summary.Notifications.Queued = n
		case "sent":
			summary.Notifications.Sent = n
		case "failed":
			summary.Notifications.Failed = n
		default:
			return nil, ErrInvalidBreach
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read breach notification counts: %w", err)
	}
	return summary, nil
}

// SnapshotBreachNotifications queues one notification for each active user
// with a verified, nonempty notification or account email. It returns only the
// inserted count; user identities remain private to delivery workers.
func (db *DB) SnapshotBreachNotifications(ctx context.Context, breachID string, at time.Time) (int64, error) {
	if !validBreachID(breachID) || at.IsZero() {
		return 0, ErrInvalidBreach
	}
	var exists int
	if err := db.QueryRowR(`SELECT 1 FROM compliance_breaches WHERE id = ?`, breachID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return 0, ErrBreachNotFound
	} else if err != nil {
		return 0, fmt.Errorf("check breach before notification snapshot: %w", err)
	}
	notifications := db.tableName("breach_notifications")
	users := db.tableName("users")
	query := fmt.Sprintf(`INSERT INTO %s (breach_id, user_id, status, queued_at)
		SELECT ?, u.id, 'queued', ? FROM %s AS u
		WHERE u.status = 'active' AND u.account_status = 'active' AND u.enabled = ?
		AND ((u.notification_email_verified = ? AND TRIM(COALESCE(u.notification_email, '')) <> '')
			OR (u.email_verified = ? AND TRIM(COALESCE(u.email, '')) <> ''))`, notifications, users)
	switch db.Driver {
	case "sqlserver":
		query = fmt.Sprintf(`MERGE %s WITH (HOLDLOCK) AS target
			USING (SELECT ?, u.id AS user_id, 'queued' AS status, ? AS queued_at FROM %s AS u
				WHERE u.status = 'active' AND u.account_status = 'active' AND u.enabled = ?
				AND ((u.notification_email_verified = ? AND LTRIM(RTRIM(COALESCE(u.notification_email, ''))) <> '')
					OR (u.email_verified = ? AND LTRIM(RTRIM(COALESCE(u.email, ''))) <> ''))) AS source
			ON target.breach_id = source.breach_id AND target.user_id = source.user_id
			WHEN NOT MATCHED THEN INSERT (breach_id, user_id, status, queued_at)
			VALUES (source.breach_id, source.user_id, source.status, source.queued_at);`, notifications, users)
	case "postgres", "pgx":
		query += ` ON CONFLICT (breach_id, user_id) DO NOTHING`
	case "mysql":
		query = strings.Replace(query, "INSERT INTO", "INSERT IGNORE INTO", 1)
	default:
		query = strings.Replace(query, "INSERT INTO", "INSERT OR IGNORE INTO", 1)
	}
	var inserted int64
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(query), breachID, at.UTC().Unix(), true, true, true)
		if err != nil {
			return fmt.Errorf("snapshot breach notification recipients: %w", err)
		}
		inserted, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count queued breach notifications: %w", err)
		}
		return nil
	})
	return inserted, err
}

// ListQueuedBreachNotifications returns private recipient data only to the delivery worker.
func (db *DB) ListQueuedBreachNotifications(limit int) ([]BreachNotificationRecipient, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrInvalidBreach
	}
	query := `SELECT n.breach_id, n.user_id, u.username,
		CASE WHEN u.notification_email_verified = ? AND TRIM(COALESCE(u.notification_email, '')) <> '' THEN u.notification_email ELSE u.email END
		FROM breach_notifications AS n JOIN users AS u ON u.id = n.user_id
		WHERE n.status IN ('queued', 'failed') AND u.status = 'active' AND u.account_status = 'active' AND u.enabled = ?
		AND ((u.notification_email_verified = ? AND TRIM(COALESCE(u.notification_email, '')) <> '')
			OR (u.email_verified = ? AND TRIM(COALESCE(u.email, '')) <> ''))
		ORDER BY n.queued_at, n.breach_id, n.user_id LIMIT ?`
	if db.Driver == "sqlserver" {
		query = strings.Replace(query, "SELECT n.breach_id", "SELECT TOP (?) n.breach_id", 1)
		query = strings.TrimSuffix(query, " LIMIT ?")
		query = strings.Replace(query, "u.enabled = ?\n", "u.enabled = ?\n", 1)
	}
	args := []any{true, true, true, true, limit}
	if db.Driver == "sqlserver" {
		args = append([]any{limit}, args[:4]...)
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query queued breach notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]BreachNotificationRecipient, 0)
	for rows.Next() {
		var item BreachNotificationRecipient
		if err := rows.Scan(&item.BreachID, &item.UserID, &item.Username, &item.Email); err != nil {
			return nil, fmt.Errorf("scan queued breach notification: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read queued breach notifications: %w", err)
	}
	return items, nil
}

// CountEligibleBreachNotificationRecipients returns only the aggregate preview count.
func (db *DB) CountEligibleBreachNotificationRecipients(breachID string) (int, error) {
	if !validBreachID(breachID) {
		return 0, ErrInvalidBreach
	}
	var count int
	err := db.QueryRowR(`SELECT COUNT(*) FROM users AS u
		WHERE u.status = 'active' AND u.account_status = 'active' AND u.enabled = ?
		AND ((u.notification_email_verified = ? AND TRIM(COALESCE(u.notification_email, '')) <> '')
			OR (u.email_verified = ? AND TRIM(COALESCE(u.email, '')) <> ''))
		AND NOT EXISTS (SELECT 1 FROM breach_notifications AS n WHERE n.breach_id = ? AND n.user_id = u.id)`, true, true, true, breachID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count eligible breach notification recipients: %w", err)
	}
	return count, nil
}

// RecordBreachNotificationAttempt persists delivery status without exposing recipient data.
func (db *DB) RecordBreachNotificationAttempt(ctx context.Context, breachID, userID string, deliveryErr error, at time.Time) error {
	if !validBreachID(breachID) || strings.TrimSpace(userID) == "" || at.IsZero() {
		return ErrInvalidBreach
	}
	status, sentAt, errorCode := "sent", any(at.UTC().Unix()), ""
	if deliveryErr != nil {
		status, sentAt, errorCode = "failed", nil, "delivery_failed"
	}
	table := db.tableName("breach_notifications")
	var affected int64
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, sent_at = ?, error = ? WHERE breach_id = ? AND user_id = ? AND status IN ('queued', 'failed')`, table)), status, sentAt, errorCode, breachID, userID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("record breach notification attempt: %w", err)
	}
	if deliveryErr != nil {
		return nil
	}
	if affected == 0 {
		return nil
	}
	return db.markBreachNotified(ctx, breachID, at.UTC())
}

// ReconcileBreachNotificationMarkers repairs server-side breach timestamps after
// a process stopped between committing a sent recipient and the incident event.
func (db *DB) ReconcileBreachNotificationMarkers(ctx context.Context) error {
	rows, err := db.QueryR(`SELECT breach_id, MIN(sent_at) FROM breach_notifications WHERE status = 'sent' AND sent_at IS NOT NULL GROUP BY breach_id ORDER BY breach_id`)
	if err != nil {
		return fmt.Errorf("list sent breach notification markers: %w", err)
	}
	type marker struct {
		breachID string
		sentAt   int64
	}
	markers := make([]marker, 0)
	for rows.Next() {
		var item marker
		if err := rows.Scan(&item.breachID, &item.sentAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan sent breach notification marker: %w", err)
		}
		markers = append(markers, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read sent breach notification markers: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close sent breach notification marker rows: %w", err)
	}
	for _, item := range markers {
		if err := db.markBreachNotified(ctx, item.breachID, time.Unix(item.sentAt, 0).UTC()); err != nil {
			return fmt.Errorf("reconcile sent breach notification marker: %w", err)
		}
	}
	return nil
}

func (db *DB) markBreachNotified(ctx context.Context, breachID string, at time.Time) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		var deadline int64
		var notified sql.NullInt64
		if err := tx.QueryRow(db.Rebind(`SELECT notify_deadline, notified_at FROM compliance_breaches WHERE id = ?`), breachID).Scan(&deadline, &notified); errors.Is(err, sql.ErrNoRows) {
			return ErrBreachNotFound
		} else if err != nil {
			return fmt.Errorf("load breach notification deadline: %w", err)
		}
		if notified.Valid {
			return nil
		}
		result, err := tx.Exec(db.Rebind(`UPDATE compliance_breaches SET notified_at = ?, updated_at = ? WHERE id = ? AND notified_at IS NULL`), at.Unix(), at.Unix(), breachID)
		if err != nil {
			return fmt.Errorf("mark breach notice sent: %w", err)
		}
		if result != nil {
			if count, err := result.RowsAffected(); err != nil {
				return fmt.Errorf("count breach notice update: %w", err)
			} else if count == 0 {
				return nil
			}
		}
		event := "notified"
		if at.Unix() > deadline {
			event = "late_notice"
		}
		return insertBreachEvent(db, tx, breachID, at, event, "system", map[string]any{"late": event == "late_notice"})
	})
}

type breachScanner interface{ Scan(dest ...any) error }

func scanBreach(scanner breachScanner) (*Breach, error) {
	var breach Breach
	var status, severity, affectedJSON, complianceJSON string
	var occurred, discovered, deadline int64
	var contained, notified, resolved sql.NullInt64
	if err := scanner.Scan(&breach.ID, &status, &severity, &breach.Type, &breach.Summary, &breach.Description, &occurred, &discovered, &breach.DetectedBy, &breach.DetectionMethod, &affectedJSON, &breach.AffectedCount, &breach.Containment, &breach.RootCause, &breach.Remediation, &contained, &notified, &resolved, &complianceJSON, &deadline); err != nil {
		return nil, err
	}
	breach.Status, breach.Severity = BreachStatus(status), Severity(severity)
	breach.OccurredAt, breach.DiscoveredAt, breach.NotifyDeadline = time.Unix(occurred, 0).UTC(), time.Unix(discovered, 0).UTC(), time.Unix(deadline, 0).UTC()
	if err := json.Unmarshal([]byte(affectedJSON), &breach.AffectedData); err != nil {
		return nil, fmt.Errorf("decode affected data: %w", err)
	}
	if err := json.Unmarshal([]byte(complianceJSON), &breach.Compliance); err != nil {
		return nil, fmt.Errorf("decode compliance standards: %w", err)
	}
	if contained.Valid {
		value := time.Unix(contained.Int64, 0).UTC()
		breach.ContainedAt = &value
	}
	if notified.Valid {
		value := time.Unix(notified.Int64, 0).UTC()
		breach.NotifiedAt = &value
	}
	if resolved.Valid {
		value := time.Unix(resolved.Int64, 0).UTC()
		breach.ResolvedAt = &value
	}
	breach.Timeline = []BreachEvent{}
	return &breach, nil
}

func insertBreachEvent(db *DB, tx *sql.Tx, breachID string, at time.Time, event, actor string, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("encode breach event: %w", err)
	}
	if _, err := tx.Exec(db.Rebind(`INSERT INTO compliance_breach_events (breach_id, at, event, actor, details) VALUES (?, ?, ?, ?, ?)`), breachID, at.UTC().Unix(), event, actor, string(encoded)); err != nil {
		return fmt.Errorf("insert breach event: %w", err)
	}
	return nil
}

func breachCASFailure(db *DB, tx *sql.Tx, id string) error {
	var exists int
	if err := tx.QueryRow(db.Rebind(`SELECT 1 FROM compliance_breaches WHERE id = ?`), id).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrBreachNotFound
	} else if err != nil {
		return fmt.Errorf("check breach existence: %w", err)
	}
	return ErrBreachConflict
}

func validateCreateBreach(input CreateBreachInput) error {
	if input.Severity != SeverityCritical && input.Severity != SeverityHigh && input.Severity != SeverityMedium && input.Severity != SeverityLow {
		return ErrInvalidBreach
	}
	if !validText(input.Type, 1, 200) || !validText(input.Summary, 1, 1000) || !validText(input.Description, 1, 20000) || !validText(input.DetectedBy, 1, 200) {
		return ErrInvalidBreach
	}
	if input.DetectionMethod != "automated" && input.DetectionMethod != "manual" && input.DetectionMethod != "external" {
		return ErrInvalidBreach
	}
	if input.OccurredAt.IsZero() || input.DiscoveredAt.IsZero() || input.NotifyDeadline.IsZero() || input.DiscoveredAt.Before(input.OccurredAt) || input.AffectedCount < 0 || len(input.AffectedData) == 0 || len(input.AffectedData) > 32 || len(input.Compliance) > 16 || len(input.Containment) > 4000 {
		return ErrInvalidBreach
	}
	if (input.Actor != "" && !validText(input.Actor, 1, 200)) || (!input.At.IsZero() && input.At.Unix() < 0) {
		return ErrInvalidBreach
	}
	seen := map[string]bool{}
	for _, category := range input.AffectedData {
		if !validText(category, 1, 100) || seen[category] {
			return ErrInvalidBreach
		}
		seen[category] = true
	}
	seen = map[string]bool{}
	for _, standard := range input.Compliance {
		if !validText(standard, 1, 40) || seen[standard] {
			return ErrInvalidBreach
		}
		seen[standard] = true
	}
	if input.ID != "" && !validBreachID(input.ID) {
		return ErrInvalidBreach
	}
	return nil
}

func validBreachUpdate(update BreachUpdate) bool {
	if update.Status == nil && update.Containment == nil && update.RootCause == nil && update.Remediation == nil {
		return false
	}
	for _, value := range []*string{update.Containment, update.RootCause, update.Remediation} {
		if value != nil && len([]rune(*value)) > 4000 {
			return false
		}
	}
	return true
}
func validBreachStatus(status BreachStatus) bool { return breachStatusRank(status) >= 0 }
func breachStatusRank(status BreachStatus) int {
	switch status {
	case BreachDetected:
		return 0
	case BreachInvestigating:
		return 1
	case BreachContained:
		return 2
	case BreachNotifying:
		return 3
	case BreachRemediated:
		return 4
	case BreachResolved:
		return 5
	default:
		return -1
	}
}
func validBreachID(id string) bool { return validText(id, 1, 128) && strings.TrimSpace(id) == id }
func validText(value string, min, max int) bool {
	n := len([]rune(strings.TrimSpace(value)))
	return n >= min && n <= max
}

func newBreachID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(value[0:4]), hex.EncodeToString(value[4:6]), hex.EncodeToString(value[6:8]), hex.EncodeToString(value[8:10]), hex.EncodeToString(value[10:16])), nil
}

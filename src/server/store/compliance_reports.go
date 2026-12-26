package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidComplianceReport  = errors.New("invalid compliance report")
	ErrComplianceReportNotFound = errors.New("compliance report not found")
	ErrComplianceReportConflict = errors.New("compliance report state conflict")
)

const (
	ComplianceReportQueued     = "queued"
	ComplianceReportProcessing = "running"
	ComplianceReportReady      = "ready"
	ComplianceReportFailed     = "failed"
)

// ComplianceReportRecord is durable queue metadata and, once ready, an immutable snapshot.
type ComplianceReportRecord struct {
	ID           string          `json:"id"`
	Standard     string          `json:"standard,omitempty"`
	State        string          `json:"state"`
	RequestedBy  string          `json:"requested_by"`
	CreatedAt    time.Time       `json:"created_at"`
	StartedAt    *time.Time      `json:"started_at,omitempty"`
	ReadyAt      *time.Time      `json:"ready_at,omitempty"`
	ExpiresAt    *time.Time      `json:"expires_at,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	SHA256       string          `json:"sha256,omitempty"`
	Error        string          `json:"error,omitempty"`
	AuditPending bool            `json:"-"`
}

var complianceReportStandards = map[string]struct{}{
	"gdpr": {}, "hipaa": {}, "soc2": {}, "pci_dss": {}, "ccpa": {}, "iso27001": {},
	"fedramp": {}, "lgpd": {}, "pipeda": {}, "appi": {}, "pdpa": {},
}

var complianceReportSchemaMu sync.Mutex
var complianceReportSchemaReady = make(map[*DB]bool)

func ValidComplianceReportStandard(standard string) bool {
	_, ok := complianceReportStandards[standard]
	return ok
}

func (db *DB) ensureComplianceReportAuditColumn(ctx context.Context) error {
	complianceReportSchemaMu.Lock()
	defer complianceReportSchemaMu.Unlock()
	if complianceReportSchemaReady[db] {
		return nil
	}
	table := db.tableName("compliance_reports")
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		exists, err := physicalColumnExistsTx(tx, db, table, "audit_pending")
		if err != nil || exists {
			return err
		}
		_, err = tx.Exec(db.Rebind(db.adaptSQL(fmt.Sprintf(`ALTER TABLE %s ADD audit_pending INTEGER NOT NULL DEFAULT 0`, table))))
		return err
	}); err != nil {
		if exists, checkErr := db.complianceReportAuditColumnExists(); checkErr == nil && exists {
			complianceReportSchemaReady[db] = true
			return nil
		}
		return fmt.Errorf("ensure compliance report audit marker: %w", err)
	}
	db.recordExpectedSchema(databaseServer, fmt.Sprintf(`ALTER TABLE %s ADD audit_pending INTEGER NOT NULL DEFAULT 0`, table))
	complianceReportSchemaReady[db] = true
	return nil
}

func (db *DB) complianceReportAuditColumnExists() (bool, error) {
	table := db.tableName("compliance_reports")
	if db.Driver == "postgres" || db.Driver == "pgx" {
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, "audit_pending").Scan(&count)
		return count > 0, err
	}
	if db.Driver == "mysql" {
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, "audit_pending").Scan(&count)
		return count > 0, err
	}
	if db.Driver == "sqlserver" {
		table = strings.TrimPrefix(table, "dbo.")
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, table, "audit_pending").Scan(&count)
		return count > 0, err
	}
	if db.Driver == "sqlite" || db.Driver == "libsql" {
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		rows, err := db.Query(`PRAGMA table_info(` + quoted + `)`)
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return false, err
			}
			if name == "audit_pending" {
				return true, nil
			}
		}
		return false, rows.Err()
	}
	return false, fmt.Errorf("compliance report schema is unavailable for driver %q", db.Driver)
}

func (db *DB) CreateComplianceReport(ctx context.Context, standard, requestedBy string, now time.Time) (*ComplianceReportRecord, error) {
	if strings.TrimSpace(requestedBy) == "" || standard != "" && !ValidComplianceReportStandard(standard) {
		return nil, ErrInvalidComplianceReport
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return nil, err
	}
	id := NewUUID()
	table := db.tableName("compliance_reports")
	lockTable := db.tableName("compliance_report_lock")
	err := db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET revision = revision + 1 WHERE id = 1`, lockTable)))
		if err != nil {
			return fmt.Errorf("lock compliance report queue: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check compliance report queue lock: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("compliance report queue lock row unavailable: affected=%d", affected)
		}
		var active int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE state IN (?, ?)`, table)), ComplianceReportQueued, ComplianceReportProcessing).Scan(&active); err != nil {
			return fmt.Errorf("check active compliance report: %w", err)
		}
		if active != 0 {
			return ErrComplianceReportConflict
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, standard, state, requested_by, created_at, audit_pending) VALUES (?, ?, ?, ?, ?, 0)`, table)), id, nullableReportStandard(standard), ComplianceReportQueued, requestedBy, now.Unix()); err != nil {
			return fmt.Errorf("queue compliance report: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return db.GetComplianceReport(ctx, id)
}

func nullableReportStandard(standard string) any {
	if standard == "" {
		return nil
	}
	return standard
}

// ClaimQueuedComplianceReports atomically claims work without allowing two nodes to claim one row.
func (db *DB) ClaimQueuedComplianceReports(ctx context.Context, now time.Time, limit int) ([]ComplianceReportRecord, error) {
	if limit < 1 || limit > 100 || now.IsZero() {
		return nil, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return nil, err
	}
	if now.Location() != time.UTC {
		now = now.UTC()
	}
	table := db.tableName("compliance_reports")
	claimed := make([]ComplianceReportRecord, 0, limit)
	err := db.Write(ctx, func(tx *sql.Tx) error {
		query := fmt.Sprintf(`SELECT id FROM %s WHERE state = ? ORDER BY created_at, id LIMIT ?`, table)
		args := []any{ComplianceReportQueued, limit}
		if db.Driver == "sqlserver" {
			query = fmt.Sprintf(`SELECT TOP (?) id FROM %s WHERE state = ? ORDER BY created_at, id`, table)
			args = []any{limit, ComplianceReportQueued}
		}
		rows, err := tx.Query(db.Rebind(query), args...)
		if err != nil {
			return fmt.Errorf("list queued compliance reports: %w", err)
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET state = ?, started_at = ? WHERE id = ? AND state = ?`, table)), ComplianceReportProcessing, now.Unix(), id, ComplianceReportQueued)
			if err != nil {
				return fmt.Errorf("claim compliance report: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				continue
			}
			record, err := getComplianceReportTx(tx, db, id)
			if err != nil {
				return err
			}
			claimed = append(claimed, *record)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

func (db *DB) RecoverAbandonedComplianceReports(ctx context.Context, now time.Time, staleAfter time.Duration) (int64, error) {
	if now.IsZero() || staleAfter <= 0 {
		return 0, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return 0, err
	}
	cutoff := now.UTC().Add(-staleAfter).Unix()
	table := db.tableName("compliance_reports")
	result, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET state = ?, started_at = NULL WHERE state = ? AND started_at <= ?`, table), ComplianceReportQueued, ComplianceReportProcessing, cutoff)
	if err != nil {
		return 0, fmt.Errorf("recover abandoned compliance reports: %w", err)
	}
	return result.RowsAffected()
}

func (db *DB) CompleteComplianceReport(ctx context.Context, id string, snapshot []byte, now time.Time) (string, error) {
	if strings.TrimSpace(id) == "" || !json.Valid(snapshot) || now.IsZero() {
		return "", ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return "", err
	}
	if now.Location() != time.UTC {
		now = now.UTC()
	}
	digest := sha256.Sum256(snapshot)
	hash := hex.EncodeToString(digest[:])
	table := db.tableName("compliance_reports")
	result, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET state = ?, ready_at = ?, expires_at = ?, snapshot = ?, sha256 = ?, error = NULL, audit_pending = 1 WHERE id = ? AND state = ? AND snapshot IS NULL`, table), ComplianceReportReady, now.Unix(), now.Add(7*24*time.Hour).Unix(), string(snapshot), hash, id, ComplianceReportProcessing)
	if err != nil {
		return "", fmt.Errorf("complete compliance report: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if changed == 1 {
		return hash, nil
	}
	record, getErr := db.GetComplianceReport(ctx, id)
	if getErr != nil {
		return "", getErr
	}
	if record.State == ComplianceReportReady && record.SHA256 == hash {
		return hash, nil
	}
	return "", ErrComplianceReportConflict
}

func (db *DB) FailComplianceReport(ctx context.Context, id, errorCode string) error {
	if strings.TrimSpace(id) == "" || !validComplianceReportErrorCode(errorCode) {
		return ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return err
	}
	table := db.tableName("compliance_reports")
	result, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET state = ?, error = ? WHERE id = ? AND state = ?`, table), ComplianceReportFailed, errorCode, id, ComplianceReportProcessing)
	if err != nil {
		return fmt.Errorf("fail compliance report: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		return nil
	}
	record, getErr := db.GetComplianceReport(ctx, id)
	if getErr != nil {
		return getErr
	}
	if record.State == ComplianceReportFailed && record.Error == errorCode {
		return nil
	}
	return ErrComplianceReportConflict
}

func validComplianceReportErrorCode(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if character < 'a' || character > 'z' {
			if character < '0' || character > '9' {
				if character != '_' {
					return false
				}
			}
		}
	}
	return true
}

func (db *DB) GetComplianceReport(ctx context.Context, id string) (*ComplianceReportRecord, error) {
	if strings.TrimSpace(id) == "" {
		return nil, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return nil, err
	}
	table := db.tableName("compliance_reports")
	return scanComplianceReport(db.QueryRowR(fmt.Sprintf(`SELECT id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE id = ? AND (state <> ? OR expires_at IS NULL OR expires_at > ?)`, table), id, ComplianceReportReady, time.Now().UTC().Unix()))
}

func (db *DB) PendingComplianceReportAudits(ctx context.Context, limit int) ([]ComplianceReportRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return nil, err
	}
	table := db.tableName("compliance_reports")
	query := fmt.Sprintf(`SELECT id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE state = ? AND audit_pending = 1 ORDER BY ready_at, id LIMIT ?`, table)
	args := []any{ComplianceReportReady, limit}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`SELECT TOP (?) id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE state = ? AND audit_pending = 1 ORDER BY ready_at, id`, table)
		args = []any{limit, ComplianceReportReady}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list pending compliance report audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	reports := make([]ComplianceReportRecord, 0)
	for rows.Next() {
		report, err := scanComplianceReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, *report)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return reports, nil
}

// RecentComplianceReports lists immutable report metadata for the admin dashboard.
func (db *DB) RecentComplianceReports(ctx context.Context, limit int) ([]ComplianceReportRecord, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return nil, err
	}
	table := db.tableName("compliance_reports")
	query := fmt.Sprintf(`SELECT id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE state <> ? OR expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC, id DESC LIMIT ?`, table)
	args := []any{ComplianceReportReady, time.Now().UTC().Unix(), limit}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`SELECT TOP (?) id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE state <> ? OR expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC, id DESC`, table)
		args = []any{limit, ComplianceReportReady, time.Now().UTC().Unix()}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list recent compliance reports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	reports := make([]ComplianceReportRecord, 0, limit)
	for rows.Next() {
		report, err := scanComplianceReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, *report)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read recent compliance reports: %w", err)
	}
	return reports, nil
}

// CountActivePrivacyRequests returns only an aggregate of queued and processing requests.
func (db *DB) CountActivePrivacyRequests() (int, error) {
	table := complianceUserTable(db, "privacy_requests")
	var count int
	err := db.queryComplianceUserRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE status IN (?, ?) AND kind IN (?, ?)`, table),
		UserDataRequestQueued, UserDataRequestProcessing,
		storedPrivacyKind(UserDataRequestExport), storedPrivacyKind(UserDataRequestDeletion)).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count active privacy requests: %w", err)
	}
	return count, nil
}

// DeleteExpiredComplianceReports removes only ready reports whose audit event is durable.
func (db *DB) DeleteExpiredComplianceReports(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return 0, err
	}
	table := db.tableName("compliance_reports")
	result, err := db.ExecR(fmt.Sprintf(`DELETE FROM %s WHERE state = ? AND expires_at IS NOT NULL AND expires_at <= ? AND audit_pending = 0`, table), ComplianceReportReady, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired compliance reports: %w", err)
	}
	deleted, err := result.RowsAffected()
	return deleted, err
}

func (db *DB) MarkComplianceReportAuditComplete(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return ErrInvalidComplianceReport
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		return err
	}
	table := db.tableName("compliance_reports")
	result, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET audit_pending = 0 WHERE id = ? AND state = ? AND audit_pending = 1`, table), id, ComplianceReportReady)
	if err != nil {
		return fmt.Errorf("mark compliance report audit complete: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		return nil
	}
	record, getErr := db.GetComplianceReport(ctx, id)
	if getErr != nil {
		return getErr
	}
	if record.State == ComplianceReportReady && !record.AuditPending {
		return nil
	}
	return ErrComplianceReportConflict
}

func getComplianceReportTx(tx *sql.Tx, db *DB, id string) (*ComplianceReportRecord, error) {
	table := db.tableName("compliance_reports")
	return scanComplianceReport(tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT id, standard, state, requested_by, created_at, started_at, ready_at, expires_at, snapshot, sha256, error, audit_pending FROM %s WHERE id = ?`, table)), id))
}

func scanComplianceReport(row interface{ Scan(...any) error }) (*ComplianceReportRecord, error) {
	var report ComplianceReportRecord
	var standard, snapshot, hash, errorCode sql.NullString
	var created, started, ready, expires any
	var auditPending int64
	if err := row.Scan(&report.ID, &standard, &report.State, &report.RequestedBy, &created, &started, &ready, &expires, &snapshot, &hash, &errorCode, &auditPending); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrComplianceReportNotFound
		}
		return nil, err
	}
	createdAt, err := legacyUnix(created)
	if err != nil {
		return nil, err
	}
	report.Standard = standard.String
	report.CreatedAt = time.Unix(createdAt, 0).UTC()
	report.StartedAt, err = legacyUnixTimePointer(started)
	if err != nil {
		return nil, err
	}
	report.ReadyAt, err = legacyUnixTimePointer(ready)
	if err != nil {
		return nil, err
	}
	report.ExpiresAt, err = legacyUnixTimePointer(expires)
	if err != nil {
		return nil, err
	}
	if snapshot.Valid {
		if !json.Valid([]byte(snapshot.String)) {
			return nil, fmt.Errorf("decode compliance report snapshot %s: invalid JSON", report.ID)
		}
		report.Snapshot = json.RawMessage(snapshot.String)
	}
	report.SHA256 = hash.String
	report.Error = errorCode.String
	report.AuditPending = auditPending != 0
	return &report, nil
}

func legacyUnixTimePointer(value any) (*time.Time, error) {
	seconds, err := legacyUnixNullable(value)
	if err != nil {
		return nil, err
	}
	if seconds == nil {
		return nil, nil
	}
	parsed := time.Unix(*seconds, 0).UTC()
	return &parsed, nil
}

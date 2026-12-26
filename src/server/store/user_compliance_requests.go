package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidUserDataRequest = errors.New("invalid user data request")
	ErrUserDataRequestProof   = errors.New("reauthentication proof is required")
	ErrUserDataRequestState   = errors.New("user data request is not in the required state")
)

const (
	UserDataRequestExport   = "export"
	UserDataRequestDeletion = "deletion"

	UserDataRequestQueued     = "queued"
	UserDataRequestProcessing = "processing"
	UserDataRequestReady      = "ready"
	UserDataRequestFailed     = "failed"
	UserDataRequestExpired    = "expired"
	UserDataRequestCancelled  = "cancelled"
	UserDataRequestCompleted  = "completed"

	userDataRequestMaxAttempts = 3
)

// UserDataRequest is the durable metadata for one self-service privacy job.
// UserID is cleared when account deletion completes; SubjectID remains opaque.
type UserDataRequest struct {
	ID              string     `json:"id"`
	UserID          string     `json:"user_id,omitempty"`
	SubjectID       string     `json:"-"`
	Kind            string     `json:"kind"`
	Status          string     `json:"status"`
	FailureCode     string     `json:"error_code,omitempty"`
	FilePath        string     `json:"-"`
	FileSize        int64      `json:"file_size,omitempty"`
	DeletedCount    int64      `json:"-"`
	AnonymizedCount int64      `json:"-"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ClaimedAt       *time.Time `json:"claimed_at,omitempty"`
	ClaimedBy       string     `json:"-"`
	Attempts        int        `json:"attempts"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	CoolingOffUntil *time.Time `json:"run_after,omitempty"`
	TerminalAt      *time.Time `json:"finished_at,omitempty"`
}

// UserDataRequestCreation includes the one-time status capability only for a
// deletion request. The raw value is never persisted by the store.
type UserDataRequestCreation struct {
	Request    UserDataRequest
	Capability string
	Reused     bool
}

// ExpiredUserExport identifies an encrypted export file whose seven-day
// download window has elapsed. The worker deletes the file before marking it
// expired in the database.
type ExpiredUserExport struct {
	RequestID string
	FilePath  string
}

type PrivacyCleanupItem struct {
	ID           string
	RequestID    string
	SubjectID    string
	TargetKind   string
	Target       string
	Action       string
	ReferenceEnc string
}

// EnsureUserComplianceRequestSchema creates user-scoped privacy request state.
// The physical table names follow the same user-database prefix as users.
func (db *DB) EnsureUserComplianceRequestSchema() error {
	return ensureSchemaPhases(db.ensureUserComplianceRequestSchemaPhase)
}

func (db *DB) ensureUserComplianceRequestSchemaPhase(phase schemaPhase) error {
	requestTable := complianceUserTable(db, "privacy_requests")
	subjectTable := complianceUserTable(db, "privacy_subjects")
	if phase == schemaPhaseTables {
		requestIDType := "VARCHAR(36)"
		if db.Driver == "sqlserver" {
			requestIDType = "NVARCHAR(36)"
		}
		userIDType, err := db.accountIDColumnType("user")
		if err != nil {
			return fmt.Errorf("resolve privacy request user key type: %w", err)
		}
		if err := db.renameLegacyPrivacySubjects(subjectTable); err != nil {
			return fmt.Errorf("preserve legacy privacy subject mappings: %w", err)
		}
		requestDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id TEXT PRIMARY KEY,
		user_id %s,
		subject_ref TEXT NOT NULL,
		kind TEXT NOT NULL CHECK (kind IN ('export', 'delete')),
		status VARCHAR(24) NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
		active_key TEXT NOT NULL UNIQUE,
		attempts INTEGER NOT NULL DEFAULT 0,
		claimed_at INTEGER,
		claimed_by TEXT,
		error_code TEXT,
		file_path TEXT,
		file_size INTEGER,
		run_after INTEGER NOT NULL,
		status_hash TEXT,
		status_expires_at INTEGER,
		status_used_at INTEGER,
		audit_pending INTEGER NOT NULL DEFAULT 0,
		deleted_count INTEGER NOT NULL DEFAULT 0,
		anonymized_count INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		finished_at INTEGER
	)`, requestTable, userIDType)
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(db.Rebind(db.adaptSQL(requestDDL)))
			return err
		}); err != nil {
			return fmt.Errorf("create user data request schema: %w", err)
		}
		db.recordExpectedSchema(databaseUsers, db.adaptSQL(requestDDL))
		subjectDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		subject_ref TEXT PRIMARY KEY,
		user_id %s NOT NULL UNIQUE,
		created_at INTEGER NOT NULL
	)`, subjectTable, userIDType)
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(db.Rebind(db.adaptSQL(subjectDDL)))
			return err
		}); err != nil {
			return fmt.Errorf("create privacy subject schema: %w", err)
		}
		db.recordExpectedSchema(databaseUsers, db.adaptSQL(subjectDDL))
		outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
		outboxDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id TEXT PRIMARY KEY,
			request_id %s NOT NULL,
			subject_ref TEXT NOT NULL,
			target_kind TEXT NOT NULL CHECK (target_kind IN ('database', 'file', 'provider')),
			target TEXT NOT NULL,
			action TEXT NOT NULL,
			reference_enc TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at INTEGER NOT NULL,
			last_error_code TEXT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`, outboxTable, requestIDType)
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(db.Rebind(db.adaptSQL(outboxDDL)))
			return err
		}); err != nil {
			return fmt.Errorf("create privacy cleanup outbox schema: %w", err)
		}
		db.recordExpectedSchema(databaseUsers, db.adaptSQL(outboxDDL))
		return nil
	}
	if phase == schemaPhaseColumns {
		for _, column := range []string{"audit_pending", "deleted_count", "anonymized_count"} {
			if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
				exists, err := physicalColumnExistsTx(tx, db, requestTable, column)
				if err != nil || exists {
					return err
				}
				_, err = tx.Exec(db.Rebind(db.adaptSQL(fmt.Sprintf(`ALTER TABLE %s ADD %s INTEGER NOT NULL DEFAULT 0`, requestTable, column))))
				return err
			}); err != nil {
				return fmt.Errorf("add privacy request %s column: %w", column, err)
			}
			db.recordExpectedSchema(databaseUsers, fmt.Sprintf(`ALTER TABLE %s ADD %s INTEGER NOT NULL DEFAULT 0`, requestTable, column))
		}
		if db.Driver == "sqlserver" {
			outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
			if err := db.ensureSQLServerVarcharWidth(outboxTable, "request_id", "NVARCHAR(36)", 72); err != nil {
				return fmt.Errorf("migrate SQL Server privacy_cleanup_outbox.request_id: %w", err)
			}
		}
		return nil
	}
	if phase == schemaPhaseData {
		if err := db.migrateLegacyPrivacySchema(requestTable, subjectTable); err != nil {
			return fmt.Errorf("migrate legacy privacy requests: %w", err)
		}
		return nil
	}
	if phase == schemaPhaseIndexes {
		if err := ensurePrivacyIndex(db, requestTable, "idx_privacy_requests_user", "user_id, created_at"); err != nil {
			return err
		}
		if err := ensurePrivacyIndex(db, requestTable, "idx_privacy_requests_claim", "status, run_after"); err != nil {
			return err
		}
		outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
		if err := ensurePrivacyIndex(db, outboxTable, "idx_privacy_cleanup_outbox_due", "next_attempt_at"); err != nil {
			return err
		}
		return ensurePrivacyIndex(db, outboxTable, "idx_privacy_cleanup_outbox_request", "request_id")
	}
	return nil
}

func ensurePrivacyIndex(db *DB, table, name, columns string) error {
	var exists bool
	switch db.Driver {
	case "sqlite", "libsql":
		return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s ON %s(%s)`, name, table, columns))
			return err
		})
	case "postgres", "pgx":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?`, name).Scan(&count)
		if err != nil {
			return err
		}
		exists = count > 0
	case "mysql":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, name).Scan(&count)
		if err != nil {
			return err
		}
		exists = count > 0
	case "sqlserver":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, table, name).Scan(&count)
		if err != nil {
			return err
		}
		exists = count > 0
	default:
		return fmt.Errorf("unsupported privacy request database driver %q", db.Driver)
	}
	if exists {
		return nil
	}
	_, err := db.ExecR(fmt.Sprintf(`CREATE INDEX %s ON %s(%s)`, name, table, columns))
	return err
}

func terminalActiveKeyExpression(db *DB) string {
	if db.Driver == "mysql" {
		return `CONCAT(subject_ref, ':', kind, ':', id)`
	}
	if db.Driver == "sqlserver" {
		return `subject_ref + ':' + kind + ':' + id`
	}
	return `subject_ref || ':' || kind || ':' || id`
}

func (db *DB) renameLegacyPrivacySubjects(subjectTable string) error {
	legacyTable := complianceUserTable(db, "privacy_subjects_legacy")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		exists, err := physicalTableExistsTx(tx, db, subjectTable)
		if err != nil || !exists {
			return err
		}
		canonical, err := physicalColumnExistsTx(tx, db, subjectTable, "subject_ref")
		if err != nil || canonical {
			return err
		}
		legacyExists, err := physicalTableExistsTx(tx, db, legacyTable)
		if err != nil {
			return err
		}
		if legacyExists {
			return fmt.Errorf("both legacy privacy subject tables exist; manual reconciliation required")
		}
		query := fmt.Sprintf(`ALTER TABLE %s RENAME TO %s`, subjectTable, legacyTable)
		switch db.Driver {
		case "mysql":
			query = fmt.Sprintf(`RENAME TABLE %s TO %s`, subjectTable, legacyTable)
		case "sqlserver":
			query = `EXEC sp_rename @objname = ?, @newname = ?`
			_, err = tx.Exec(db.Rebind(query), subjectTable, strings.TrimPrefix(legacyTable, "dbo."))
			return err
		}
		_, err = tx.Exec(db.Rebind(query))
		return err
	})
}

func physicalColumnExistsTx(tx *sql.Tx, db *DB, table, column string) (bool, error) {
	if db.Driver == "postgres" || db.Driver == "pgx" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "mysql" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "sqlserver" {
		var count int
		table = strings.TrimPrefix(table, "dbo.")
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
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
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (db *DB) migrateLegacyPrivacySchema(requestTable, subjectTable string) error {
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		legacyRequests := complianceUserTable(db, "user_data_requests")
		legacySubjects := complianceUserTable(db, "privacy_subjects_legacy")
		legacyExists, err := physicalTableExistsTx(tx, db, legacyRequests)
		if err != nil {
			return err
		}
		// A legacy subject row is copied before requests so each opaque subject ID remains stable.
		hasSubject, err := physicalTableExistsTx(tx, db, legacySubjects)
		if err != nil {
			return err
		}
		if hasSubject {
			rows, err := tx.Query(fmt.Sprintf(`SELECT subject_id, user_id, created_at FROM %s`, legacySubjects))
			if err != nil {
				return fmt.Errorf("read legacy privacy subject mappings: %w", err)
			}
			defer func() { _ = rows.Close() }()
			insertQuery := fmt.Sprintf(`INSERT INTO %s (subject_ref, user_id, created_at) VALUES (?, ?, ?)`, subjectTable)
			switch db.Driver {
			case "mysql":
				insertQuery = strings.Replace(insertQuery, "INSERT INTO", "INSERT IGNORE INTO", 1)
			case "sqlserver":
				insertQuery = fmt.Sprintf(`MERGE %s WITH (HOLDLOCK) AS target
					USING (SELECT ? AS subject_ref, ? AS user_id, ? AS created_at) AS source
					ON target.subject_ref = source.subject_ref OR target.user_id = source.user_id
					WHEN NOT MATCHED THEN INSERT (subject_ref, user_id, created_at)
					VALUES (source.subject_ref, source.user_id, source.created_at);`, subjectTable)
			default:
				insertQuery += ` ON CONFLICT DO NOTHING`
			}
			for rows.Next() {
				var subjectID, userID string
				var created any
				if err := rows.Scan(&subjectID, &userID, &created); err != nil {
					return err
				}
				createdAt, err := legacyUnix(created)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(db.Rebind(insertQuery), subjectID, userID, createdAt); err != nil {
					return fmt.Errorf("copy privacy subject mapping %s: %w", subjectID, err)
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if !legacyExists {
			return nil
		}
		query := fmt.Sprintf(`SELECT id, user_id, subject_id, kind, status, active_key, failure_code, file_path, file_size,
			created_at, updated_at, claimed_at, claimed_by, attempts, expires_at, cooling_off_until, terminal_at,
			status_capability_hash, status_capability_consumed_at, status_capability_expires_at FROM %s`, legacyRequests)
		rows, err := tx.Query(query)
		if err != nil {
			return fmt.Errorf("read legacy privacy requests: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id, subject, kind, status, active, failure, path, claimed, capability string
			var user sql.NullString
			var size, attempts int64
			var created, updated, claimedAt, expires, cooling, terminal, usedAt, capabilityExpires any
			if err := rows.Scan(&id, &user, &subject, &kind, &status, &active, &failure, &path, &size, &created, &updated, &claimedAt, &claimed, &attempts, &expires, &cooling, &terminal, &capability, &usedAt, &capabilityExpires); err != nil {
				return err
			}
			createdSec, err := legacyUnix(created)
			if err != nil {
				return err
			}
			updatedSec, err := legacyUnix(updated)
			if err != nil {
				return err
			}
			claimedSec, err := legacyUnixNullable(claimedAt)
			if err != nil {
				return err
			}
			finishedSec, err := legacyUnixNullable(terminal)
			if err != nil {
				return err
			}
			runAfter, err := legacyUnixNullable(cooling)
			if err != nil {
				return err
			}
			if runAfter == nil {
				runAfter = &createdSec
			}
			statusExpiry, err := legacyUnixNullable(capabilityExpires)
			if err != nil {
				return err
			}
			usedSec, err := legacyUnixNullable(usedAt)
			if err != nil {
				return err
			}
			if kind == "export" && status == UserDataRequestReady {
				expiry, conversionErr := legacyUnix(expires)
				if conversionErr != nil {
					return conversionErr
				}
				readyAt := expiry - int64((7*24*time.Hour)/time.Second)
				finishedSec = &readyAt
			}
			if kind == "deletion" {
				kind = "delete"
			}
			if active == "" || status != UserDataRequestQueued && status != UserDataRequestProcessing {
				active = subject + ":" + kind + ":" + id
			} else {
				active = subject + ":" + kind
			}
			var uid any
			if user.Valid {
				uid = user.String
			}
			insertQuery := fmt.Sprintf(`INSERT INTO %s (id, kind, user_id, subject_ref, status, active_key, attempts, claimed_at, claimed_by, error_code, file_path, file_size, run_after, status_hash, status_expires_at, status_used_at, created_at, updated_at, finished_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, requestTable)
			switch db.Driver {
			case "mysql":
				insertQuery = strings.Replace(insertQuery, "INSERT INTO", "INSERT IGNORE INTO", 1)
			case "sqlserver":
				insertQuery = fmt.Sprintf(`MERGE %s WITH (HOLDLOCK) AS target
					USING (SELECT ? AS id, ? AS kind, ? AS user_id, ? AS subject_ref, ? AS status, ? AS active_key,
						? AS attempts, ? AS claimed_at, ? AS claimed_by, ? AS error_code, ? AS file_path, ? AS file_size,
						? AS run_after, ? AS status_hash, ? AS status_expires_at, ? AS status_used_at,
						? AS created_at, ? AS updated_at, ? AS finished_at) AS source
					ON target.id = source.id OR target.active_key = source.active_key
					WHEN NOT MATCHED THEN INSERT (id, kind, user_id, subject_ref, status, active_key, attempts, claimed_at,
						claimed_by, error_code, file_path, file_size, run_after, status_hash, status_expires_at, status_used_at,
						created_at, updated_at, finished_at)
					VALUES (source.id, source.kind, source.user_id, source.subject_ref, source.status, source.active_key,
						source.attempts, source.claimed_at, source.claimed_by, source.error_code, source.file_path, source.file_size,
						source.run_after, source.status_hash, source.status_expires_at, source.status_used_at,
						source.created_at, source.updated_at, source.finished_at);`, requestTable)
			default:
				insertQuery += ` ON CONFLICT DO NOTHING`
			}
			_, err = tx.Exec(db.Rebind(insertQuery), id, kind, uid, subject, status, active, attempts, claimedSec, complianceNullableString(claimed), complianceNullableString(failure), complianceNullableString(path), size, *runAfter, complianceNullableString(capability), statusExpiry, usedSec, createdSec, updatedSec, finishedSec)
			if err != nil {
				return fmt.Errorf("copy privacy request %s: %w", id, err)
			}
			_ = expires // Export expiry is derived from finished_at plus seven days.
		}
		return rows.Err()
	})
}

func physicalTableExistsTx(tx *sql.Tx, db *DB, table string) (bool, error) {
	if db.Driver == "postgres" || db.Driver == "pgx" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`), table).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "mysql" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`), table).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "sqlserver" {
		var count int
		table = strings.TrimPrefix(table, "dbo.")
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'dbo' AND table_name = ?`), table).Scan(&count)
		return count > 0, err
	}
	var name string
	err := tx.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func complianceNullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
func legacyUnix(value any) (int64, error) {
	result, err := legacyUnixNullable(value)
	if err != nil {
		return 0, err
	}
	if result == nil {
		return 0, fmt.Errorf("legacy privacy timestamp is missing")
	}
	return *result, nil
}
func legacyUnixNullable(value any) (*int64, error) {
	if value == nil {
		return nil, nil
	}
	switch v := value.(type) {
	case int64:
		return &v, nil
	case int:
		n := int64(v)
		return &n, nil
	case time.Time:
		n := v.UTC().Unix()
		return &n, nil
	case []byte:
		return legacyUnixNullable(string(v))
	case string:
		if n, err := time.Parse(time.RFC3339Nano, v); err == nil {
			x := n.UTC().Unix()
			return &x, nil
		}
		for _, layout := range []string{"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if n, err := time.Parse(layout, v); err == nil {
				x := n.UTC().Unix()
				return &x, nil
			}
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return &n, nil
		}
	}
	return nil, fmt.Errorf("unsupported legacy privacy timestamp %T", value)
}

// RequestUserDataExport consumes the authenticated account's single-use proof
// and creates or returns its active export request in the same transaction.
func (db *DB) RequestUserDataExport(ctx context.Context, userID, proof, bindingHash string, now time.Time) (UserDataRequestCreation, error) {
	return db.requestUserData(ctx, UserDataRequestExport, userID, proof, bindingHash, now)
}

// RequestUserDataExportBound consumes the active proof for this account and
// session fingerprint and creates or returns its active export request.
func (db *DB) RequestUserDataExportBound(ctx context.Context, userID, bindingHash string, now time.Time) (UserDataRequestCreation, error) {
	return db.requestUserData(ctx, UserDataRequestExport, userID, "", bindingHash, now)
}

// RequestUserDataDeletion consumes the fresh identity proof, queues deletion
// for the 24-hour cooling-off period, and returns a one-time status capability.
func (db *DB) RequestUserDataDeletion(ctx context.Context, userID, proof, bindingHash string, now time.Time) (UserDataRequestCreation, error) {
	return db.requestUserData(ctx, UserDataRequestDeletion, userID, proof, bindingHash, now)
}

// RequestUserDataDeletionBound consumes the active proof for this account and
// session fingerprint, queues deletion, and returns a one-time status capability.
func (db *DB) RequestUserDataDeletionBound(ctx context.Context, userID, bindingHash string, now time.Time) (UserDataRequestCreation, error) {
	return db.requestUserData(ctx, UserDataRequestDeletion, userID, "", bindingHash, now)
}

func (db *DB) requestUserData(ctx context.Context, kind, userID, proof, bindingHash string, now time.Time) (creation UserDataRequestCreation, err error) {
	if (kind != UserDataRequestExport && kind != UserDataRequestDeletion) || userID == "" || bindingHash == "" {
		return creation, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return creation, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	requestID, err := newComplianceRequestID()
	if err != nil {
		return creation, fmt.Errorf("generate privacy request ID: %w", err)
	}
	statusCapability := ""
	statusHash := ""
	if kind == UserDataRequestDeletion {
		statusCapability, err = newComplianceCapability()
		if err != nil {
			return creation, fmt.Errorf("generate deletion status capability: %w", err)
		}
		statusHash = complianceTokenHash(statusCapability)
	}
	requestTable := complianceUserTable(db, "privacy_requests")
	subjectTable := complianceUserTable(db, "privacy_subjects")
	reauthTable := db.tableName("reauth_proofs")
	activeKey := ""
	creation.Capability = statusCapability
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		var ok bool
		var err error
		if proof == "" {
			ok, err = consumeComplianceBoundReauthProof(tx, db, reauthTable, accountID, bindingHash, now)
		} else {
			ok, err = consumeComplianceReauthProof(tx, db, reauthTable, proof, accountID, bindingHash, now)
		}
		if err != nil {
			return err
		}
		if !ok {
			return ErrUserDataRequestProof
		}
		subjectID, err := ensureComplianceSubject(tx, db, subjectTable, accountID, now)
		if err != nil {
			return err
		}
		activeKey = subjectID + ":" + storedPrivacyKind(kind)
		request, err := getActiveComplianceRequestTx(tx, db, requestTable, activeKey)
		if err == nil {
			creation.Request = request
			creation.Reused = true
			creation.Capability = ""
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		runAfter := now.Unix()
		if kind == UserDataRequestDeletion {
			runAfter = now.Add(24 * time.Hour).Unix()
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (
			id, user_id, subject_ref, kind, status, active_key, created_at, updated_at,
			run_after, status_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, requestTable)),
			requestID, accountID, subjectID, storedPrivacyKind(kind), UserDataRequestQueued, activeKey,
			now.Unix(), now.Unix(), runAfter, complianceNullableString(statusHash))
		if err != nil {
			return fmt.Errorf("insert privacy request: %w", err)
		}
		creation.Request = UserDataRequest{
			ID: requestID, UserID: userID, SubjectID: subjectID, Kind: kind,
			Status: UserDataRequestQueued, CreatedAt: now, UpdatedAt: now,
		}
		if kind == UserDataRequestDeletion {
			cooling := now.Add(24 * time.Hour)
			creation.Request.CoolingOffUntil = &cooling
		}
		return nil
	})
	if err != nil {
		creation.Capability = ""
		if errors.Is(err, ErrUserDataRequestProof) {
			return UserDataRequestCreation{}, err
		}
		if existing, lookupErr := db.getUserDataRequest(`user_id = ? AND kind = ? AND active_key = ? AND status IN (?, ?)`,
			accountID, storedPrivacyKind(kind), activeKey, UserDataRequestQueued, UserDataRequestProcessing); lookupErr == nil {
			creation.Request = *existing
			creation.Reused = true
			return creation, nil
		}
		return UserDataRequestCreation{}, err
	}
	return creation, nil
}

// GetUserDataRequest returns only a request owned by userID.
func (db *DB) GetUserDataRequest(requestID, userID string) (*UserDataRequest, error) {
	if requestID == "" || userID == "" {
		return nil, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	return db.getUserDataRequest(`id = ? AND user_id = ?`, requestID, accountID)
}

// ListUserDataRequests returns the authenticated account's request metadata.
func (db *DB) ListUserDataRequests(userID string) ([]UserDataRequest, error) {
	if userID == "" {
		return nil, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	table := complianceUserTable(db, "privacy_requests")
	rows, err := db.queryComplianceUsers(fmt.Sprintf(`SELECT %s FROM %s WHERE user_id = ? ORDER BY created_at DESC, id DESC`, complianceRequestColumns, table), accountID)
	if err != nil {
		return nil, fmt.Errorf("list user data requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	requests := make([]UserDataRequest, 0)
	for rows.Next() {
		request, err := scanUserDataRequest(rows)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read user data requests: %w", err)
	}
	return requests, nil
}

// CountUserDataExportsSince returns the durable export-request count for one
// account in the supplied UTC time window.
func (db *DB) CountUserDataExportsSince(userID string, since time.Time) (int, error) {
	if userID == "" || since.IsZero() {
		return 0, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return 0, err
	}
	table := complianceUserTable(db, "privacy_requests")
	var count int
	err = db.queryComplianceUserRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_id = ? AND kind = ? AND created_at >= ?`, table), accountID, storedPrivacyKind(UserDataRequestExport), since.UTC().Unix()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count user data exports: %w", err)
	}
	return count, nil
}

// UserOwnsOrganization checks optional organization ownership without assuming that the feature is enabled.
func (db *DB) UserOwnsOrganization(userID string) (bool, error) {
	if userID == "" {
		return false, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	exists, err := tableColumnExistsTx(tx, db, "organizations", "owner_user_id")
	if err != nil || !exists {
		return false, err
	}
	var count int
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE owner_user_id = ?`, db.tableName("organizations"))), accountID).Scan(&count); err != nil {
		return false, fmt.Errorf("check organization ownership: %w", err)
	}
	return count > 0, nil
}

// ClaimPrivacyRequests atomically claims queued jobs whose cooling-off period
// has elapsed and increments their attempt count.
func (db *DB) ClaimPrivacyRequests(ctx context.Context, workerID string, now time.Time, limit int) ([]UserDataRequest, error) {
	if workerID == "" || limit < 1 || limit > 100 {
		return nil, ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	claimed := make([]UserDataRequest, 0, limit)
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		query := privacyClaimSelectionQuery(db, table)
		args := []any{UserDataRequestQueued, userDataRequestMaxAttempts, now.Unix(), limit}
		if db.Driver == "sqlserver" {
			args = []any{limit, UserDataRequestQueued, userDataRequestMaxAttempts, now.Unix()}
		}
		rows, err := tx.Query(db.Rebind(query), args...)
		if err != nil {
			return fmt.Errorf("select privacy jobs: %w", err)
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan privacy job ID: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read privacy job IDs: %w", err)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, claimed_at = ?, claimed_by = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND status = ? AND attempts < ?`, table)),
				UserDataRequestProcessing, now.Unix(), workerID, now.Unix(), id, UserDataRequestQueued, userDataRequestMaxAttempts)
			if err != nil {
				return fmt.Errorf("claim privacy job: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				continue
			}
			request, err := getComplianceRequestTx(tx, db, table, `id = ?`, id)
			if err != nil {
				return err
			}
			claimed = append(claimed, request)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

func privacyClaimSelectionQuery(db *DB, table string) string {
	if db.Driver == "sqlserver" {
		return fmt.Sprintf(`SELECT TOP (?) id FROM %s WITH (UPDLOCK, READPAST, ROWLOCK) WHERE status = ? AND attempts < ?
			AND (run_after IS NULL OR run_after <= ?)
			ORDER BY created_at ASC, id ASC`, table)
	}
	return fmt.Sprintf(`SELECT id FROM %s WHERE status = ? AND attempts < ?
		AND (run_after IS NULL OR run_after <= ?)
		ORDER BY created_at ASC, id ASC LIMIT ?`, table)
}

// RecoverAbandonedPrivacyRequests requeues jobs claimed over 15 minutes ago;
// jobs whose third claim was lost become failed with the stable worker_lost code.
func (db *DB) RecoverAbandonedPrivacyRequests(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	recovered := 0
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		stale := now.Add(-15 * time.Minute).Unix()
		failed, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, error_code = ?, active_key = %s,
			finished_at = ?, claimed_at = NULL, claimed_by = '', updated_at = ?,
			status_expires_at = CASE WHEN kind = ? THEN ? ELSE status_expires_at END
			WHERE status = ? AND claimed_at <= ? AND attempts >= ?`, table, terminalActiveKeyExpression(db))),
			UserDataRequestFailed, "worker_lost", now.Unix(), now.Unix(), storedPrivacyKind(UserDataRequestDeletion), now.Add(30*24*time.Hour).Unix(), UserDataRequestProcessing, stale, userDataRequestMaxAttempts)
		if err != nil {
			return fmt.Errorf("fail exhausted privacy jobs: %w", err)
		}
		failedCount, err := failed.RowsAffected()
		if err != nil {
			return err
		}
		requeued, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, claimed_at = NULL, claimed_by = '', updated_at = ?
			WHERE status = ? AND claimed_at <= ? AND attempts < ?`, table)),
			UserDataRequestQueued, now.Unix(), UserDataRequestProcessing, stale, userDataRequestMaxAttempts)
		if err != nil {
			return fmt.Errorf("requeue abandoned privacy jobs: %w", err)
		}
		requeuedCount, err := requeued.RowsAffected()
		if err != nil {
			return err
		}
		recovered = int(failedCount + requeuedCount)
		return nil
	})
	return recovered, err
}

// MarkUserExportReady persists the encrypted file location after a claimed
// export job has been written successfully.
func (db *DB) MarkUserExportReady(ctx context.Context, requestID, workerID, filePath string, fileSize int64, now time.Time) error {
	if requestID == "" || workerID == "" || filePath == "" || fileSize < 0 {
		return ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	result, err := db.execComplianceUsers(ctx, fmt.Sprintf(`UPDATE %s SET status = ?, active_key = %s, file_path = ?, file_size = ?,
		finished_at = ?, updated_at = ?, claimed_at = NULL, claimed_by = ''
		WHERE id = ? AND kind = ? AND status = ? AND claimed_by = ?`, table, terminalActiveKeyExpression(db)),
		UserDataRequestReady, filePath, fileSize, now.Unix(), now.Unix(),
		requestID, UserDataRequestExport, UserDataRequestProcessing, workerID)
	if err != nil {
		return fmt.Errorf("mark user export ready: %w", err)
	}
	return requireOneUserDataRequest(result)
}

// DeleteUserOwnedRecordsTx removes only records owned by one account using the
// transaction supplied by CompleteUserDataDeletion.
func (db *DB) DeleteUserOwnedRecordsTx(tx *sql.Tx, userID, requestID string) error {
	_, err := db.DeleteUserOwnedRecordsTxWithCount(tx, userID, requestID)
	return err
}

func (db *DB) DeleteUserOwnedRecordsTxWithCount(tx *sql.Tx, userID, requestID string) (int64, error) {
	if tx == nil || userID == "" || requestID == "" {
		return 0, ErrInvalidUserDataRequest
	}
	deletedCount := int64(0)
	userIDParam, err := db.privacyUserIDParamTx(tx, userID)
	if err != nil {
		return deletedCount, fmt.Errorf("resolve privacy deletion account ID: %w", err)
	}
	if exists, err := tableColumnExistsTx(tx, db, "organizations", "owner_user_id"); err != nil {
		return deletedCount, err
	} else if exists {
		var count int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE owner_user_id = ?`, db.tableName("organizations"))), userIDParam).Scan(&count); err != nil {
			return deletedCount, err
		} else if count > 0 {
			return deletedCount, ErrUserDataRequestState
		}
	}
	for _, entry := range userPrivacyOwnershipRegistry {
		if entry.Table == "users" || entry.Table == "profiles" || entry.OwnerKind == privacyOwnerAdmin || entry.OwnerKind == privacyOwnerOrganization || entry.OwnerKind == privacyOwnerSubject || entry.OwnerKind == privacyOwnerAudit {
			continue
		}
		if entry.OwnerKind == privacyOwnerRequest {
			continue
		}
		count, err := deletePrivacyOwnedRowsTx(tx, db, entry, userID)
		if err != nil {
			return deletedCount, err
		}
		deletedCount += count
	}
	for _, entry := range userPrivacyOwnershipRegistry {
		if entry.Table == "profiles" {
			count, err := deletePrivacyOwnedRowsTx(tx, db, entry, userID)
			if err != nil {
				return deletedCount, err
			}
			deletedCount += count
			break
		}
	}
	requestTable := complianceUserTable(db, "privacy_requests")
	result, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_id = ? AND id <> ?`, requestTable)), userIDParam, requestID)
	if err != nil {
		return deletedCount, fmt.Errorf("remove other privacy request metadata: %w", err)
	}
	removedRequests, err := result.RowsAffected()
	if err != nil {
		return deletedCount, err
	}
	deletedCount += removedRequests
	result, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, db.tableName("users"))), userIDParam)
	if err != nil {
		return deletedCount, fmt.Errorf("delete user account: %w", err)
	}
	deletedUser, err := result.RowsAffected()
	if err != nil {
		return deletedCount, err
	}
	deletedCount += deletedUser
	return deletedCount, nil
}

func deletePrivacyOwnedRowsTx(tx *sql.Tx, db *DB, entry privacyOwnershipEntry, rawUserID string) (int64, error) {
	if tx == nil || db == nil || entry.Table == "" || rawUserID == "" {
		return 0, ErrInvalidUserDataRequest
	}
	userID, err := db.AccountIDArg("user", rawUserID)
	if err != nil {
		return 0, err
	}
	var query string
	var args []any
	switch entry.OwnerKind {
	case privacyOwnerUser:
		query = fmt.Sprintf(`DELETE FROM %s WHERE user_id = ?`, db.tableName(entry.Table))
		args = []any{userID}
	case privacyOwnerProfile:
		query = fmt.Sprintf(`DELETE FROM %s WHERE profile_id IN (SELECT id FROM %s WHERE user_id = ?)`, db.tableName(entry.Table), db.tableName("profiles"))
		args = []any{userID}
	case privacyOwnerLink:
		query = fmt.Sprintf(`DELETE FROM %s WHERE link_id IN (SELECT id FROM %s WHERE profile_id IN (SELECT id FROM %s WHERE user_id = ?))`, db.tableName(entry.Table), db.tableName("links"), db.tableName("profiles"))
		args = []any{userID}
	case privacyOwnerTypedUser:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ?`, db.tableName(entry.Table))
		args = []any{"user", ownerID}
	case privacyOwnerAccountKind:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE account_id = ? AND account_kind = ?`, db.tableName(entry.Table))
		args = []any{ownerID, "user"}
	case privacyOwnerTypedToken:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE owner_type = ? AND owner_id = ?`, db.tableName(entry.Table))
		args = []any{"user", ownerID}
	case privacyOwnerDomain:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE owner_type = 'user' AND owner_id = ?`, db.tableName(entry.Table))
		args = []any{ownerID}
	case privacyOwnerDomainAudit:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE domain_id IN (SELECT id FROM %s WHERE owner_type = 'user' AND owner_id = ?)`, db.tableName(entry.Table), db.tableName("custom_domains"))
		args = []any{ownerID}
	case privacyOwnerDelivery:
		ownerID, err := db.polymorphicAccountIDArg("user", rawUserID)
		if err != nil {
			return 0, err
		}
		query = fmt.Sprintf(`DELETE FROM %s WHERE owner_type = 'user' AND owner_id = ?`, db.tableName(entry.Table))
		args = []any{ownerID}
	default:
		return 0, fmt.Errorf("privacy ownership entry %s has unsupported owner kind %q", entry.Table, entry.OwnerKind)
	}
	ownerColumn := "user_id"
	switch entry.OwnerKind {
	case privacyOwnerProfile:
		ownerColumn = "profile_id"
	case privacyOwnerLink:
		ownerColumn = "link_id"
	case privacyOwnerTypedUser:
		ownerColumn = "user_type"
	case privacyOwnerAccountKind:
		ownerColumn = "account_id"
	case privacyOwnerTypedToken:
		ownerColumn = "owner_type"
	case privacyOwnerDomain:
		ownerColumn = "owner_type"
	case privacyOwnerDomainAudit:
		ownerColumn = "domain_id"
	case privacyOwnerDelivery:
		ownerColumn = "owner_id"
	}
	exists, err := tableColumnExistsTx(tx, db, entry.Table, ownerColumn)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	result, err := tx.Exec(db.Rebind(query), args...)
	if err != nil {
		return 0, fmt.Errorf("delete user-owned records from %s: %w", entry.Table, err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count deleted user-owned records from %s: %w", entry.Table, err)
	}
	return count, nil
}

func tableColumnExistsTx(tx *sql.Tx, db *DB, table, column string) (bool, error) {
	table = db.tableName(table)
	if db.Driver == "postgres" || db.Driver == "pgx" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "mysql" {
		var count int
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	if db.Driver == "sqlserver" {
		var count int
		table = strings.TrimPrefix(table, "dbo.")
		err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`), table, column).Scan(&count)
		return count > 0, err
	}
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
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
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// FailPrivacyRequest records only a stable error code for a claimed job.
func (db *DB) FailPrivacyRequest(ctx context.Context, requestID, workerID, failureCode string, now time.Time) error {
	if requestID == "" || workerID == "" || !validPrivacyFailureCode(failureCode) {
		return ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	result, err := db.execComplianceUsers(ctx, fmt.Sprintf(`UPDATE %s SET status = ?, active_key = %s, error_code = ?, finished_at = ?, updated_at = ?,
		claimed_at = NULL, claimed_by = '', status_expires_at = CASE WHEN kind = ? THEN ? ELSE status_expires_at END
		WHERE id = ? AND status = ? AND claimed_by = ?`, table, terminalActiveKeyExpression(db)),
		UserDataRequestFailed, failureCode, now.Unix(), now.Unix(), storedPrivacyKind(UserDataRequestDeletion), now.Add(30*24*time.Hour).Unix(), requestID, UserDataRequestProcessing, workerID)
	if err != nil {
		return fmt.Errorf("fail user data request: %w", err)
	}
	return requireOneUserDataRequest(result)
}

// CancelUserDataDeletion consumes a fresh identity proof and cancels only the
// requesting account's queued deletion while preserving its status capability.
func (db *DB) CancelUserDataDeletion(ctx context.Context, requestID, userID, proof, bindingHash string, now time.Time) (bool, error) {
	return db.cancelUserDataDeletion(ctx, requestID, userID, proof, bindingHash, now)
}

// CancelUserDataDeletionBound consumes the active session-bound proof and
// cancels only the requesting account's queued deletion.
func (db *DB) CancelUserDataDeletionBound(ctx context.Context, requestID, userID, bindingHash string, now time.Time) (bool, error) {
	return db.cancelUserDataDeletion(ctx, requestID, userID, "", bindingHash, now)
}

func (db *DB) cancelUserDataDeletion(ctx context.Context, requestID, userID, proof, bindingHash string, now time.Time) (bool, error) {
	if requestID == "" || userID == "" || bindingHash == "" {
		return false, ErrInvalidUserDataRequest
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	reauthTable := db.tableName("reauth_proofs")
	changed := false
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT status FROM %s WHERE id = ? AND user_id = ? AND kind = ?`, table)), requestID, accountID, storedPrivacyKind(UserDataRequestDeletion)).Scan(&status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if status != UserDataRequestQueued {
			return nil
		}
		var ok bool
		var err error
		if proof == "" {
			ok, err = consumeComplianceBoundReauthProof(tx, db, reauthTable, accountID, bindingHash, now)
		} else {
			ok, err = consumeComplianceReauthProof(tx, db, reauthTable, proof, accountID, bindingHash, now)
		}
		if err != nil {
			return err
		}
		if !ok {
			return ErrUserDataRequestProof
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, active_key = %s, finished_at = ?, updated_at = ?, status_expires_at = ? WHERE id = ? AND user_id = ? AND kind = ? AND status = ?`, table, terminalActiveKeyExpression(db))),
			UserDataRequestCancelled, now.Unix(), now.Unix(), now.Add(30*24*time.Hour).Unix(), requestID, accountID, storedPrivacyKind(UserDataRequestDeletion), UserDataRequestQueued)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrUserDataRequestState
		}
		changed = true
		return nil
	})
	return changed, err
}

// CompleteUserDataDeletion runs owned-record deletion and request finalization
// in one transaction. A delete callback failure rolls back account data first,
// then records a content-free worker failure in a separate transaction.
func (db *DB) CompleteUserDataDeletion(ctx context.Context, requestID, workerID string, deleteOwnedRecords func(*sql.Tx) (int64, error), encryptionKey []byte, now time.Time) error {
	if requestID == "" || workerID == "" || deleteOwnedRecords == nil || len(encryptionKey) != 32 {
		return ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	subjectTable := complianceUserTable(db, "privacy_subjects")
	outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
	var deletionErr error
	var auditRowIDs []string
	var requestUserID string
	var subjectID string
	auditEntry, auditEntryExists := getPrivacyOwnershipEntry("audit_log")
	if !auditEntryExists || auditEntry.Database != "server.db" || auditEntry.ReferenceColumn != "id" || auditEntry.CleanupAction != "anonymize" {
		return fmt.Errorf("privacy ownership registry entry for audit_log is incomplete")
	}
	if err := db.QueryRowR(fmt.Sprintf(`SELECT user_id, subject_ref FROM %s WHERE id = ?`, table), requestID).Scan(&requestUserID, &subjectID); err != nil {
		return fmt.Errorf("read privacy deletion subject: %w", err)
	}
	accountID, err := db.AccountIDArg("user", requestUserID)
	if err != nil {
		return err
	}
	auditTable := db.tableName(auditEntry.Table)
	rows, err := db.QueryR(fmt.Sprintf(`SELECT %s FROM %s WHERE user_id = ? ORDER BY %s`, auditEntry.ReferenceColumn, auditTable, auditEntry.ReferenceColumn), accountID)
	if err != nil {
		return fmt.Errorf("discover audit mirror rows for privacy deletion: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read audit mirror reference for privacy deletion: %w", err)
		}
		auditRowIDs = append(auditRowIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read audit mirror references for privacy deletion: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close audit mirror references for privacy deletion: %w", err)
	}
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		var userID, currentSubjectID, kind, status, claimedBy string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT user_id, subject_ref, kind, status, claimed_by FROM %s WHERE id = ?`, table)), requestID).Scan(&userID, &currentSubjectID, &kind, &status, &claimedBy); err != nil {
			return err
		}
		if apiPrivacyKind(kind) != UserDataRequestDeletion || status != UserDataRequestProcessing || claimedBy != workerID || userID == "" || currentSubjectID != subjectID || userID != requestUserID {
			return ErrUserDataRequestState
		}
		accountID, err := db.AccountIDArg("user", userID)
		if err != nil {
			return err
		}
		deletedCount, err := deleteOwnedRecords(tx)
		if err != nil {
			deletionErr = err
			return err
		}
		for _, auditID := range auditRowIDs {
			encryptedReference, err := encryptTOTPSecret(auditID, encryptionKey)
			if err != nil {
				return fmt.Errorf("encrypt privacy cleanup reference: %w", err)
			}
			outboxID := NewUUID()
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, request_id, subject_ref, target_kind, target, action, reference_enc, next_attempt_at, created_at, updated_at)
				VALUES (?, ?, ?, 'database', ?, ?, ?, ?, ?, ?)`, outboxTable)), outboxID, requestID, subjectID, auditEntry.Table, auditEntry.CleanupAction, encryptedReference, now.Unix(), now.Unix(), now.Unix()); err != nil {
				return fmt.Errorf("queue audit mirror cleanup: %w", err)
			}
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_id = ? AND subject_ref = ?`, subjectTable)), accountID, subjectID); err != nil {
			return fmt.Errorf("delete privacy subject mapping: %w", err)
		}
		var outboxCount int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE request_id = ?`, outboxTable)), requestID).Scan(&outboxCount); err != nil {
			return fmt.Errorf("count pending privacy cleanup: %w", err)
		}
		statusAfterDelete := UserDataRequestCompleted
		activeKey := subjectID + ":" + storedPrivacyKind(UserDataRequestDeletion) + ":" + requestID
		auditPending := 1
		var terminalAt any = now.Unix()
		var expiry any = now.Add(30 * 24 * time.Hour).Unix()
		if outboxCount > 0 {
			statusAfterDelete = UserDataRequestProcessing
			activeKey = subjectID + ":" + storedPrivacyKind(UserDataRequestDeletion)
			auditPending = 0
			terminalAt = nil
			expiry = nil
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, active_key = ?, user_id = NULL, finished_at = ?, updated_at = ?, error_code = NULL, audit_pending = ?, deleted_count = ?, anonymized_count = ?,
			claimed_at = NULL, claimed_by = '', status_expires_at = ?
			WHERE id = ? AND kind = ? AND status = ? AND claimed_by = ?`, table)),
			statusAfterDelete, activeKey, terminalAt, now.Unix(), auditPending, deletedCount, len(auditRowIDs), expiry,
			requestID, storedPrivacyKind(UserDataRequestDeletion), UserDataRequestProcessing, workerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrUserDataRequestState
		}
		return nil
	})
	if err == nil || deletionErr == nil {
		return err
	}
	if failErr := db.FailPrivacyRequest(ctx, requestID, workerID, "deletion_failed", now); failErr != nil {
		return errors.Join(fmt.Errorf("delete user data: %w", deletionErr), fmt.Errorf("record deletion failure: %w", failErr))
	}
	return fmt.Errorf("delete user data: %w", deletionErr)
}

func (db *DB) ListDuePrivacyCleanup(ctx context.Context, now time.Time, limit int) ([]PrivacyCleanupItem, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	table := complianceUserTable(db, "privacy_cleanup_outbox")
	query := fmt.Sprintf(`SELECT id, request_id, subject_ref, target_kind, target, action, reference_enc FROM %s WHERE next_attempt_at <= ? ORDER BY next_attempt_at, created_at, id LIMIT ?`, table)
	args := []any{now.UTC().Unix(), limit}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`SELECT TOP (?) id, request_id, subject_ref, target_kind, target, action, reference_enc FROM %s WHERE next_attempt_at <= ? ORDER BY next_attempt_at, created_at, id`, table)
		args = []any{limit, now.UTC().Unix()}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list due privacy cleanup rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]PrivacyCleanupItem, 0)
	for rows.Next() {
		var item PrivacyCleanupItem
		if err := rows.Scan(&item.ID, &item.RequestID, &item.SubjectID, &item.TargetKind, &item.Target, &item.Action, &item.ReferenceEnc); err != nil {
			return nil, fmt.Errorf("scan privacy cleanup row: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read due privacy cleanup rows: %w", err)
	}
	return items, nil
}

func (db *DB) AnonymizeAuditMirrorReference(ctx context.Context, auditID, subjectID string) error {
	if auditID == "" || subjectID == "" {
		return ErrInvalidUserDataRequest
	}
	query := fmt.Sprintf(`UPDATE %s SET user_id = NULL, subject_ref = ? WHERE id = ? AND user_id IS NOT NULL`, db.tableName("audit_log"))
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(query), subjectID, auditID)
		return err
	}); err != nil {
		return fmt.Errorf("anonymize audit mirror row: %w", err)
	}
	return nil
}

func (db *DB) CompletePrivacyCleanupItem(ctx context.Context, itemID, requestID string, now time.Time) (bool, error) {
	if itemID == "" || requestID == "" || now.IsZero() {
		return false, ErrInvalidUserDataRequest
	}
	outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
	requestTable := complianceUserTable(db, "privacy_requests")
	requestCompleted := false
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ? AND request_id = ?`, outboxTable)), itemID, requestID); err != nil {
			return fmt.Errorf("remove completed privacy cleanup row: %w", err)
		}
		var remaining int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE request_id = ?`, outboxTable)), requestID).Scan(&remaining); err != nil {
			return fmt.Errorf("count remaining privacy cleanup rows: %w", err)
		}
		if remaining != 0 {
			return nil
		}
		activeKey := ""
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT subject_ref FROM %s WHERE id = ?`, requestTable)), requestID).Scan(&activeKey); err != nil {
			return fmt.Errorf("read privacy cleanup subject reference: %w", err)
		}
		activeKey += ":" + storedPrivacyKind(UserDataRequestDeletion) + ":" + requestID
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, active_key = ?, error_code = NULL, audit_pending = 1, finished_at = ?, updated_at = ?, status_expires_at = ?
			WHERE id = ? AND kind = ? AND status = ? AND user_id IS NULL`, requestTable)),
			UserDataRequestCompleted, activeKey, now.UTC().Unix(), now.UTC().Unix(), now.UTC().Add(30*24*time.Hour).Unix(), requestID, storedPrivacyKind(UserDataRequestDeletion), UserDataRequestProcessing)
		if err != nil {
			return fmt.Errorf("complete privacy deletion after cleanup: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		requestCompleted = changed == 1
		return nil
	})
	return requestCompleted, err
}

func (db *DB) PendingPrivacyDeletionAudits(limit int) ([]UserDataRequest, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrInvalidUserDataRequest
	}
	table := complianceUserTable(db, "privacy_requests")
	query := fmt.Sprintf(`SELECT %s FROM %s WHERE kind = ? AND status = ? AND audit_pending = 1 ORDER BY finished_at, id LIMIT ?`, complianceRequestColumns, table)
	args := []any{storedPrivacyKind(UserDataRequestDeletion), UserDataRequestCompleted, limit}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`SELECT TOP (?) %s FROM %s WHERE kind = ? AND status = ? AND audit_pending = 1 ORDER BY finished_at, id`, complianceRequestColumns, table)
		args = []any{limit, storedPrivacyKind(UserDataRequestDeletion), UserDataRequestCompleted}
	}
	rows, err := db.queryComplianceUsers(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list pending privacy deletion audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	requests := make([]UserDataRequest, 0)
	for rows.Next() {
		request, err := scanUserDataRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("scan pending privacy deletion audit event: %w", err)
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending privacy deletion audit events: %w", err)
	}
	return requests, nil
}

func (db *DB) MarkPrivacyDeletionAuditComplete(ctx context.Context, requestID string) error {
	if strings.TrimSpace(requestID) == "" {
		return ErrInvalidUserDataRequest
	}
	table := complianceUserTable(db, "privacy_requests")
	result, err := db.execComplianceUsers(ctx, fmt.Sprintf(`UPDATE %s SET audit_pending = 0, updated_at = ? WHERE id = ? AND kind = ? AND status = ? AND audit_pending = 1`, table), time.Now().UTC().Unix(), requestID, storedPrivacyKind(UserDataRequestDeletion), UserDataRequestCompleted)
	if err != nil {
		return fmt.Errorf("mark privacy deletion audit event complete: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count > 1 {
		return ErrUserDataRequestState
	}
	return nil
}

func (db *DB) ProcessPrivacyCleanupItem(ctx context.Context, item PrivacyCleanupItem, encryptionKey []byte, now time.Time) (bool, error) {
	if item.ID == "" || item.RequestID == "" || item.SubjectID == "" || len(encryptionKey) != 32 {
		return false, ErrInvalidUserDataRequest
	}
	reference, err := decryptTOTPSecret(item.ReferenceEnc, encryptionKey)
	if err == nil {
		if item.TargetKind != "database" || item.Target != "audit_log" || item.Action != "anonymize" {
			err = fmt.Errorf("unsupported privacy cleanup target %s/%s/%s", item.TargetKind, item.Target, item.Action)
		} else {
			err = db.AnonymizeAuditMirrorReference(ctx, reference, item.SubjectID)
		}
	}
	if err != nil {
		if recordErr := db.RecordPrivacyCleanupFailure(ctx, item.ID, item.RequestID, now); recordErr != nil {
			return false, errors.Join(fmt.Errorf("privacy cleanup failed for %s: %w", item.Target, err), recordErr)
		}
		return false, fmt.Errorf("privacy cleanup failed for %s", item.Target)
	}
	completed, err := db.CompletePrivacyCleanupItem(ctx, item.ID, item.RequestID, now)
	if err != nil {
		return false, err
	}
	return completed, nil
}

func (db *DB) ReencryptPrivacyCleanupReferences(oldKey, newKey []byte) error {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("privacy cleanup key rotation requires two 32-byte keys")
	}
	table := complianceUserTable(db, "privacy_cleanup_outbox")
	rows, err := db.queryComplianceUsers(fmt.Sprintf(`SELECT id, reference_enc FROM %s ORDER BY id`, table))
	if err != nil {
		return fmt.Errorf("read privacy cleanup references for key rotation: %w", err)
	}
	type encryptedReference struct {
		id  string
		enc string
	}
	references := make([]encryptedReference, 0)
	for rows.Next() {
		var item encryptedReference
		if err := rows.Scan(&item.id, &item.enc); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read privacy cleanup reference for key rotation: %w", err)
		}
		references = append(references, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read privacy cleanup references for key rotation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close privacy cleanup references for key rotation: %w", err)
	}
	for _, item := range references {
		if _, err := decryptTOTPSecret(item.enc, newKey); err == nil {
			continue
		}
		plain, err := decryptTOTPSecret(item.enc, oldKey)
		if err != nil {
			return fmt.Errorf("decrypt privacy cleanup reference %s for key rotation: %w", item.id, err)
		}
		rotated, err := encryptTOTPSecret(plain, newKey)
		if err != nil {
			return fmt.Errorf("encrypt privacy cleanup reference %s for key rotation: %w", item.id, err)
		}
		result, err := db.execComplianceUsers(context.Background(), fmt.Sprintf(`UPDATE %s SET reference_enc = ? WHERE id = ? AND reference_enc = ?`, table), rotated, item.id, item.enc)
		if err != nil {
			return fmt.Errorf("update privacy cleanup reference %s for key rotation: %w", item.id, err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return fmt.Errorf("verify privacy cleanup reference %s key rotation: %w", item.id, err)
			}
			return fmt.Errorf("privacy cleanup reference %s changed during key rotation", item.id)
		}
	}
	return nil
}

func (db *DB) GetPrivacyRequestStatusByID(requestID string) (*UserDataRequest, error) {
	if strings.TrimSpace(requestID) == "" {
		return nil, ErrInvalidUserDataRequest
	}
	return db.getUserDataRequest("id = ?", requestID)
}

func (db *DB) RecordPrivacyCleanupFailure(ctx context.Context, itemID, requestID string, now time.Time) error {
	if itemID == "" || requestID == "" || now.IsZero() {
		return ErrInvalidUserDataRequest
	}
	outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
	requestTable := complianceUserTable(db, "privacy_requests")
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		var attempts int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT attempts FROM %s WHERE id = ? AND request_id = ?`, outboxTable)), itemID, requestID).Scan(&attempts); err != nil {
			return err
		}
		attempts++
		delay := time.Minute
		if attempts == 2 {
			delay = 5 * time.Minute
		} else if attempts >= 3 {
			delay = 24 * time.Hour
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET attempts = ?, next_attempt_at = ?, last_error_code = ?, updated_at = ? WHERE id = ? AND request_id = ?`, outboxTable)), attempts, now.UTC().Add(delay).Unix(), "cleanup_failed", now.UTC().Unix(), itemID, requestID); err != nil {
			return fmt.Errorf("record privacy cleanup failure: %w", err)
		}
		if attempts >= 3 {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET error_code = ?, updated_at = ? WHERE id = ? AND status = ? AND user_id IS NULL`, requestTable)), "cleanup_failed", now.UTC().Unix(), requestID, UserDataRequestProcessing); err != nil {
				return fmt.Errorf("record privacy cleanup request failure: %w", err)
			}
		}
		return nil
	})
}

// ConsumeUserDeletionStatusCapability verifies and consumes the form-submitted
// capability exactly once for a terminal deletion request.
func (db *DB) ConsumeUserDeletionStatusCapability(ctx context.Context, requestID, capability string, now time.Time) (*UserDataRequest, bool, error) {
	if requestID == "" || capability == "" {
		return nil, false, ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	var request *UserDataRequest
	consumed := false
	err := db.writeUsers(ctx, func(tx *sql.Tx) error {
		var storedHash sql.NullString
		var expires, used sql.NullInt64
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT status_hash, status_expires_at, status_used_at FROM %s WHERE id = ?`, table)), requestID).Scan(&storedHash, &expires, &used); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("read deletion status capability: %w", err)
		}
		values, err := getComplianceRequestTx(tx, db, table, `id = ?`, requestID)
		if err != nil {
			return err
		}
		if values.Kind != UserDataRequestDeletion || !isTerminalDeletionStatus(values.Status) || used.Valid || !expires.Valid || expires.Int64 <= now.Unix() {
			return nil
		}
		expected := complianceTokenHash(capability)
		if !hmac.Equal([]byte(storedHash.String), []byte(expected)) {
			return nil
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status_used_at = ?, updated_at = ?
			WHERE id = ? AND status_hash = ? AND status_used_at IS NULL AND status_expires_at > ?`, table)),
			now.Unix(), now.Unix(), requestID, expected, now.Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 1 {
			request = &values
			consumed = true
		}
		return nil
	})
	return request, consumed, err
}

// ListExpiredUserExports returns ready exports past their seven-day download
// window so a worker can remove their encrypted files before state changes.
func (db *DB) ListExpiredUserExports(now time.Time, limit int) ([]ExpiredUserExport, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	query := fmt.Sprintf(`SELECT id, file_path FROM %s WHERE kind = ? AND status = ? AND finished_at <= ? AND file_path IS NOT NULL AND file_path <> '' ORDER BY finished_at ASC, id ASC LIMIT ?`, table)
	args := []any{UserDataRequestExport, UserDataRequestReady, now.Add(-7 * 24 * time.Hour).Unix(), limit}
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`SELECT TOP (?) id, file_path FROM %s WHERE kind = ? AND status = ? AND finished_at <= ? AND file_path IS NOT NULL AND file_path <> '' ORDER BY finished_at ASC, id ASC`, table)
		args = []any{limit, UserDataRequestExport, UserDataRequestReady, now.Add(-7 * 24 * time.Hour).Unix()}
	}
	rows, err := db.queryComplianceUsers(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list expired user exports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	files := make([]ExpiredUserExport, 0)
	for rows.Next() {
		var file ExpiredUserExport
		if err := rows.Scan(&file.RequestID, &file.FilePath); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	return files, rows.Err()
}

// MarkUserExportExpired clears its file metadata after the worker has removed
// the expired encrypted file.
func (db *DB) MarkUserExportExpired(ctx context.Context, requestID string, now time.Time) error {
	if requestID == "" {
		return ErrInvalidUserDataRequest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	result, err := db.execComplianceUsers(ctx, fmt.Sprintf(`UPDATE %s SET status = ?, file_path = NULL, file_size = NULL, updated_at = ?
		WHERE id = ? AND kind = ? AND status = ? AND finished_at <= ?`, table),
		UserDataRequestExpired, now.Unix(), requestID, UserDataRequestExport, UserDataRequestReady, now.Add(-7*24*time.Hour).Unix())
	if err != nil {
		return fmt.Errorf("expire user export: %w", err)
	}
	return requireOneUserDataRequest(result)
}

// DeleteTerminalUserDataRequests removes request metadata after its 30-day
// retention period, including deletion status capabilities after expiry.
func (db *DB) DeleteTerminalUserDataRequests(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	table := complianceUserTable(db, "privacy_requests")
	cutoff := now.Add(-30 * 24 * time.Hour).Unix()
	result, err := db.execComplianceUsers(ctx, fmt.Sprintf(`DELETE FROM %s WHERE finished_at IS NOT NULL AND finished_at <= ? AND COALESCE(file_path, '') = ''`, table), cutoff)
	if err != nil {
		return 0, fmt.Errorf("delete expired privacy request metadata: %w", err)
	}
	return result.RowsAffected()
}

const complianceRequestColumns = `id, user_id, subject_ref, kind, status, error_code, file_path, file_size, deleted_count, anonymized_count,
	created_at, updated_at, claimed_at, claimed_by, attempts, run_after, finished_at`

func (db *DB) getUserDataRequest(where string, args ...any) (*UserDataRequest, error) {
	table := complianceUserTable(db, "privacy_requests")
	request, err := scanUserDataRequest(db.queryComplianceUserRow(fmt.Sprintf(`SELECT %s FROM %s WHERE %s`, complianceRequestColumns, table, where), args...))
	if err != nil {
		return nil, err
	}
	return &request, nil
}

func (db *DB) queryComplianceUsers(query string, args ...any) (*DatabaseRows, error) {
	query = db.Rebind(query)
	if db.usesSplitSQLite() {
		handle := db.usersRead
		if handle == nil {
			handle = db.userWrite
		}
		if handle == nil {
			return nil, fmt.Errorf("user database handle unavailable")
		}
		rows, err := handle.Query(query, args...)
		if err != nil {
			db.observeDatabaseError(databaseUsers, err)
			return nil, err
		}
		return &DatabaseRows{rows: rows, db: db, database: databaseUsers}, nil
	}
	return db.Query(query, args...)
}

func (db *DB) queryComplianceUserRow(query string, args ...any) *DatabaseRow {
	query = db.Rebind(query)
	if db.usesSplitSQLite() {
		handle := db.usersRead
		if handle == nil {
			handle = db.userWrite
		}
		return &DatabaseRow{row: handle.QueryRow(query, args...), db: db, database: databaseUsers}
	}
	return db.QueryRow(query, args...)
}

func (db *DB) execComplianceUsers(ctx context.Context, query string, args ...any) (result sql.Result, err error) {
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		var execErr error
		result, execErr = tx.Exec(db.Rebind(query), args...)
		return execErr
	})
	return result, err
}

func getComplianceRequestTx(tx *sql.Tx, db *DB, table, where string, args ...any) (UserDataRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM %s WHERE %s`, complianceRequestColumns, table, where)
	return scanUserDataRequest(tx.QueryRow(db.Rebind(query), args...))
}

func getActiveComplianceRequestTx(tx *sql.Tx, db *DB, table, activeKey string) (UserDataRequest, error) {
	return getComplianceRequestTx(tx, db, table, `active_key = ? AND status IN (?, ?)`, activeKey,
		UserDataRequestQueued, UserDataRequestProcessing)
}

func consumeComplianceReauthProof(tx *sql.Tx, db *DB, table, proof string, userID any, bindingHash string, now time.Time) (bool, error) {
	if proof == "" || userID == nil || bindingHash == "" {
		return false, nil
	}
	result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE id = ? AND user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, table)),
		db.BindTime(now), complianceTokenHash(proof), userID, bindingHash, db.BindTime(now))
	if err != nil {
		return false, fmt.Errorf("consume privacy identity proof: %w", err)
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func consumeComplianceBoundReauthProof(tx *sql.Tx, db *DB, table string, userID any, bindingHash string, now time.Time) (bool, error) {
	if userID == nil || bindingHash == "" {
		return false, nil
	}
	query := fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE id = (
		SELECT id FROM %s WHERE user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL
		ORDER BY expires_at DESC LIMIT 1
	) AND user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, table, table)
	if db.Driver == "sqlserver" {
		query = fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE id = (
			SELECT TOP (1) id FROM %s WHERE user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL
			ORDER BY expires_at DESC
		) AND user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, table, table)
	}
	result, err := tx.Exec(db.Rebind(query), db.BindTime(now), userID, bindingHash, db.BindTime(now), userID, bindingHash, db.BindTime(now))
	if err != nil {
		return false, fmt.Errorf("consume session-bound privacy identity proof: %w", err)
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func ensureComplianceSubject(tx *sql.Tx, db *DB, table string, userID any, now time.Time) (string, error) {
	var subjectID string
	err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT subject_ref FROM %s WHERE user_id = ?`, table)), userID).Scan(&subjectID)
	if err == nil {
		return subjectID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read privacy subject mapping: %w", err)
	}
	subjectID, err = newComplianceRequestID()
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (user_id, subject_ref, created_at) VALUES (?, ?, ?)`, table)), userID, subjectID, now.Unix()); err != nil {
		return "", fmt.Errorf("create privacy subject mapping: %w", err)
	}
	return subjectID, nil
}

func scanUserDataRequest(row interface{ Scan(...any) error }) (UserDataRequest, error) {
	var id, subject, kind, status string
	var user, failure, path, claimed sql.NullString
	var size, deletedCount, anonymizedCount, attempts sql.NullInt64
	var created, updated, claimedAt, runAfter, finished any
	if err := row.Scan(&id, &user, &subject, &kind, &status, &failure, &path, &size, &deletedCount, &anonymizedCount, &created, &updated, &claimedAt, &claimed, &attempts, &runAfter, &finished); err != nil {
		return UserDataRequest{}, err
	}
	createdAt, err := legacyUnix(created)
	if err != nil {
		return UserDataRequest{}, err
	}
	updatedAt, err := legacyUnix(updated)
	if err != nil {
		return UserDataRequest{}, err
	}
	claimedTime, err := legacyUnixNullable(claimedAt)
	if err != nil {
		return UserDataRequest{}, err
	}
	runAfterSec, err := legacyUnixNullable(runAfter)
	if err != nil {
		return UserDataRequest{}, err
	}
	finishedSec, err := legacyUnixNullable(finished)
	if err != nil {
		return UserDataRequest{}, err
	}
	request := UserDataRequest{ID: id, UserID: user.String, SubjectID: subject, Kind: apiPrivacyKind(kind), Status: status, FailureCode: failure.String, FilePath: path.String, FileSize: size.Int64, DeletedCount: deletedCount.Int64, AnonymizedCount: anonymizedCount.Int64, CreatedAt: time.Unix(createdAt, 0).UTC(), UpdatedAt: time.Unix(updatedAt, 0).UTC(), ClaimedBy: claimed.String, Attempts: int(attempts.Int64), ClaimedAt: unixTimePointer(claimedTime), CoolingOffUntil: unixTimePointer(runAfterSec), TerminalAt: unixTimePointer(finishedSec)}
	if finishedSec != nil && (status == UserDataRequestReady || status == UserDataRequestExpired) {
		expiry := time.Unix(*finishedSec, 0).UTC().Add(7 * 24 * time.Hour)
		request.ExpiresAt = &expiry
	}
	return request, nil
}

func unixTimePointer(value *int64) *time.Time {
	if value == nil {
		return nil
	}
	parsed := time.Unix(*value, 0).UTC()
	return &parsed
}
func storedPrivacyKind(kind string) string {
	if kind == UserDataRequestDeletion || kind == "delete" {
		return "delete"
	}
	return kind
}
func apiPrivacyKind(kind string) string {
	if kind == "delete" {
		return UserDataRequestDeletion
	}
	return kind
}

func requireOneUserDataRequest(result sql.Result) error {
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrUserDataRequestState
	}
	return nil
}

func validPrivacyFailureCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, char := range code {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func isTerminalDeletionStatus(status string) bool {
	return status == UserDataRequestCompleted || status == UserDataRequestFailed || status == UserDataRequestCancelled
}

func complianceUserTable(db *DB, name string) string {
	prefix := strings.TrimSuffix(db.tableName("users"), "users")
	return prefix + name
}

func complianceTokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func newComplianceRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(value[0:4]), hex.EncodeToString(value[4:6]), hex.EncodeToString(value[6:8]), hex.EncodeToString(value[8:10]), hex.EncodeToString(value[10:16])), nil
}

func newComplianceCapability() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

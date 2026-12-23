package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// AppSecretRow is one generated secret and its rotation bookkeeping.
type AppSecretRow struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

// EnsureAppSecretsTable creates the generated-secret table and upgrades its
// monotonic version column without replacing existing secret values.
func (db *DB) EnsureAppSecretsTable() error {
	if _, err := db.ExecR(`CREATE TABLE IF NOT EXISTS app_secrets (
		name VARCHAR(255) PRIMARY KEY,
		value TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_at VARCHAR(64) NOT NULL
	)`); err != nil {
		return fmt.Errorf("create application secrets table: %w", err)
	}
	exists, err := db.tableColumnExists("app_secrets", "version")
	if err != nil {
		return fmt.Errorf("inspect application secret version column: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecR(`ALTER TABLE app_secrets ADD COLUMN version BIGINT NOT NULL DEFAULT 1`); err != nil {
		return fmt.Errorf("add application secret version column: %w", err)
	}
	return nil
}

var ErrSecurityStatusExpired = fmt.Errorf("security status link expired")

// EnsurePublicSecuritySchema installs the isolated persistence used by the
// public contact and coordinated disclosure flows. It is idempotent and is
// deliberately separate from the account schema statements.
func (db *DB) EnsurePublicSecuritySchema() error {
	return ensureSchemaPhases(db.ensurePublicSecuritySchemaPhase)
}

func (db *DB) ensurePublicSecuritySchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseTables {
		statements := []string{
			`CREATE TABLE IF NOT EXISTS captcha_challenges (
			id VARCHAR(32) PRIMARY KEY,
			answer_hash VARCHAR(64) NOT NULL,
			expires_at BIGINT NOT NULL
		)`,
			`CREATE TABLE IF NOT EXISTS security_reports (
			tracking_id VARCHAR(32) PRIMARY KEY,
			id_window BIGINT NOT NULL,
			severity VARCHAR(16) NOT NULL,
			component VARCHAR(255) NOT NULL,
			status VARCHAR(16) NOT NULL DEFAULT 'received',
			body_enc BLOB NOT NULL,
			body_alg VARCHAR(16) NOT NULL,
			contact_enc BLOB,
			researcher_language VARCHAR(255) NOT NULL DEFAULT 'en',
			credit_pref VARCHAR(8) NOT NULL DEFAULT 'no',
			credit_name VARCHAR(100),
			researcher_comment TEXT NOT NULL DEFAULT '',
			disclosure_date VARCHAR(10),
			cve_requested BOOLEAN NOT NULL DEFAULT FALSE,
			cve_id VARCHAR(32),
			token_hash VARCHAR(64) NOT NULL,
			token_last_used VARCHAR(10),
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			closed_at BIGINT
		)`,
			`CREATE TABLE IF NOT EXISTS security_thanks (
			tracking_id VARCHAR(32) PRIMARY KEY,
			credit VARCHAR(120) NOT NULL,
			severity VARCHAR(16) NOT NULL,
			disclosed_on VARCHAR(10) NOT NULL
		)`,
			`CREATE TABLE IF NOT EXISTS security_allowlist (
			id VARCHAR(36) PRIMARY KEY,
			cidr VARCHAR(128) NOT NULL,
			description VARCHAR(255) NOT NULL,
			added_at VARCHAR(64) NOT NULL,
			added_by VARCHAR(255) NOT NULL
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
				return fmt.Errorf("create public security schema: %w", err)
			}
		}
		return nil
	}
	if phase == schemaPhaseData {
		legacyExists, err := db.tableColumnExists("ip_allowlist", "id")
		if err != nil {
			return fmt.Errorf("inspect legacy IP allowlist: %w", err)
		}
		if legacyExists {
			if _, err := db.ExecR(`INSERT INTO security_allowlist (id, cidr, description, added_at, added_by)
				SELECT legacy.id, legacy.cidr, legacy.description, legacy.added_at, legacy.added_by
				FROM ip_allowlist AS legacy
				WHERE NOT EXISTS (SELECT 1 FROM security_allowlist AS current WHERE current.id = legacy.id)`); err != nil {
				return fmt.Errorf("migrate legacy IP allowlist entries: %w", err)
			}
		}
		return nil
	}
	if phase == schemaPhaseColumns {
		for _, column := range []struct {
			name, definition string
		}{
			{"researcher_language", "VARCHAR(255) NOT NULL DEFAULT 'en'"},
			{"cve_id", "VARCHAR(32)"},
		} {
			exists, err := db.tableColumnExists("security_reports", column.name)
			if err != nil {
				return fmt.Errorf("check security_reports.%s: %w", column.name, err)
			}
			if !exists {
				if _, err := db.Exec(fmt.Sprintf("ALTER TABLE security_reports ADD COLUMN %s %s", column.name, column.definition)); err != nil {
					return fmt.Errorf("add security_reports.%s: %w", column.name, err)
				}
			}
		}
		return nil
	}
	if phase != schemaPhaseIndexes {
		return nil
	}
	indexes := []struct{ name, table, columns string }{
		{"idx_captcha_challenges_expires", "captcha_challenges", "expires_at"},
		{"idx_security_reports_status", "security_reports", "status, created_at"},
	}
	for _, index := range indexes {
		query := fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s(%s)", index.name, index.table, index.columns)
		if db.Driver == "sqlserver" {
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("check index %s: %w", index.name, err)
			}
			if count != 0 {
				continue
			}
			query = fmt.Sprintf("CREATE INDEX %s ON %s(%s)", index.name, db.tableName(index.table), index.columns)
		} else if db.Driver == "mysql" {
			var count int
			if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("check index %s: %w", index.name, err)
			}
			if count != 0 {
				continue
			}
			query = fmt.Sprintf("CREATE INDEX %s ON %s(%s)", index.name, index.table, index.columns)
		}
		if _, err := db.Exec(query); err != nil {
			return fmt.Errorf("create index %s: %w", index.name, err)
		}
	}
	return nil
}

// GetOrCreatePublicSecret returns a stable 32-byte application secret stored
// in app_secrets. The table is shared with CSRF key material.
func (db *DB) GetOrCreatePublicSecret(name string) ([]byte, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return nil, err
	}
	var value string
	err := db.QueryRowR(`SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value)
	if err == nil {
		return decodePublicSecret(value)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	value = base64.StdEncoding.EncodeToString(raw)
	query := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`
	switch db.Driver {
	case "mysql":
		query = `INSERT IGNORE INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`
	case "sqlserver":
		query = `MERGE dbo.srv_app_secrets WITH (HOLDLOCK) AS target
			USING (SELECT ? AS name, ? AS value, ? AS updated_at) AS source
			ON target.name = source.name
			WHEN NOT MATCHED THEN INSERT (name, value, updated_at) VALUES (source.name, source.value, source.updated_at);`
	default:
		query += ` ON CONFLICT(name) DO NOTHING`
	}
	if _, err := db.ExecR(query, name, value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return nil, err
	}
	if err := db.QueryRowR(`SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value); err != nil {
		return nil, err
	}
	return decodePublicSecret(value)
}

// GetAppSecret reads a server-written value from the shared app_secrets table.
func (db *DB) GetAppSecret(name string) (string, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return "", err
	}
	var value string
	err := db.QueryRowR(`SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value)
	return value, err
}

// GetAppSecretVersion returns the current monotonic version of a generated
// application secret.
func (db *DB) GetAppSecretVersion(name string) (int64, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return 0, err
	}
	var version int64
	err := db.QueryRowR(`SELECT version FROM app_secrets WHERE name = ?`, name).Scan(&version)
	return version, err
}

// ListAppSecretRows returns every application secret row in stable name order.
func (db *DB) ListAppSecretRows() ([]AppSecretRow, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT name, value, version, updated_at FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list application secret rows: %w", err)
	}
	secrets := make([]AppSecretRow, 0)
	for rows.Next() {
		var secret AppSecretRow
		if err := rows.Scan(&secret.Name, &secret.Value, &secret.Version, &secret.UpdatedAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read application secret row: %w", err)
		}
		secrets = append(secrets, secret)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate application secret rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close application secret rows: %w", err)
	}
	return secrets, nil
}

// ReplaceAppSecretRows installs a complete snapshot of application secret rows.
func (db *DB) ReplaceAppSecretRows(secrets []AppSecretRow) error {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return err
	}
	ordered, err := validateAppSecretRows(secrets)
	if err != nil {
		return err
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(`DELETE FROM app_secrets`)); err != nil {
			return fmt.Errorf("replace application secret rows: clear existing rows: %w", err)
		}
		insert := db.Rebind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`)
		for _, secret := range ordered {
			if _, err := tx.Exec(insert, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
				return fmt.Errorf("replace application secret %q: %w", secret.Name, err)
			}
		}
		return nil
	})
}

// SeedAppSecretRowsIfEmpty inserts an archived snapshot only while the table
// remains empty in the same transaction.
func (db *DB) SeedAppSecretRowsIfEmpty(secrets []AppSecretRow) (bool, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return false, err
	}
	ordered, err := validateAppSecretRows(secrets)
	if err != nil {
		return false, err
	}
	seeded := false
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		var count int64
		if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM app_secrets`)).Scan(&count); err != nil {
			return fmt.Errorf("count existing application secret rows: %w", err)
		}
		if count != 0 {
			return nil
		}
		insert := db.Rebind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`)
		for _, secret := range ordered {
			if _, err := tx.Exec(insert, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
				return fmt.Errorf("seed application secret %q: %w", secret.Name, err)
			}
		}
		seeded = true
		return nil
	})
	return seeded, err
}

func validateAppSecretRows(secrets []AppSecretRow) ([]AppSecretRow, error) {
	ordered := append([]AppSecretRow(nil), secrets...)
	for _, secret := range ordered {
		if strings.TrimSpace(secret.Name) == "" || secret.Version < 1 || strings.TrimSpace(secret.UpdatedAt) == "" {
			return nil, errors.New("application secret backup contains an invalid row")
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].Name == ordered[i].Name {
			return nil, fmt.Errorf("application secret backup repeats row %q", ordered[i].Name)
		}
	}
	return ordered, nil
}

// ListAppSecrets returns every shared application secret keyed by its name.
func (db *DB) ListAppSecrets() (map[string]string, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT name,value FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			_ = rows.Close()
			return nil, err
		}
		values[name] = value
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return values, nil
}

// SetAppSecret stores a server-written value in the shared app_secrets table.
func (db *DB) SetAppSecret(name, value string) error {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return err
	}
	query := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET version = app_secrets.version + CASE WHEN app_secrets.value <> excluded.value THEN 1 ELSE 0 END, value = excluded.value, updated_at = excluded.updated_at`
	switch db.Driver {
	case "mysql":
		query = `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE version = version + IF(value <> VALUES(value), 1, 0), value = VALUES(value), updated_at = VALUES(updated_at)`
	case "sqlserver":
		query = `MERGE dbo.srv_app_secrets WITH (HOLDLOCK) AS target
			USING (SELECT ? AS name, ? AS value, ? AS updated_at) AS source
			ON target.name = source.name
			WHEN MATCHED THEN UPDATE SET
				version = target.version + CASE WHEN target.value <> source.value THEN 1 ELSE 0 END,
				value = source.value,
				updated_at = source.updated_at
			WHEN NOT MATCHED THEN INSERT (name, value, updated_at) VALUES (source.name, source.value, source.updated_at);`
	}
	_, err := db.ExecR(query, name, value, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// DeleteAppSecret removes a server-written value from the shared app_secrets table.
func (db *DB) DeleteAppSecret(name string) error {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return err
	}
	_, err := db.ExecR(`DELETE FROM app_secrets WHERE name = ?`, name)
	return err
}

func decodePublicSecret(value string) ([]byte, error) {
	secret, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(secret) != 32 {
		return nil, fmt.Errorf("stored public-flow secret must be base64 encoded 32-byte data")
	}
	return secret, nil
}

func (db *DB) CreateCaptchaChallenge(id, answerHash string, expires time.Time) error {
	_, err := db.ExecR(`INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, answerHash, expires.Unix())
	return err
}

// CleanupExpiredCaptchaChallenges removes at most 500 expired challenges; the
// scheduler can yield and call again while work remains.
func (db *DB) CleanupExpiredCaptchaChallenges(now time.Time) (int64, error) {
	query := `DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 500)`
	if db.Driver == "sqlserver" {
		query = `DELETE FROM dbo.srv_captcha_challenges WHERE id IN (SELECT TOP (500) id FROM dbo.srv_captcha_challenges WHERE expires_at <= ? ORDER BY expires_at)`
	}
	result, err := db.ExecR(query, now.UTC().Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) ConsumeCaptchaChallenge(id string, now time.Time) (string, error) {
	var answer string
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if err := tx.QueryRow(db.Rebind(`SELECT answer_hash FROM captcha_challenges WHERE id = ? AND expires_at > ?`), id, now.Unix()).Scan(&answer); err != nil {
			return err
		}
		result, err := tx.Exec(db.Rebind(`DELETE FROM captcha_challenges WHERE id = ? AND answer_hash = ? AND expires_at > ?`), id, answer, now.Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return answer, nil
}

func (db *DB) StoreSecurityReport(id string, window int64, severity, component, bodyAlgorithm string, body, contact []byte, researcherLanguage, creditPref, creditName string, cveRequested bool, tokenHash string, now time.Time) error {
	_, err := db.ExecR(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,researcher_language,credit_pref,credit_name,cve_requested,token_hash,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, window, severity, component, "received", body, bodyAlgorithm, contact, researcherLanguage, creditPref, creditName, cveRequested, tokenHash, now.Unix(), now.Unix())
	return err
}

type PublicSecurityStatus struct{ Status, Comment, DisclosureDate string }
type PublicSecurityThanks struct{ Credit, Severity, Date string }
type AdminSecurityReport struct {
	TrackingID, Severity, Component, Status, BodyAlgorithm, ResearcherLanguage, CreditPreference, CreditName, ResearcherComment, DisclosureDate, CVEID, Summary, ReceivedAt string
	BodyEncrypted, ContactEncrypted                                                                                                                                         []byte
	CreatedAt, UpdatedAt                                                                                                                                                    int64
}

func (db *DB) ListAdminSecurityReports(status string) ([]AdminSecurityReport, error) {
	query := `SELECT tracking_id,severity,component,status,created_at FROM security_reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC,tracking_id`
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []AdminSecurityReport{}
	for rows.Next() {
		var item AdminSecurityReport
		if err := rows.Scan(&item.TrackingID, &item.Severity, &item.Component, &item.Status, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListAdminSecurityReportsPage(status string, limit, offset int) ([]AdminSecurityReport, int, error) {
	where := ""
	args := []any{}
	if status != "" {
		where = ` WHERE status = ?`
		args = append(args, status)
	}
	var total int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM security_reports`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT tracking_id,severity,component,status,created_at FROM security_reports` + where + ` ORDER BY created_at DESC,tracking_id LIMIT ? OFFSET ?`
	if db.Driver == "sqlserver" {
		query = `SELECT tracking_id,severity,component,status,created_at FROM security_reports` + where + ` ORDER BY created_at DESC,tracking_id OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`
		args = append(args, offset, limit)
	} else {
		args = append(args, limit, offset)
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	items := []AdminSecurityReport{}
	for rows.Next() {
		var item AdminSecurityReport
		if err := rows.Scan(&item.TrackingID, &item.Severity, &item.Component, &item.Status, &item.CreatedAt); err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (db *DB) GetAdminSecurityReport(id string) (AdminSecurityReport, error) {
	var item AdminSecurityReport
	err := db.QueryRowR(`SELECT tracking_id,severity,component,status,body_enc,body_alg,contact_enc,researcher_language,credit_pref,COALESCE(credit_name,''),researcher_comment,COALESCE(disclosure_date,''),COALESCE(cve_id,''),created_at,updated_at FROM security_reports WHERE tracking_id = ?`, id).Scan(&item.TrackingID, &item.Severity, &item.Component, &item.Status, &item.BodyEncrypted, &item.BodyAlgorithm, &item.ContactEncrypted, &item.ResearcherLanguage, &item.CreditPreference, &item.CreditName, &item.ResearcherComment, &item.DisclosureDate, &item.CVEID, &item.CreatedAt, &item.UpdatedAt)
	return item, err
}

func (db *DB) UpdateAdminSecurityReport(id, oldStatus, status, severity, comment, disclosureDate, cveID string, now time.Time) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		closed := any(nil)
		if status == "disclosed" || status == "wont_fix" {
			closed = now.Unix()
		}
		var storedCVE any
		if cveID != "" {
			storedCVE = cveID
		}
		result, err := tx.Exec(db.Rebind(`UPDATE security_reports SET status = ?,severity = ?,researcher_comment = ?,disclosure_date = ?,cve_id = ?,updated_at = ?,closed_at = COALESCE(closed_at,?) WHERE tracking_id = ? AND status = ?`), status, severity, comment, disclosureDate, storedCVE, now.Unix(), closed, id, oldStatus)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return sql.ErrNoRows
		}
		if status == "disclosed" {
			var pref, name, trackingSeverity string
			if err := tx.QueryRow(db.Rebind(`SELECT credit_pref,COALESCE(credit_name,''),severity FROM security_reports WHERE tracking_id = ?`), id).Scan(&pref, &name, &trackingSeverity); err != nil {
				return err
			}
			if pref != "no" {
				if pref == "anon" {
					var count int
					if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`)).Scan(&count); err != nil {
						return err
					}
					name = fmt.Sprintf("Anonymous Researcher #%d", count+1)
				}
				if name != "" {
					query := `INSERT INTO security_thanks (tracking_id,credit,severity,disclosed_on) VALUES (?,?,?,?)`
					switch db.Driver {
					case "mysql":
						query = `INSERT IGNORE INTO security_thanks (tracking_id,credit,severity,disclosed_on) VALUES (?,?,?,?)`
					case "sqlserver":
						query = `MERGE dbo.srv_security_thanks WITH (HOLDLOCK) AS target
							USING (SELECT ? AS tracking_id, ? AS credit, ? AS severity, ? AS disclosed_on) AS source
							ON target.tracking_id = source.tracking_id
							WHEN NOT MATCHED THEN INSERT (tracking_id,credit,severity,disclosed_on)
							VALUES (source.tracking_id,source.credit,source.severity,source.disclosed_on);`
					default:
						query += ` ON CONFLICT(tracking_id) DO NOTHING`
					}
					if _, err := tx.Exec(db.Rebind(query), id, name, trackingSeverity, now.UTC().Format("2006-01-02")); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func (db *DB) ListSecurityThanks() ([]PublicSecurityThanks, error) {
	rows, err := db.QueryR(`SELECT credit,severity,disclosed_on FROM security_thanks ORDER BY disclosed_on DESC,tracking_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	values := []PublicSecurityThanks{}
	for rows.Next() {
		var item PublicSecurityThanks
		if err := rows.Scan(&item.Credit, &item.Severity, &item.Date); err != nil {
			return nil, err
		}
		values = append(values, item)
	}
	return values, rows.Err()
}

// DeleteExpiredSecurityReports removes only closed reports older than cutoff.
func (db *DB) DeleteExpiredSecurityReports(cutoff time.Time) error {
	_, err := db.ExecR(`DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at <= ?`, cutoff.UTC().Unix())
	return err
}

func (db *DB) GetSecurityReportStatus(id string) (PublicSecurityStatus, error) {
	var value PublicSecurityStatus
	err := db.QueryRowR(`SELECT status,researcher_comment,COALESCE(disclosure_date,'') FROM security_reports WHERE tracking_id = ?`, id).Scan(&value.Status, &value.Comment, &value.DisclosureDate)
	return value, err
}

func (db *DB) GetSecurityReportToken(id string) (string, error) {
	var token string
	err := db.QueryRowR(`SELECT token_hash FROM security_reports WHERE tracking_id = ?`, id).Scan(&token)
	return token, err
}

func (db *DB) UseSecurityReportStatusToken(id string, now time.Time) (PublicSecurityStatus, error) {
	today := now.UTC().Format("2006-01-02")
	value := PublicSecurityStatus{}
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		var closed sql.NullInt64
		if err := tx.QueryRow(db.Rebind(`SELECT closed_at FROM security_reports WHERE tracking_id = ?`), id).Scan(&closed); err != nil {
			return err
		}
		if closed.Valid && now.Unix()-closed.Int64 > int64(30*24*time.Hour/time.Second) {
			return ErrSecurityStatusExpired
		}
		result, err := tx.Exec(db.Rebind(`UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ? AND (token_last_used IS NULL OR token_last_used <> ?)`), today, id, today)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("status token already used today")
		}
		return tx.QueryRow(db.Rebind(`SELECT status,researcher_comment,COALESCE(disclosure_date,'') FROM security_reports WHERE tracking_id = ?`), id).Scan(&value.Status, &value.Comment, &value.DisclosureDate)
	})
	return value, err
}

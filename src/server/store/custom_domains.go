package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrInvalidCustomDomain = errors.New("invalid custom domain")

const (
	CustomDomainOwnerUser = "user"
	CustomDomainOwnerOrg  = "org"
)

// CustomDomain contains the persisted domain and certificate state. Callers
// must redact verification and certificate fields from public responses.
type CustomDomain struct {
	ID                 int64
	OwnerType          string
	OwnerID            any
	Domain             string
	IsApex             bool
	IsWildcard         bool
	VerificationStatus string
	VerificationToken  string
	VerifiedAt         sql.NullInt64
	LastCheckAt        sql.NullInt64
	CheckCount         int64
	SSLEnabled         bool
	SSLStatus          string
	SSLChallenge       sql.NullString
	SSLProvider        sql.NullString
	SSLCredentials     sql.NullString
	SSLCertPEM         sql.NullString
	SSLKeyPEM          sql.NullString
	SSLIssuedAt        sql.NullInt64
	SSLExpiresAt       sql.NullInt64
	SSLLastError       sql.NullString
	Status             string
	SuspendedReason    sql.NullString
	CreatedAt          int64
	UpdatedAt          int64
}

// CustomDomainAudit records an immutable domain lifecycle event.
type CustomDomainAudit struct {
	ID         int64
	DomainID   sql.NullInt64
	DomainName string
	Action     string
	ActorType  string
	ActorID    any
	Details    sql.NullString
	CreatedAt  int64
}

// EnsureCustomDomainSchema creates custom-domain state in the user database.
func (db *DB) EnsureCustomDomainSchema() error {
	return ensureSchemaPhases(db.ensureCustomDomainSchemaPhase)
}

func (db *DB) ensureCustomDomainSchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseTables {
		ownerIDType, err := db.polymorphicOwnerIDType()
		if err != nil {
			return fmt.Errorf("resolve custom domain owner key type: %w", err)
		}
		return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			domains := db.tableName("custom_domains")
			audit := db.tableName("custom_domain_audit")
			ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				owner_type VARCHAR(16) NOT NULL,
				owner_id %s NOT NULL,
				domain TEXT NOT NULL UNIQUE,
				is_apex INTEGER NOT NULL DEFAULT 0,
				is_wildcard INTEGER NOT NULL DEFAULT 0,
				verification_status TEXT NOT NULL DEFAULT 'pending',
				verification_token TEXT NOT NULL,
				verified_at BIGINT,
				last_check_at BIGINT,
				check_count INTEGER NOT NULL DEFAULT 0,
				ssl_enabled INTEGER NOT NULL DEFAULT 0,
				ssl_status TEXT NOT NULL DEFAULT 'none',
				ssl_challenge TEXT,
				ssl_provider TEXT,
				ssl_credentials TEXT,
				ssl_cert_pem TEXT,
				ssl_key_pem TEXT,
				ssl_issued_at BIGINT,
				ssl_expires_at BIGINT,
				ssl_last_error TEXT,
				status VARCHAR(24) NOT NULL DEFAULT 'pending',
				suspended_reason TEXT,
				created_at BIGINT NOT NULL DEFAULT (strftime('%%s', 'now')),
				updated_at BIGINT NOT NULL DEFAULT (strftime('%%s', 'now'))
			)`, domains, ownerIDType)
			if _, err := tx.Exec(db.Rebind(db.adaptSQL(ddl))); err != nil {
				return fmt.Errorf("create custom domain schema: %w", err)
			}
			db.recordExpectedSchema(databaseUsers, db.adaptSQL(ddl))
			auditDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain_id BIGINT REFERENCES %s(id) ON DELETE NO ACTION,
				domain_name TEXT NOT NULL,
				action TEXT NOT NULL,
				actor_type TEXT NOT NULL,
				actor_id %s,
				details TEXT,
				created_at BIGINT NOT NULL DEFAULT (strftime('%%s', 'now'))
			)`, audit, domains, ownerIDType)
			if _, err := tx.Exec(db.Rebind(db.adaptSQL(auditDDL))); err != nil {
				return fmt.Errorf("create custom domain audit schema: %w", err)
			}
			db.recordExpectedSchema(databaseUsers, db.adaptSQL(auditDDL))
			return nil
		})
	}
	if phase == schemaPhaseIndexes {
		return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			for _, statement := range []string{
				fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON %s(owner_type, owner_id)`, db.tableName("custom_domains")),
				fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_custom_domains_status ON %s(status)`, db.tableName("custom_domains")),
				fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_custom_domains_ssl_expires ON %s(ssl_expires_at)`, db.tableName("custom_domains")),
				fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_domain_audit_domain ON %s(domain_id)`, db.tableName("custom_domain_audit")),
			} {
				if _, err := tx.Exec(db.Rebind(db.adaptSQL(statement))); err != nil {
					return fmt.Errorf("create custom domain index: %w", err)
				}
			}
			return nil
		})
	}
	return nil
}

// CreateCustomDomain creates a pending domain with a fresh TXT verification
// token and its corresponding audit record in one user-database transaction.
func (db *DB) CreateCustomDomain(ctx context.Context, ownerType string, ownerID any, domain string, isApex, isWildcard bool, actorType string, actorID any, now time.Time) (*CustomDomain, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if ownerType != CustomDomainOwnerUser && ownerType != CustomDomainOwnerOrg || domain == "" || actorType == "" {
		return nil, ErrInvalidCustomDomain
	}
	ownerID, err := db.customDomainOwnerIDParam(ownerID)
	if err != nil {
		return nil, err
	}
	actorID, err = db.customDomainActorIDParam(actorType, actorID)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("generate domain verification token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)
	entry := &CustomDomain{OwnerType: ownerType, OwnerID: ownerID, Domain: domain, IsApex: isApex, IsWildcard: isWildcard,
		VerificationStatus: "pending", VerificationToken: token, SSLStatus: "none", Status: "pending", CreatedAt: now.Unix(), UpdatedAt: now.Unix()}
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		insert := fmt.Sprintf(`INSERT INTO %s (owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verification_token, ssl_status, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, db.tableName("custom_domains"))
		args := []any{entry.OwnerType, entry.OwnerID, entry.Domain, entry.IsApex, entry.IsWildcard, entry.VerificationStatus, entry.VerificationToken, entry.SSLStatus, entry.Status, entry.CreatedAt, entry.UpdatedAt}
		switch db.Driver {
		case "sqlserver":
			insert = strings.Replace(insert, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
			if err := tx.QueryRow(db.Rebind(insert), args...).Scan(&entry.ID); err != nil {
				return fmt.Errorf("insert custom domain: %w", err)
			}
		case "sqlite", "pgx", "postgres", "libsql":
			if err := tx.QueryRow(db.Rebind(insert+` RETURNING id`), args...).Scan(&entry.ID); err != nil {
				return fmt.Errorf("insert custom domain: %w", err)
			}
		default:
			result, err := tx.Exec(db.Rebind(insert), args...)
			if err != nil {
				return fmt.Errorf("insert custom domain: %w", err)
			}
			entry.ID, err = result.LastInsertId()
			if err != nil {
				return fmt.Errorf("read custom domain ID: %w", err)
			}
		}
		return appendCustomDomainAuditTx(tx, db, entry.ID, entry.Domain, "created", actorType, actorID, nil, now.Unix())
	})
	if err != nil {
		return nil, err
	}
	return entry, nil
}

// GetCustomDomainByID returns one domain by its database-local integer ID.
func (db *DB) GetCustomDomainByID(id int64) (*CustomDomain, error) {
	if id <= 0 {
		return nil, ErrInvalidCustomDomain
	}
	return db.scanCustomDomain(db.QueryRowR(customDomainSelect+` WHERE id = ?`, id))
}

// GetActiveCustomDomain returns the active record for a normalized host.
func (db *DB) GetActiveCustomDomain(domain string) (*CustomDomain, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return nil, ErrInvalidCustomDomain
	}
	return db.scanCustomDomain(db.QueryRowR(customDomainSelect+` WHERE domain = ? AND status = 'active'`, domain))
}

// GetCustomDomainByName returns one domain regardless of its lifecycle state.
func (db *DB) GetCustomDomainByName(domain string) (*CustomDomain, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return nil, ErrInvalidCustomDomain
	}
	return db.scanCustomDomain(db.QueryRowR(customDomainSelect+` WHERE domain = ?`, domain))
}

// ListCustomDomainsForOwner returns all domains for one typed owner.
func (db *DB) ListCustomDomainsForOwner(ownerType string, ownerID any) ([]CustomDomain, error) {
	if ownerType != CustomDomainOwnerUser && ownerType != CustomDomainOwnerOrg {
		return nil, ErrInvalidCustomDomain
	}
	ownerID, err := db.customDomainOwnerIDParam(ownerID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(customDomainSelect+` WHERE owner_type = ? AND owner_id = ? ORDER BY id`, ownerType, ownerID)
	if err != nil {
		return nil, fmt.Errorf("query custom domains: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make([]CustomDomain, 0)
	for rows.Next() {
		entry := new(CustomDomain)
		if err := scanCustomDomain(rows, entry); err != nil {
			return nil, err
		}
		result = append(result, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read custom domains: %w", err)
	}
	return result, nil
}

// ListCustomDomains returns a bounded, stable page of domains for operations.
func (db *DB) ListCustomDomains(limit, offset int) ([]CustomDomain, error) {
	if limit < 1 || limit > 500 || offset < 0 {
		return nil, ErrInvalidCustomDomain
	}
	query := customDomainSelect + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args := []any{limit, offset}
	if db.Driver == "sqlserver" {
		query = customDomainSelect + ` ORDER BY id DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`
		args = []any{offset, limit}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query custom domains: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make([]CustomDomain, 0)
	for rows.Next() {
		var entry CustomDomain
		if err := scanCustomDomain(rows, &entry); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read custom domains: %w", err)
	}
	return result, nil
}

// ListPendingCustomDomainVerification returns pending domains in stable pages.
func (db *DB) ListPendingCustomDomainVerification(limit int) ([]CustomDomain, error) {
	if limit < 1 || limit > 500 {
		return nil, ErrInvalidCustomDomain
	}
	query := customDomainSelect + ` WHERE verification_status = 'pending' AND status = 'pending' ORDER BY id LIMIT ?`
	args := []any{limit}
	if db.Driver == "sqlserver" {
		query = customDomainSelect + ` WHERE verification_status = 'pending' AND status = 'pending' ORDER BY id OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query pending custom domains: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make([]CustomDomain, 0)
	for rows.Next() {
		var entry CustomDomain
		if err := scanCustomDomain(rows, &entry); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending custom domains: %w", err)
	}
	return result, nil
}

// SetCustomDomainStatus changes a domain's administrative status and audits it
// atomically. Domain status is independent from TXT verification state.
func (db *DB) SetCustomDomainStatus(ctx context.Context, id int64, status, reason string, actorID any, now time.Time) error {
	if id <= 0 || (status != "active" && status != "suspended") || status == "suspended" && strings.TrimSpace(reason) == "" {
		return ErrInvalidCustomDomain
	}
	actorID, err := db.customDomainActorIDParam("admin", actorID)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT domain FROM %s WHERE id = ?`, db.tableName("custom_domains"))), id).Scan(&name); err != nil {
			return fmt.Errorf("read domain before status update: %w", err)
		}
		var suspendedReason any
		if status == "suspended" {
			suspendedReason = strings.TrimSpace(reason)
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = ?, suspended_reason = ?, updated_at = ? WHERE id = ?`, db.tableName("custom_domains"))), status, suspendedReason, now.Unix(), id); err != nil {
			return fmt.Errorf("update custom domain status: %w", err)
		}
		return appendCustomDomainAuditTx(tx, db, id, name, "suspended", "admin", actorID, map[string]any{"status": status}, now.Unix())
	})
}

// RecordCustomDomainVerification stores one TXT-check result and its audit
// event atomically. A successful check activates the domain.
func (db *DB) RecordCustomDomainVerification(ctx context.Context, id int64, verified bool, checkedAt time.Time) error {
	if id <= 0 {
		return ErrInvalidCustomDomain
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		var domainName string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT domain FROM %s WHERE id = ?`, db.tableName("custom_domains"))), id).Scan(&domainName); err != nil {
			return fmt.Errorf("read domain for verification update: %w", err)
		}
		verificationStatus, status := "pending", "pending"
		var verifiedAt any
		if verified {
			verificationStatus = "verified"
			status = "active"
			verifiedAt = checkedAt.Unix()
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET verification_status = ?, verified_at = ?, last_check_at = ?, check_count = check_count + 1, status = ?, updated_at = ? WHERE id = ?`, db.tableName("custom_domains"))), verificationStatus, verifiedAt, checkedAt.Unix(), status, checkedAt.Unix(), id); err != nil {
			return fmt.Errorf("update domain verification state: %w", err)
		}
		if !verified {
			return nil
		}
		details := map[string]any{"verification_status": verificationStatus}
		return appendCustomDomainAuditTx(tx, db, id, domainName, "verified", "system", sql.NullInt64{}, details, checkedAt.Unix())
	})
}

// DeleteCustomDomain removes one domain while retaining its audit history with
// a domain-name snapshot and a NULL foreign key.
func (db *DB) DeleteCustomDomain(ctx context.Context, id int64, actorType string, actorID any, now time.Time) error {
	if id <= 0 || !validCustomDomainActor(actorType) {
		return ErrInvalidCustomDomain
	}
	var err error
	actorID, err = db.customDomainActorIDParam(actorType, actorID)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		var domainName string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT domain FROM %s WHERE id = ?`, db.tableName("custom_domains"))), id).Scan(&domainName); err != nil {
			return fmt.Errorf("read domain before deletion: %w", err)
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET domain_id = NULL WHERE domain_id = ?`, db.tableName("custom_domain_audit"))), id); err != nil {
			return fmt.Errorf("detach custom domain audit rows: %w", err)
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, db.tableName("custom_domains"))), id); err != nil {
			return fmt.Errorf("delete custom domain: %w", err)
		}
		return appendCustomDomainAuditTx(tx, db, 0, domainName, "deleted", actorType, actorID, nil, now.Unix())
	})
}

const customDomainSelect = `SELECT id, owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verification_token, verified_at, last_check_at, check_count, ssl_enabled, ssl_status, ssl_challenge, ssl_provider, ssl_credentials, ssl_cert_pem, ssl_key_pem, ssl_issued_at, ssl_expires_at, ssl_last_error, status, suspended_reason, created_at, updated_at FROM custom_domains`

type customDomainScanner interface{ Scan(...any) error }

func (db *DB) scanCustomDomain(row customDomainScanner) (*CustomDomain, error) {
	entry := new(CustomDomain)
	if err := scanCustomDomain(row, entry); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("scan custom domain: %w", err)
	}
	return entry, nil
}

func scanCustomDomain(row customDomainScanner, entry *CustomDomain) error {
	return row.Scan(&entry.ID, &entry.OwnerType, &entry.OwnerID, &entry.Domain, &entry.IsApex, &entry.IsWildcard, &entry.VerificationStatus, &entry.VerificationToken,
		&entry.VerifiedAt, &entry.LastCheckAt, &entry.CheckCount, &entry.SSLEnabled, &entry.SSLStatus, &entry.SSLChallenge, &entry.SSLProvider, &entry.SSLCredentials,
		&entry.SSLCertPEM, &entry.SSLKeyPEM, &entry.SSLIssuedAt, &entry.SSLExpiresAt, &entry.SSLLastError, &entry.Status, &entry.SuspendedReason, &entry.CreatedAt, &entry.UpdatedAt)
}

func appendCustomDomainAuditTx(tx *sql.Tx, db *DB, domainID int64, domainName, action, actorType string, actorID any, details map[string]any, createdAt int64) error {
	if domainName == "" || !validCustomDomainAction(action) || !validCustomDomainActor(actorType) {
		return ErrInvalidCustomDomain
	}
	var encoded sql.NullString
	if details != nil {
		payload, err := json.Marshal(details)
		if err != nil {
			return fmt.Errorf("encode custom domain audit details: %w", err)
		}
		encoded = sql.NullString{String: string(payload), Valid: true}
	}
	var storedDomainID any
	if domainID > 0 {
		storedDomainID = domainID
	}
	_, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (domain_id, domain_name, action, actor_type, actor_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, db.tableName("custom_domain_audit"))), storedDomainID, domainName, action, actorType, actorID, encoded, createdAt)
	if err != nil {
		return fmt.Errorf("append custom domain audit event: %w", err)
	}
	return nil
}

func (db *DB) customDomainOwnerIDParam(ownerID any) (any, error) {
	idType, err := db.polymorphicOwnerIDType()
	if err != nil {
		return nil, fmt.Errorf("resolve custom domain owner key type: %w", err)
	}
	if strings.Contains(strings.ToLower(idType), "int") {
		var id int64
		switch value := ownerID.(type) {
		case int:
			id = int64(value)
		case int64:
			id = value
		case string:
			parsed, parseErr := strconv.ParseInt(value, 10, 64)
			if parseErr != nil {
				return nil, ErrInvalidCustomDomain
			}
			id = parsed
		default:
			return nil, ErrInvalidCustomDomain
		}
		if id <= 0 {
			return nil, ErrInvalidCustomDomain
		}
		return id, nil
	}
	switch value := ownerID.(type) {
	case int:
		if value > 0 {
			return strconv.Itoa(value), nil
		}
	case int64:
		if value > 0 {
			return strconv.FormatInt(value, 10), nil
		}
	case string:
		if strings.TrimSpace(value) != "" {
			return value, nil
		}
	}
	return nil, ErrInvalidCustomDomain
}

func (db *DB) customDomainActorIDParam(actorType string, actorID any) (any, error) {
	if value, ok := actorID.(sql.NullInt64); ok {
		if !value.Valid {
			actorID = nil
		} else {
			actorID = value.Int64
		}
	}
	if actorID == nil && actorType == "system" {
		return nil, nil
	}
	if actorID == nil {
		return nil, ErrInvalidCustomDomain
	}
	return db.customDomainOwnerIDParam(actorID)
}

func validCustomDomainAction(action string) bool {
	switch action {
	case "created", "verified", "ssl_issued", "suspended", "deleted":
		return true
	default:
		return false
	}
}

func validCustomDomainActor(actorType string) bool {
	switch actorType {
	case "user", "org", "admin", "system":
		return true
	default:
		return false
	}
}

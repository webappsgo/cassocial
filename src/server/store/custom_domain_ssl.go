package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// EncryptCustomDomainSSLMaterial protects custom-domain credentials and TLS
// material with per-domain, per-purpose authenticated encryption.
func EncryptCustomDomainSSLMaterial(key []byte, domainID int64, purpose string, plaintext []byte) (string, error) {
	if len(key) != 32 || domainID <= 0 || !validCustomDomainSSLPurpose(purpose) || len(plaintext) == 0 {
		return "", ErrInvalidCustomDomain
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate custom-domain encryption nonce: %w", err)
	}
	associatedData := customDomainSSLAssociatedData(domainID, purpose)
	sealed := aead.Seal(nonce, nonce, plaintext, associatedData)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptCustomDomainSSLMaterial authenticates and decrypts one purpose-bound value.
func DecryptCustomDomainSSLMaterial(key []byte, domainID int64, purpose, encoded string) ([]byte, error) {
	if len(key) != 32 || domainID <= 0 || !validCustomDomainSSLPurpose(purpose) {
		return nil, ErrInvalidCustomDomain
	}
	value, ok := strings.CutPrefix(encoded, "enc:v1:")
	if !ok {
		return nil, fmt.Errorf("custom-domain SSL material is not encrypted")
	}
	sealed, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode custom-domain SSL material: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("custom-domain SSL material is truncated")
	}
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], customDomainSSLAssociatedData(domainID, purpose))
	if err != nil {
		return nil, fmt.Errorf("authenticate custom-domain SSL material: %w", err)
	}
	return plaintext, nil
}

func customDomainSSLAssociatedData(domainID int64, purpose string) []byte {
	return []byte(fmt.Sprintf("cassocial.custom-domain.%d.%s", domainID, purpose))
}

func validCustomDomainSSLPurpose(purpose string) bool {
	switch purpose {
	case "dns-credentials", "certificate", "private-key":
		return true
	default:
		return false
	}
}

// SaveCustomDomainSSLConfig persists a challenge and already-encrypted DNS credentials.
func (db *DB) SaveCustomDomainSSLConfig(ctx context.Context, id int64, challenge, provider, credentialsEnc string, now time.Time) error {
	if id <= 0 || (challenge != "http-01" && challenge != "tls-alpn-01" && challenge != "dns-01") {
		return ErrInvalidCustomDomain
	}
	if challenge == "dns-01" && (provider == "" || !strings.HasPrefix(credentialsEnc, "enc:v1:")) {
		return ErrInvalidCustomDomain
	}
	if challenge != "dns-01" {
		provider = ""
		credentialsEnc = ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET ssl_challenge = ?, ssl_provider = NULLIF(?, ''), ssl_credentials = NULLIF(?, ''), ssl_status = 'pending', ssl_last_error = NULL, updated_at = ? WHERE id = ? AND verification_status = 'verified' AND status = 'active'`, db.tableName("custom_domains"))), challenge, provider, credentialsEnc, now.Unix(), id)
		if err != nil {
			return fmt.Errorf("save custom-domain SSL configuration: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrInvalidCustomDomain
		}
		return nil
	})
}

// SaveCustomDomainSSLCertificate atomically activates newly encrypted material.
func (db *DB) SaveCustomDomainSSLCertificate(ctx context.Context, id int64, challenge, certificateEnc, privateKeyEnc string, issuedAt, expiresAt time.Time) error {
	if id <= 0 || (challenge != "http-01" && challenge != "tls-alpn-01" && challenge != "dns-01") || !strings.HasPrefix(certificateEnc, "enc:v1:") || !strings.HasPrefix(privateKeyEnc, "enc:v1:") || expiresAt.IsZero() || !expiresAt.After(issuedAt) {
		return ErrInvalidCustomDomain
	}
	issuedAt, expiresAt = issuedAt.UTC(), expiresAt.UTC()
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		var domainName string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT domain FROM %s WHERE id = ? AND verification_status = 'verified' AND status = 'active'`, db.tableName("custom_domains"))), id).Scan(&domainName); err != nil {
			return fmt.Errorf("read verified custom domain before certificate update: %w", err)
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET ssl_enabled = 1, ssl_status = 'active', ssl_challenge = ?, ssl_cert_pem = ?, ssl_key_pem = ?, ssl_issued_at = ?, ssl_expires_at = ?, ssl_last_error = NULL, updated_at = ? WHERE id = ?`, db.tableName("custom_domains"))), challenge, certificateEnc, privateKeyEnc, issuedAt.Unix(), expiresAt.Unix(), issuedAt.Unix(), id)
		if err != nil {
			return fmt.Errorf("save custom-domain certificate: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrInvalidCustomDomain
		}
		return appendCustomDomainAuditTx(tx, db, id, domainName, "ssl_issued", "system", nil, map[string]any{"challenge": challenge}, issuedAt.Unix())
	})
}

// SetCustomDomainSSLError records only a stable code, never provider details.
func (db *DB) SetCustomDomainSSLError(ctx context.Context, id int64, code string, now time.Time) error {
	if id <= 0 || (code != "SSL_PROVIDER_INVALID" && code != "SSL_CREDENTIALS_INVALID" && code != "SSL_CHALLENGE_FAILED" && code != "SSL_ISSUANCE_FAILED") {
		return ErrInvalidCustomDomain
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET ssl_enabled = CASE WHEN ssl_cert_pem IS NULL THEN 0 ELSE ssl_enabled END, ssl_status = 'error', ssl_last_error = ?, updated_at = ? WHERE id = ?`, db.tableName("custom_domains"))), code, now.Unix(), id)
		if err != nil {
			return fmt.Errorf("record custom-domain SSL error: %w", err)
		}
		return nil
	})
}

// ListCustomDomainsForSSLRenewal returns verified active certificates inside a renewal window.
func (db *DB) ListCustomDomainsForSSLRenewal(ctx context.Context, now time.Time, window time.Duration, limit int) ([]CustomDomain, error) {
	if window <= 0 || limit < 1 || limit > 1000 {
		return nil, ErrInvalidCustomDomain
	}
	query := customDomainSelect + ` WHERE status = 'active' AND verification_status = 'verified' AND ssl_enabled = 1 AND ssl_status = 'active' AND ssl_expires_at <= ? ORDER BY ssl_expires_at, id LIMIT ?`
	if db.Driver == "sqlserver" {
		query = customDomainSelect + ` WHERE status = 'active' AND verification_status = 'verified' AND ssl_enabled = 1 AND ssl_status = 'active' AND ssl_expires_at <= ? ORDER BY ssl_expires_at, id OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := db.QueryR(query, now.UTC().Add(window).Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("list custom-domain certificates for renewal: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make([]CustomDomain, 0)
	for rows.Next() {
		entry := new(CustomDomain)
		if err := scanCustomDomain(rows, entry); err != nil {
			return nil, fmt.Errorf("scan custom-domain certificate for renewal: %w", err)
		}
		result = append(result, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read custom-domain certificates for renewal: %w", err)
	}
	return result, nil
}

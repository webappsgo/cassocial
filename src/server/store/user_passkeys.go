package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UserPasskey contains the public metadata displayed for one user's passkey.
type UserPasskey struct {
	ID             string
	RPID           string
	Name           string
	PreviousName   string `json:"-"`
	CreatedAt      time.Time
	LastUsedAt     *time.Time
	CredentialJSON string
}

type PasskeyChallenge struct {
	UserType    string
	UserID      string
	Kind        string
	SessionData string
	BindingHash string
}

// GetOrCreateWebAuthnUserHandle returns the stable handle for one account and relying-party ID.
func (db *DB) GetOrCreateWebAuthnUserHandle(userType, userID, rpID string) (string, error) {
	if !validMFAOwner(userType, userID) || strings.TrimSpace(rpID) == "" {
		return "", errors.New("invalid WebAuthn account or relying-party ID")
	}
	ownerID, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return "", err
	}
	read := func() (string, error) {
		var handle string
		err := db.QueryRowR(`SELECT user_handle FROM webauthn_users WHERE user_type = ? AND user_id = ? AND rp_id = ?`, userType, ownerID, rpID).Scan(&handle)
		return handle, err
	}
	if handle, err := read(); err == nil {
		return handle, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	var handle string
	var passkeyCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND rp_id = ?`, userType, ownerID, rpID).Scan(&passkeyCount); err != nil {
		return "", err
	}
	if passkeyCount > 0 {
		handle = userID
	} else {
		var randomHandle [32]byte
		if _, err := rand.Read(randomHandle[:]); err != nil {
			return "", err
		}
		handle = base64.RawURLEncoding.EncodeToString(randomHandle[:])
	}
	err = db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRow(db.Rebind(`SELECT user_handle FROM webauthn_users WHERE user_type = ? AND user_id = ? AND rp_id = ?`), userType, ownerID, rpID).Scan(&existing)
		if err == nil {
			handle = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(db.Rebind(`INSERT INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES (?, ?, ?, ?)`), userType, ownerID, rpID, handle)
		return err
	})
	if err != nil {
		if existing, readErr := read(); readErr == nil {
			return existing, nil
		}
		return "", err
	}
	return handle, nil
}

// BindLegacyPasskeysToRP records the stable startup RP for credentials created before rp_id was stored.
func (db *DB) BindLegacyPasskeysToRP(userType, userID, rpID string) error {
	if !validMFAOwner(userType, userID) || strings.TrimSpace(rpID) == "" {
		return errors.New("invalid legacy WebAuthn relying-party binding")
	}
	ownerID, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	_, err = db.ExecR(`UPDATE passkeys SET rp_id = ? WHERE user_type = ? AND user_id = ? AND rp_id = ''`, rpID, userType, ownerID)
	return err
}

// BindUnscopedPasskeysToRP assigns the startup relying-party ID to legacy credentials without an RP ID.
func (db *DB) BindUnscopedPasskeysToRP(rpID string) (int64, error) {
	if strings.TrimSpace(rpID) == "" {
		return 0, errors.New("WebAuthn relying-party ID is required")
	}
	result, err := db.ExecR(`UPDATE passkeys SET rp_id = ? WHERE user_type IN ('user', 'admin') AND rp_id = ''`, rpID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CountUnscopedPasskeys reports legacy credentials whose relying-party ID is not recorded.
func (db *DB) CountUnscopedPasskeys() (int64, error) {
	var count int64
	err := db.QueryRowR(`SELECT COUNT(*) FROM passkeys WHERE user_type IN ('user', 'admin') AND rp_id = ''`).Scan(&count)
	return count, err
}

type PasskeyCredential struct {
	ID             string
	CredentialID   string
	UserType       string
	UserID         string
	RPID           string
	Name           string
	PublicKey      string
	SignCount      uint32
	Transports     string
	AAGUID         string
	CredentialJSON string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

type storedWebAuthnSession struct {
	Challenge      string `json:"challenge"`
	RelyingPartyID string `json:"rpId"`
	Origin         string `json:"origin"`
}

func (db *DB) saveWebAuthnChallenge(idHash, userType, userID, kind, sessionData, bindingHash string, expires time.Time) error {
	var ownerIDArg any
	var err error
	if userID != "" {
		ownerIDArg, err = db.polymorphicAccountIDArg(userType, userID)
		if err != nil {
			return err
		}
	}
	purpose := webAuthnPurpose(kind)
	var session storedWebAuthnSession
	if err := json.Unmarshal([]byte(sessionData), &session); err != nil || session.Challenge == "" || session.RelyingPartyID == "" || session.Origin == "" {
		return errors.New("invalid WebAuthn session data")
	}
	var binding any
	if bindingHash != "" {
		binding = bindingHash
	}
	_, err = db.ExecR(`INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, idHash, purpose, nullableOwnerType(userType, userID), ownerIDArg, binding, session.Challenge, session.RelyingPartyID, session.Origin, sessionData, expires.Unix())
	return err
}

func (db *DB) migrateLegacyPasskeyChallenges() error {
	exists, err := db.tableColumnExists("passkey_challenges", "id_hash")
	if err != nil || !exists {
		return err
	}
	rows, err := db.QueryR(`SELECT id_hash, user_type, user_id, kind, session_data, binding_hash, expires_at, consumed_at FROM passkey_challenges`)
	if err != nil {
		return err
	}
	type legacyChallenge struct {
		id, userType, userID, kind, sessionData, binding string
		expires                                          time.Time
		used                                             sql.NullTime
	}
	var challenges []legacyChallenge
	for rows.Next() {
		var challenge legacyChallenge
		var userID sql.NullString
		if err := rows.Scan(&challenge.id, &challenge.userType, &userID, &challenge.kind, &challenge.sessionData, &challenge.binding, &challenge.expires, &challenge.used); err != nil {
			_ = rows.Close()
			return err
		}
		if userID.Valid {
			challenge.userID = userID.String
		}
		challenges = append(challenges, challenge)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		for _, old := range challenges {
			if old.id == "" || webAuthnPurpose(old.kind) == "" {
				return fmt.Errorf("legacy WebAuthn challenge has an unsupported identifier or purpose")
			}
			var session storedWebAuthnSession
			if err := json.Unmarshal([]byte(old.sessionData), &session); err != nil || session.Challenge == "" || session.RelyingPartyID == "" || session.Origin == "" {
				return fmt.Errorf("legacy WebAuthn challenge %s has invalid session data", old.id)
			}
			var ownerID any
			if old.userID != "" {
				ownerID, err = db.polymorphicAccountIDArg(old.userType, old.userID)
				if err != nil {
					return err
				}
			}
			var ownerType, binding, usedAt any
			if old.userID != "" {
				ownerType = old.userType
			}
			if old.binding != "" {
				binding = old.binding
			}
			if old.used.Valid {
				usedAt = old.used.Time.Unix()
			}
			query := `INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at, used_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM webauthn_challenges WHERE id = ?)`
			if _, err := tx.Exec(db.Rebind(query), old.id, webAuthnPurpose(old.kind), ownerType, ownerID, binding, session.Challenge, session.RelyingPartyID, session.Origin, old.sessionData, old.expires.Unix(), usedAt, old.id); err != nil {
				return fmt.Errorf("migrate legacy WebAuthn challenge: %w", err)
			}
		}
		return nil
	})
}

func webAuthnPurpose(kind string) string {
	if kind == "registration" {
		return "register"
	}
	return map[string]string{"login": "login", "login_mfa": "login", "reauth": "reauth"}[kind]
}

func storedChallengeKind(purpose string) string {
	if purpose == "register" {
		return "registration"
	}
	return purpose
}

func nullableOwnerType(userType, userID string) any {
	if userType == "" {
		return nil
	}
	return userType
}

var ErrPasskeyNotAcknowledgable = errors.New("passkey acknowledgement is invalid or expired")

// ListUserPasskeys returns passkey metadata owned by the specified user.
func (db *DB) ListUserPasskeys(userID string) ([]UserPasskey, error) {
	return db.ListPasskeys("user", userID)
}

// ListPasskeys returns active credentials owned by one typed account.
func (db *DB) ListPasskeys(userType, userID string) ([]UserPasskey, error) {
	if userType != "user" && userType != "admin" {
		return nil, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT id, name, created_at, last_used FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active' ORDER BY created_at, id`, userType, ownerIDArg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	passkeys := make([]UserPasskey, 0)
	for rows.Next() {
		var passkey UserPasskey
		var createdAt int64
		var lastUsedAt sql.NullInt64
		if err := rows.Scan(&passkey.ID, &passkey.Name, &createdAt, &lastUsedAt); err != nil {
			return nil, err
		}
		passkey.CreatedAt = time.Unix(createdAt, 0).UTC()
		if lastUsedAt.Valid {
			lastUsed := time.Unix(lastUsedAt.Int64, 0).UTC()
			passkey.LastUsedAt = &lastUsed
		}
		passkeys = append(passkeys, passkey)
	}
	return passkeys, rows.Err()
}

// GetUserPasskeyCredentials returns active credentials for ceremony validation.
func (db *DB) GetUserPasskeyCredentials(userID string) ([]UserPasskey, error) {
	return db.GetPasskeyCredentials("user", userID)
}

// GetPasskeyCredentials returns active credentials for a typed account owner.
func (db *DB) GetPasskeyCredentials(userType, userID string) ([]UserPasskey, error) {
	return db.getPasskeyCredentials(userType, userID, "")
}

// GetPasskeyCredentialsForRP returns only active credentials scoped to one relying-party ID.
func (db *DB) GetPasskeyCredentialsForRP(userType, userID, rpID string) ([]UserPasskey, error) {
	if strings.TrimSpace(rpID) == "" {
		return nil, errors.New("WebAuthn relying-party ID is required")
	}
	return db.getPasskeyCredentials(userType, userID, rpID)
}

func (db *DB) getPasskeyCredentials(userType, userID, rpID string) ([]UserPasskey, error) {
	if userType != "user" && userType != "admin" {
		return nil, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	query := `SELECT id, name, created_at, last_used, credential_json, rp_id FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active'`
	args := []any{userType, ownerIDArg}
	if rpID != "" {
		query += ` AND rp_id = ?`
		args = append(args, rpID)
	}
	query += ` ORDER BY created_at, id`
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	passkeys := make([]UserPasskey, 0)
	for rows.Next() {
		var passkey UserPasskey
		var createdAt int64
		var lastUsedAt sql.NullInt64
		if err := rows.Scan(&passkey.ID, &passkey.Name, &createdAt, &lastUsedAt, &passkey.CredentialJSON, &passkey.RPID); err != nil {
			return nil, err
		}
		passkey.CreatedAt = time.Unix(createdAt, 0).UTC()
		if lastUsedAt.Valid {
			lastUsed := time.Unix(lastUsedAt.Int64, 0).UTC()
			passkey.LastUsedAt = &lastUsed
		}
		passkeys = append(passkeys, passkey)
	}
	return passkeys, rows.Err()
}

// SavePasskeyChallenge persists immutable library session data behind a hashed opaque ID.
func (db *DB) SavePasskeyChallenge(idHash, userType, userID, kind, sessionData string, expires time.Time) error {
	return db.saveWebAuthnChallenge(idHash, userType, userID, kind, sessionData, "", expires)
}

// SaveBoundPasskeyChallenge stores a challenge tied to one authenticated session or token.
func (db *DB) SaveBoundPasskeyChallenge(idHash, userID, kind, sessionData, bindingHash string, expires time.Time) error {
	return db.SaveBoundPasskeyChallengeForOwner(idHash, "user", userID, kind, sessionData, bindingHash, expires)
}

// SaveBoundPasskeyChallengeForOwner stores a challenge tied to one typed account session or token.
func (db *DB) SaveBoundPasskeyChallengeForOwner(idHash, userType, userID, kind, sessionData, bindingHash string, expires time.Time) error {
	if !validMFAOwner(userType, userID) || idHash == "" || kind == "" || bindingHash == "" {
		return errors.New("invalid bound passkey challenge")
	}
	return db.saveWebAuthnChallenge(idHash, userType, userID, kind, sessionData, bindingHash, expires)
}

// ConsumePasskeyChallenge atomically claims one unexpired challenge for one ceremony.
func (db *DB) ConsumePasskeyChallenge(idHash, userType, userID, kind string, now time.Time) (*PasskeyChallenge, error) {
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	result, err := db.ExecR(`UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND user_type = ? AND user_id = ? AND purpose = ? AND expires_at > ? AND used_at IS NULL`, now.Unix(), idHash, userType, ownerIDArg, webAuthnPurpose(kind), now.Unix())
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if changed != 1 {
		return nil, sql.ErrNoRows
	}
	var challenge PasskeyChallenge
	var storedUserID sql.NullString
	if err := db.QueryRowR(`SELECT user_type, user_id, purpose, session_data, COALESCE(binding, '') FROM webauthn_challenges WHERE id = ?`, idHash).Scan(&challenge.UserType, &storedUserID, &challenge.Kind, &challenge.SessionData, &challenge.BindingHash); err != nil {
		return nil, err
	}
	challenge.Kind = storedChallengeKind(challenge.Kind)
	if storedUserID.Valid {
		challenge.UserID = storedUserID.String
	}
	return &challenge, nil
}

// ConsumeUserPasskeyLoginChallenge claims a primary-login or second-factor challenge by its opaque ID.
func (db *DB) ConsumeUserPasskeyLoginChallenge(idHash string, now time.Time) (*PasskeyChallenge, error) {
	return db.ConsumePasskeyLoginChallenge(idHash, now)
}

// ConsumePasskeyLoginChallenge atomically claims one unexpired account login ceremony.
func (db *DB) ConsumePasskeyLoginChallenge(idHash string, now time.Time) (*PasskeyChallenge, error) {
	result, err := db.ExecR(`UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND user_type IN ('user', 'admin') AND purpose = 'login' AND expires_at > ? AND used_at IS NULL`, now.Unix(), idHash, now.Unix())
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, sql.ErrNoRows
	}
	var challenge PasskeyChallenge
	var userID sql.NullString
	if err := db.QueryRowR(`SELECT user_type, user_id, purpose, session_data FROM webauthn_challenges WHERE id = ?`, idHash).Scan(&challenge.UserType, &userID, &challenge.Kind, &challenge.SessionData); err != nil {
		return nil, err
	}
	challenge.Kind = storedChallengeKind(challenge.Kind)
	if userID.Valid {
		challenge.UserID = userID.String
	}
	return &challenge, nil
}

// ConsumeBoundPasskeyChallenge claims a challenge only for its bound session or token.
func (db *DB) ConsumeBoundPasskeyChallenge(idHash, userID, kind, bindingHash string, now time.Time) (*PasskeyChallenge, error) {
	return db.ConsumeBoundPasskeyChallengeForOwner(idHash, "user", userID, kind, bindingHash, now)
}

// ConsumeBoundPasskeyChallengeForOwner atomically claims one unexpired typed challenge bound to a session.
func (db *DB) ConsumeBoundPasskeyChallengeForOwner(idHash, userType, userID, kind, bindingHash string, now time.Time) (*PasskeyChallenge, error) {
	if !validMFAOwner(userType, userID) {
		return nil, errors.New("invalid passkey challenge owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	result, err := db.ExecR(`UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND user_type = ? AND user_id = ? AND purpose = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, now.Unix(), idHash, userType, ownerIDArg, webAuthnPurpose(kind), bindingHash, now.Unix())
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, sql.ErrNoRows
	}
	var challenge PasskeyChallenge
	var storedUserID sql.NullString
	if err := db.QueryRowR(`SELECT user_type, user_id, purpose, session_data, COALESCE(binding, '') FROM webauthn_challenges WHERE id = ?`, idHash).Scan(&challenge.UserType, &storedUserID, &challenge.Kind, &challenge.SessionData, &challenge.BindingHash); err != nil {
		return nil, err
	}
	challenge.Kind = storedChallengeKind(challenge.Kind)
	if storedUserID.Valid {
		challenge.UserID = storedUserID.String
	}
	return &challenge, nil
}

// SaveUserReauthenticationProof stores a hash of a short-lived proof handle.
func (db *DB) SaveUserReauthenticationProof(proofID, userID, bindingHash string, expires time.Time) error {
	if proofID == "" || userID == "" || bindingHash == "" {
		return errors.New("reauthentication proof binding is incomplete")
	}
	accountIDArg, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(proofID))
	idHash := hex.EncodeToString(hash[:])
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		table := db.tableName("reauth_proofs")
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_id = ? AND binding = ?`, table)), accountIDArg, bindingHash); err != nil {
			return err
		}
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, user_id, binding, expires_at) VALUES (?, ?, ?, ?)`, table)), idHash, accountIDArg, bindingHash, db.BindTime(expires))
		return err
	})
}

// ConsumeUserReauthenticationProof atomically consumes a handle bound to this account and session or token.
func (db *DB) ConsumeUserReauthenticationProof(proofID, userID, bindingHash string, now time.Time) (bool, error) {
	if proofID == "" || userID == "" || bindingHash == "" {
		return false, nil
	}
	accountIDArg, err := db.AccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	hash := sha256.Sum256([]byte(proofID))
	idHash := hex.EncodeToString(hash[:])
	result, err := db.ExecR(`UPDATE reauth_proofs SET used_at = ? WHERE id = ? AND user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, db.BindTime(now), idHash, accountIDArg, bindingHash, db.BindTime(now))
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

// ConsumeUserBackupCode atomically consumes a user's matching unused recovery code.
func (db *DB) ConsumeUserBackupCode(userID, codeHash string, now time.Time) (bool, error) {
	if userID == "" || codeHash == "" {
		return false, nil
	}
	_, consumed, err := db.ConsumeRecoveryKeyHash("user", userID, codeHash, now)
	return consumed, err
}

// DeleteExpiredPasskeyState removes expired ceremonies and unacknowledged credentials.
func (db *DB) DeleteExpiredPasskeyState(now time.Time) error {
	if _, err := db.ExecR(`DELETE FROM webauthn_challenges WHERE expires_at <= ? OR used_at IS NOT NULL`, now.Unix()); err != nil {
		return err
	}
	if _, err := db.ExecR(`DELETE FROM reauth_proofs WHERE expires_at <= ? OR used_at IS NOT NULL`, db.BindTime(now)); err != nil {
		return err
	}
	_, err := db.ExecR(`DELETE FROM passkeys WHERE state = 'pending_ack' AND pending_expires_at <= ?`, now.Unix())
	return err
}

// CreatePendingUserPasskey stores a WebAuthn credential that cannot authenticate until recovery keys are acknowledged.
func (db *DB) CreatePendingUserPasskey(passkey PasskeyCredential, acknowledgementHash string, recoveryHashes []string, recoveryDigest string, expires time.Time) error {
	passkey.UserType = "user"
	return db.CreatePendingPasskey(passkey, acknowledgementHash, recoveryHashes, recoveryDigest, expires)
}

// CreatePendingPasskey stores a typed WebAuthn credential until its owner acknowledges the recovery keys.
func (db *DB) CreatePendingPasskey(passkey PasskeyCredential, acknowledgementHash string, recoveryHashes []string, recoveryDigest string, expires time.Time) error {
	if passkey.UserType != "user" && passkey.UserType != "admin" {
		return fmt.Errorf("unsupported passkey owner type %q", passkey.UserType)
	}
	if strings.TrimSpace(passkey.RPID) == "" {
		return errors.New("passkey relying-party ID is required")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(passkey.UserType, passkey.UserID)
	if err != nil {
		return err
	}
	hashesJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM webauthn_challenges WHERE user_type = ? AND user_id = ? AND purpose = 'register' AND used_at IS NULL`,
			`DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'`,
			`DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ? AND used_at IS NULL`,
			`DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
		} {
			if _, err := tx.Exec(db.Rebind(query), passkey.UserType, ownerIDArg); err != nil {
				return err
			}
		}
		_, err := tx.Exec(db.Rebind(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, sign_count, transports, aaguid, credential_json, state, ack_hash, recovery_hashes, recovery_digest, pending_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_ack', ?, ?, ?, ?, ?)`), passkey.ID, passkey.CredentialID, passkey.UserType, ownerIDArg, passkey.Name, passkey.PublicKey, passkey.RPID, passkey.SignCount, passkey.Transports, passkey.AAGUID, passkey.CredentialJSON, acknowledgementHash, string(hashesJSON), recoveryDigest, expires.Unix(), passkey.CreatedAt.Unix())
		return err
	})
}

// GetUserPasskeyByCredentialID returns an active passkey and its owner for login verification.
func (db *DB) GetUserPasskeyByCredentialID(credentialID string) (*PasskeyCredential, error) {
	passkey, err := db.GetPasskeyByCredentialID(credentialID)
	if err != nil {
		return nil, err
	}
	if passkey.UserType != "user" {
		return nil, sql.ErrNoRows
	}
	return passkey, nil
}

// GetPasskeyByCredentialID returns an active credential and its typed owner.
func (db *DB) GetPasskeyByCredentialID(credentialID string) (*PasskeyCredential, error) {
	var passkey PasskeyCredential
	var createdAt int64
	var lastUsedAt sql.NullInt64
	err := db.QueryRowR(`SELECT id, credential_id, user_type, user_id, name, public_key, rp_id, sign_count, transports, aaguid, credential_json, created_at, last_used FROM passkeys WHERE credential_id = ? AND user_type IN ('user', 'admin') AND state = 'active'`, credentialID).Scan(&passkey.ID, &passkey.CredentialID, &passkey.UserType, &passkey.UserID, &passkey.Name, &passkey.PublicKey, &passkey.RPID, &passkey.SignCount, &passkey.Transports, &passkey.AAGUID, &passkey.CredentialJSON, &createdAt, &lastUsedAt)
	if err != nil {
		return nil, err
	}
	passkey.CreatedAt = time.Unix(createdAt, 0).UTC()
	if lastUsedAt.Valid {
		lastUsed := time.Unix(lastUsedAt.Int64, 0).UTC()
		passkey.LastUsedAt = &lastUsed
	}
	return &passkey, nil
}

// UpdateUserPasskeyCredential saves the authenticator counter and complete credential record after a valid assertion.
func (db *DB) UpdateUserPasskeyCredential(id, credentialJSON string, signCount uint32, now time.Time) error {
	return db.UpdatePasskeyCredential(id, "user", credentialJSON, signCount, now)
}

// UpdatePasskeyCredential records the authenticator state for an active typed credential.
func (db *DB) UpdatePasskeyCredential(id, userType, credentialJSON string, signCount uint32, now time.Time) error {
	if userType != "user" && userType != "admin" {
		return fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	_, err := db.ExecR(`UPDATE passkeys SET credential_json = ?, sign_count = ?, last_used = ? WHERE id = ? AND user_type = ? AND state = 'active'`, credentialJSON, signCount, now.Unix(), id, userType)
	return err
}

// AcknowledgeUserPasskey activates the exact pending passkey and stores its recovery-key hashes atomically.
func (db *DB) AcknowledgeUserPasskey(userID, acknowledgementHash string, now time.Time) error {
	return db.AcknowledgePasskey("user", userID, acknowledgementHash, now)
}

// AcknowledgePasskey atomically activates one typed credential and replaces its owner's recovery keys.
func (db *DB) AcknowledgePasskey(userType, userID, acknowledgementHash string, now time.Time) error {
	if userType != "user" && userType != "admin" {
		return fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		passkeysTable := db.tableName("passkeys")
		recoveryTable := db.tableName("recovery_keys")
		var id, hashesJSON, digest string
		query := db.Rebind(fmt.Sprintf(`SELECT id, recovery_hashes, recovery_digest FROM %s WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND ack_hash = ? AND pending_expires_at > ?`, passkeysTable))
		if err := tx.QueryRow(query, userType, ownerIDArg, acknowledgementHash, now.Unix()).Scan(&id, &hashesJSON, &digest); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrPasskeyNotAcknowledgable
			}
			return err
		}
		var hashes []string
		if err := json.Unmarshal([]byte(hashesJSON), &hashes); err != nil || len(hashes) != 10 {
			return ErrPasskeyNotAcknowledgable
		}
		var digestData []byte
		for _, hash := range hashes {
			digestData = append(digestData, hash...)
			digestData = append(digestData, '\n')
		}
		if fmt.Sprintf("%x", sha256.Sum256(digestData)) != digest {
			return ErrPasskeyNotAcknowledgable
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET state = 'active', ack_hash = NULL, recovery_hashes = NULL, recovery_digest = NULL, pending_expires_at = NULL WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_ack'`, passkeysTable)), id, userType, ownerIDArg)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrPasskeyNotAcknowledgable
		}
		setID := generateUUID()
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ?`, recoveryTable)), userType, ownerIDArg); err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (user_type, user_id, set_id, key_hash, state, created_at) VALUES (?, ?, ?, ?, 'active', ?)`, recoveryTable)), userType, ownerIDArg, setID, hash, now.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteUserPasskey removes a passkey only when it belongs to the caller.
func (db *DB) UserOwnsPasskey(userID, passkeyID string) (bool, error) {
	return db.OwnsPasskey("user", userID, passkeyID)
}

// OwnsPasskey checks credential ownership for one typed account.
func (db *DB) OwnsPasskey(userType, userID, passkeyID string) (bool, error) {
	if userType != "user" && userType != "admin" {
		return false, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return false, err
	}
	var exists bool
	err = db.QueryRowR(`SELECT EXISTS(SELECT 1 FROM passkeys WHERE id = ? AND user_type = ? AND user_id = ?)`, passkeyID, userType, ownerIDArg).Scan(&exists)
	return exists, err
}

// DeleteUserPasskey removes a passkey only when it belongs to the caller.
func (db *DB) DeleteUserPasskey(userID, passkeyID string) (bool, error) {
	return db.DeletePasskey("user", userID, passkeyID)
}

// DeleteUserPasskeyWithPolicy serializes passkey removal with other factor
// removals and retains one active factor accepted by the current policy.
func (db *DB) DeleteUserPasskeyWithPolicy(userID, passkeyID string, required bool, methods []string) (bool, error) {
	if !validMFAOwner("user", userID) || strings.TrimSpace(passkeyID) == "" {
		return false, errors.New("invalid passkey owner or ID")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	usersTable := db.tableName("users")
	passkeysTable := db.tableName("passkeys")
	deleted := false
	err = db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		if err := lockMFAUser(tx, db, usersTable, ownerIDArg); err != nil {
			return err
		}
		var active bool
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM %s WHERE id = ? AND user_type = 'user' AND user_id = ? AND state = 'active')`, passkeysTable)), passkeyID, ownerIDArg).Scan(&active); err != nil {
			return err
		}
		if active && required && containsMFAKind(methods, "passkey") {
			allowedFactor, err := activeAllowedMFAOtherThan(tx, db, ownerIDArg, methods, false, passkeyID)
			if err != nil {
				return err
			}
			if !allowedFactor {
				return ErrMFARequired
			}
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ? AND user_type = 'user' AND user_id = ?`, passkeysTable)), passkeyID, ownerIDArg)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		deleted = changed == 1
		return err
	})
	return deleted, err
}

// DeletePasskey removes a credential only when it belongs to the typed account.
func (db *DB) DeletePasskey(userType, userID, passkeyID string) (bool, error) {
	if userType != "user" && userType != "admin" {
		return false, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return false, err
	}
	result, err := db.ExecR(`DELETE FROM passkeys WHERE id = ? AND user_type = ? AND user_id = ?`, passkeyID, userType, ownerIDArg)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// RenamePasskey updates the display name of an active credential owned by one account.
func (db *DB) RenamePasskey(userType, userID, passkeyID, name string) (*UserPasskey, error) {
	if userType != "user" && userType != "admin" {
		return nil, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	var passkey UserPasskey
	var createdAt int64
	var lastUsed sql.NullInt64
	if err := db.QueryRowR(`SELECT id, name, created_at, last_used FROM passkeys WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'active'`, passkeyID, userType, ownerIDArg).Scan(&passkey.ID, &passkey.Name, &createdAt, &lastUsed); err != nil {
		return nil, err
	}
	passkey.CreatedAt = time.Unix(createdAt, 0).UTC()
	result, err := db.ExecR(`UPDATE passkeys SET name = ? WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'active'`, name, passkeyID, userType, ownerIDArg)
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, err
	}
	passkey.PreviousName = passkey.Name
	passkey.Name = name
	if lastUsed.Valid {
		lastUsedAt := time.Unix(lastUsed.Int64, 0).UTC()
		passkey.LastUsedAt = &lastUsedAt
	}
	return &passkey, nil
}

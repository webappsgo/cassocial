package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// UserPasskey contains the public metadata displayed for one user's passkey.
type UserPasskey struct {
	ID             string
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

type PasskeyCredential struct {
	ID             string
	CredentialID   string
	UserType       string
	UserID         string
	Name           string
	PublicKey      string
	SignCount      uint32
	Transports     string
	AAGUID         string
	CredentialJSON string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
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
	rows, err := db.QueryR(`SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_type = ? AND user_id = ? AND status = 'active' ORDER BY created_at, id`, userType, ownerIDArg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	passkeys := make([]UserPasskey, 0)
	for rows.Next() {
		var passkey UserPasskey
		var lastUsedAt sql.NullTime
		if err := rows.Scan(&passkey.ID, &passkey.Name, &passkey.CreatedAt, &lastUsedAt); err != nil {
			return nil, err
		}
		if lastUsedAt.Valid {
			passkey.LastUsedAt = &lastUsedAt.Time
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
	if userType != "user" && userType != "admin" {
		return nil, fmt.Errorf("unsupported passkey owner type %q", userType)
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT id, name, created_at, last_used_at, credential_json FROM passkeys WHERE user_type = ? AND user_id = ? AND status = 'active' ORDER BY created_at, id`, userType, ownerIDArg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	passkeys := make([]UserPasskey, 0)
	for rows.Next() {
		var passkey UserPasskey
		var lastUsedAt sql.NullTime
		if err := rows.Scan(&passkey.ID, &passkey.Name, &passkey.CreatedAt, &lastUsedAt, &passkey.CredentialJSON); err != nil {
			return nil, err
		}
		if lastUsedAt.Valid {
			passkey.LastUsedAt = &lastUsedAt.Time
		}
		passkeys = append(passkeys, passkey)
	}
	return passkeys, rows.Err()
}

// SavePasskeyChallenge persists immutable library session data behind a hashed opaque ID.
func (db *DB) SavePasskeyChallenge(idHash, userType, userID, kind, sessionData string, expires time.Time) error {
	var ownerIDArg any
	var err error
	if userID != "" {
		ownerIDArg, err = db.polymorphicAccountIDArg(userType, userID)
		if err != nil {
			return err
		}
	}
	_, err = db.ExecR(`INSERT INTO passkey_challenges (id_hash, user_type, user_id, kind, session_data, expires_at) VALUES (?, ?, ?, ?, ?, ?)`, idHash, userType, ownerIDArg, kind, sessionData, db.BindTime(expires))
	return err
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
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	_, err = db.ExecR(`INSERT INTO passkey_challenges (id_hash, user_type, user_id, kind, session_data, binding_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, idHash, userType, ownerIDArg, kind, sessionData, bindingHash, db.BindTime(expires))
	return err
}

// ConsumePasskeyChallenge atomically claims one unexpired challenge for one ceremony.
func (db *DB) ConsumePasskeyChallenge(idHash, userType, userID, kind string, now time.Time) (*PasskeyChallenge, error) {
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	result, err := db.ExecR(`UPDATE passkey_challenges SET consumed_at = ? WHERE id_hash = ? AND user_type = ? AND user_id = ? AND kind = ? AND expires_at > ? AND consumed_at IS NULL`, db.BindTime(now), idHash, userType, ownerIDArg, kind, db.BindTime(now))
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
	if err := db.QueryRowR(`SELECT user_type, user_id, kind, session_data FROM passkey_challenges WHERE id_hash = ?`, idHash).Scan(&challenge.UserType, &storedUserID, &challenge.Kind, &challenge.SessionData); err != nil {
		return nil, err
	}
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
	result, err := db.ExecR(`UPDATE passkey_challenges SET consumed_at = ? WHERE id_hash = ? AND user_type IN ('user', 'admin') AND kind IN ('login', 'login_mfa') AND expires_at > ? AND consumed_at IS NULL`, db.BindTime(now), idHash, db.BindTime(now))
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, sql.ErrNoRows
	}
	var challenge PasskeyChallenge
	var userID sql.NullString
	if err := db.QueryRowR(`SELECT user_type, user_id, kind, session_data FROM passkey_challenges WHERE id_hash = ?`, idHash).Scan(&challenge.UserType, &userID, &challenge.Kind, &challenge.SessionData); err != nil {
		return nil, err
	}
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
	result, err := db.ExecR(`UPDATE passkey_challenges SET consumed_at = ? WHERE id_hash = ? AND user_type = ? AND user_id = ? AND kind = ? AND binding_hash = ? AND expires_at > ? AND consumed_at IS NULL`, db.BindTime(now), idHash, userType, ownerIDArg, kind, bindingHash, db.BindTime(now))
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, sql.ErrNoRows
	}
	var challenge PasskeyChallenge
	var storedUserID sql.NullString
	if err := db.QueryRowR(`SELECT user_type, user_id, kind, session_data, binding_hash FROM passkey_challenges WHERE id_hash = ?`, idHash).Scan(&challenge.UserType, &storedUserID, &challenge.Kind, &challenge.SessionData, &challenge.BindingHash); err != nil {
		return nil, err
	}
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
	if _, err := db.ExecR(`DELETE FROM passkey_challenges WHERE expires_at <= ? OR consumed_at IS NOT NULL`, db.BindTime(now)); err != nil {
		return err
	}
	if _, err := db.ExecR(`DELETE FROM reauth_proofs WHERE expires_at <= ? OR used_at IS NOT NULL`, db.BindTime(now)); err != nil {
		return err
	}
	_, err := db.ExecR(`DELETE FROM passkeys WHERE status = 'pending_ack' AND pending_expires_at <= ?`, db.BindTime(now))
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
			`DELETE FROM passkey_challenges WHERE user_type = ? AND user_id = ? AND kind = 'registration' AND consumed_at IS NULL`,
			`DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND status = 'pending_ack'`,
			`DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'`,
			`DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ? AND used_at IS NULL`,
			`DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
		} {
			if _, err := tx.Exec(db.Rebind(query), passkey.UserType, ownerIDArg); err != nil {
				return err
			}
		}
		_, err := tx.Exec(db.Rebind(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, sign_count, transports, aaguid, credential_json, status, ack_hash, recovery_hashes, recovery_digest, pending_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_ack', ?, ?, ?, ?, ?)`), passkey.ID, passkey.CredentialID, passkey.UserType, ownerIDArg, passkey.Name, passkey.PublicKey, passkey.SignCount, passkey.Transports, passkey.AAGUID, passkey.CredentialJSON, acknowledgementHash, string(hashesJSON), recoveryDigest, db.BindTime(expires), db.BindTime(passkey.CreatedAt))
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
	var lastUsedAt sql.NullTime
	err := db.QueryRowR(`SELECT id, credential_id, user_type, user_id, name, public_key, sign_count, transports, aaguid, credential_json, created_at, last_used_at FROM passkeys WHERE credential_id = ? AND user_type IN ('user', 'admin') AND status = 'active'`, credentialID).Scan(&passkey.ID, &passkey.CredentialID, &passkey.UserType, &passkey.UserID, &passkey.Name, &passkey.PublicKey, &passkey.SignCount, &passkey.Transports, &passkey.AAGUID, &passkey.CredentialJSON, &passkey.CreatedAt, &lastUsedAt)
	if err != nil {
		return nil, err
	}
	if lastUsedAt.Valid {
		passkey.LastUsedAt = &lastUsedAt.Time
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
	_, err := db.ExecR(`UPDATE passkeys SET credential_json = ?, sign_count = ?, last_used_at = ? WHERE id = ? AND user_type = ? AND status = 'active'`, credentialJSON, signCount, db.BindTime(now), id, userType)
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
		query := db.Rebind(fmt.Sprintf(`SELECT id, recovery_hashes, recovery_digest FROM %s WHERE user_type = ? AND user_id = ? AND status = 'pending_ack' AND ack_hash = ? AND pending_expires_at > ?`, passkeysTable))
		if err := tx.QueryRow(query, userType, ownerIDArg, acknowledgementHash, db.BindTime(now)).Scan(&id, &hashesJSON, &digest); err != nil {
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
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET status = 'active', ack_hash = NULL, recovery_hashes = NULL, recovery_digest = NULL, pending_expires_at = NULL WHERE id = ? AND user_type = ? AND user_id = ? AND status = 'pending_ack'`, passkeysTable)), id, userType, ownerIDArg)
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
	var lastUsed sql.NullTime
	if err := db.QueryRowR(`SELECT id, name, created_at, last_used_at FROM passkeys WHERE id = ? AND user_type = ? AND user_id = ? AND status = 'active'`, passkeyID, userType, ownerIDArg).Scan(&passkey.ID, &passkey.Name, &passkey.CreatedAt, &lastUsed); err != nil {
		return nil, err
	}
	result, err := db.ExecR(`UPDATE passkeys SET name = ? WHERE id = ? AND user_type = ? AND user_id = ? AND status = 'active'`, name, passkeyID, userType, ownerIDArg)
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
		passkey.LastUsedAt = &lastUsed.Time
	}
	return &passkey, nil
}

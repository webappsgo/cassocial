package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const deliveryViewLifetime = 60 * time.Second

// CreateDeliveryView stores an encrypted value for one owner and one page load.
func (db *DB) CreateDeliveryView(ctx context.Context, ownerType, ownerID, pagePath, value string, encryptionKey []byte, now time.Time) (string, error) {
	if !validDeliveryViewOwner(ownerType, ownerID) || !validDeliveryViewPath(pagePath) || value == "" || len(encryptionKey) != 32 || now.IsZero() {
		return "", errors.New("delivery view input is invalid")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(ownerType, ownerID)
	if err != nil {
		return "", fmt.Errorf("resolve delivery view owner: %w", err)
	}
	cookieBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, cookieBytes); err != nil {
		return "", fmt.Errorf("generate delivery view cookie: %w", err)
	}
	cookie := base64.RawURLEncoding.EncodeToString(cookieBytes)
	idHash := deliveryViewIDHash(cookie)
	valueEnc, err := encryptDeliveryViewValue(encryptionKey, idHash, ownerType, ownerID, pagePath, []byte(value))
	if err != nil {
		return "", err
	}
	query := fmt.Sprintf(`INSERT INTO %s (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, ?, ?, ?, ?, ?)`, db.tableName("delivery_views"))
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(query), idHash, ownerType, ownerIDArg, valueEnc, pagePath, now.UTC().Add(deliveryViewLifetime).Unix()); err != nil {
			return fmt.Errorf("insert delivery view: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	return cookie, nil
}

// ConsumeDeliveryView atomically deletes and decrypts one unexpired value.
func (db *DB) ConsumeDeliveryView(ctx context.Context, cookie, ownerType, ownerID, pagePath string, encryptionKey []byte, now time.Time) (string, bool, error) {
	if !validDeliveryViewOwner(ownerType, ownerID) || !validDeliveryViewPath(pagePath) || len(encryptionKey) != 32 || now.IsZero() {
		return "", false, errors.New("delivery view input is invalid")
	}
	cookieBytes, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(cookieBytes) != 32 {
		return "", false, nil
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(ownerType, ownerID)
	if err != nil {
		return "", false, fmt.Errorf("resolve delivery view owner: %w", err)
	}
	idHash := deliveryViewIDHash(cookie)
	table := db.tableName("delivery_views")
	var plaintext string
	var found bool
	err = db.Write(ctx, func(tx *sql.Tx) error {
		var valueEnc string
		selectQuery := fmt.Sprintf(`SELECT value_enc FROM %s WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND page_path = ? AND expires_at > ?`, table)
		if err := tx.QueryRow(db.Rebind(selectQuery), idHash, ownerType, ownerIDArg, pagePath, now.UTC().Unix()).Scan(&valueEnc); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("read delivery view: %w", err)
		}
		deleteQuery := fmt.Sprintf(`DELETE FROM %s WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND page_path = ? AND expires_at > ?`, table)
		result, err := tx.Exec(db.Rebind(deleteQuery), idHash, ownerType, ownerIDArg, pagePath, now.UTC().Unix())
		if err != nil {
			return fmt.Errorf("consume delivery view: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("confirm delivery view consumption: %w", err)
		}
		if rows != 1 {
			return nil
		}
		decrypted, err := decryptDeliveryViewValue(encryptionKey, idHash, ownerType, ownerID, pagePath, valueEnc)
		if err != nil {
			return err
		}
		plaintext = string(decrypted)
		found = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return plaintext, found, nil
}

// DeleteExpiredDeliveryViews removes delivery records after their 60-second lifetime.
func (db *DB) DeleteExpiredDeliveryViews(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, errors.New("delivery view cleanup time is required")
	}
	query := fmt.Sprintf(`DELETE FROM %s WHERE expires_at <= ?`, db.tableName("delivery_views"))
	var deleted int64
	err := db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(query), now.UTC().Unix())
		if err != nil {
			return fmt.Errorf("delete expired delivery views: %w", err)
		}
		deleted, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count expired delivery views: %w", err)
		}
		return nil
	})
	return deleted, err
}

func validDeliveryViewOwner(ownerType, ownerID string) bool {
	return (ownerType == "admin" || ownerType == "user") && strings.TrimSpace(ownerID) != ""
}

func validDeliveryViewPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "?#") && !strings.Contains(path, "\\")
}

func deliveryViewIDHash(cookie string) string {
	digest := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(digest[:])
}

func encryptDeliveryViewValue(key []byte, idHash, ownerType, ownerID, pagePath string, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create delivery view cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create delivery view authenticator: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate delivery view nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, deliveryViewAssociatedData(idHash, ownerType, ownerID, pagePath))
	payload := append(nonce, sealed...)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(payload), nil
}

func decryptDeliveryViewValue(key []byte, idHash, ownerType, ownerID, pagePath, encoded string) ([]byte, error) {
	value, ok := strings.CutPrefix(encoded, "enc:v1:")
	if !ok {
		return nil, errors.New("delivery view value is not encrypted")
	}
	payload, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("delivery view value encoding is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create delivery view cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create delivery view authenticator: %w", err)
	}
	if len(payload) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("delivery view value is truncated")
	}
	plaintext, err := aead.Open(nil, payload[:aead.NonceSize()], payload[aead.NonceSize():], deliveryViewAssociatedData(idHash, ownerType, ownerID, pagePath))
	if err != nil {
		return nil, errors.New("delivery view value authentication failed")
	}
	return plaintext, nil
}

func deliveryViewAssociatedData(idHash, ownerType, ownerID, pagePath string) []byte {
	return []byte("cassocial.delivery-view.v1|" + idHash + "|" + ownerType + "|" + ownerID + "|" + pagePath)
}

package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/argon2"

	"github.com/webappsgo/cassocial/src/server/store"
)

const (
	pgpKeyLifetime = 2 * 365 * 24 * time.Hour
	pgpKDFVersion  = 1
	pgpKDFMemory   = 64 * 1024
	pgpKDFPasses   = 3
	pgpKDFLanes    = 4
	pgpKeyBytes    = 32
)

const (
	pgpPrivateFile = "pgp.priv.asc.enc"
	pgpPublicFile  = "pgp.pub.asc"
	pgpPrivateOld  = "pgp.priv.old.asc.enc"
	pgpPrivateNew  = "pgp.priv.asc.enc.new"
	pgpPublicNew   = "pgp.pub.asc.new"
)

var ErrPGPKeypairExists = errors.New("PGP keypair already exists")
var ErrPGPKeypairMissing = errors.New("PGP keypair does not exist")
var ErrPGPRateLimited = errors.New("PGP sensitive action rate limit exceeded")

var pgpKeypairMutex sync.Mutex

// WithPGPKeypairLock serializes submission-time PGP encryption with key
// rotation so a report is never committed against a key being replaced.
func WithPGPKeypairLock(action func() error) error {
	if action == nil {
		return fmt.Errorf("PGP keypair action is required")
	}
	pgpKeypairMutex.Lock()
	defer pgpKeypairMutex.Unlock()
	return action()
}

func EncryptSecurityReportBody(configDir string, installationSecret, encryptionKey, plaintext []byte) ([]byte, string, error) {
	var ciphertext []byte
	var algorithm string
	err := WithPGPKeypairLock(func() error {
		var err error
		ciphertext, algorithm, err = EncryptSecurityReportBodyLocked(configDir, installationSecret, encryptionKey, plaintext)
		return err
	})
	return ciphertext, algorithm, err
}

// EncryptSecurityReportBodyLocked requires WithPGPKeypairLock around this call
// and the subsequent database insert.
func EncryptSecurityReportBodyLocked(configDir string, installationSecret, encryptionKey, plaintext []byte) ([]byte, string, error) {
	publicPath := pgpPath(configDir, pgpPublicFile)
	privatePath := pgpPath(configDir, pgpPrivateFile)
	public, publicErr := os.ReadFile(publicPath)
	_, privateErr := os.Stat(privatePath)
	if errors.Is(publicErr, os.ErrNotExist) && errors.Is(privateErr, os.ErrNotExist) {
		ciphertext, err := encryptAESGCMValue(encryptionKey, plaintext)
		return ciphertext, "aes-256-gcm", err
	}
	if publicErr != nil || privateErr != nil {
		return nil, "", fmt.Errorf("PGP keypair files are incomplete")
	}
	entity, err := readPGPEntity(public)
	if err != nil || entity.PrimaryKey == nil {
		return nil, "", fmt.Errorf("project PGP public key is invalid")
	}
	ciphertext, err := encryptPGPMessage(entity, plaintext)
	if err != nil {
		return nil, "", err
	}
	return ciphertext, "pgp", nil
}

func DecryptSecurityReportBody(configDir string, installationSecret, encryptionKey []byte, algorithm string, ciphertext []byte) ([]byte, error) {
	var plaintext []byte
	err := WithPGPKeypairLock(func() error {
		var err error
		plaintext, err = DecryptSecurityReportBodyLocked(configDir, installationSecret, encryptionKey, algorithm, ciphertext)
		return err
	})
	return plaintext, err
}

// DecryptSecurityReportBodyLocked is for callers already holding the keypair
// lock as part of a larger storage operation.
func DecryptSecurityReportBodyLocked(configDir string, installationSecret, encryptionKey []byte, algorithm string, ciphertext []byte) ([]byte, error) {
	switch algorithm {
	case "pgp":
		entity, err := loadPGPEntity(configDir, installationSecret)
		if err != nil {
			return nil, err
		}
		return decryptPGPMessage(entity, ciphertext)
	case "aes-256-gcm":
		return decryptAESGCMValue(encryptionKey, ciphertext)
	default:
		return nil, fmt.Errorf("unsupported security report encryption algorithm %q", algorithm)
	}
}

func EncryptToPGPPublicKey(armoredKey, plaintext []byte) ([]byte, error) {
	entity, err := readPGPEntity(armoredKey)
	if err != nil || entity.PrimaryKey == nil || entity.PrivateKey != nil {
		return nil, fmt.Errorf("invalid PGP public key")
	}
	if _, ok := entity.EncryptionKey(time.Now()); !ok {
		return nil, fmt.Errorf("PGP public key has no usable encryption key")
	}
	return encryptPGPMessage(entity, plaintext)
}

func ValidatePGPPublicKey(armoredKey []byte) error {
	entity, err := readPGPEntity(armoredKey)
	if err != nil || entity.PrimaryKey == nil || entity.PrivateKey != nil {
		return fmt.Errorf("invalid PGP public key")
	}
	if _, ok := entity.EncryptionKey(time.Now()); !ok {
		return fmt.Errorf("PGP public key has no usable encryption key")
	}
	return nil
}

func ArmorPGPMessage(ciphertext []byte) ([]byte, error) {
	var output bytes.Buffer
	writer, err := armor.Encode(&output, "PGP MESSAGE", nil)
	if err != nil {
		return nil, fmt.Errorf("armor PGP message")
	}
	if _, err := writer.Write(ciphertext); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("armor PGP message")
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish PGP armor")
	}
	return output.Bytes(), nil
}

func encryptAESGCMValue(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AES-256-GCM key must contain 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, plaintext, nil)...), nil
}

func decryptAESGCMValue(key, ciphertext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AES-256-GCM key must contain 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("encrypted value is truncated")
	}
	nonce, sealed := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	return aead.Open(nil, nonce, sealed, nil)
}

func encryptPGPMessage(recipient *openpgp.Entity, plaintext []byte) ([]byte, error) {
	var output bytes.Buffer
	writer, err := openpgp.Encrypt(&output, []*openpgp.Entity{recipient}, nil, nil, &packet.Config{DefaultHash: crypto.SHA256, DefaultCipher: packet.CipherAES256})
	if err != nil {
		return nil, fmt.Errorf("encrypt with PGP public key")
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("encrypt with PGP public key")
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish PGP encryption")
	}
	return output.Bytes(), nil
}

func decryptPGPMessage(entity *openpgp.Entity, ciphertext []byte) ([]byte, error) {
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt PGP security report")
	}
	plaintext, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("read PGP security report")
	}
	return plaintext, nil
}

type PGPKeypairMetadata struct {
	Fingerprint         string                                `json:"fingerprint"`
	CreatedAt           string                                `json:"created_at"`
	ExpiresAt           string                                `json:"expires_at"`
	LastRotatedAt       string                                `json:"last_rotated_at,omitempty"`
	KeyserversPublished []store.SecurityPGPPublishedKeyserver `json:"keyservers_published"`
	Revoked             bool                                  `json:"revoked"`
}

type encryptedPGPPrivateKey struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	MemoryKiB  uint32 `json:"memory_kib"`
	Passes     uint32 `json:"passes"`
	Lanes      uint8  `json:"lanes"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func GeneratePGPKeypair(configDir, appName, securityEmail string, installationSecret []byte, db *store.DB, now time.Time) (PGPKeypairMetadata, error) {
	var metadata PGPKeypairMetadata
	err := WithPGPKeypairLock(func() error {
		var err error
		metadata, err = generatePGPKeypairLocked(configDir, appName, securityEmail, installationSecret, db, now)
		return err
	})
	return metadata, err
}

func generatePGPKeypairLocked(configDir, appName, securityEmail string, installationSecret []byte, db *store.DB, now time.Time) (PGPKeypairMetadata, error) {
	if err := validatePGPInputs(configDir, installationSecret, db); err != nil {
		return PGPKeypairMetadata{}, err
	}
	if _, err := os.Stat(pgpPath(configDir, pgpPrivateFile)); err == nil {
		return PGPKeypairMetadata{}, ErrPGPKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return PGPKeypairMetadata{}, fmt.Errorf("inspect PGP private key")
	}
	if _, err := os.Stat(pgpPath(configDir, pgpPublicFile)); err == nil {
		return PGPKeypairMetadata{}, ErrPGPKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return PGPKeypairMetadata{}, fmt.Errorf("inspect PGP public key")
	}
	entity, metadata, err := generatePGPEntity(appName, securityEmail, now)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	private, err := serializePGPPrivate(entity)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	encrypted, err := encryptPGPPrivateKey(installationSecret, private)
	zeroBytes(private)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	public, err := serializePGPPublic(entity)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	if err := writePGPStage(configDir, encrypted, public); err != nil {
		return PGPKeypairMetadata{}, err
	}
	if err := persistPGPMetadata(db, metadata); err != nil {
		removePGPStages(configDir)
		return PGPKeypairMetadata{}, err
	}
	if err := RecoverStagedPGPKeypair(configDir, db); err != nil {
		return PGPKeypairMetadata{}, err
	}
	return metadata, nil
}

func RotatePGPKeypair(configDir, appName, securityEmail string, installationSecret []byte, db *store.DB, now time.Time) (PGPKeypairMetadata, error) {
	var metadata PGPKeypairMetadata
	err := WithPGPKeypairLock(func() error {
		var err error
		metadata, err = rotatePGPKeypairLocked(configDir, appName, securityEmail, installationSecret, db, now)
		return err
	})
	return metadata, err
}

func rotatePGPKeypairLocked(configDir, appName, securityEmail string, installationSecret []byte, db *store.DB, now time.Time) (PGPKeypairMetadata, error) {
	if err := validatePGPInputs(configDir, installationSecret, db); err != nil {
		return PGPKeypairMetadata{}, err
	}
	oldEntity, err := loadPGPEntity(configDir, installationSecret)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	entity, metadata, err := generatePGPEntity(appName, securityEmail, now)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	identity := entity.PrimaryIdentity()
	if identity == nil || identity.UserId == nil {
		return PGPKeypairMetadata{}, fmt.Errorf("new PGP key has no identity")
	}
	if err := entity.SignIdentity(identity.Name, oldEntity, &packet.Config{Time: func() time.Time { return now }}); err != nil {
		return PGPKeypairMetadata{}, fmt.Errorf("sign new PGP key with previous key")
	}
	private, err := serializePGPPrivate(entity)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	encrypted, err := encryptPGPPrivateKey(installationSecret, private)
	zeroBytes(private)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	public, err := serializePGPPublic(entity)
	if err != nil {
		return PGPKeypairMetadata{}, err
	}
	if err := writePGPStage(configDir, encrypted, public); err != nil {
		return PGPKeypairMetadata{}, err
	}
	metadata.LastRotatedAt = now.UTC().Format(time.RFC3339)
	if err := commitPGPKeypairRotation(db, oldEntity, entity, metadata); err != nil {
		removePGPStages(configDir)
		return PGPKeypairMetadata{}, err
	}
	if err := RecoverStagedPGPKeypair(configDir, db); err != nil {
		return PGPKeypairMetadata{}, err
	}
	return metadata, nil
}

type encryptedSecurityReportRow struct {
	trackingID string
	bodyAlg    string
	body       []byte
}

func commitPGPKeypairRotation(db *store.DB, oldEntity, newEntity *openpgp.Entity, metadata PGPKeypairMetadata) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		rows, err := tx.Query(db.Rebind(`SELECT tracking_id,body_alg,body_enc FROM security_reports`))
		if err != nil {
			return fmt.Errorf("read security reports for key rotation: %w", err)
		}
		reports := make([]encryptedSecurityReportRow, 0)
		for rows.Next() {
			var report encryptedSecurityReportRow
			if err := rows.Scan(&report.trackingID, &report.bodyAlg, &report.body); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read security report for key rotation: %w", err)
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read security reports for key rotation: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close security report rows: %w", err)
		}
		for _, report := range reports {
			switch report.bodyAlg {
			case "pgp":
				plain, err := decryptPGPMessage(oldEntity, report.body)
				if err != nil {
					return fmt.Errorf("decrypt security report %s for key rotation: %w", report.trackingID, err)
				}
				reencrypted, err := encryptPGPMessage(newEntity, plain)
				zeroBytes(plain)
				if err != nil {
					return fmt.Errorf("encrypt security report %s for key rotation: %w", report.trackingID, err)
				}
				result, err := tx.Exec(db.Rebind(`UPDATE security_reports SET body_enc = ? WHERE tracking_id = ? AND body_alg = 'pgp'`), reencrypted, report.trackingID)
				zeroBytes(reencrypted)
				if err != nil {
					return fmt.Errorf("update security report %s for key rotation: %w", report.trackingID, err)
				}
				if count, err := result.RowsAffected(); err != nil || count != 1 {
					return fmt.Errorf("security report %s changed during key rotation", report.trackingID)
				}
			case "aes-256-gcm":
				continue
			default:
				return fmt.Errorf("security report %s has unsupported body algorithm %q", report.trackingID, report.bodyAlg)
			}
		}
		return persistPGPMetadataTx(tx, db, metadata)
	})
}

func persistPGPMetadataTx(tx *sql.Tx, db *store.DB, metadata PGPKeypairMetadata) error {
	if metadata.Fingerprint == "" {
		return fmt.Errorf("PGP metadata fingerprint is required")
	}
	createdAt, err := time.Parse(time.RFC3339, metadata.CreatedAt)
	if err != nil {
		return fmt.Errorf("parse PGP key creation time: %w", err)
	}
	var expiresAt, lastRotatedAt *time.Time
	if metadata.ExpiresAt != "" {
		parsed, err := time.Parse(time.RFC3339, metadata.ExpiresAt)
		if err != nil {
			return fmt.Errorf("parse PGP key expiry time: %w", err)
		}
		value := parsed.UTC()
		expiresAt = &value
	}
	if metadata.LastRotatedAt != "" {
		parsed, err := time.Parse(time.RFC3339, metadata.LastRotatedAt)
		if err != nil {
			return fmt.Errorf("parse PGP key rotation time: %w", err)
		}
		value := parsed.UTC()
		lastRotatedAt = &value
	}
	if metadata.KeyserversPublished == nil {
		metadata.KeyserversPublished = []store.SecurityPGPPublishedKeyserver{}
	}
	keyserversPublished, err := json.Marshal(metadata.KeyserversPublished)
	if err != nil {
		return fmt.Errorf("encode PGP keyserver publication metadata: %w", err)
	}
	return db.UpsertSecurityPGPKeyMetadataTx(tx, store.SecurityPGPKeyMetadata{
		Fingerprint: metadata.Fingerprint, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt,
		LastRotatedAt: lastRotatedAt, KeyserversPublished: string(keyserversPublished), Revoked: metadata.Revoked,
	})
}

func RecoverStagedPGPKeypair(configDir string, db *store.DB) error {
	publicPath := pgpPath(configDir, pgpPublicNew)
	public, err := os.ReadFile(publicPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read staged PGP public key")
	}
	entity, err := readPGPEntity(public)
	if err != nil {
		return fmt.Errorf("parse staged PGP public key")
	}
	fingerprint := pgpFingerprint(entity)
	stored, err := LoadPGPKeypairMetadata(db)
	if errors.Is(err, sql.ErrNoRows) {
		removePGPStages(configDir)
		return nil
	}
	if err != nil {
		return fmt.Errorf("read PGP key rotation marker")
	}
	if fingerprint != stored.Fingerprint {
		removePGPStages(configDir)
		return nil
	}
	privateStage := pgpPath(configDir, pgpPrivateNew)
	privatePath := pgpPath(configDir, pgpPrivateFile)
	oldPath := pgpPath(configDir, pgpPrivateOld)
	if _, err := os.Stat(privateStage); err == nil {
		if _, activeErr := os.Stat(privatePath); activeErr == nil {
			if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("replace retired PGP private key")
			}
			if err := os.Rename(privatePath, oldPath); err != nil {
				return fmt.Errorf("retain previous PGP private key")
			}
			now := time.Now()
			if err := os.Chtimes(oldPath, now, now); err != nil {
				return fmt.Errorf("reset retired PGP private key retention period")
			}
		} else if !errors.Is(activeErr, os.ErrNotExist) {
			return fmt.Errorf("inspect active PGP private key")
		}
		if err := os.Rename(privateStage, privatePath); err != nil {
			return fmt.Errorf("activate staged PGP private key")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if _, activeErr := os.Stat(privatePath); activeErr != nil {
			return fmt.Errorf("staged and active PGP private keys are missing")
		}
	} else {
		return fmt.Errorf("inspect staged PGP private key")
	}
	if err := os.Rename(publicPath, pgpPath(configDir, pgpPublicFile)); err != nil {
		return fmt.Errorf("activate staged PGP public key")
	}
	return syncPGPDirectory(configDir)
}

func ImportPGPPrivateKey(configDir string, installationSecret, armoredKey []byte, expectedName, expectedEmail string, allowIdentityMismatch bool, db *store.DB, now time.Time) (PGPKeypairMetadata, bool, error) {
	var metadata PGPKeypairMetadata
	var mismatch bool
	err := WithPGPKeypairLock(func() error {
		var err error
		metadata, mismatch, err = importPGPPrivateKeyLocked(configDir, installationSecret, armoredKey, expectedName, expectedEmail, allowIdentityMismatch, db, now)
		return err
	})
	return metadata, mismatch, err
}

func importPGPPrivateKeyLocked(configDir string, installationSecret, armoredKey []byte, expectedName, expectedEmail string, allowIdentityMismatch bool, db *store.DB, now time.Time) (PGPKeypairMetadata, bool, error) {
	if err := validatePGPInputs(configDir, installationSecret, db); err != nil {
		return PGPKeypairMetadata{}, false, err
	}
	if _, err := os.Stat(pgpPath(configDir, pgpPrivateFile)); err == nil {
		return PGPKeypairMetadata{}, false, ErrPGPKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return PGPKeypairMetadata{}, false, fmt.Errorf("inspect PGP private key")
	}
	if _, err := os.Stat(pgpPath(configDir, pgpPublicFile)); err == nil {
		return PGPKeypairMetadata{}, false, ErrPGPKeypairExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return PGPKeypairMetadata{}, false, fmt.Errorf("inspect PGP public key")
	}
	entity, err := readPGPEntity(armoredKey)
	if err != nil || entity.PrivateKey == nil {
		return PGPKeypairMetadata{}, false, fmt.Errorf("invalid armored private key")
	}
	if !isValidFingerprint(armoredKey) {
		return PGPKeypairMetadata{}, false, fmt.Errorf("only OpenPGP v4 keys can be imported")
	}
	if err := entity.DecryptPrivateKeys(nil); err != nil {
		return PGPKeypairMetadata{}, false, fmt.Errorf("private key must be unencrypted ASCII armor")
	}
	identity := entity.PrimaryIdentity()
	if identity == nil || identity.UserId == nil {
		return PGPKeypairMetadata{}, false, fmt.Errorf("private key identity is missing")
	}
	mismatch := identity.UserId.Name != expectedName || identity.UserId.Email != expectedEmail
	if mismatch && !allowIdentityMismatch {
		return PGPKeypairMetadata{}, true, fmt.Errorf("PGP identity differs from the expected security identity")
	}
	metadata := metadataForEntity(entity, now)
	private, err := serializePGPPrivate(entity)
	if err != nil {
		return PGPKeypairMetadata{}, mismatch, err
	}
	encrypted, err := encryptPGPPrivateKey(installationSecret, private)
	zeroBytes(private)
	if err != nil {
		return PGPKeypairMetadata{}, mismatch, err
	}
	public, err := serializePGPPublic(entity)
	if err != nil {
		return PGPKeypairMetadata{}, mismatch, err
	}
	if err := writePGPStage(configDir, encrypted, public); err != nil {
		return PGPKeypairMetadata{}, mismatch, err
	}
	if err := persistPGPMetadata(db, metadata); err != nil {
		removePGPStages(configDir)
		return PGPKeypairMetadata{}, mismatch, err
	}
	if err := RecoverStagedPGPKeypair(configDir, db); err != nil {
		return PGPKeypairMetadata{}, mismatch, err
	}
	return metadata, mismatch, nil
}

func ExportPGPPrivateKey(configDir string, installationSecret []byte) ([]byte, error) {
	var output []byte
	err := WithPGPKeypairLock(func() error {
		entity, err := loadPGPEntity(configDir, installationSecret)
		if err != nil {
			return err
		}
		output, err = serializePGPPrivate(entity)
		return err
	})
	return output, err
}

func ExportPGPPublicKey(configDir string) ([]byte, error) {
	data, err := os.ReadFile(pgpPath(configDir, pgpPublicFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrPGPKeypairMissing
	}
	if err != nil {
		return nil, fmt.Errorf("read public PGP key")
	}
	return data, nil
}

func DeletePGPKeypair(configDir string, db *store.DB, now time.Time) error {
	return WithPGPKeypairLock(func() error {
		return deletePGPKeypairLocked(configDir, db, now)
	})
}

func deletePGPKeypairLocked(configDir string, db *store.DB, now time.Time) error {
	if strings.TrimSpace(configDir) == "" || db == nil {
		return fmt.Errorf("PGP keypair storage is unavailable")
	}
	metadata, err := LoadPGPKeypairMetadata(db)
	if errors.Is(err, sql.ErrNoRows) {
		public, readErr := os.ReadFile(pgpPath(configDir, pgpPublicFile))
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				return ErrPGPKeypairMissing
			}
			return fmt.Errorf("read public PGP key")
		}
		entity, parseErr := readPGPEntity(public)
		if parseErr != nil || entity.PrimaryKey == nil {
			return fmt.Errorf("adopt existing PGP public key: invalid key")
		}
		metadata = metadataForEntity(entity, now.UTC())
		if err := persistPGPMetadata(db, metadata); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, name := range []string{pgpPrivateFile, pgpPublicFile, pgpPrivateOld, pgpPrivateNew, pgpPublicNew} {
		if err := os.Remove(pgpPath(configDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove PGP key file")
		}
	}
	metadata.Revoked = true
	return persistPGPMetadata(db, metadata)
}

func LoadPGPKeypairMetadata(db *store.DB) (PGPKeypairMetadata, error) {
	if db == nil {
		return PGPKeypairMetadata{}, fmt.Errorf("PGP metadata store is unavailable")
	}
	var metadata PGPKeypairMetadata
	stored, err := db.GetSecurityPGPKeyMetadata()
	if errors.Is(err, sql.ErrNoRows) {
		legacy, legacyErr := loadLegacyPGPKeypairMetadata(db)
		if legacyErr != nil {
			return PGPKeypairMetadata{}, legacyErr
		}
		stored, err := toStorePGPMetadata(legacy)
		if err != nil {
			return PGPKeypairMetadata{}, err
		}
		if err := db.MigrateLegacyPGPKeyMetadata(stored, []string{"pgp_fingerprint", "pgp_created_at", "pgp_expires_at", "pgp_last_rotated_at", "pgp_revoked"}); err != nil {
			return PGPKeypairMetadata{}, err
		}
		return legacy, nil
	}
	if err != nil {
		return PGPKeypairMetadata{}, fmt.Errorf("load PGP key metadata: %w", err)
	}
	if stored.Fingerprint == "" {
		return PGPKeypairMetadata{}, fmt.Errorf("PGP key fingerprint is missing")
	}
	metadata.Fingerprint = stored.Fingerprint
	metadata.CreatedAt = stored.CreatedAt.UTC().Format(time.RFC3339)
	if err := json.Unmarshal([]byte(stored.KeyserversPublished), &metadata.KeyserversPublished); err != nil {
		return PGPKeypairMetadata{}, fmt.Errorf("decode published PGP keyservers: %w", err)
	}
	if stored.ExpiresAt != nil {
		metadata.ExpiresAt = stored.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if stored.LastRotatedAt != nil {
		metadata.LastRotatedAt = stored.LastRotatedAt.UTC().Format(time.RFC3339)
	}
	metadata.Revoked = stored.Revoked
	return metadata, nil
}

func toStorePGPMetadata(metadata PGPKeypairMetadata) (store.SecurityPGPKeyMetadata, error) {
	createdAt, err := time.Parse(time.RFC3339, metadata.CreatedAt)
	if err != nil {
		return store.SecurityPGPKeyMetadata{}, fmt.Errorf("parse legacy PGP key creation time: %w", err)
	}
	result := store.SecurityPGPKeyMetadata{Fingerprint: metadata.Fingerprint, CreatedAt: createdAt.UTC(), Revoked: metadata.Revoked}
	if metadata.ExpiresAt != "" {
		value, err := time.Parse(time.RFC3339, metadata.ExpiresAt)
		if err != nil {
			return store.SecurityPGPKeyMetadata{}, fmt.Errorf("parse legacy PGP key expiry time: %w", err)
		}
		value = value.UTC()
		result.ExpiresAt = &value
	}
	if metadata.LastRotatedAt != "" {
		value, err := time.Parse(time.RFC3339, metadata.LastRotatedAt)
		if err != nil {
			return store.SecurityPGPKeyMetadata{}, fmt.Errorf("parse legacy PGP key rotation time: %w", err)
		}
		value = value.UTC()
		result.LastRotatedAt = &value
	}
	return result, nil
}

func loadLegacyPGPKeypairMetadata(db *store.DB) (PGPKeypairMetadata, error) {
	var metadata PGPKeypairMetadata
	for _, item := range []struct {
		name string
		out  *string
	}{
		{"pgp_fingerprint", &metadata.Fingerprint},
		{"pgp_created_at", &metadata.CreatedAt},
		{"pgp_expires_at", &metadata.ExpiresAt},
		{"pgp_last_rotated_at", &metadata.LastRotatedAt},
	} {
		value, err := db.GetAppSecret(item.name)
		if errors.Is(err, sql.ErrNoRows) && item.name == "pgp_last_rotated_at" {
			continue
		}
		if err != nil {
			return PGPKeypairMetadata{}, err
		}
		*item.out = value
	}
	if value, err := db.GetAppSecret("pgp_revoked"); err == nil {
		metadata.Revoked = value == "true"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return PGPKeypairMetadata{}, err
	}
	if metadata.Fingerprint == "" {
		return PGPKeypairMetadata{}, sql.ErrNoRows
	}
	return metadata, nil
}

// AdoptPGPKeypairMetadata migrates legacy app_secrets metadata or adopts an
// existing public key, then completes any committed staged-key rotation.
func AdoptPGPKeypairMetadata(configDir string, db *store.DB, now time.Time) error {
	if strings.TrimSpace(configDir) == "" || db == nil || now.IsZero() {
		return fmt.Errorf("PGP keypair startup recovery is unavailable")
	}
	_, err := LoadPGPKeypairMetadata(db)
	if errors.Is(err, sql.ErrNoRows) {
		public, readErr := os.ReadFile(pgpPath(configDir, pgpPublicFile))
		if readErr == nil {
			entity, parseErr := readPGPEntity(public)
			if parseErr != nil || entity.PrimaryKey == nil {
				return fmt.Errorf("adopt existing PGP public key: invalid key")
			}
			metadata := metadataForEntity(entity, now.UTC())
			if err := persistPGPMetadata(db, metadata); err != nil {
				return err
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("read existing PGP public key")
		}
	} else if err != nil {
		return err
	}
	return RecoverStagedPGPKeypair(configDir, db)
}

func RecordPGPSensitiveAction(db *store.DB, actor, action string, now time.Time, limit int, window time.Duration) error {
	if db == nil || strings.TrimSpace(actor) == "" || strings.TrimSpace(action) == "" || limit < 1 || window <= 0 {
		return fmt.Errorf("invalid PGP action limiter input")
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		query := db.Rebind(`SELECT value FROM app_secrets WHERE name = ?`)
		var raw string
		err := tx.QueryRow(query, "pgp_action_rate_limits").Scan(&raw)
		entries := make(map[string][]int64)
		if err == nil {
			if decodeErr := json.Unmarshal([]byte(raw), &entries); decodeErr != nil {
				return fmt.Errorf("PGP action limit state is invalid")
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		key := action + ":" + actor
		cutoff := now.UTC().Add(-window).Unix()
		recent := make([]int64, 0, len(entries[key])+1)
		for name, timestamps := range entries {
			kept := timestamps[:0]
			for _, timestamp := range timestamps {
				if timestamp > cutoff {
					kept = append(kept, timestamp)
				}
			}
			if len(kept) == 0 {
				delete(entries, name)
			} else {
				entries[name] = kept
			}
		}
		recent = append(recent, entries[key]...)
		if len(recent) >= limit {
			return ErrPGPRateLimited
		}
		recent = append(recent, now.UTC().Unix())
		entries[key] = recent
		encoded, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		query = db.Rebind(`INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET version = app_secrets.version + CASE WHEN app_secrets.value <> excluded.value THEN 1 ELSE 0 END, value = excluded.value, updated_at = excluded.updated_at`)
		if db.Driver == "mysql" {
			query = db.Rebind(`INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE version = version + IF(value <> VALUES(value), 1, 0), value = VALUES(value), updated_at = VALUES(updated_at)`)
		}
		_, err = tx.Exec(query, "pgp_action_rate_limits", string(encoded), now.UTC().Format(time.RFC3339Nano))
		return err
	})
}

func ValidatePGPPrivateKey(configDir string, installationSecret []byte) error {
	return WithPGPKeypairLock(func() error {
		_, err := loadPGPEntity(configDir, installationSecret)
		return err
	})
}

func generatePGPEntity(appName, securityEmail string, now time.Time) (*openpgp.Entity, PGPKeypairMetadata, error) {
	appName = strings.TrimSpace(appName)
	securityEmail = strings.TrimSpace(securityEmail)
	if appName == "" || securityEmail == "" || strings.ContainsAny(appName+securityEmail, "\x00<>\r\n") {
		return nil, PGPKeypairMetadata{}, fmt.Errorf("application name and security email are required for the PGP identity")
	}
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA256, DefaultCipher: packet.CipherAES256, Time: func() time.Time { return now.UTC() }, KeyLifetimeSecs: uint32(pgpKeyLifetime / time.Second)}
	entity, err := openpgp.NewEntity(appName+" Security", "", securityEmail, config)
	if err != nil {
		return nil, PGPKeypairMetadata{}, fmt.Errorf("generate PGP keypair")
	}
	return entity, metadataForEntity(entity, now), nil
}

func metadataForEntity(entity *openpgp.Entity, now time.Time) PGPKeypairMetadata {
	created := entity.PrimaryKey.CreationTime.UTC()
	expires := created.Add(pgpKeyLifetime)
	if identity := entity.PrimaryIdentity(); identity != nil && identity.SelfSignature != nil && identity.SelfSignature.KeyLifetimeSecs != nil {
		expires = created.Add(time.Duration(*identity.SelfSignature.KeyLifetimeSecs) * time.Second)
	}
	return PGPKeypairMetadata{Fingerprint: pgpFingerprint(entity), CreatedAt: created.Format(time.RFC3339), ExpiresAt: expires.Format(time.RFC3339)}
}

func pgpFingerprint(entity *openpgp.Entity) string {
	if entity == nil || entity.PrimaryKey == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
}

func serializePGPPublic(entity *openpgp.Entity) ([]byte, error) {
	var output bytes.Buffer
	writer, err := armor.Encode(&output, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.Serialize(writer); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func serializePGPPrivate(entity *openpgp.Entity) ([]byte, error) {
	var output bytes.Buffer
	writer, err := armor.Encode(&output, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.SerializePrivate(writer, &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func readPGPEntity(data []byte) (*openpgp.Entity, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("invalid PGP key material")
	}
	return entities[0], nil
}

func encryptPGPPrivateKey(installationSecret, plaintext []byte) ([]byte, error) {
	if len(installationSecret) != 32 {
		return nil, fmt.Errorf("installation secret must be 32 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate PGP key salt")
	}
	key := argon2.IDKey(installationSecret, salt, pgpKDFPasses, pgpKDFMemory, pgpKDFLanes, pgpKeyBytes)
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate PGP key nonce")
	}
	sealed := aead.Seal(nil, nonce, plaintext, []byte("cassocial.pgp.private.v1"))
	value := encryptedPGPPrivateKey{Version: pgpKDFVersion, KDF: "argon2id-v1.3", MemoryKiB: pgpKDFMemory, Passes: pgpKDFPasses, Lanes: pgpKDFLanes, Salt: base64.StdEncoding.EncodeToString(salt), Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(sealed)}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func decryptPGPPrivateKey(installationSecret, encoded []byte) ([]byte, error) {
	if len(installationSecret) != 32 || len(encoded) > 8<<20 {
		return nil, fmt.Errorf("invalid encrypted PGP private key")
	}
	var value encryptedPGPPrivateKey
	if err := json.Unmarshal(encoded, &value); err != nil || value.Version != pgpKDFVersion || value.KDF != "argon2id-v1.3" || value.MemoryKiB != pgpKDFMemory || value.Passes != pgpKDFPasses || value.Lanes != pgpKDFLanes {
		return nil, fmt.Errorf("unsupported encrypted PGP private key format")
	}
	salt, err := base64.StdEncoding.DecodeString(value.Salt)
	if err != nil || len(salt) != 16 {
		return nil, fmt.Errorf("invalid PGP key salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(value.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, fmt.Errorf("invalid PGP key nonce")
	}
	sealed, err := base64.StdEncoding.DecodeString(value.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid PGP key ciphertext")
	}
	key := argon2.IDKey(installationSecret, salt, pgpKDFPasses, pgpKDFMemory, pgpKDFLanes, pgpKeyBytes)
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, sealed, []byte("cassocial.pgp.private.v1"))
	if err != nil {
		return nil, fmt.Errorf("PGP private key cannot be decrypted")
	}
	return plaintext, nil
}

func loadPGPEntity(configDir string, installationSecret []byte) (*openpgp.Entity, error) {
	encoded, err := os.ReadFile(pgpPath(configDir, pgpPrivateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrPGPKeypairMissing
	}
	if err != nil {
		return nil, fmt.Errorf("read encrypted PGP private key")
	}
	plaintext, err := decryptPGPPrivateKey(installationSecret, encoded)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plaintext)
	entity, err := readPGPEntity(plaintext)
	if err != nil || entity.PrivateKey == nil {
		return nil, fmt.Errorf("invalid decrypted PGP private key")
	}
	return entity, nil
}

func writePGPStage(configDir string, private, public []byte) error {
	if err := writePGPFile(configDir, pgpPrivateNew, private, 0600); err != nil {
		return err
	}
	if err := writePGPFile(configDir, pgpPublicNew, public, 0644); err != nil {
		_ = os.Remove(pgpPath(configDir, pgpPrivateNew))
		return err
	}
	return nil
}

func writePGPFile(configDir, name string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Join(configDir, "security"), 0700); err != nil {
		return fmt.Errorf("create PGP key directory")
	}
	path := pgpPath(configDir, name)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pgp-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create PGP key staging file")
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("protect PGP key file")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write PGP key file")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync PGP key file")
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close PGP key file")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("activate PGP key file")
	}
	return syncPGPDirectory(configDir)
}

func persistPGPMetadata(db *store.DB, metadata PGPKeypairMetadata) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		return persistPGPMetadataTx(tx, db, metadata)
	})
}

func validatePGPInputs(configDir string, installationSecret []byte, db *store.DB) error {
	if strings.TrimSpace(configDir) == "" || len(installationSecret) != 32 || db == nil {
		return fmt.Errorf("PGP keypair configuration is unavailable")
	}
	return nil
}

func pgpPath(configDir, name string) string { return filepath.Join(configDir, "security", name) }

func removePGPStages(configDir string) {
	_ = os.Remove(pgpPath(configDir, pgpPrivateNew))
	_ = os.Remove(pgpPath(configDir, pgpPublicNew))
}

func syncPGPDirectory(configDir string) error {
	directory, err := os.Open(filepath.Join(configDir, "security"))
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func pgpFingerprintRaw(data []byte) string {
	entity, err := readPGPEntity(data)
	if err != nil || entity.PrimaryKey == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
}

func isValidFingerprint(data []byte) bool {
	entity, err := readPGPEntity(data)
	if err != nil || entity.PrimaryKey == nil {
		return false
	}
	return len(entity.PrimaryKey.Fingerprint) == sha1.Size
}

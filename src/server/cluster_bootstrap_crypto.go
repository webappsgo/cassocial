package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	clusterBootstrapWireVersion byte   = 1
	clusterBootstrapKeyBytes    uint32 = 32
	clusterBootstrapNonceBytes  int    = 12
	clusterBootstrapTagBytes    int    = 16
)

// EncryptClusterBootstrapValue encrypts one field using the AI.md cluster join wire format.
func EncryptClusterBootstrapValue(token, clusterID, hostname, field string, plaintext []byte) (string, error) {
	key, associatedData, err := clusterBootstrapParameters(token, clusterID, hostname, field)
	if err != nil {
		return "", err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create cluster bootstrap cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create cluster bootstrap authenticator: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate cluster bootstrap nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, associatedData)
	payload := make([]byte, 1, 1+len(nonce)+len(sealed))
	payload[0] = clusterBootstrapWireVersion
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// DecryptClusterBootstrapValue authenticates and decrypts one cluster join field.
func DecryptClusterBootstrapValue(token, clusterID, hostname, field, encoded string) ([]byte, error) {
	key, associatedData, err := clusterBootstrapParameters(token, clusterID, hostname, field)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid cluster bootstrap encoding")
	}
	minimumLength := 1 + clusterBootstrapNonceBytes + clusterBootstrapTagBytes
	if len(payload) < minimumLength || payload[0] != clusterBootstrapWireVersion {
		return nil, errors.New("unsupported or truncated cluster bootstrap value")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cluster bootstrap cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create cluster bootstrap authenticator: %w", err)
	}
	nonceEnd := 1 + aead.NonceSize()
	plaintext, err := aead.Open(nil, payload[1:nonceEnd], payload[nonceEnd:], associatedData)
	if err != nil {
		return nil, errors.New("cluster bootstrap authentication failed")
	}
	return plaintext, nil
}

func clusterBootstrapParameters(token, clusterID, hostname, field string) ([]byte, []byte, error) {
	if token == "" || clusterID == "" || hostname == "" || field == "" {
		return nil, nil, errors.New("cluster bootstrap context is incomplete")
	}
	saltDigest := sha256.Sum256([]byte("cluster_join_" + token))
	salt := saltDigest[:16]
	key := argon2.IDKey([]byte(token), salt, 3, 64*1024, 4, clusterBootstrapKeyBytes)
	associatedData := []byte("cluster_join_v1|" + clusterID + "|" + hostname + "|" + field)
	return key, associatedData, nil
}

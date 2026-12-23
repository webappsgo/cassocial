package store

import (
	"bytes"
	"strings"
	"testing"
)

func TestCustomDomainSSLMaterialEncryptionIsPurposeAndDomainBound(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte("private custom-domain material")
	encoded, err := EncryptCustomDomainSSLMaterial(key, 41, "private-key", plain)
	if err != nil {
		t.Fatalf("EncryptCustomDomainSSLMaterial: %v", err)
	}
	if !strings.HasPrefix(encoded, "enc:v1:") || strings.Contains(encoded, string(plain)) {
		t.Fatal("encrypted custom-domain material is not protected")
	}
	decoded, err := DecryptCustomDomainSSLMaterial(key, 41, "private-key", encoded)
	if err != nil || !bytes.Equal(decoded, plain) {
		t.Fatalf("DecryptCustomDomainSSLMaterial: decoded=%q err=%v", decoded, err)
	}
	for _, target := range []struct {
		id      int64
		purpose string
	}{{42, "private-key"}, {41, "certificate"}} {
		if _, err := DecryptCustomDomainSSLMaterial(key, target.id, target.purpose, encoded); err == nil {
			t.Errorf("material decrypted with wrong associated data id=%d purpose=%q", target.id, target.purpose)
		}
	}
}

func TestCustomDomainSSLMaterialRejectsInvalidInputs(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err := EncryptCustomDomainSSLMaterial(key, 1, "unknown", []byte("secret")); err != ErrInvalidCustomDomain {
		t.Fatalf("invalid purpose error = %v", err)
	}
	if _, err := EncryptCustomDomainSSLMaterial(key[:16], 1, "certificate", []byte("secret")); err != ErrInvalidCustomDomain {
		t.Fatalf("invalid key length error = %v", err)
	}
}

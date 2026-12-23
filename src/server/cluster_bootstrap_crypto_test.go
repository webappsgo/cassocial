package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestClusterBootstrapValueRoundTrip(t *testing.T) {
	plaintext := []byte("database password")
	encoded, err := EncryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", plaintext)
	if err != nil {
		t.Fatalf("encrypt bootstrap value: %v", err)
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode bootstrap wire value: %v", err)
	}
	if decodedBytes[0] != clusterBootstrapWireVersion {
		t.Fatalf("wire version = %d, want %d", decodedBytes[0], clusterBootstrapWireVersion)
	}
	if strings.Contains(encoded, string(plaintext)) {
		t.Fatal("bootstrap wire value contains plaintext")
	}
	got, err := DecryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", encoded)
	if err != nil {
		t.Fatalf("decrypt bootstrap value: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("decrypted value = %q, want %q", got, plaintext)
	}
}

func TestClusterBootstrapValueBindsContext(t *testing.T) {
	encoded, err := EncryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", []byte("secret"))
	if err != nil {
		t.Fatalf("encrypt bootstrap value: %v", err)
	}
	contexts := []struct {
		name      string
		clusterID string
		hostname  string
		field     string
	}{
		{name: "cluster", clusterID: "cluster_other", hostname: "node.example.com", field: "database.password_encrypted"},
		{name: "hostname", clusterID: "cluster_123456789abc", hostname: "other.example.com", field: "database.password_encrypted"},
		{name: "field", clusterID: "cluster_123456789abc", hostname: "node.example.com", field: "cache.password_encrypted"},
	}
	for _, context := range contexts {
		t.Run(context.name, func(t *testing.T) {
			if _, err := DecryptClusterBootstrapValue("node_secret", context.clusterID, context.hostname, context.field, encoded); err == nil {
				t.Fatal("decryption succeeded with different associated data")
			}
		})
	}
	if _, err := DecryptClusterBootstrapValue("different_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", encoded); err == nil {
		t.Fatal("decryption succeeded with a different token")
	}
}

func TestClusterBootstrapValueRejectsCiphertextTampering(t *testing.T) {
	encoded, err := EncryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", []byte("secret"))
	if err != nil {
		t.Fatalf("encrypt bootstrap value: %v", err)
	}
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode bootstrap wire value: %v", err)
	}
	payload[len(payload)-1] ^= 0x01
	if _, err := DecryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", base64.StdEncoding.EncodeToString(payload)); err == nil {
		t.Fatal("decryption succeeded after ciphertext tampering")
	}
}

func TestClusterBootstrapValueRejectsMalformedWireValues(t *testing.T) {
	for _, encoded := range []string{"not base64", base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), base64.StdEncoding.EncodeToString([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})} {
		if _, err := DecryptClusterBootstrapValue("node_secret", "cluster_123456789abc", "node.example.com", "database.password_encrypted", encoded); err == nil {
			t.Fatalf("decryption succeeded for malformed wire value %q", encoded)
		}
	}
}

func TestClusterBootstrapValueRequiresContext(t *testing.T) {
	if _, err := EncryptClusterBootstrapValue("", "cluster_123456789abc", "node.example.com", "database.password_encrypted", []byte("secret")); err == nil {
		t.Fatal("encryption succeeded without a token")
	}
	if _, err := DecryptClusterBootstrapValue("node_secret", "", "node.example.com", "database.password_encrypted", ""); err == nil {
		t.Fatal("decryption succeeded without a cluster ID")
	}
}

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadAndRemoveDNSCredentials(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Chmod(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	key := []byte(strings.Repeat("k", 32))
	token := "secret-token-value"
	names, err := SaveDNSCredentials(configDir, key, map[string]*string{"CF_DNS_API_TOKEN": &token}, false)
	if err != nil {
		t.Fatalf("SaveDNSCredentials: %v", err)
	}
	if len(names) != 1 || names[0] != "CF_DNS_API_TOKEN" {
		t.Fatalf("saved names = %#v", names)
	}
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatalf("secrets file does not encrypt the DNS credential: %s", data)
	}
	credentials, err := LoadDNSCredentials(configDir, key)
	if err != nil || credentials["CF_DNS_API_TOKEN"] != token {
		t.Fatalf("loaded credentials = %#v, %v", credentials, err)
	}
	if _, err := SaveDNSCredentials(configDir, key, map[string]*string{"CF_DNS_API_TOKEN": nil}, false); err != nil {
		t.Fatalf("remove DNS credential: %v", err)
	}
	credentials, err = LoadDNSCredentials(configDir, key)
	if err != nil || len(credentials) != 0 {
		t.Fatalf("credentials after removal = %#v, %v", credentials, err)
	}
}

func TestDNSCredentialKeyRotation(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Chmod(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldKey := []byte(strings.Repeat("o", 32))
	newKey := []byte(strings.Repeat("n", 32))
	secret := "rfc2136-shared-secret"
	if _, err := SaveDNSCredentials(configDir, oldKey, map[string]*string{"DNSUPDATE_TSIG_SECRET": &secret}, false); err != nil {
		t.Fatal(err)
	}
	if err := ReencryptDNSCredentials(configDir, oldKey, newKey); err != nil {
		t.Fatalf("ReencryptDNSCredentials: %v", err)
	}
	if _, err := LoadDNSCredentials(configDir, oldKey); err == nil {
		t.Fatal("old key unexpectedly decrypted rotated credential")
	}
	credentials, err := LoadDNSCredentials(configDir, newKey)
	if err != nil || credentials["DNSUPDATE_TSIG_SECRET"] != secret {
		t.Fatalf("rotated credentials = %#v, %v", credentials, err)
	}
}

func TestSaveDNSCredentialsRejectsInvalidInputAndWrongKey(t *testing.T) {
	configDir := t.TempDir()
	key := []byte(strings.Repeat("x", 32))
	secret := "credential"
	if _, err := SaveDNSCredentials(configDir, key, map[string]*string{"bad-name": &secret}, false); err == nil {
		t.Fatal("invalid credential name was accepted")
	}
	if _, err := SaveDNSCredentials(configDir, key, map[string]*string{"CF_DNS_API_TOKEN": &secret}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDNSCredentials(configDir, []byte(strings.Repeat("y", 32))); err == nil {
		t.Fatal("wrong key decrypted the credentials")
	}
}

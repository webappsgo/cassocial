package server

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	torutil "github.com/cretz/bine/torutil"
	tored25519 "github.com/cretz/bine/torutil/ed25519"
)

func TestTorVanitySearchWritesTorCompatibleCandidate(t *testing.T) {
	service := NewTorService(t.TempDir())
	if err := service.StartVanitySearch("a", 2); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var status TorVanityStatus
	for time.Now().Before(deadline) {
		status = service.VanitySearchStatus()
		if status.State == "found" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status.State != "found" || len(status.Candidates) != 1 || !strings.HasPrefix(status.Candidates[0], "a") {
		t.Fatalf("vanity search status = %+v", status)
	}
	root := filepath.Join(service.torDataDir, "vanity", status.Candidates[0])
	secret, err := os.ReadFile(filepath.Join(root, "hs_ed25519_secret_key"))
	if err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(filepath.Join(root, "hs_ed25519_public_key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != len("== ed25519v1-secret: type0 ==\x00\x00\x00\x40")+64 || len(public) != len("== ed25519v1-public: type0 ==\x00\x00\x00\x20")+32 {
		t.Fatalf("candidate key sizes = %d/%d", len(secret), len(public))
	}
	derived, err := torutil.PublicKeyFromV3OnionServiceID(strings.TrimSuffix(status.Candidates[0], ".onion"))
	if err != nil || !bytes.Equal(derived, public[len("== ed25519v1-public: type0 ==\x00\x00\x00\x20"):]) {
		t.Fatalf("candidate public key does not match onion address: %v", err)
	}
	secretInfo, err := os.Stat(filepath.Join(root, "hs_ed25519_secret_key"))
	if err != nil || secretInfo.Mode().Perm() != 0600 {
		t.Fatalf("secret key mode = %v, err=%v; want 0600", secretInfo, err)
	}
}

func TestTorVanityImportValidatesAndStoresKeypair(t *testing.T) {
	service := NewTorService(t.TempDir())
	pair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := torKeyFile("secret", pair.PrivateKey())
	address, err := service.ImportVanitySecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTorKeyDirectory(filepath.Join(service.torDataDir, "vanity", address), address); err != nil {
		t.Fatalf("imported key candidate failed validation: %v", err)
	}
	if _, err := service.ImportVanitySecret(secret[:len(secret)-1]); err == nil {
		t.Fatal("truncated Tor secret key was accepted")
	}
}

func TestTorAddressRegenerationReplacesSiteKeys(t *testing.T) {
	service := NewTorService(t.TempDir())
	address, err := service.RegenerateAddress()
	if err != nil {
		t.Fatal(err)
	}
	if !validTorOnionAddress(address) {
		t.Fatalf("generated address %q is invalid", address)
	}
	if err := validateTorKeyDirectory(service.siteDir, address); err != nil {
		t.Fatalf("regenerated site keys failed validation: %v", err)
	}
	if candidates := service.listVanityCandidates(); len(candidates) != 0 {
		t.Fatalf("applied candidate was not removed: %v", candidates)
	}
}

func TestTorVanityArchiveRejectsMismatchedFiles(t *testing.T) {
	service := NewTorService(t.TempDir())
	pair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := torutil.OnionServiceIDFromV3PublicKey(pair.PublicKey()) + ".onion"
	archive := new(bytes.Buffer)
	writer := zip.NewWriter(archive)
	file, err := writer.Create("hs_ed25519_secret_key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(torKeyFile("secret", pair.PrivateKey())); err != nil {
		t.Fatal(err)
	}
	file, err = writer.Create("hs_ed25519_public_key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(torKeyFile("public", pair.PublicKey())); err != nil {
		t.Fatal(err)
	}
	file, err = writer.Create("hostname")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(address + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	imported, err := service.ImportVanityArchive(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil || imported != address {
		t.Fatalf("valid archive import = %q, %v", imported, err)
	}
	badArchive := new(bytes.Buffer)
	writer = zip.NewWriter(badArchive)
	otherPair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"hs_ed25519_secret_key": torKeyFile("secret", otherPair.PrivateKey()),
		"hs_ed25519_public_key": torKeyFile("public", otherPair.PublicKey()),
		"hostname":              []byte("wrong.onion\n"),
	} {
		file, err = writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ImportVanityArchive(bytes.NewReader(badArchive.Bytes()), int64(badArchive.Len())); err == nil {
		t.Fatal("archive with a mismatched hostname was accepted")
	}
	if candidates := service.listVanityCandidates(); len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("invalid archive changed candidate set: %v", candidates)
	}
}

func TestTorVanitySearchValidationAndCancellation(t *testing.T) {
	service := NewTorService(t.TempDir())
	if err := service.StartVanitySearch("A1", 1); err == nil {
		t.Fatal("invalid vanity prefix was accepted")
	}
	if err := service.StartVanitySearch("abcdefg", 1); err == nil {
		t.Fatal("overlong vanity prefix was accepted")
	}
	if err := service.StartVanitySearch("zzzzzz", 1); err != nil {
		t.Fatal(err)
	}
	if err := service.StartVanitySearch("a", 1); err == nil {
		t.Fatal("second simultaneous vanity search was accepted")
	}
	service.CancelVanitySearch()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if service.VanitySearchStatus().State == "idle" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("cancelled vanity search did not return to idle: %+v", service.VanitySearchStatus())
}

package handler

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestReadSAMLFileResolvesConfigSSLAndRejectsSymlinks(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	want := []byte("certificate")
	certificatePath := filepath.Join(sslDir, "sp.crt")
	if err := os.WriteFile(certificatePath, want, 0644); err != nil {
		t.Fatal(err)
	}
	got, err := readSAMLFile(configDir, "sp.crt", false)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("readSAMLFile() = %q, want %q", got, want)
	}
	linkPath := filepath.Join(sslDir, "link.crt")
	if err := os.Symlink(certificatePath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readSAMLFile(configDir, "link.crt", false); err == nil {
		t.Fatal("readSAMLFile() accepted a symlink")
	}
}

func TestConfigureSAMLFailurePersistsSingleAdminNotice(t *testing.T) {
	router := newTestRouter(t)
	admin := &store.ServerAdmin{Username: "saml-admin", Email: "saml-admin@example.invalid", PasswordHash: "test-hash", IsPrimary: true, CreatedAt: time.Now().UTC()}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	router.authHandlers.ConfigureSAML(config.SAMLFamilyConfig{
		Enabled:   true,
		Providers: config.SAMLProviders{{Name: "broken", Enabled: true}},
	})
	router.authHandlers.ConfigureSAML(config.SAMLFamilyConfig{
		Enabled:   true,
		Providers: config.SAMLProviders{{Name: "broken", Enabled: true}},
	})
	notifications, err := router.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].Title != "SAML sign-in provider disabled" || notifications[0].Link != "/server/administration/security/auth/saml/broken" {
		t.Fatalf("SAML failure notices = %+v, want one persisted warning", notifications)
	}
}

func TestReadSAMLPrivateKeyRepairsPermissions(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sslDir, "sp.key")
	if err := os.WriteFile(keyPath, []byte("private key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSAMLFile(configDir, "sp.key", true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %04o, want 0600", info.Mode().Perm())
	}
}

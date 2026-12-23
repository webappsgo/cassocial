package server

import (
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestSMTPConfigDoesNotInventEmailDomain(t *testing.T) {
	cfg := &config.Config{}
	got := SMTPConfigFromAppConfig(cfg)
	if got.FromAddress != "" {
		t.Fatalf("sender address without FQDN = %q, want empty", got.FromAddress)
	}
	cfg.Server.FQDN = "2001:db8::1"
	got = SMTPConfigFromAppConfig(cfg)
	if got.FromAddress != "" {
		t.Fatalf("sender address with IP FQDN = %q, want empty", got.FromAddress)
	}
}

func TestMailerFromConfigDoesNotPersistAutoDetectedRelay(t *testing.T) {
	cfg := &config.Config{}
	mailer := newMailerFromConfig(cfg, "Cassocial", "", func(string) (string, int, bool) {
		return "127.0.0.1", 25, true
	})
	if mailer == nil {
		t.Fatal("mailer is nil")
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "" || cfg.Server.Notifications.Email.SMTP.Port != 0 {
		t.Fatalf("auto-detected relay changed canonical config: host=%q port=%d", cfg.Server.Notifications.Email.SMTP.Host, cfg.Server.Notifications.Email.SMTP.Port)
	}
	if cfg.Email.Host != "" || cfg.Email.Port != 0 {
		t.Fatalf("auto-detected relay changed legacy config: host=%q port=%d", cfg.Email.Host, cfg.Email.Port)
	}
}

func TestStartupMailerFromConfigUsesAutoDetectedRelayWithoutPersisting(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.FQDN = "cassocial.example"
	cfg.Server.Notifications.Email.From.Email = "no-reply@cassocial.example"
	mailer := newStartupMailerFromConfig(cfg, "Cassocial", "", func(string) (string, int, bool) {
		return "127.0.0.1", 25, true
	})
	if mailer == nil {
		t.Fatal("mailer is nil")
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "" || cfg.Server.Notifications.Email.SMTP.Port != 0 {
		t.Fatalf("auto-detected relay changed canonical config: host=%q port=%d", cfg.Server.Notifications.Email.SMTP.Host, cfg.Server.Notifications.Email.SMTP.Port)
	}
}

package server

import (
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

// LoadSMTPConfig reads SMTP settings from the DB settings table — the same
// keys the admin panel's SMTP config endpoints read/write (see
// AdminHandlers.GetSMTPConfig / UpdateSMTPConfig / TestSMTPConnection).
func LoadSMTPConfig(db *store.DB) *model.SMTPConfig {
	host, _ := db.GetSetting("smtp_host")
	portStr, _ := db.GetSetting("smtp_port")
	security, _ := db.GetSetting("smtp_security")
	user, _ := db.GetSetting("smtp_user")
	password, _ := db.GetSetting("smtp_password")
	fromName, _ := db.GetSetting("smtp_from_name")
	fromAddress, _ := db.GetSetting("smtp_from_address")
	adminEmail, _ := db.GetSetting("admin_email")
	provider, _ := db.GetSetting("smtp_provider")

	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = 587
	}

	return &model.SMTPConfig{
		Provider:    provider,
		Host:        host,
		Port:        port,
		Security:    security,
		User:        user,
		Password:    password,
		FromName:    fromName,
		FromAddress: fromAddress,
		AdminEmail:  adminEmail,
	}
}

// SMTPConfigFromAppConfig adapts canonical server.yml settings for the mailer.
func SMTPConfigFromAppConfig(cfg *config.Config) *model.SMTPConfig {
	if cfg == nil {
		return nil
	}
	settings := cfg.Server.Notifications.Email
	fromName := settings.From.Name
	if fromName == "" {
		fromName = cfg.Server.Branding.Title
	}
	fromAddress := settings.From.Email
	if fromAddress == "" && cfg.Server.FQDN != "" && net.ParseIP(cfg.Server.FQDN) == nil {
		fromAddress = "no-reply@" + cfg.Server.FQDN
	}
	port := settings.SMTP.Port
	if port < 1 || port > 65535 {
		port = 587
	}
	return &model.SMTPConfig{
		FQDN:        cfg.Server.FQDN,
		Host:        settings.SMTP.Host,
		Port:        port,
		Security:    settings.SMTP.TLS,
		User:        settings.SMTP.Username,
		Password:    settings.SMTP.Password,
		FromName:    fromName,
		FromAddress: fromAddress,
	}
}

// NewMailerFromConfig applies canonical SMTP configuration, autodetects an
// unset local relay for this process, and disables email when no working
// relay is available.
func NewMailerFromConfig(cfg *config.Config, siteName, siteURL string) *service.Mailer {
	return newMailerFromConfig(cfg, siteName, siteURL, service.DetectSMTPServer)
}

func newMailerFromConfig(cfg *config.Config, siteName, siteURL string, detectSMTP func(string) (string, int, bool)) *service.Mailer {
	smtpConfig := SMTPConfigFromAppConfig(cfg)
	if smtpConfig == nil {
		return nil
	}
	if smtpConfig.Host == "" {
		host, port, ok := detectSMTP(cfg.Server.FQDN)
		if !ok {
			log.Println("SMTP not configured — account emails disabled")
			mailer, _ := service.NewMailer(nil, siteName, siteURL)
			return mailer
		}
		smtpConfig.Host = host
		smtpConfig.Port = port
		log.Printf("Detected SMTP server %s:%d", host, port)
	}
	if service.IsPrivateSMTPAddress(smtpConfig.Host) {
		log.Printf("SMTP host %s is a private address: TLS certificate verification skipped", smtpConfig.Host)
	}
	if err := testSMTPConnection(smtpConfig); err != nil {
		log.Printf("SMTP connection test failed, account emails disabled: %v", err)
		smtpConfig.Enabled = false
	} else {
		smtpConfig.Enabled = true
	}
	mailer, err := service.NewMailer(smtpConfig, siteName, siteURL)
	if err != nil {
		log.Printf("Failed to create mailer: %v", err)
	}
	return mailer
}

func NewStartupMailerFromConfig(cfg *config.Config, siteName, siteURL string) *service.Mailer {
	return newStartupMailerFromConfig(cfg, siteName, siteURL, service.DetectSMTPServer)
}

func newStartupMailerFromConfig(cfg *config.Config, siteName, siteURL string, detectSMTP func(string) (string, int, bool)) *service.Mailer {
	if cfg == nil {
		return nil
	}
	smtpConfig := SMTPConfigFromAppConfig(cfg)
	if smtpConfig == nil || strings.TrimSpace(smtpConfig.FromAddress) == "" {
		mailer, _ := service.NewMailer(nil, siteName, siteURL)
		return mailer
	}
	if strings.TrimSpace(smtpConfig.Host) == "" {
		host, port, ok := detectSMTP(cfg.Server.FQDN)
		if !ok {
			mailer, _ := service.NewMailer(nil, siteName, siteURL)
			return mailer
		}
		smtpConfig.Host = host
		smtpConfig.Port = port
		log.Printf("Detected SMTP server %s:%d", host, port)
	}
	if err := testSMTPConnection(smtpConfig); err != nil {
		log.Printf("WARN: startup maintenance email unavailable: SMTP connection test failed: %v", err)
		smtpConfig.Enabled = false
	} else {
		smtpConfig.Enabled = true
	}
	mailer, err := service.NewMailer(smtpConfig, siteName, siteURL)
	if err != nil {
		log.Printf("WARN: startup maintenance mailer unavailable: %v", err)
		return nil
	}
	return mailer
}

// NewMailerFromSettings builds a Mailer from the DB-backed SMTP settings.
//
// Per AI.md PART 18: "ALL emails require a valid and working SMTP server.
// No SMTP = No emails." There is no manual enable/disable toggle — email
// sending is enabled only when a live SMTP connection test succeeds at
// construction time (checked once at startup). Missing config or a failed
// connection test disables email silently (logged as a warning, never as
// an error) and never fails startup; it is retried the next time the
// process starts.
func NewMailerFromSettings(db *store.DB, siteName, siteURL string) *service.Mailer {
	cfg := LoadSMTPConfig(db)

	switch {
	case cfg.Host == "" || cfg.FromAddress == "":
		log.Println("SMTP not configured — account emails disabled")
		cfg.Enabled = false
	default:
		if err := testSMTPConnection(cfg); err != nil {
			log.Printf("SMTP connection test failed, account emails disabled: %v", err)
			cfg.Enabled = false
		} else {
			cfg.Enabled = true
		}
	}

	mailer, err := service.NewMailer(cfg, siteName, siteURL)
	if err != nil {
		log.Printf("Failed to create mailer: %v", err)
	}
	return mailer
}

// testSMTPConnection validates the SMTP config and performs a live
// connection test, matching AdminHandlers.TestSMTPConnection's behavior.
func testSMTPConnection(cfg *model.SMTPConfig) error {
	testCfg := *cfg
	testCfg.Enabled = true

	client, err := service.NewClient(&testCfg)
	if err != nil {
		return err
	}

	return client.TestConnection()
}

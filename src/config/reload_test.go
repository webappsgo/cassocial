package config

import (
	"reflect"
	"testing"
)

func TestRestartRequiredSettingsAndDeferral(t *testing.T) {
	active := &Config{
		Server: ServerConfig{
			Address: "127.0.0.1",
			Port:    8080,
			SSL: ServerSSLConfig{
				Enabled:    false,
				CertFile:   "old-cert.pem",
				KeyFile:    "old-key.pem",
				MinVersion: "TLS1.2",
			},
			PIDFile:   true,
			Daemonize: false,
		},
		Database: DatabaseConfig{Driver: "sqlite", Name: "/data/server.db"},
	}
	candidate := &Config{
		Server: ServerConfig{
			Address: "0.0.0.0",
			Port:    8081,
			SSL: ServerSSLConfig{
				Enabled:     true,
				CertFile:    "new-cert.pem",
				KeyFile:     "new-key.pem",
				MinVersion:  "TLS1.3",
				LetsEncrypt: LetsEncryptConfig{Email: "admin@example.test"},
			},
			PIDFile:   false,
			Daemonize: true,
		},
		Database: DatabaseConfig{Driver: "pgx", URL: "postgres://db.example.test/cassocial"},
	}
	want := []string{
		"db.*",
		"server.address",
		"server.daemonize",
		"server.pid",
		"server.port",
		"server.ssl.cert",
		"server.ssl.enabled",
		"server.ssl.key",
		"server.ssl.min_version",
	}
	if got := RestartRequiredSettings(active, candidate); !reflect.DeepEqual(got, want) {
		t.Fatalf("restart-required settings = %#v, want %#v", got, want)
	}
	if got := DeferRestartRequiredSettings(active, candidate); !reflect.DeepEqual(got, want) {
		t.Fatalf("deferred settings = %#v, want %#v", got, want)
	}
	if candidate.Server.Address != active.Server.Address || candidate.Server.Port != active.Server.Port || candidate.Server.SSL.Enabled != active.Server.SSL.Enabled || candidate.Server.SSL.CertFile != active.Server.SSL.CertFile || candidate.Server.SSL.KeyFile != active.Server.SSL.KeyFile || candidate.Server.SSL.MinVersion != active.Server.SSL.MinVersion || candidate.Server.PIDFile != active.Server.PIDFile || candidate.Server.Daemonize != active.Server.Daemonize || !reflect.DeepEqual(candidate.Database, active.Database) {
		t.Fatalf("restart-required candidate values were not deferred: %+v", candidate)
	}
	if candidate.Server.SSL.LetsEncrypt.Email != "admin@example.test" {
		t.Fatal("ACME setting was incorrectly deferred")
	}
}

func TestRestartRequiredSettingsIgnoreGracefulChanges(t *testing.T) {
	active := &Config{}
	candidate := &Config{}
	candidate.Server.Branding.Title = "Changed title"
	candidate.Server.SSL.LetsEncrypt.Email = "admin@example.test"
	if got := RestartRequiredSettings(active, candidate); len(got) != 0 {
		t.Fatalf("graceful settings require restart: %#v", got)
	}
}

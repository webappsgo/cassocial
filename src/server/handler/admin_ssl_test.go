package handler

import (
	"reflect"
	"testing"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
)

func TestFormatAdminOptionalTimestampUsesLocaleAndServerZone(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	base := BaseTemplateData{
		Lang: "de", DateTimeZone: zone.String(), AdminDateFormat: "auto", AdminTimeFormat: "auto",
		T: func(key string) string { return commonI18n.Translate("de", key) },
	}
	value := "2024-12-31T14:30:05Z"
	if got, want := formatAdminOptionalTimestamp(&value, base), "31.12.2024 15:30:05 CET"; got != want {
		t.Fatalf("admin timestamp = %q, want %q", got, want)
	}
	if got := formatAdminOptionalTimestamp(nil, base); got != "" {
		t.Fatalf("nil admin timestamp = %q, want empty", got)
	}
}

func TestChangedDNSCredentialNames(t *testing.T) {
	previous := map[string]string{
		"KEEP_ME":   "old-value",
		"REMOVE_ME": "old-secret",
		"UPDATE_ME": "old-secret",
	}
	keepValue := previous["KEEP_ME"]
	newValue := "new-secret"
	got := changedDNSCredentialNames(map[string]*string{
		"KEEP_ME":   &keepValue,
		"REMOVE_ME": nil,
		"UPDATE_ME": &newValue,
		"ADD_ME":    &newValue,
	}, false, previous)
	want := []string{"ADD_ME", "REMOVE_ME", "UPDATE_ME"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed names = %#v, want %#v", got, want)
	}
	if got := changedDNSCredentialNames(nil, true, previous); !reflect.DeepEqual(got, []string{"KEEP_ME", "REMOVE_ME", "UPDATE_ME"}) {
		t.Fatalf("clear names = %#v", got)
	}
}

func TestValidateSSLSettings(t *testing.T) {
	valid := config.ServerSSLConfig{
		MinVersion:  "TLS1.2",
		Domains:     []string{"cassocial.example.com"},
		LetsEncrypt: config.LetsEncryptConfig{Challenge: "dns-01", DNSProvider: "cloudflare", Enabled: true, Email: "admin@example.com"},
	}
	if err := validateSSLSettings(valid); err != nil {
		t.Fatalf("valid SSL settings rejected: %v", err)
	}
	invalid := valid
	invalid.LetsEncrypt.DNSProvider = ""
	if err := validateSSLSettings(invalid); err == nil {
		t.Fatal("DNS-01 settings without a provider were accepted")
	}
	invalid = valid
	invalid.Domains = []string{"../outside.example.com"}
	if err := validateSSLSettings(invalid); err == nil {
		t.Fatal("path-like certificate domain was accepted")
	}
}

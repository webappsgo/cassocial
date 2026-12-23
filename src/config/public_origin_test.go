package config

import (
	"strings"
	"testing"
)

func TestNormalizePublicOrigin(t *testing.T) {
	onionHost := strings.Repeat("a", 56) + ".onion"
	i2pHost := strings.Repeat("a", 52) + ".b32.i2p"
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "empty", value: "", want: ""},
		{name: "clearnet", value: "https://social.example.com", want: "https://social.example.com"},
		{name: "clearnet with port", value: "https://social.example.com:8443", want: "https://social.example.com:8443"},
		{name: "IPv6", value: "https://[2001:4860:4860::8888]", want: "https://[2001:4860:4860::8888]"},
		{name: "onion", value: "http://" + onionHost, want: "http://" + onionHost},
		{name: "I2P", value: "http://" + i2pHost, want: "http://" + i2pHost},
		{name: "loopback IPv4", value: "http://127.0.0.1", want: "http://127.0.0.1"},
		{name: "private IPv4", value: "http://10.0.0.1", want: "http://10.0.0.1"},
		{name: "private IPv6", value: "http://[fc00::1]", want: "http://[fc00::1]"},
		{name: "relative", value: "social.example.com", wantErr: true},
		{name: "HTTP clearnet", value: "http://social.example.com", wantErr: true},
		{name: "HTTP public IP", value: "http://8.8.8.8", wantErr: true},
		{name: "path", value: "https://social.example.com/base", wantErr: true},
		{name: "trailing slash", value: "https://social.example.com/", wantErr: true},
		{name: "query", value: "https://social.example.com?next=/", wantErr: true},
		{name: "userinfo", value: "https://" + "user" + ":" + "pass" + "@" + "social.example.com", wantErr: true},
		{name: "invalid onion", value: "https://short.onion", wantErr: true},
		{name: "invalid port", value: "https://social.example.com:0", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizePublicOrigin(test.value)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizePublicOrigin(%q) error = %v, wantErr %t", test.value, err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("normalizePublicOrigin(%q) = %q, want %q", test.value, got, test.want)
			}
			if err != nil && !strings.Contains(err.Error(), "server.public_origin") {
				t.Fatalf("normalizePublicOrigin(%q) error %q does not name the setting", test.value, err)
			}
		})
	}
}

func TestPublicOriginIgnoresEnvironment(t *testing.T) {
	t.Setenv("PUBLIC_ORIGIN", "https://first.example.com")
	cfg := &Config{}
	if err := cfg.seedInitOnlyEnvironment(); err != nil {
		t.Fatalf("seedInitOnlyEnvironment(): %v", err)
	}
	if cfg.Server.PublicOrigin != "" {
		t.Fatalf("environment set public origin to %q", cfg.Server.PublicOrigin)
	}
	t.Setenv("PUBLIC_ORIGIN", "https://later.example.com")
	cfg.loadFromEnv()
	if cfg.Server.PublicOrigin != "" {
		t.Fatalf("runtime environment set public origin to %q", cfg.Server.PublicOrigin)
	}
}

package handler

import (
	"context"
	"net"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestNormalizeCustomDomainPolicy(t *testing.T) {
	settings := config.CustomDomainsConfig{
		AllowApex: true, AllowSubdomain: true, VerificationTTL: "24h",
		Reserved:        []string{"localhost", "*.local", "*.test", "*.example", "*.invalid"},
		BlockedPatterns: []string{`.*\.(gov|mil|edu)$`},
	}
	tests := []struct {
		name     string
		input    string
		settings config.CustomDomainsConfig
		want     string
		wantApex bool
		wantWild bool
		wantErr  bool
	}{
		{name: "apex", input: "Example.COM", settings: settings, want: "example.com", wantApex: true},
		{name: "subdomain", input: "Links.Example.COM.", settings: settings, want: "links.example.com"},
		{name: "reserved local", input: "host.local", settings: settings, wantErr: true},
		{name: "blocked suffix", input: "school.gov", settings: settings, wantErr: true},
		{name: "URL rejected", input: "https://example.com/path", settings: settings, wantErr: true},
		{name: "wildcard disabled", input: "*.example.com", settings: settings, wantErr: true},
		{name: "wildcard enabled", input: "*.example.com", settings: config.CustomDomainsConfig{AllowSubdomain: true, AllowWildcard: true}, want: "example.com", wantWild: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, apex, wildcard, err := normalizeCustomDomain(test.input, test.settings)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizeCustomDomain() error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil && (got != test.want || apex != test.wantApex || wildcard != test.wantWild) {
				t.Fatalf("normalizeCustomDomain() = %q, apex=%t, wildcard=%t", got, apex, wildcard)
			}
		})
	}
}

type fixedCustomDomainResolver struct {
	addresses []net.IPAddr
	err       error
}

func (resolver fixedCustomDomainResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return resolver.addresses, resolver.err
}

func TestCustomDomainDNSRejectsPrivateAndLocalAddresses(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.4", "192.168.1.5", "169.254.1.2", "::1", "fd00::1"} {
		if err := validateCustomDomainDNS(context.Background(), "example.com", fixedCustomDomainResolver{addresses: []net.IPAddr{{IP: net.ParseIP(ip)}}}); err == nil {
			t.Errorf("validateCustomDomainDNS(%q) accepted a private or local address", ip)
		}
	}
	if err := validateCustomDomainDNS(context.Background(), "example.com", fixedCustomDomainResolver{addresses: []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}}); err != nil {
		t.Fatalf("public address rejected: %v", err)
	}
	if err := validateCustomDomainDNS(context.Background(), "example.com", fixedCustomDomainResolver{err: net.ErrClosed}); err != nil {
		t.Fatalf("domain without routing records should remain claimable: %v", err)
	}
}

func TestCustomDomainWildcardUsesBaseHostForVerification(t *testing.T) {
	api := newCustomDomainAPI(nil, &config.Config{})
	domain := &store.CustomDomain{Domain: "example.com", IsWildcard: true, VerificationToken: "verify-token"}
	if got := api.domainName(domain); got != "*.example.com" {
		t.Fatalf("domainName() = %q, want wildcard domain", got)
	}
	verification := api.dnsInstructions(domain).Verification
	if verification.Name != "_verify.example.com" {
		t.Fatalf("TXT verification name = %q, want base-domain record", verification.Name)
	}
}

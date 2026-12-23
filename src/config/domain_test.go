package config

import (
	"bytes"
	"log"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestIsValidFQDN(t *testing.T) {
	for _, value := range []string{"cassocial.example.com", "cassocial.example.com.", "xn--bcher-kva.com", "bücher.com", "api.example.co.uk", "app.company.com.au"} {
		if !IsValidFQDN(value) {
			t.Errorf("IsValidFQDN(%q) = false, want true", value)
		}
	}
	for _, value := range []string{"", "https://example.com", "example.com:443", "bad..example.com", "-bad.example.com", "bad.example.com/path", "127.0.0.1", "2001:db8::1", "localhost", "dev.local", "app.test", "staging.internal", "myhost", "co.uk"} {
		if IsValidFQDN(value) {
			t.Errorf("IsValidFQDN(%q) = true, want false", value)
		}
	}
}

func TestNormalizeDomainEntry(t *testing.T) {
	tests := []struct {
		input string
		want  string
		bad   bool
	}{
		{"https://MyApp.com:8443/path?q=1#fragment", "myapp.com", false},
		{"HTTP://BÜCHER.com./", "xn--bcher-kva.com", false},
		{"example.com:8080", "example.com", false},
		{"example.com:invalid", "", true},
		{"ftp://example.com", "", true},
		{"https://user@example.com", "", true},
		{"2001:db8::1", "", true},
	}
	for _, test := range tests {
		got, _, err := NormalizeDomainEntry(test.input)
		if (err != nil) != test.bad || got != test.want {
			t.Errorf("NormalizeDomainEntry(%q) = %q, %v; want %q, error=%t", test.input, got, err, test.want, test.bad)
		}
	}
}

func TestNormalizeDomainListDeduplicatesAndPreservesOrder(t *testing.T) {
	got := NormalizeDomainList("https://Primary.example.com/path, primary.example.com.,ftp://bad.example,SECOND.example.com")
	want := []string{"primary.example.com", "second.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeDomainList() = %#v, want %#v", got, want)
	}
}

func TestIsValidFQDNForMode(t *testing.T) {
	for _, value := range []string{"api.example.com", "localhost", "cassocial", "dev.local", "app.test", "staging.internal"} {
		if !IsValidFQDNForMode(value, "development", "cassocial") {
			t.Errorf("development FQDN %q was rejected", value)
		}
	}
	for _, value := range []string{"devbox", "192.168.1.1", "other"} {
		if IsValidFQDNForMode(value, "development", "cassocial") {
			t.Errorf("development FQDN %q was accepted", value)
		}
	}
	if IsValidFQDNForMode("localhost", "production", "cassocial") {
		t.Fatal("production accepted localhost")
	}
}

func TestResolveFQDNUsesSpecifiedSourceOrder(t *testing.T) {
	publicIPv6 := &net.IPAddr{IP: net.ParseIP("2001:4860:4860::8888")}
	publicIPv4 := &net.IPAddr{IP: net.ParseIP("8.8.8.8")}
	privateIPv4 := &net.IPAddr{IP: net.ParseIP("192.168.1.5")}
	tests := []struct {
		name, domain, hostname, environmentHostname string
		addresses                                   []net.Addr
		want                                        string
	}{
		{name: "first domain", domain: "primary.example.com,secondary.example.com", hostname: "host.example.com", want: "primary.example.com"},
		{name: "overlay domain is skipped", domain: "site.onion,primary.example.com", hostname: "host.example.com", want: "primary.example.com"},
		{name: "overlay hostname is skipped without external IPv4 cache", hostname: "site.i2p", environmentHostname: "service.exit", addresses: []net.Addr{publicIPv4}, want: ""},
		{name: "hostname before environment", hostname: "host.example.com", environmentHostname: "env.example.com", want: "host.example.com"},
		{name: "environment hostname after invalid values", hostname: "localhost", environmentHostname: "env.example.com", want: "env.example.com"},
		{name: "public IPv6 before IPv4 and private excluded", addresses: []net.Addr{privateIPv4, publicIPv4, publicIPv6}, want: "2001:4860:4860::8888"},
		{name: "unresolved stays empty", hostname: "localhost", environmentHostname: "", addresses: []net.Addr{privateIPv4}, want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveFQDN(test.domain, test.hostname, test.environmentHostname, test.addresses); got != test.want {
				t.Fatalf("resolveFQDN() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveFQDNUsesDevelopmentHostRules(t *testing.T) {
	tests := []struct {
		name, domain, hostname, environmentHostname, mode, want string
	}{
		{name: "project name is allowed as DOMAIN", domain: "cassocial", mode: "development", want: "cassocial"},
		{name: "development local domain", domain: "dev.local", mode: "development", want: "dev.local"},
		{name: "development local hostname", hostname: "app.test", mode: "development", want: "app.test"},
		{name: "project name is not a hostname fallback", hostname: "cassocial", mode: "development"},
		{name: "single label is rejected", domain: "other", mode: "development"},
		{name: "project name is rejected in production", domain: "cassocial", mode: "production"},
		{name: "overlay domain is always rejected", domain: "site.onion", mode: "development"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveFQDNForMode(test.domain, test.hostname, test.environmentHostname, nil, test.mode, "cassocial"); got != test.want {
				t.Fatalf("resolveFQDNForMode() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDiscoveredPublicIPsAreValidatedAndPreferredToLocalInterfaces(t *testing.T) {
	t.Cleanup(func() { SetDiscoveredPublicIPs(nil) })
	SetDiscoveredPublicIPs([]net.IP{
		net.ParseIP("8.8.4.4"),
		net.ParseIP("2001:4860:4860::8888"),
		net.ParseIP("100.64.0.1"),
		net.ParseIP("192.168.1.1"),
		net.ParseIP("127.0.0.1"),
	})
	got := resolveFQDNForMode("", "localhost", "", []net.Addr{
		&net.IPAddr{IP: net.ParseIP("1.1.1.1")},
	}, "production", ProjectName)
	if got != "2001:4860:4860::8888" {
		t.Fatalf("cached public IP resolver = %q, want discovered public IPv6", got)
	}
	if ips := DiscoveredPublicIPs(); len(ips) != 2 {
		t.Fatalf("cached public IPs = %v, want only two public addresses", ips)
	}
}

func TestInvalidFQDNEntriesRespectDevelopmentMode(t *testing.T) {
	if got := invalidFQDNEntriesForMode("cassocial,dev.local,invalid..host", "development", "cassocial"); !reflect.DeepEqual(got, []string{"invalid..host"}) {
		t.Fatalf("development invalid DOMAIN entries = %#v", got)
	}
	if got := invalidFQDNEntriesForMode("cassocial,dev.local", "production", "cassocial"); !reflect.DeepEqual(got, []string{"cassocial", "dev.local"}) {
		t.Fatalf("production invalid DOMAIN entries = %#v", got)
	}
}

func TestDetectPublicHostUsesFirstConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com,secondary.example.com")
	if got := DetectPublicHost(); got != "primary.example.com" {
		t.Fatalf("DetectPublicHost() = %q, want the first configured public domain", got)
	}
}

func TestInvalidFQDNEntriesWarnOnce(t *testing.T) {
	if got, want := invalidFQDNEntries("primary.example.com, site.onion, bad..example.com, , site.exit"), []string{"site.onion", "bad..example.com", "site.exit"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("invalidFQDNEntries() = %#v, want %#v", got, want)
	}
	if got := invalidFQDNEntries("primary.example.com,secondary.example.com"); len(got) != 0 {
		t.Fatalf("valid DOMAIN entries marked invalid: %#v", got)
	}

	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	var warning sync.Once
	warnInvalidFQDN("primary.example.com,bad..example.com", &warning)
	warnInvalidFQDN("site.exit", &warning)
	if got := strings.Count(output.String(), "WARN: invalid DOMAIN entries were ignored"); got != 1 {
		t.Fatalf("invalid DOMAIN warning count = %d, want 1", got)
	}
}

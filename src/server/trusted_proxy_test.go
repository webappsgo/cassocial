package server

import (
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestClientIPTrustGateAndChainWalk(t *testing.T) {
	ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0")
	t.Cleanup(func() { ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })

	direct := httptest.NewRequest("GET", "/", nil)
	direct.RemoteAddr = "203.0.113.9:8080"
	direct.Header.Set("X-Forwarded-For", "198.51.100.4")
	if got := ClientIP(direct); got != "203.0.113.9" {
		t.Fatalf("untrusted peer forwarded IP = %q, want peer IP", got)
	}

	proxied := httptest.NewRequest("GET", "/", nil)
	proxied.RemoteAddr = "10.0.0.2:8080"
	proxied.Header.Set("X-Forwarded-For", "203.0.113.8, 10.0.0.1")
	if got := ClientIP(proxied); got != "203.0.113.8" {
		t.Fatalf("trusted proxy client IP = %q, want 203.0.113.8", got)
	}
}

func TestClientIPAdditionalProxyCIDR(t *testing.T) {
	ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24"}}, "0.0.0.0")
	t.Cleanup(func() { ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "198.51.100.12:8443"
	request.Header.Set("X-Real-IP", "203.0.113.17")
	if got := ClientIP(request); got != "203.0.113.17" {
		t.Fatalf("allow-listed proxy client IP = %q, want 203.0.113.17", got)
	}
}

func TestTrustedProxyUsesListenAddressSubnetForIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name        string
		listen      string
		peer        string
		wantTrusted bool
		wantPrefix  string
	}{
		{name: "IPv4 same /24", listen: "198.51.100.10", peer: "198.51.100.200:443", wantTrusted: true, wantPrefix: "198.51.100.0/24"},
		{name: "IPv6 same /64", listen: "2001:db8:1:2::10", peer: "[2001:db8:1:2::20]:443", wantTrusted: true, wantPrefix: "2001:db8:1:2::/64"},
		{name: "IPv6 outside /64", listen: "2001:db8:1:2::10", peer: "[2001:db8:1:3::20]:443", wantTrusted: false, wantPrefix: "2001:db8:1:2::/64"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ConfigureTrustedProxies(config.TrustedProxiesConfig{}, test.listen)
			t.Cleanup(func() { ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
			if got := isTrustedPeer(test.peer); got != test.wantTrusted {
				t.Fatalf("isTrustedPeer(%q) = %t, want %t", test.peer, got, test.wantTrusted)
			}
			prefix, err := netip.ParsePrefix(test.wantPrefix)
			if err != nil {
				t.Fatal(err)
			}
			for _, got := range TrustedProxyPrefixes() {
				if got == prefix {
					return
				}
			}
			t.Fatalf("TrustedProxyPrefixes() does not include %s", prefix)
		})
	}
}

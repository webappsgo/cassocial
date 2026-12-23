package handler

import "testing"

func TestDNSProviderOptionsUsesCanonicalRFC2136Name(t *testing.T) {
	rfc2136Count := 0
	for _, provider := range dnsProviderOptions() {
		if provider == "rfc2136" {
			rfc2136Count++
		}
		if provider == "dnsupdate" {
			t.Fatal("DNS provider options include the legacy dnsupdate alias")
		}
	}
	if rfc2136Count != 1 {
		t.Errorf("canonical rfc2136 option count = %d, want exactly one", rfc2136Count)
	}
}

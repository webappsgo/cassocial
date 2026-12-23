package server

import (
	"net/netip"
	"testing"
)

func TestAllowlistLookupMatchesMostSpecificIPPrefix(t *testing.T) {
	lookup := NewAllowlistLookup()
	entries := []AllowlistEntry{
		{CIDR: "192.0.2.0/24", Description: "network", AddedBy: "config"},
		{CIDR: "192.0.2.32/27", Description: "office", AddedBy: "admin"},
		{CIDR: "2001:db8::/32", Description: "IPv6 network", AddedBy: "config"},
		{CIDR: "2001:db8::1", Description: "monitor", AddedBy: "admin"},
	}
	if err := lookup.Load(entries); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		address, wantCIDR string
	}{
		{"192.0.2.40", "192.0.2.32/27"},
		{"192.0.2.200", "192.0.2.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::2", "2001:db8::/32"},
	} {
		matched := lookup.Match(netip.MustParseAddr(test.address))
		if matched == nil || matched.CIDR != test.wantCIDR {
			t.Errorf("Match(%s) = %#v, want CIDR %s", test.address, matched, test.wantCIDR)
		}
	}
	if lookup.Count() != len(entries) {
		t.Fatalf("Count() = %d, want %d", lookup.Count(), len(entries))
	}
}

func TestAllowlistLookupLoadIsAtomicAndCanonicalizes(t *testing.T) {
	lookup := NewAllowlistLookup()
	if err := lookup.Load([]AllowlistEntry{{CIDR: "192.0.2.88/24", Description: "range"}}); err != nil {
		t.Fatal(err)
	}
	if got := lookup.Match(netip.MustParseAddr("192.0.2.1")); got == nil || got.CIDR != "192.0.2.0/24" {
		t.Fatalf("canonical match = %#v", got)
	}
	if err := lookup.Load([]AllowlistEntry{{CIDR: "invalid", Description: "bad"}}); err == nil {
		t.Fatal("Load accepted an invalid prefix")
	}
	if !lookup.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("failed Load replaced the active allowlist")
	}
	if _, err := CanonicalAllowlistCIDR("::ffff:192.0.2.1"); err == nil {
		t.Fatal("accepted an IPv4-mapped IPv6 address")
	}
}

func TestAllowlistLookupSkipsBroadPrefixes(t *testing.T) {
	lookup := NewAllowlistLookup()
	if err := lookup.Load([]AllowlistEntry{
		{CIDR: "0.0.0.0/0", Description: "too broad"},
		{CIDR: "2001:db8::/15", Description: "too broad"},
		{CIDR: "192.0.2.0/24", Description: "supported"},
	}); err != nil {
		t.Fatal(err)
	}
	if lookup.Count() != 1 || lookup.Contains(netip.MustParseAddr("198.51.100.10")) || lookup.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatalf("broad prefixes were not skipped: count=%d", lookup.Count())
	}
}

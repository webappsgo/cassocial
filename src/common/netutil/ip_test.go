package netutil

import (
	"net/netip"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	for _, value := range []string{
		"0.1.2.3",
		"100.64.0.0",
		"100.127.255.255",
		"127.0.0.1",
		"10.0.0.1",
		"169.254.1.1",
		"192.0.0.8",
		"192.0.0.170",
		"192.0.2.1",
		"192.88.99.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"240.1.2.3",
		"::1",
		"fc00::1",
		"64:ff9b:1::1",
		"100::1",
		"100:0:0:1::1",
		"2001:2::1",
		"2001:db8::1",
		"2002::1",
		"3fff::1",
		"5f00::1",
	} {
		address := netip.MustParseAddr(value)
		if IsPublicIP(address) {
			t.Errorf("IsPublicIP(%s) = true; want false", value)
		}
	}
	for _, value := range []string{
		"100.63.255.255",
		"100.128.0.0",
		"8.8.8.8",
		"192.0.0.9",
		"192.0.0.10",
		"192.31.196.1",
		"2001:1::1",
		"2001:1::2",
		"2001:1::3",
		"2001:3::1",
		"2001:4:112::1",
		"2001:20::1",
		"2001:30::1",
		"2606:4700:4700::1111",
	} {
		address := netip.MustParseAddr(value)
		if !IsPublicIP(address) {
			t.Errorf("IsPublicIP(%s) = false; want true", value)
		}
	}
}

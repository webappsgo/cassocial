package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestCanonicalBlockTarget(t *testing.T) {
	tests := []struct{ input, ip, cidr string }{
		{"192.0.2.8", "192.0.2.8", "192.0.2.8/32"},
		{"2001:db8::1", "2001:db8::1", "2001:db8::1/128"},
		{"192.0.2.129/24", "192.0.2.0", "192.0.2.0/24"},
	}
	for _, test := range tests {
		ip, cidr, _, err := canonicalBlockTarget(test.input)
		if err != nil || ip != test.ip || cidr != test.cidr {
			t.Errorf("canonicalBlockTarget(%q) = (%q, %q, %v)", test.input, ip, cidr, err)
		}
	}
	if _, _, _, err := canonicalBlockTarget("192.0.2.1/33"); err == nil {
		t.Fatal("invalid prefix was accepted")
	}
}

func TestIPBlockManagerEscalationAndExpiry(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager := NewIPBlockManager(db)
	manager.Now = func() time.Time { return now }
	for index, expected := range []time.Duration{time.Hour, 4 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour} {
		block, alert, err := manager.BlockAutomatically(context.Background(), "192.0.2.9", "brute_force")
		if err != nil {
			t.Fatal(err)
		}
		if got := block.ExpiresAt.Sub(now); got != expected {
			t.Errorf("offense %d duration = %s, want %s", index+1, got, expected)
		}
		if alert != (index == 3) {
			t.Errorf("offense %d alert = %t", index+1, alert)
		}
		removed, err := manager.Unblock(context.Background(), block.IP, "system", "test")
		if err != nil {
			t.Fatal(err)
		}
		if !removed {
			t.Fatalf("offense %d block %s was not active during release", index+1, block.CIDR)
		}
		now = now.Add(time.Minute)
	}
	blocked, err := manager.IsBlocked("192.0.2.9")
	if err != nil || blocked {
		t.Errorf("expected released block; blocked=%t err=%v", blocked, err)
	}
	manager.Allowlisted = func(ip netip.Addr) bool { return ip.Is4() && ip.String() == "192.0.2.9" }
	if block, created, err := manager.BlockAutomatically(context.Background(), "192.0.2.9", "brute_force"); err != nil || created || block != nil {
		t.Errorf("allowlisted source was blocked: block=%v created=%t err=%v", block, created, err)
	}
}

func TestIPBlockManagerHonorsAutomaticPolicy(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager := NewIPBlockManager(db)
	manager.Configure(false, true, time.Minute, time.Hour)
	if block, created, err := manager.BlockAutomatically(context.Background(), "192.0.2.10", "brute_force"); err != nil || created || block != nil {
		t.Fatalf("disabled automatic policy created block=%v created=%t err=%v", block, created, err)
	}
	manager.Configure(true, false, 2*time.Minute, 3*time.Minute)
	block, _, err := manager.BlockAutomatically(context.Background(), "192.0.2.10", "brute_force")
	if err != nil {
		t.Fatal(err)
	}
	if got := block.ExpiresAt.Sub(block.BlockedAt); got != 2*time.Minute {
		t.Fatalf("first block duration = %s, want 2m", got)
	}
}

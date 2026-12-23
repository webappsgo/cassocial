package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type allowlistContextKey struct{}

// AllowlistEntry is a trusted address or network with its operator-provided reason.
type AllowlistEntry struct {
	ID          string    `json:"id,omitempty"`
	CIDR        string    `json:"cidr"`
	Description string    `json:"description"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

type allowlistNode struct {
	children [2]*allowlistNode
	entry    *AllowlistEntry
}

// AllowlistLookup matches IPv4/IPv6 prefixes in O(address bits) time.
type AllowlistLookup struct {
	mu    sync.RWMutex
	ipv4  *allowlistNode
	ipv6  *allowlistNode
	count int
}

func NewAllowlistLookup() *AllowlistLookup { return &AllowlistLookup{} }

// Load validates and atomically replaces the active list.
func (lookup *AllowlistLookup) Load(entries []AllowlistEntry) error {
	ipv4, ipv6 := &allowlistNode{}, &allowlistNode{}
	count := 0
	broadWarning := false
	for _, entry := range entries {
		prefix, err := allowlistPrefix(entry.CIDR)
		if err != nil {
			return err
		}
		if strings.TrimSpace(entry.Description) == "" {
			return fmt.Errorf("allowlist description must not be empty")
		}
		minimumBits := 8
		minimumBits6 := 16
		if prefix.Addr().Is6() {
			minimumBits = minimumBits6
		}
		if prefix.Bits() < minimumBits {
			if !broadWarning {
				log.Printf("warning: broad IP allowlist prefixes (/0 through /7 IPv4, /0 through /15 IPv6) are ignored")
				broadWarning = true
			}
			continue
		}
		root := ipv6
		if prefix.Addr().Is4() {
			root = ipv4
		}
		node := root
		address := prefix.Addr().As16()
		if prefix.Addr().Is4() {
			v4 := prefix.Addr().As4()
			address = [16]byte{}
			copy(address[12:], v4[:])
		}
		startBit := 0
		if prefix.Addr().Is4() {
			startBit = 96
		}
		for bit := 0; bit < prefix.Bits(); bit++ {
			index := (address[(startBit+bit)/8] >> (7 - uint((startBit+bit)%8))) & 1
			if node.children[index] == nil {
				node.children[index] = &allowlistNode{}
			}
			node = node.children[index]
		}
		copyEntry := entry
		copyEntry.CIDR = prefix.String()
		node.entry = &copyEntry
		count++
	}
	lookup.mu.Lock()
	lookup.ipv4, lookup.ipv6, lookup.count = ipv4, ipv6, count
	lookup.mu.Unlock()
	return nil
}

// Match returns the most-specific matching entry.
func (lookup *AllowlistLookup) Match(address netip.Addr) *AllowlistEntry {
	if !address.IsValid() {
		return nil
	}
	address = address.Unmap()
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	node := lookup.ipv6
	bytes := address.As16()
	startBit := 0
	bitCount := 128
	if address.Is4() {
		node = lookup.ipv4
		v4 := address.As4()
		bytes = [16]byte{}
		copy(bytes[12:], v4[:])
		startBit, bitCount = 96, 32
	}
	var matched *AllowlistEntry
	if node != nil && node.entry != nil {
		matched = node.entry
	}
	for bit := 0; node != nil && bit < bitCount; bit++ {
		index := (bytes[(startBit+bit)/8] >> (7 - uint((startBit+bit)%8))) & 1
		node = node.children[index]
		if node != nil && node.entry != nil {
			matched = node.entry
		}
	}
	if matched == nil {
		return nil
	}
	copyEntry := *matched
	return &copyEntry
}

func (lookup *AllowlistLookup) Contains(address netip.Addr) bool { return lookup.Match(address) != nil }

func (lookup *AllowlistLookup) Count() int {
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	return lookup.count
}

func allowlistPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("allowlist prefix %q must use a native IPv4 or IPv6 address", value)
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid allowlist address or CIDR %q", value)
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// CanonicalAllowlistCIDR validates and normalizes an address or prefix for storage.
func CanonicalAllowlistCIDR(value string) (string, error) {
	prefix, err := allowlistPrefix(value)
	if err != nil {
		return "", err
	}
	return prefix.String(), nil
}

// WithAllowlisted marks a request after the client IP matches a trusted entry.
func WithAllowlisted(ctx context.Context) context.Context {
	return context.WithValue(ctx, allowlistContextKey{}, true)
}

// IsAllowlisted reports the middleware's trusted-IP decision.
func IsAllowlisted(ctx context.Context) bool {
	allowlisted, _ := ctx.Value(allowlistContextKey{}).(bool)
	return allowlisted
}

// AllowlistMiddleware marks requests from configured IPs without bypassing authentication.
func AllowlistMiddleware(lookup *AllowlistLookup) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			address, err := netip.ParseAddr(ClientIP(r))
			if err == nil && lookup != nil && lookup.Contains(address) {
				r = r.WithContext(WithAllowlisted(r.Context()))
			}
			next.ServeHTTP(w, r)
		})
	}
}

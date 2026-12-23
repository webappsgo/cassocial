package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

var trustedProxyState = struct {
	sync.RWMutex
	additional []string
	listenAddr string
	header     string
	resolved   []netip.Prefix
	refreshed  time.Time
}{header: "auto"}

// ConfigureTrustedProxies installs the proxy allow-list used by request helpers.
func ConfigureTrustedProxies(cfg config.TrustedProxiesConfig, listenAddress string) {
	trustedProxyState.Lock()
	trustedProxyState.additional = append([]string(nil), cfg.Additional...)
	trustedProxyState.listenAddr = listenAddress
	trustedProxyState.header = strings.ToLower(strings.TrimSpace(cfg.ClientIPHeader))
	if trustedProxyState.header == "" {
		trustedProxyState.header = "auto"
	}
	trustedProxyState.refreshed = time.Time{}
	trustedProxyState.Unlock()
	refreshTrustedProxyDNS()
}

func refreshTrustedProxyDNS() {
	trustedProxyState.RLock()
	if time.Since(trustedProxyState.refreshed) < 5*time.Minute {
		trustedProxyState.RUnlock()
		return
	}
	entries := append([]string(nil), trustedProxyState.additional...)
	trustedProxyState.RUnlock()

	var prefixes []netip.Prefix
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if address, err := netip.ParseAddr(entry); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()))
			continue
		}
		if ips, err := net.LookupIP(entry); err == nil {
			for _, ip := range ips {
				address, ok := netip.AddrFromSlice(ip)
				if !ok {
					continue
				}
				address = address.Unmap()
				prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	trustedProxyState.Lock()
	trustedProxyState.resolved = prefixes
	trustedProxyState.refreshed = time.Now()
	trustedProxyState.Unlock()
}

// TrustedProxyPrefixes returns the currently resolved trusted peer ranges.
func TrustedProxyPrefixes() []netip.Prefix {
	refreshTrustedProxyDNS()
	trustedProxyState.RLock()
	defer trustedProxyState.RUnlock()
	result := append([]netip.Prefix(nil), trustedProxyState.resolved...)
	if prefix, ok := listenProxyPrefix(trustedProxyState.listenAddr); ok {
		result = append(result, prefix)
	}
	return result
}

func listenProxyPrefix(listenAddress string) (netip.Prefix, bool) {
	listen := requestAddress(listenAddress)
	if !listen.IsValid() || listen.IsUnspecified() {
		return netip.Prefix{}, false
	}
	listen = listen.Unmap()
	bits := 64
	if listen.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(listen, bits).Masked(), true
}

func isTrustedPeer(remoteAddr string) bool {
	refreshTrustedProxyDNS()
	address := requestAddress(remoteAddr)
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return true
	}
	trustedProxyState.RLock()
	defer trustedProxyState.RUnlock()
	for _, prefix := range trustedProxyState.resolved {
		if prefix.Contains(address) {
			return true
		}
	}
	if prefix, ok := listenProxyPrefix(trustedProxyState.listenAddr); ok {
		return prefix.Contains(address)
	}
	return false
}

// IsTrustedProxyRequest reports whether forwarding headers on the request may
// be used to derive public request URLs.
func IsTrustedProxyRequest(r *http.Request) bool {
	return r != nil && isTrustedPeer(r.RemoteAddr)
}

func requestAddress(value string) netip.Addr {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = strings.Trim(value, "[]")
	}
	address, _ := netip.ParseAddr(host)
	return address
}

// ClientIP resolves the client address only when the immediate TCP peer is trusted.
func ClientIP(r *http.Request) string {
	if IsI2PRequest(r.Context()) {
		return "i2p-global"
	}
	peer := requestAddress(r.RemoteAddr)
	if !peer.IsValid() {
		return r.RemoteAddr
	}
	if !isTrustedPeer(r.RemoteAddr) {
		return peer.Unmap().String()
	}
	trustedProxyState.RLock()
	header := trustedProxyState.header
	trustedProxyState.RUnlock()
	var chain []string
	if header == "auto" || header == "x-forwarded-for" {
		if value := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); value != "" {
			chain = append(chain, strings.Split(value, ",")...)
		}
	}
	if len(chain) == 0 && (header == "auto" || header == "forwarded") {
		chain = append(chain, forwardedForValues(r.Header.Get("Forwarded"))...)
	}
	if len(chain) == 0 {
		for _, name := range []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"} {
			if header != "auto" && header != strings.ToLower(name) {
				continue
			}
			if value := strings.TrimSpace(r.Header.Get(name)); value != "" {
				chain = []string{value}
				break
			}
		}
	}
	current := peer.Unmap()
	for i := len(chain) - 1; i >= 0 && len(chain)-i <= 32; i-- {
		candidate := requestAddress(strings.TrimSpace(chain[i]))
		if !candidate.IsValid() {
			break
		}
		if !isTrustedPeer(current.String()) {
			break
		}
		current = candidate.Unmap()
	}
	return current.String()
}

func forwardedForValues(value string) []string {
	var result []string
	for _, element := range strings.Split(value, ",") {
		for _, parameter := range strings.Split(element, ";") {
			key, val, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.EqualFold(key, "for") {
				result = append(result, strings.Trim(strings.TrimSpace(val), `"`))
				break
			}
		}
	}
	return result
}

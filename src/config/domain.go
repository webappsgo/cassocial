package config

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ProjectName is embedded from IDEA.md by the Makefile linker flags.
var ProjectName = "cassocial"

// ProjectDocsURL is the canonical public documentation location while no hosted docs site answers.
const ProjectDocsURL = "https://github.com/webappsgo/cassocial/tree/main/docs"

// ProjectDescription mirrors IDEA.md's project description for runtime fallback copy.
const ProjectDescription = "Cassocial is a self-hosted, open-source link aggregator and social profile platform."

var discoveredIPs struct {
	sync.RWMutex
	values []netip.Addr
}

var normalizedDomainLog sync.Map

// NormalizeDomainEntry cleans a DOMAIN hostname before validation.
func NormalizeDomainEntry(value string) (string, bool, error) {
	original := strings.TrimSpace(value)
	if original == "" {
		return "", original != value, nil
	}
	host := original
	lower := strings.ToLower(original)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(original)
		if err != nil || parsed.User != nil || (strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https") {
			return "", false, fmt.Errorf("DOMAIN entry is malformed or contains userinfo")
		}
		host = parsed.Hostname()
	} else {
		if strings.Contains(original, "://") || strings.Contains(original, "@") {
			return "", false, fmt.Errorf("DOMAIN entry has an unsupported scheme or userinfo")
		}
		for _, separator := range []string{"/", "?", "#"} {
			if index := strings.Index(host, separator); index >= 0 {
				host = host[:index]
			}
		}
		if strings.Count(host, ":") == 1 {
			var port string
			host, port, _ = strings.Cut(host, ":")
			portNumber, portErr := strconv.Atoi(port)
			if portErr != nil || portNumber < 1 || portNumber > 65535 {
				return "", false, fmt.Errorf("DOMAIN entry has an invalid port")
			}
		} else if strings.Contains(host, ":") {
			return "", false, fmt.Errorf("DOMAIN entry is not a hostname")
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false, fmt.Errorf("DOMAIN entry is empty after normalization")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", false, fmt.Errorf("DOMAIN entry is not valid IDNA: %w", err)
	}
	return ascii, ascii != original, nil
}

// NormalizeDomainList cleans entries and removes duplicates while preserving order.
func NormalizeDomainList(value string) []string {
	entries := make([]string, 0)
	seen := make(map[string]struct{})
	for _, raw := range strings.Split(value, ",") {
		host, changed, err := NormalizeDomainEntry(raw)
		if err != nil || host == "" {
			continue
		}
		if changed {
			message := strings.TrimSpace(raw) + "\x00" + host
			if _, loaded := normalizedDomainLog.LoadOrStore(message, struct{}{}); !loaded {
				log.Printf("INFO: normalized DOMAIN entry %q to %q", strings.TrimSpace(raw), host)
			}
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		entries = append(entries, host)
	}
	return entries
}

// SetDiscoveredPublicIPs atomically replaces the last-good public-IP snapshot.
func SetDiscoveredPublicIPs(values []net.IP) {
	parsed := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		ip, ok := netip.AddrFromSlice(value)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !netutil.IsPublicIP(ip) {
			continue
		}
		parsed = append(parsed, ip)
	}
	sort.Slice(parsed, func(i, j int) bool {
		if parsed[i].Is6() != parsed[j].Is6() {
			return parsed[i].Is6()
		}
		return parsed[i].Less(parsed[j])
	})
	discoveredIPs.Lock()
	discoveredIPs.values = parsed
	discoveredIPs.Unlock()
}

// DiscoveredPublicIPs returns a copy of the last-good public-IP snapshot.
func DiscoveredPublicIPs() []net.IP {
	discoveredIPs.RLock()
	defer discoveredIPs.RUnlock()
	values := make([]net.IP, 0, len(discoveredIPs.values))
	for _, value := range discoveredIPs.values {
		values = append(values, net.IP(value.AsSlice()))
	}
	return values
}

// IsValidFQDN validates a production DNS name with a recognized public suffix.
func IsValidFQDN(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || net.ParseIP(value) != nil {
		return false
	}
	return validPublicSuffixName(value)
}

// IsValidFQDNForMode applies strict public DNS validation in production and
// permits only the documented local names in development.
func IsValidFQDNForMode(value, mode, projectName string) bool {
	value = strings.TrimSpace(strings.TrimSuffix(value, "."))
	if mode != "development" {
		return IsValidFQDN(value)
	}
	if value == "" || net.ParseIP(value) != nil {
		return false
	}
	host := strings.ToLower(value)
	if host == "localhost" || host == "dev.local" || host == "app.test" || host == "staging.internal" || (projectName != "" && host == strings.ToLower(projectName)) {
		return true
	}
	return validPublicSuffixName(value)
}

func validPublicSuffixName(value string) bool {
	if strings.ContainsAny(value, ":/@?#") {
		return false
	}
	value = strings.TrimSuffix(value, ".")
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || !validTrustedProxyEntry(ascii) {
		return false
	}
	if _, icann := publicsuffix.PublicSuffix(ascii); !icann {
		return false
	}
	_, err = publicsuffix.EffectiveTLDPlusOne(ascii)
	return err == nil
}

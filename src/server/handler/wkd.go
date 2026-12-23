package handler

import (
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
)

var openPGPWKDEncoding = base32.NewEncoding("ybndrfg8ejkmcpqxot1uwisza345h769").WithPadding(base32.NoPadding)

// openPGPWKDHash uses the protocol-required SHA-1 identifier, never an integrity check.
func openPGPWKDHash(localPart string) string {
	local := []byte(localPart)
	for index, value := range local {
		if value >= 'A' && value <= 'Z' {
			local[index] = value + ('a' - 'A')
		}
	}
	digest := sha1.Sum(local)
	return openPGPWKDEncoding.EncodeToString(digest[:])
}

func (rt *Router) exportWellKnownPGPWKDKey(w http.ResponseWriter, r *http.Request) {
	localPart, domain, ok := rt.wellKnownPGPContactHost(r)
	if !ok || subtle.ConstantTimeCompare([]byte(r.PathValue("hash")), []byte(openPGPWKDHash(localPart))) != 1 {
		rt.logWellKnownPGPOutcome(r, "key", "rejected", domain)
		http.NotFound(w, r)
		return
	}
	key, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir)
	if err != nil {
		rt.logWellKnownPGPOutcome(r, "key", "unavailable", domain)
		http.NotFound(w, r)
		return
	}
	rt.logWellKnownPGPOutcome(r, "key", "accepted", domain)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(key)
	}
}

func (rt *Router) exportWellKnownPGPWKDPolicy(w http.ResponseWriter, r *http.Request) {
	_, domain, ok := rt.wellKnownPGPContactHost(r)
	if !ok {
		rt.logWellKnownPGPOutcome(r, "policy", "rejected", domain)
		http.NotFound(w, r)
		return
	}
	if _, err := service.ExportPGPPublicKey(rt.cfg.ConfigDir); err != nil {
		rt.logWellKnownPGPOutcome(r, "policy", "unavailable", domain)
		http.NotFound(w, r)
		return
	}
	rt.logWellKnownPGPOutcome(r, "policy", "accepted", domain)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
}

func (rt *Router) wellKnownPGPContactHost(r *http.Request) (string, string, bool) {
	address, err := mail.ParseAddress(strings.TrimSpace(rt.cfg.Server.Contact.Security.Email))
	if err != nil {
		return "", "", false
	}
	at := strings.LastIndex(address.Address, "@")
	if at < 1 || at == len(address.Address)-1 {
		return "", "", false
	}
	localPart := address.Address[:at]
	domain := strings.ToLower(strings.TrimSuffix(address.Address[at+1:], "."))
	requestHost := r.Host
	if host, _, err := net.SplitHostPort(requestHost); err == nil {
		requestHost = host
	}
	requestHost = strings.ToLower(strings.TrimSuffix(strings.Trim(requestHost, "[]"), "."))
	origins := rt.publicRequestOrigins(r)
	if len(origins) == 0 || requestHost != domain {
		return "", "", false
	}
	origin, err := url.Parse(origins[0])
	if err != nil || !strings.EqualFold(origin.Hostname(), domain) {
		return "", "", false
	}
	return localPart, domain, true
}

func (rt *Router) logWellKnownPGPOutcome(r *http.Request, action, outcome, domain string) {
	if rt.logger != nil {
		rt.logger.LogAuditSource("", "wellknown.openpgpkey."+action, "/.well-known/openpgpkey", "public", map[string]any{
			"outcome": outcome,
			"domain":  domain,
			"source":  server.ClientIP(r),
		})
	}
}

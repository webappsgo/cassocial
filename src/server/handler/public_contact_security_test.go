package handler

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestPublicContactSecurityAndSingleUseTokens(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	secret, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatalf("create installation secret: %v", err)
	}
	defer wipeContactBytes(secret)
	contact := &PublicContact{
		db: db,
		cfg: &config.Config{Server: config.ServerConfig{
			Contact: config.ContactConfig{Admin: config.ContactRoleConfig{Email: "admin@example.invalid"}},
			Pages: config.PagesConfig{Contact: config.PublicContactConfig{
				Antispam: config.ContactAntispamConfig{
					MinFillSeconds: 3, MaxAgeSeconds: 300, ReviewMinSeconds: 2, ReviewMaxSeconds: 900,
				},
			}},
		}},
		installationSecret: secret,
		used:               map[string]time.Time{},
	}
	currentWindow := now.Unix() / 172800
	currentID := contact.securityID(currentWindow)
	if window, ok := contact.validSecurityID(currentID, now); !ok || window != currentWindow {
		t.Fatalf("current security ID = (%d, %t), want (%d, true)", window, ok, currentWindow)
	}
	previousID := contact.securityID(currentWindow - 1)
	if window, ok := contact.validSecurityID(previousID, now); !ok || window != currentWindow-1 {
		t.Fatalf("previous security ID = (%d, %t), want (%d, true)", window, ok, currentWindow-1)
	}
	if _, ok := contact.validSecurityID("invalid", now); ok {
		t.Fatal("invalid security ID was accepted")
	}
	if got := contact.securityURL(); got == "" || got[:len("/server/contact?security_id=")] != "/server/contact?security_id=" {
		t.Fatalf("security URL = %q", got)
	}
	if got := contact.securityEmail(); got != "admin@example.invalid" {
		t.Fatalf("fallback security email = %q", got)
	}

	formToken, err := contact.formToken(now.Add(-5 * time.Second))
	if err != nil {
		t.Fatalf("create form token: %v", err)
	}
	if !contact.verifyFormToken(formToken, now) {
		t.Fatal("valid form token was rejected")
	}
	if contact.verifyFormToken(formToken, now) {
		t.Fatal("form token replay was accepted")
	}
	if contact.verifyFormToken(formToken+"x", now) {
		t.Fatal("tampered form token was accepted")
	}

	claims := contactReviewToken{Issued: now.Add(-5 * time.Second).Unix(), Nonce: "review-nonce", FieldHash: "field-hash"}
	reviewToken := contact.reviewToken(claims)
	if got, ok := contact.verifyReviewToken(reviewToken, now); !ok || got.Nonce != claims.Nonce || got.FieldHash != claims.FieldHash {
		t.Fatalf("valid review token = (%#v, %t)", got, ok)
	}
	if _, ok := contact.verifyReviewToken(reviewToken, now); ok {
		t.Fatal("review token replay was accepted")
	}
	if _, ok := contact.verifyReviewToken(reviewToken+"x", now); ok {
		t.Fatal("tampered review token was accepted")
	}
	if hashContactFields(contactFields{"subject": "same", "form_token": "first"}) != hashContactFields(contactFields{"subject": "same", "form_token": "second"}) {
		t.Fatal("form token metadata changed the reviewed contact fields hash")
	}
}

func TestPublicContactSameOriginUsesCanonicalOriginAndRejectsInvalidOriginURLs(t *testing.T) {
	contact := &PublicContact{}
	tests := []struct {
		name       string
		requestURL string
		origin     string
		referer    string
		fetchSite  string
		want       bool
	}{
		{name: "default HTTPS port", requestURL: "https://example.invalid/contact", origin: "https://EXAMPLE.invalid:443", want: true},
		{name: "same-site referer path", requestURL: "https://example.invalid/contact", referer: "https://example.invalid/preferences?tab=privacy", want: true},
		{name: "different scheme", requestURL: "https://example.invalid/contact", origin: "http://example.invalid", want: false},
		{name: "different port", requestURL: "https://example.invalid:8443/contact", origin: "https://example.invalid", want: false},
		{name: "origin path", requestURL: "https://example.invalid/contact", origin: "https://example.invalid/attacker", want: false},
		{name: "origin user info", requestURL: "https://example.invalid/contact", origin: "https://attacker@example.invalid", want: false},
		{name: "origin query", requestURL: "https://example.invalid/contact", origin: "https://example.invalid/?next=attacker", want: false},
		{name: "cross-site fetch metadata", requestURL: "https://example.invalid/contact", origin: "https://example.invalid", fetchSite: "cross-site", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.requestURL, nil)
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.referer != "" {
				request.Header.Set("Referer", test.referer)
			}
			if test.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			if got := contact.sameOrigin(request); got != test.want {
				t.Fatalf("sameOrigin() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestPublicContactRandomHexReturnsEntropyErrors(t *testing.T) {
	if _, err := randomHexFrom(strings.NewReader(""), 1); !errors.Is(err, io.EOF) {
		t.Fatalf("randomHexFrom entropy error = %v, want EOF", err)
	}
	if _, err := randomHexFrom(strings.NewReader(""), -1); err == nil {
		t.Fatal("randomHexFrom accepted a negative byte count")
	}
}

func TestPublicResearcherKeyAddressRejectsPrivateAndLocalNetworks(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.2", "169.254.1.1", "100.64.0.1", "::1", "fd00::1"} {
		if publicResearcherAddress(net.ParseIP(value)) {
			t.Errorf("researcher key URL address %q was treated as public", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicResearcherAddress(net.ParseIP(value)) {
			t.Errorf("researcher key URL address %q was rejected", value)
		}
	}
}

func TestPublicContactAcceptsPreviousInstallationSecretHMACOnlyDuringGrace(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	previous := make([]byte, 32)
	current := make([]byte, 32)
	for index := range previous {
		previous[index] = byte(index + 1)
		current[index] = byte(255 - index)
	}
	defer wipeContactBytes(previous)
	defer wipeContactBytes(current)
	if err := db.PutAppSecretsAtomic(map[string]string{
		"installation_secret":                base64.StdEncoding.EncodeToString(current),
		"installation_secret_previous":       base64.StdEncoding.EncodeToString(previous),
		"installation_secret_previous_until": "2026-12-13T00:00:00Z",
	}); err != nil {
		t.Fatalf("store overlap secrets: %v", err)
	}
	contact := &PublicContact{db: db}
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	message := "contact-review|payload"
	oldSignature := macHex(previous, message)
	if !contact.validInstallationMAC(oldSignature, message, false, at) {
		t.Fatal("previous installation secret was not accepted during grace")
	}
	if err := db.SetAppSecret("installation_secret_previous_until", "2026-12-06T11:59:59Z"); err != nil {
		t.Fatal(err)
	}
	if contact.validInstallationMAC(oldSignature, message, false, at) {
		t.Fatal("previous installation secret was accepted after grace")
	}
}

package handler

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/notify"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server"
	serverService "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

type PublicContact struct {
	db                                *store.DB
	cfg                               *config.Config
	mailer                            *service.Mailer
	requestHosts                      func(*http.Request) []string
	installationSecret, encryptionKey []byte
	mutex                             sync.Mutex
	used                              map[string]time.Time
	requests                          map[string][]time.Time
	strikes                           map[string][]time.Time
	bans                              map[string]time.Time
	duplicates                        map[string]time.Time
	securityLog                       *log.Logger
}

type contactFields map[string]string
type contactDescriptor struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Required  bool   `json:"required"`
	MaxLength *int   `json:"max_length"`
}
type captchaDescriptor struct {
	Provider    string `json:"provider"`
	ID          string `json:"captcha_id"`
	Question    string `json:"question"`
	AnswerField string `json:"answer_field"`
}
type contactReview struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}
type contactReviewToken struct {
	Issued         int64  `json:"iat"`
	Nonce          string `json:"nonce"`
	FieldHash      string `json:"hash"`
	Dropped        bool   `json:"d,omitempty"`
	SecurityWindow int64  `json:"window,omitempty"`
	Type           string `json:"type"`
	Email          string `json:"email"`
	Subject        string `json:"subject"`
}

func NewPublicContact(db *store.DB, cfg *config.Config, mailer *service.Mailer) (*PublicContact, error) {
	installationSecret, err := db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		return nil, err
	}
	encryptionKey := cfg.Server.Security.EncryptionKey
	if len(encryptionKey) != 32 {
		return nil, fmt.Errorf("server.security.encryption_key must be generated before the server starts")
	}
	flow := &PublicContact{db: db, cfg: cfg, mailer: mailer, installationSecret: installationSecret, encryptionKey: encryptionKey, used: map[string]time.Time{}, requests: map[string][]time.Time{}, strikes: map[string][]time.Time{}, bans: map[string]time.Time{}, duplicates: map[string]time.Time{}}
	if cfg.LogDir != "" {
		file, err := os.OpenFile(filepath.Join(cfg.LogDir, "security.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		flow.securityLog = log.New(file, "", 0)
	}
	return flow, nil
}

func (p *PublicContact) securityEvent(format string, args ...any) {
	if p.securityLog != nil {
		p.securityLog.Printf(format, args...)
		return
	}
	log.Printf(format, args...)
}
func (p *PublicContact) logInvalidSecurityID(r *http.Request, id string) {
	digest := hashText(id)
	ua := strings.ReplaceAll(strings.ReplaceAll(r.UserAgent(), "\n", " "), "\r", " ")
	p.securityEvent(`{"event":"security.security_id_invalid","ip":%q,"user_agent":%q,"hash_prefix":%q}`, remoteIP(r), ua, digest[:8])
}
func (p *PublicContact) logContactBlocked(r *http.Request, reason string) {
	ip := remoteIP(r)
	p.securityEvent(`{"event":"contact.spam_blocked","reason":%q,"ip":%q}`, reason, ip)
	if !oneOf(reason, "honeypot", "captcha", "content", "markup", "duplicate", "origin", "replay", "review", "banned") {
		return
	}
	if strings.HasSuffix(strings.ToLower(r.Host), ".onion") || strings.HasSuffix(strings.ToLower(r.Host), ".i2p") {
		return
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	now := time.Now().UTC()
	window, err := time.ParseDuration(p.cfg.Server.Pages.Contact.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	values := p.strikes[ip][:0]
	for _, stamp := range p.strikes[ip] {
		if now.Sub(stamp) < window {
			values = append(values, stamp)
		}
	}
	values = append(values, now)
	p.strikes[ip] = values
	limit := p.cfg.Server.Pages.Contact.Antispam.Strikes
	if limit > 0 && len(values) >= limit {
		p.bans[ip] = now.Add(time.Duration(p.cfg.Server.Pages.Contact.Antispam.BanHours) * time.Hour)
	}
}
func (p *PublicContact) isBanned(ip string, now time.Time) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	until := p.bans[ip]
	if until.After(now) {
		return true
	}
	delete(p.bans, ip)
	return false
}

func randomHex(n int) (string, error) {
	return randomHexFrom(rand.Reader, n)
}

func randomHexFrom(reader io.Reader, n int) (string, error) {
	if n < 0 {
		return "", errors.New("random byte count cannot be negative")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func macHex(key []byte, text string) string {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}
func (p *PublicContact) installationMAC(text string) string {
	keys, err := serverService.InstallationSecretHMACKeys(p.db, time.Now().UTC())
	if err != nil || len(keys) == 0 {
		return ""
	}
	defer wipeContactBytes(keys[0])
	for index := 1; index < len(keys); index++ {
		defer wipeContactBytes(keys[index])
	}
	return macHex(keys[0], text)
}
func (p *PublicContact) validInstallationMAC(value, text string, truncated bool, now time.Time) bool {
	keys, err := serverService.InstallationSecretHMACKeys(p.db, now)
	if err != nil || len(keys) == 0 {
		return false
	}
	for _, key := range keys {
		expected := macHex(key, text)
		if truncated {
			expected = expected[:16]
		}
		if subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1 {
			for _, secret := range keys {
				wipeContactBytes(secret)
			}
			return true
		}
	}
	for _, key := range keys {
		wipeContactBytes(key)
	}
	return false
}
func hashText(text string) string { h := sha256.Sum256([]byte(text)); return hex.EncodeToString(h[:]) }
func (p *PublicContact) securityID(window int64) string {
	mac := p.installationMAC(fmt.Sprint(window))
	if len(mac) < 16 {
		return ""
	}
	return mac[:16]
}
func (p *PublicContact) securityURL() string {
	return "/server/contact?security_id=" + p.securityID(time.Now().UTC().Unix()/172800)
}
func (p *PublicContact) securityEmail() string {
	if p.cfg.Server.Contact.Security.Email != "" {
		return p.cfg.Server.Contact.Security.Email
	}
	return p.cfg.Server.Contact.Admin.Email
}
func (p *PublicContact) validSecurityID(id string, now time.Time) (int64, bool) {
	if len(id) != 16 {
		return 0, false
	}
	current := now.Unix() / 172800
	for _, window := range []int64{current, current - 1} {
		if p.validInstallationMAC(id, fmt.Sprint(window), true, now) {
			return window, true
		}
	}
	return 0, false
}
func (p *PublicContact) formToken(now time.Time) (string, error) {
	stamp := strconv.FormatInt(now.Unix(), 10)
	nonce, err := randomHex(16)
	if err != nil {
		return "", err
	}
	payload := stamp + "." + nonce
	return payload + "." + p.installationMAC("contact-form|"+stamp+"|"+nonce), nil
}
func (p *PublicContact) verifyFormToken(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix()-issued < int64(p.cfg.Server.Pages.Contact.Antispam.MinFillSeconds) || now.Unix()-issued > int64(p.cfg.Server.Pages.Contact.Antispam.MaxAgeSeconds) {
		return false
	}
	if !p.validInstallationMAC(parts[2], "contact-form|"+parts[0]+"|"+parts[1], false, now) {
		return false
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.prune(now)
	key := "f:" + parts[1]
	if _, ok := p.used[key]; ok {
		return false
	}
	p.used[key] = now.Add(time.Duration(p.cfg.Server.Pages.Contact.Antispam.MaxAgeSeconds) * time.Second)
	return true
}
func (p *PublicContact) reviewToken(value contactReviewToken) string {
	b, _ := json.Marshal(value)
	data := base64.RawURLEncoding.EncodeToString(b)
	return data + "." + p.installationMAC("contact-review|"+data)
}
func hashContactFields(fields contactFields) string {
	copyFields := contactFields{}
	for key, value := range fields {
		switch key {
		case "csrf_token", "form_token", "review_token", "captcha_id", "captcha_answer", "captcha_response", "security_id", "website", "step", "confirmed":
			continue
		}
		copyFields[key] = value
	}
	b, _ := json.Marshal(copyFields)
	return hashText(string(b))
}
func (p *PublicContact) verifyReviewToken(token string, now time.Time) (contactReviewToken, bool) {
	var value contactReviewToken
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return value, false
	}
	if !p.validInstallationMAC(parts[1], "contact-review|"+parts[0], false, now) {
		return value, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(b, &value) != nil {
		return value, false
	}
	age := now.Unix() - value.Issued
	if age < int64(p.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds) || age > int64(p.cfg.Server.Pages.Contact.Antispam.ReviewMaxSeconds) {
		return value, false
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.prune(now)
	key := "r:" + value.Nonce
	if _, ok := p.used[key]; ok {
		return value, false
	}
	p.used[key] = now.Add(time.Duration(p.cfg.Server.Pages.Contact.Antispam.ReviewMaxSeconds) * time.Second)
	return value, true
}
func (p *PublicContact) prune(now time.Time) {
	for key, until := range p.used {
		if !until.After(now) {
			delete(p.used, key)
		}
	}
	if len(p.used) > 50000 {
		for key := range p.used {
			delete(p.used, key)
			if len(p.used) <= 40000 {
				break
			}
		}
	}
	window, err := time.ParseDuration(p.cfg.Server.Pages.Contact.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	for key, values := range p.requests {
		kept := values[:0]
		for _, stamp := range values {
			if now.Sub(stamp) < window {
				kept = append(kept, stamp)
			}
		}
		if len(kept) == 0 {
			delete(p.requests, key)
		} else {
			p.requests[key] = kept
		}
	}
	for key, expiry := range p.duplicates {
		if !expiry.After(now) {
			delete(p.duplicates, key)
		}
	}
	for key, expiry := range p.bans {
		if !expiry.After(now) {
			delete(p.bans, key)
		}
	}
	for key, values := range p.strikes {
		kept := values[:0]
		for _, stamp := range values {
			if now.Sub(stamp) < window {
				kept = append(kept, stamp)
			}
		}
		if len(kept) == 0 {
			delete(p.strikes, key)
		} else {
			p.strikes[key] = kept
		}
	}
}

func (p *PublicContact) issueCaptcha(now time.Time) (captchaDescriptor, error) {
	a, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return captchaDescriptor{}, fmt.Errorf("generate captcha operand: %w", err)
	}
	b, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return captchaDescriptor{}, fmt.Errorf("generate captcha operand: %w", err)
	}
	x, y := int(a.Int64()+1), int(b.Int64()+1)
	op := "+"
	answer := x + y
	if y > x {
		x, y = y, x
	}
	subtract, err := randBool()
	if err != nil {
		return captchaDescriptor{}, fmt.Errorf("generate captcha operation: %w", err)
	}
	if subtract {
		op = "-"
		answer = x - y
	}
	id, err := randomHex(16)
	if err != nil {
		return captchaDescriptor{}, fmt.Errorf("generate captcha identifier: %w", err)
	}
	question := fmt.Sprintf("%d %s %d = ?", x, op, y)
	answerHash := p.installationMAC("captcha|" + id + "|" + strconv.Itoa(answer))
	if err := p.db.CreateCaptchaChallenge(id, answerHash, now.Add(10*time.Minute)); err != nil {
		return captchaDescriptor{}, err
	}
	return captchaDescriptor{Provider: "simple", ID: id, Question: question, AnswerField: "captcha_answer"}, nil
}
func randBool() (bool, error) {
	b := make([]byte, 1)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	return b[0]&1 == 1, nil
}
func (p *PublicContact) verifyCaptcha(id, answer string, now time.Time) bool {
	expected, err := p.db.ConsumeCaptchaChallenge(id, now)
	if err != nil {
		return false
	}
	return p.validInstallationMAC(expected, "captcha|"+id+"|"+strings.TrimSpace(answer), false, now)
}

func contactFieldsFor(kind string, security bool) []contactDescriptor {
	max := func(n int) *int { return &n }
	fields := []contactDescriptor{{"name", "text", true, max(100)}, {"email", "email", true, max(254)}}
	if security {
		fields = append(fields, contactDescriptor{"researcher_gpg", "textarea", false, max(16384)}, contactDescriptor{"affected_component", "select", true, max(255)}, contactDescriptor{"affected_component_other", "text", false, max(255)}, contactDescriptor{"affected_endpoint", "text", false, max(2048)}, contactDescriptor{"severity", "select", true, nil}, contactDescriptor{"summary", "text", true, max(200)}, contactDescriptor{"steps_to_reproduce", "textarea", true, max(10000)}, contactDescriptor{"impact", "textarea", true, max(5000)}, contactDescriptor{"suggested_fix", "textarea", false, max(5000)}, contactDescriptor{"cve_requested", "checkbox", false, nil}, contactDescriptor{"disclosure_days", "number", false, nil}, contactDescriptor{"credit_preference", "select", true, nil}, contactDescriptor{"credit_handle", "text", false, max(100)}, contactDescriptor{"coordinated_disclosure", "checkbox", true, nil})
		return fields
	}
	switch kind {
	case "abuse":
		fields = append(fields, contactDescriptor{"reported_url", "url", true, max(2048)}, contactDescriptor{"reason", "select", true, nil}, contactDescriptor{"subject", "text", true, max(200)}, contactDescriptor{"message", "textarea", true, max(5000)})
	case "dmca":
		fields = append(fields, contactDescriptor{"reported_url", "url", true, max(2048)}, contactDescriptor{"copyrighted_work", "textarea", true, max(2000)}, contactDescriptor{"good_faith", "checkbox", true, nil}, contactDescriptor{"accuracy", "checkbox", true, nil}, contactDescriptor{"signature", "text", true, max(100)}, contactDescriptor{"subject", "text", true, max(200)}, contactDescriptor{"message", "textarea", true, max(5000)})
	case "privacy":
		fields = append(fields, contactDescriptor{"request_kind", "select", true, nil}, contactDescriptor{"subject", "text", true, max(200)}, contactDescriptor{"message", "textarea", true, max(5000)})
	}
	return fields
}
func allowedContactTypes() []string { return []string{"abuse", "dmca", "privacy"} }

func (p *PublicContact) parseRequest(r *http.Request) (contactFields, error) {
	if r.ContentLength > 256*1024 {
		return nil, fmt.Errorf("body too large")
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 256*1024)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		limited := io.LimitReader(r.Body, 256*1024)
		var fields map[string]any
		if err := json.NewDecoder(limited).Decode(&fields); err != nil {
			return nil, err
		}
		out := contactFields{}
		for k, v := range fields {
			switch value := v.(type) {
			case string:
				out[k] = value
			case bool:
				if value {
					out[k] = "true"
				} else {
					out[k] = "false"
				}
			case float64:
				out[k] = strconv.FormatFloat(value, 'f', -1, 64)
			default:
				return nil, fmt.Errorf("invalid field")
			}
		}
		return out, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	out := contactFields{}
	for key, values := range r.PostForm {
		if len(values) > 1 {
			return nil, fmt.Errorf("repeated field")
		}
		if len(values) > 0 {
			out[key] = values[0]
		}
	}
	return out, nil
}

func (p *PublicContact) validateShape(fields contactFields, security bool) error {
	typeName := fields["type"]
	allowed := map[string]bool{"step": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "website": true, "review_token": true, "confirmed": true, "security_id": true, "type": true}
	for _, descriptor := range contactFieldsFor(typeName, security) {
		allowed[descriptor.Name] = true
	}
	allowed["csrf_token"] = true
	for key, value := range fields {
		if !allowed[key] {
			return fmt.Errorf("unknown field: %s", key)
		}
		if !utf8.ValidString(value) || len(value) > 256*1024 {
			return fmt.Errorf("invalid field")
		}
		for _, r := range value {
			if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || isContactFormatControl(r) {
				return fmt.Errorf("invalid field")
			}
		}
	}
	for _, name := range []string{"name", "email", "subject", "summary"} {
		if strings.ContainsAny(fields[name], "\r\n\x00") {
			return fmt.Errorf("invalid field")
		}
	}
	return nil
}

func (p *PublicContact) validateFields(fields contactFields, security bool) error {
	typeName := fields["type"]
	if security {
		typeName = "security"
		fields["type"] = typeName
	} else if typeName != "abuse" && typeName != "dmca" && typeName != "privacy" {
		return fmt.Errorf("invalid type")
	}
	for _, d := range contactFieldsFor(typeName, security) {
		value := strings.TrimSpace(fields[d.Name])
		if d.Type == "checkbox" {
			checked, err := config.ParseBool(value, false)
			if err != nil {
				return fmt.Errorf("%s is invalid", d.Name)
			}
			if checked {
				value = "true"
			} else {
				value = "false"
			}
		}
		fields[d.Name] = value
		if d.Required && value == "" {
			return fmt.Errorf("%s is required", d.Name)
		}
		if d.Type == "checkbox" && d.Required && !config.IsTruthy(value) {
			return fmt.Errorf("%s is required", d.Name)
		}
		if d.MaxLength != nil && utf8.RuneCountInString(value) > *d.MaxLength {
			return fmt.Errorf("%s is too long", d.Name)
		}
	}
	address, err := mail.ParseAddress(fields["email"])
	if err != nil || address.Address != fields["email"] || strings.ContainsAny(fields["email"], ",;<> ") {
		return fmt.Errorf("email is invalid")
	}
	if security {
		if !oneOf(fields["severity"], "critical", "high", "medium", "low", "informational") {
			return fmt.Errorf("severity is invalid")
		}
		if !oneOf(fields["credit_preference"], "name", "handle", "no", "anonymous") {
			return fmt.Errorf("credit_preference is invalid")
		}
		if !oneOf(fields["affected_component"], "authentication", "api", "frontend", "administration", "profiles", "links", "analytics", "shortlinks", "other") {
			return fmt.Errorf("affected_component is invalid")
		}
		if fields["affected_component"] == "other" && fields["affected_component_other"] == "" {
			return fmt.Errorf("affected_component_other is required")
		}
		if fields["affected_component_other"] != "" && utf8.RuneCountInString(fields["affected_component_other"]) > 255 {
			return fmt.Errorf("affected_component_other is too long")
		}
		if fields["credit_preference"] == "handle" && fields["credit_handle"] == "" {
			return fmt.Errorf("credit_handle is required")
		}
		if !config.IsTruthy(fields["coordinated_disclosure"]) {
			return fmt.Errorf("coordinated_disclosure is required")
		}
		if fields["disclosure_days"] != "" {
			days, err := strconv.Atoi(fields["disclosure_days"])
			if err != nil || days < 1 || days > 3650 {
				return fmt.Errorf("disclosure_days is invalid")
			}
		}
		gpg := fields["researcher_gpg"]
		if strings.HasPrefix(gpg, "https://") {
			u, err := url.Parse(gpg)
			if err != nil || u.Scheme != "https" || u.Host == "" || len(gpg) > 2048 {
				return fmt.Errorf("researcher_gpg is invalid")
			}
		} else if gpg != "" && !strings.Contains(gpg, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			return fmt.Errorf("researcher_gpg is invalid")
		}
	}
	if kind := fields["type"]; kind == "abuse" && !oneOf(fields["reason"], "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
		return fmt.Errorf("reason is invalid")
	}
	if kind := fields["type"]; kind == "privacy" && !oneOf(fields["request_kind"], "access", "export", "deletion", "correction", "opt_out", "other") {
		return fmt.Errorf("request_kind is invalid")
	}
	if fields["email"] != "" {
		domain := strings.ToLower(fields["email"][strings.LastIndex(fields["email"], "@")+1:])
		if p.cfg != nil {
			for _, blocked := range p.cfg.Server.Pages.Contact.Antispam.BlockedEmailDomains {
				if domain == strings.ToLower(strings.TrimPrefix(blocked, "@")) {
					return fmt.Errorf("email blocked")
				}
			}
		}
	}
	return nil
}
func isContactFormatControl(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\ufeff':
		return true
	}
	return false
}
func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}

func (p *PublicContact) formURLAllowed(raw string, r *http.Request) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	allowed := config.NormalizeDomainList(os.Getenv("DOMAIN"))
	if p.requestHosts != nil {
		allowed = append(allowed, p.requestHosts(r)...)
	}
	for _, entry := range allowed {
		if host == strings.ToLower(strings.TrimSuffix(entry, ".")) {
			return true
		}
	}
	return false
}

func (rt *Router) contactRequestHosts(r *http.Request) []string {
	hosts := make([]string, 0)
	for _, origin := range rt.publicRequestOrigins(r) {
		parsed, err := url.Parse(origin)
		if err == nil && parsed.Hostname() != "" {
			hosts = append(hosts, parsed.Hostname())
		}
	}
	requestHost := strings.TrimSpace(r.Host)
	if hostname, _, err := net.SplitHostPort(requestHost); err == nil {
		requestHost = hostname
	}
	requestHost = strings.Trim(strings.ToLower(requestHost), "[]")
	if rt.torConfig().Expose && rt.torService != nil {
		if address := strings.ToLower(rt.torService.GetOnionAddress()); validOverlayAddress(address, ".onion") && requestHost == address {
			hosts = append(hosts, address)
		}
	}
	if rt.cfg.Server.I2P.Enabled && rt.cfg.Server.I2P.Expose && rt.i2pManager != nil {
		if _, _, address := rt.i2pManager.State(); validOverlayAddress(address, ".b32.i2p") && requestHost == strings.ToLower(address) {
			hosts = append(hosts, strings.ToLower(address))
		}
	}
	return hosts
}

func (p *PublicContact) rateAllowed(ip, email string, now time.Time, skipIP bool) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.prune(now)
	window, err := time.ParseDuration(p.cfg.Server.Pages.Contact.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	keyIP, keyEmail := "ip:"+ip, "email:"+strings.ToLower(email)
	prune := func(values []time.Time) []time.Time {
		out := values[:0]
		for _, value := range values {
			if now.Sub(value) < window {
				out = append(out, value)
			}
		}
		return out
	}
	ipValues := prune(p.requests[keyIP])
	emailValues := prune(p.requests[keyEmail])
	global := prune(p.requests["global"])
	if !skipIP && p.cfg.Server.Pages.Contact.Antispam.PerIP > 0 && len(ipValues) >= p.cfg.Server.Pages.Contact.Antispam.PerIP || p.cfg.Server.Pages.Contact.Antispam.PerEmail > 0 && len(emailValues) >= p.cfg.Server.Pages.Contact.Antispam.PerEmail || p.cfg.Server.Pages.Contact.Antispam.Global > 0 && len(global) >= p.cfg.Server.Pages.Contact.Antispam.Global {
		return false
	}
	if !skipIP {
		p.requests[keyIP] = append(ipValues, now)
	}
	p.requests[keyEmail] = append(emailValues, now)
	p.requests["global"] = append(global, now)
	return true
}

func (p *PublicContact) rateCheck(ip, email string, now time.Time, skipIP bool) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.prune(now)
	window, err := time.ParseDuration(p.cfg.Server.Pages.Contact.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	count := func(key string) int {
		n := 0
		for _, stamp := range p.requests[key] {
			if now.Sub(stamp) < window {
				n++
			}
		}
		return n
	}
	a := p.cfg.Server.Pages.Contact.Antispam
	return (skipIP || a.PerIP <= 0 || count("ip:"+ip) < a.PerIP) &&
		(a.PerEmail <= 0 || count("email:"+strings.ToLower(email)) < a.PerEmail) &&
		(a.Global <= 0 || count("global") < a.Global)
}

func (p *PublicContact) reserveDuplicate(fields contactFields, now time.Time) (string, bool) {
	window := time.Duration(p.cfg.Server.Pages.Contact.Antispam.DuplicateWindowHours) * time.Hour
	if window <= 0 {
		return "", false
	}
	normalize := func(value string) string {
		return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(value))), " ")
	}
	key := hashText(normalize(fields["email"]) + "|" + normalize(contactSubject(fields, fields["type"] == "security")) + "|" + normalize(fields["message"]))
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.prune(now)
	if expires, exists := p.duplicates[key]; exists && expires.After(now) {
		return key, true
	}
	p.duplicates[key] = now.Add(window)
	if len(p.duplicates) > 10000 {
		for first := range p.duplicates {
			delete(p.duplicates, first)
			break
		}
	}
	return key, false
}
func (p *PublicContact) releaseDuplicate(key string) {
	if key == "" {
		return
	}
	p.mutex.Lock()
	delete(p.duplicates, key)
	p.mutex.Unlock()
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
func (p *PublicContact) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	originHeaderPresent := origin != ""
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	fetchSite := r.Header.Get("Sec-Fetch-Site")
	if origin == "" && fetchSite == "" {
		return false
	}
	if fetchSite != "" && fetchSite != "same-origin" {
		return false
	}
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return false
	}
	if originHeaderPresent && (u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "") {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	requestScheme := strings.ToLower(requestScheme(r))
	if scheme != requestScheme {
		return false
	}
	originHost, ok := normalizedOriginHost(scheme, u.Host)
	if !ok {
		return false
	}
	requestHost, ok := normalizedOriginHost(requestScheme, r.Host)
	return ok && originHost == requestHost
}

func normalizedOriginHost(scheme, rawHost string) (string, bool) {
	parsed, err := url.Parse("//" + rawHost)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return "", false
	}
	normalized, _, err := config.NormalizeDomainEntry(hostname)
	if err != nil {
		return "", false
	}
	port := parsed.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", false
		}
	} else if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		return "", false
	}
	return net.JoinHostPort(strings.ToLower(normalized), port), true
}
func requestScheme(r *http.Request) string {
	if server.IsSecureRequest(r) {
		return "https"
	}
	return "http"
}

func (p *PublicContact) encrypted(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(p.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, gcm.Seal(nil, nonce, plain, nil)...), nil
}

func (rt *Router) getContactAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Pages.Contact.Enabled {
		respondError(w, http.StatusNotFound, "not found")
		return
	}
	securityID := r.URL.Query().Get("security_id")
	security := false
	if securityID != "" {
		_, security = rt.publicContact.validSecurityID(securityID, time.Now())
		if !security {
			rt.publicContact.logInvalidSecurityID(r, securityID)
		}
	}
	challenge, err := rt.publicContact.issueCaptcha(time.Now())
	if err != nil {
		respondError(w, 500, "could not issue challenge")
		return
	}
	fields := []contactDescriptor{}
	types := allowedContactTypes()
	kind := r.URL.Query().Get("type")
	if security {
		fields = contactFieldsFor("", true)
		types = []string{"security"}
	} else if oneOf(kind, "abuse", "dmca", "privacy") {
		fields = contactFieldsFor(kind, false)
	}
	abuseEmail := rt.cfg.Server.Contact.Abuse.Email
	if abuseEmail == "" {
		abuseEmail = rt.cfg.Server.Contact.General.Email
	}
	forms := map[string]any{}
	for _, kind := range allowedContactTypes() {
		forms[kind] = contactAPIDescriptors(contactFieldsFor(kind, false))
	}
	if security {
		forms["security"] = contactAPIDescriptors(contactFieldsFor("", true))
	}
	formToken, err := rt.publicContact.formToken(time.Now())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not issue contact form token")
		return
	}
	response := map[string]any{"types": types, "fields": contactAPIDescriptors(fields), "forms": forms, "form_token": formToken, "captcha": map[string]any{"provider": "simple", "captcha_id": challenge.ID, "question": challenge.Question, "answer_field": challenge.AnswerField, "fallback": challenge}, "security_url": "/server/security", "abuse_email": abuseEmail}
	if security {
		response["security_id"] = securityID
	}
	respondJSON(w, 200, map[string]any{"ok": true, "data": response})
}

func contactAPIDescriptors(fields []contactDescriptor) []map[string]any {
	result := make([]map[string]any, 0, len(fields))
	for _, field := range fields {
		item := map[string]any{"name": field.Name, "type": field.Type, "required": field.Required, "max_length": field.MaxLength, "required_when": nil, "max_length_when": nil}
		switch field.Name {
		case "reported_url":
			item["required"] = false
			item["required_when"] = map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}
		case "reason":
			item["required"] = false
			item["required_when"] = map[string]any{"field": "type", "equals": "abuse"}
		case "copyrighted_work", "good_faith", "accuracy", "signature":
			item["required"] = false
			item["required_when"] = map[string]any{"field": "type", "equals": "dmca"}
		case "request_kind":
			item["required"] = false
			item["required_when"] = map[string]any{"field": "type", "equals": "privacy"}
		case "affected_component_other":
			item["required_when"] = map[string]any{"field": "affected_component", "equals": "other"}
		case "credit_handle":
			item["required_when"] = map[string]any{"field": "credit_preference", "equals": "handle"}
		case "researcher_gpg":
			item["max_length_when"] = []map[string]any{{"prefix": "https://", "max_length": 2048}}
		}
		result = append(result, item)
	}
	return result
}

func (rt *Router) postContactAPI(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Pages.Contact.Enabled {
		respondError(w, http.StatusNotFound, "not found")
		return
	}
	fields, err := rt.publicContact.parseRequest(r)
	if err != nil {
		respondError(w, 400, "invalid request")
		return
	}
	rt.handleContact(w, r, fields, true)
}

func (rt *Router) submitContactPage(w http.ResponseWriter, r *http.Request) {
	if !rt.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	fields, err := rt.publicContact.parseRequest(r)
	if err != nil {
		http.Error(w, "Invalid form submission", 400)
		return
	}
	rt.handleContact(w, r, fields, false)
}

func (rt *Router) handleContact(w http.ResponseWriter, r *http.Request, fields contactFields, api bool) {
	now := time.Now().UTC()
	securityID := fields["security_id"]
	securityWindow, security := rt.publicContact.validSecurityID(securityID, now)
	if rt.publicContact.isBanned(remoteIP(r), now) {
		rt.publicContact.logContactBlocked(r, "banned")
		rt.contactFailure(w, r, fields, api, "Please try again later", 429)
		return
	}
	if securityID != "" && !security {
		rt.publicContact.logInvalidSecurityID(r, securityID)
	}
	if !api && !rt.publicContact.sameOrigin(r) {
		rt.publicContact.logContactBlocked(r, "origin")
		rt.contactFailure(w, r, fields, api, "Please submit the form from this site", 400)
		return
	}
	if err := rt.publicContact.validateShape(fields, security); err != nil {
		rt.publicContact.logContactBlocked(r, "shape")
		rt.contactFailure(w, r, fields, api, "Invalid form fields", 400)
		return
	}
	step := fields["step"]
	if step == "" {
		step = "submit"
	}
	if step == "edit" {
		rt.renderContactForm(w, r, fields, api, 200, "")
		return
	}
	if step == "confirm" {
		rt.confirmContact(w, r, fields, api, security, securityWindow)
		return
	}
	if step != "submit" {
		rt.contactFailure(w, r, fields, api, "Invalid submission step", 400)
		return
	}
	if !rt.publicContact.verifyFormToken(fields["form_token"], now) {
		rt.publicContact.logContactBlocked(r, "fill_time")
		rt.contactFailure(w, r, fields, api, "Please wait a moment and submit again", 400)
		return
	}
	dropped := fields["website"] != ""
	if dropped {
		rt.publicContact.logContactBlocked(r, "honeypot")
	}
	if !rt.publicContact.verifyCaptcha(fields["captcha_id"], fields["captcha_answer"], now) {
		rt.publicContact.logContactBlocked(r, "captcha")
		rt.contactFailure(w, r, fields, api, "The challenge answer was not accepted", 400)
		return
	}
	if err := rt.publicContact.validateFields(fields, security); err != nil {
		rt.publicContact.logContactBlocked(r, "shape")
		rt.contactFailure(w, r, fields, api, err.Error(), 400)
		return
	}
	if !security {
		if err := validateContactContent(fields, r, rt.publicContact, rt); err != nil {
			rt.publicContact.logContactBlocked(r, "content")
			rt.contactFailure(w, r, fields, api, "Your message could not be sent", 400)
			return
		}
	}
	skipIP := strings.HasSuffix(strings.ToLower(r.Host), ".onion") || strings.HasSuffix(strings.ToLower(r.Host), ".i2p")
	if !rt.publicContact.rateCheck(remoteIP(r), fields["email"], now, skipIP) {
		rt.publicContact.logContactBlocked(r, "rate_ip")
		w.Header().Set("Retry-After", "60")
		rt.contactFailure(w, r, fields, api, "Please try again later", 429)
		return
	}
	nonce, err := randomHex(16)
	if err != nil {
		rt.contactFailure(w, r, fields, api, "A secure review token could not be created", http.StatusInternalServerError)
		return
	}
	token := contactReviewToken{Issued: now.Unix(), Nonce: nonce, FieldHash: hashContactFields(fields), Dropped: dropped, SecurityWindow: securityWindow, Type: fields["type"], Email: fields["email"], Subject: contactSubject(fields, security)}
	fields["review_token"] = rt.publicContact.reviewToken(token)
	if api {
		respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"review": contactReview{Type: fields["type"], Email: fields["email"], Subject: contactSubject(fields, security)}, "review_token": fields["review_token"], "form_token": fields["form_token"], "confirm_after_seconds": rt.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds}})
		return
	}
	rt.renderContactReview(w, r, fields, security, "")
}

func (rt *Router) confirmContact(w http.ResponseWriter, r *http.Request, fields contactFields, api, security bool, window int64) {
	claims, ok := rt.publicContact.verifyReviewToken(fields["review_token"], time.Now().UTC())
	confirmed, boolErr := config.ParseBool(fields["confirmed"], false)
	if !ok || boolErr != nil || !confirmed || claims.FieldHash != hashContactFields(fields) {
		rt.publicContact.logContactBlocked(r, "review")
		rt.contactFailure(w, r, fields, api, "Please read the details and confirm", 400)
		return
	}
	skipIP := strings.HasSuffix(strings.ToLower(r.Host), ".onion") || strings.HasSuffix(strings.ToLower(r.Host), ".i2p")
	if !rt.publicContact.rateAllowed(remoteIP(r), fields["email"], time.Now(), skipIP) {
		rt.publicContact.logContactBlocked(r, "rate_global")
		w.Header().Set("Retry-After", "60")
		rt.contactFailure(w, r, fields, api, "Please try again later", 429)
		return
	}
	if claims.Dropped {
		if api {
			respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"message": rt.cfg.Server.Pages.Contact.SuccessMessage}})
		} else {
			rt.renderContactSuccess(w, r, rt.cfg.Server.Pages.Contact.SuccessMessage)
		}
		return
	}
	if security {
		rt.deliverSecurityReport(w, r, fields, api, claims.SecurityWindow)
		return
	}
	duplicateKey, duplicate := rt.publicContact.reserveDuplicate(fields, time.Now().UTC())
	if duplicate {
		rt.publicContact.logContactBlocked(r, "duplicate")
		if api {
			respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"message": rt.cfg.Server.Pages.Contact.SuccessMessage}})
		} else {
			rt.renderContactSuccess(w, r, rt.cfg.Server.Pages.Contact.SuccessMessage)
		}
		return
	}
	if !rt.publicContact.sendContact(fields) {
		rt.publicContact.releaseDuplicate(duplicateKey)
		rt.contactFailure(w, r, fields, api, "The report could not be delivered right now", 503)
		return
	}
	rt.queueContactSubmissionWebhook(r, fields)
	if api {
		respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"message": rt.cfg.Server.Pages.Contact.SuccessMessage, "form_token": fields["form_token"]}})
	} else {
		rt.renderContactSuccess(w, r, rt.cfg.Server.Pages.Contact.SuccessMessage)
	}
}

func (rt *Router) queueContactSubmissionWebhook(r *http.Request, fields contactFields) {
	role := "abuse"
	if fields["type"] == "privacy" {
		role = "general"
	}
	eventType := "contact." + fields["type"]
	severity := "warning"
	if fields["type"] == "privacy" {
		severity = "info"
	}
	appURL := strings.TrimSuffix(rt.buildURL(r, "/"), "/")
	event := notify.WebhookEvent{
		Role: role, Event: eventType, Subject: "Contact report received",
		Body: "A contact report is ready for review in the admin panel.", Severity: severity,
		Timestamp: time.Now().UTC(), ProjectName: appPaths.InternalName(), ProjectVersion: appVersionString, AppURL: appURL,
	}
	if _, err := server.QueueContactWebhooks(rt.db, rt.cfg, event, event.Timestamp); err != nil {
		rt.publicContact.securityEvent(`{"event":"notify.webhook_queue_failed","role":%q,"event":%q}`, role, eventType)
	}
}

func contactSubject(fields contactFields, security bool) string {
	if security {
		return fields["summary"]
	}
	return fields["subject"]
}

var contactURLPattern = regexp.MustCompile(`(?i)(https?://[^\s<>'"]+|www\.[a-z0-9.-]+\.[a-z]{2,}|[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?:/[^\s<>'"]*)?)`)
var contactEmailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)

func validateContactContent(fields contactFields, r *http.Request, p *PublicContact, rt *Router) error {
	antispam := p.cfg.Server.Pages.Contact.Antispam
	freeText := []string{"name", "subject", "message", "copyrighted_work", "signature"}
	for _, name := range freeText {
		value := fields[name]
		decoded := html.UnescapeString(value)
		if antispam.RejectMarkup && (strings.ContainsAny(decoded, "<>") || strings.Contains(strings.ToLower(decoded), "[url") || strings.Contains(strings.ToLower(decoded), "[img") || strings.Contains(strings.ToLower(decoded), "[b]") || strings.Contains(strings.ToLower(decoded), "[/")) {
			return fmt.Errorf("markup rejected")
		}
		lower := strings.ToLower(value)
		for _, word := range antispam.BlockedWords {
			if strings.Contains(lower, strings.ToLower(word)) {
				return fmt.Errorf("blocked content")
			}
		}
	}
	if fields["reported_url"] != "" {
		if !p.formURLAllowed(fields["reported_url"], r) {
			return fmt.Errorf("reported URL host is not local")
		}
		u, _ := url.Parse(fields["reported_url"])
		if !validReportedRoute(rt, u.Path) {
			return fmt.Errorf("reported URL is not a route")
		}
	}
	links := 0
	for _, name := range freeText {
		value := contactEmailPattern.ReplaceAllString(fields[name], "")
		matches := contactURLPattern.FindAllString(value, -1)
		for _, match := range matches {
			links++
			if name == "name" || name == "subject" {
				return fmt.Errorf("link in restricted field")
			}
			if strings.HasPrefix(strings.ToLower(match), "www.") {
				match = "https://" + match
			}
			if !p.formURLAllowed(match, r) {
				return fmt.Errorf("external link")
			}
		}
	}
	if antispam.MaxLinks > 0 && links > antispam.MaxLinks {
		return fmt.Errorf("too many links")
	}
	return nil
}

func validReportedRoute(rt *Router, path string) bool {
	if path == "" || path == "/" || path == "/server/contact" || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")) {
		return false
	}
	for _, registered := range rt.routeRegistry.List() {
		if registered.Method != http.MethodGet {
			continue
		}
		segments := strings.Split(strings.Trim(registered.Path, "/"), "/")
		pattern := "^/"
		for i, segment := range segments {
			if i > 0 {
				pattern += "/"
			}
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				pattern += "[^/]+"
			} else {
				pattern += regexp.QuoteMeta(segment)
			}
		}
		if len(segments) == 1 && segments[0] == "" {
			pattern = "^/$"
		} else {
			pattern += "$"
		}
		matched, err := regexp.MatchString(pattern, path)
		if err == nil && matched {
			if registered.Path == "/{slug}" {
				slug := strings.TrimPrefix(path, "/")
				if _, err := rt.db.GetProfileBySlug(slug); err != nil {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (p *PublicContact) recipient(fields contactFields) string {
	if fields["type"] == "privacy" {
		if p.cfg.Server.Contact.DPO.Email != "" {
			return p.cfg.Server.Contact.DPO.Email
		}
		if p.cfg.Server.Contact.General.Email != "" {
			return p.cfg.Server.Contact.General.Email
		}
		return p.cfg.Server.Contact.Admin.Email
	}
	if p.cfg.Server.Contact.Abuse.Email != "" {
		return p.cfg.Server.Contact.Abuse.Email
	}
	if p.cfg.Server.Contact.General.Email != "" {
		return p.cfg.Server.Contact.General.Email
	}
	return p.cfg.Server.Contact.Admin.Email
}
func (p *PublicContact) sendContact(fields contactFields) bool {
	if p.mailer == nil || !p.mailer.IsEnabled() {
		return false
	}
	labels := map[string]string{"name": "Name", "email": "Email", "reported_url": "Reported URL", "reason": "Reason", "copyrighted_work": "Copyrighted work", "good_faith": "Good-faith statement", "accuracy": "Accuracy statement", "signature": "Signature", "request_kind": "Privacy request", "subject": "Subject", "message": "Message"}
	order := []string{"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message"}
	var body strings.Builder
	fmt.Fprintf(&body, "Type: %s\n", fields["type"])
	for _, key := range order {
		if value := fields[key]; value != "" {
			fmt.Fprintf(&body, "%s: %s\n", labels[key], value)
		}
	}
	appName := strings.TrimSpace(p.cfg.Cassocial.SiteName)
	if appName == "" {
		appName = "Cassocial"
	}
	return p.mailer.SendPlain(p.recipient(fields), fields["email"], "["+appName+" contact] "+fields["subject"], body.String()) == nil
}

func (rt *Router) deliverSecurityReport(w http.ResponseWriter, r *http.Request, fields contactFields, api bool, window int64) {
	var researcherKey []byte
	if keyInput := strings.TrimSpace(fields["researcher_gpg"]); keyInput != "" {
		var err error
		researcherKey, err = loadResearcherPGPPublicKey(keyInput)
		if err != nil || serverService.ValidatePGPPublicKey(researcherKey) != nil {
			wipeContactBytes(researcherKey)
			rt.contactFailure(w, r, fields, api, "researcher_gpg is invalid", http.StatusUnprocessableEntity)
			return
		}
		defer wipeContactBytes(researcherKey)
	}
	report := contactFields{}
	for key, value := range fields {
		if oneOf(key, "steps_to_reproduce", "impact", "suggested_fix", "affected_component", "affected_component_other", "affected_endpoint", "severity", "summary", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure") {
			report[key] = value
		}
	}
	report["app_version"] = appVersionString
	report["commit_hash"] = buildCommitHash()
	report["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	report["request_user_agent"] = r.UserAgent()
	body, err := json.Marshal(report)
	if err != nil {
		rt.contactFailure(w, r, fields, api, "The report could not be stored", 500)
		return
	}
	defer wipeContactBytes(body)
	contact, err := json.Marshal(map[string]string{"email": fields["email"], "gpg": fields["researcher_gpg"]})
	if err != nil {
		rt.contactFailure(w, r, fields, api, "The report could not be stored", 500)
		return
	}
	defer wipeContactBytes(contact)
	encryptedContact, err := rt.publicContact.encrypted(contact)
	if err != nil {
		rt.contactFailure(w, r, fields, api, "The report could not be stored", 500)
		return
	}
	defer wipeContactBytes(encryptedContact)
	trackingID, err := randomHex(8)
	if err != nil {
		rt.contactFailure(w, r, fields, api, "The report could not be stored", http.StatusInternalServerError)
		return
	}
	statusToken, err := randomHex(32)
	if err != nil {
		rt.contactFailure(w, r, fields, api, "The report could not be stored", http.StatusInternalServerError)
		return
	}
	tracking := "sec_" + trackingID
	tokenHash := hashText(statusToken)
	credit := fields["credit_preference"]
	creditName := ""
	if credit == "name" {
		creditName = fields["name"]
	}
	if credit == "handle" {
		creditName = fields["credit_handle"]
	}
	if credit == "anonymous" {
		credit = "anon"
	}
	if credit == "no" {
		credit = "no"
	}
	component := fields["affected_component"]
	if component == "other" {
		component = fields["affected_component_other"]
	}
	var encryptedBody []byte
	var bodyAlgorithm string
	researcherLang := rt.researcherLanguage(r)
	storeErr := serverService.WithPGPKeypairLock(func() error {
		var err error
		encryptedBody, bodyAlgorithm, err = serverService.EncryptSecurityReportBodyLocked(rt.cfg.ConfigDir, rt.publicContact.installationSecret, rt.cfg.Server.Security.EncryptionKey, body)
		if err != nil {
			return err
		}
		return rt.db.StoreSecurityReport(tracking, window, fields["severity"], component, bodyAlgorithm, encryptedBody, encryptedContact, researcherLang, credit, creditName, config.IsTruthy(fields["cve_requested"]), tokenHash, time.Now().UTC())
	})
	if storeErr != nil {
		wipeContactBytes(encryptedBody)
		rt.contactFailure(w, r, fields, api, "The report could not be stored", 500)
		return
	}
	defer wipeContactBytes(encryptedBody)
	statusURL := rt.buildURL(r, "/server/security/report/"+tracking+"?token="+url.QueryEscape(statusToken))
	notified := false
	if rt.publicContact.mailer != nil && rt.publicContact.mailer.IsEnabled() {
		securityRecipient := strings.TrimSpace(rt.cfg.Server.Contact.Security.Email)
		if securityRecipient != "" {
			emailCiphertext := encryptedBody
			warning := ""
			if bodyAlgorithm == "pgp" {
				if armored, err := serverService.ArmorPGPMessage(encryptedBody); err == nil {
					emailCiphertext = armored
					defer wipeContactBytes(armored)
				} else {
					emailCiphertext = nil
				}
			} else {
				warning = "No project PGP key is configured. This report is attached only as AES-256-GCM ciphertext; retrieve it with the authorized security export command.\n\n"
			}
			if len(emailCiphertext) > 0 {
				subject := "[Security report] " + fields["summary"]
				payload := string(emailCiphertext)
				if bodyAlgorithm == "aes-256-gcm" {
					payload = base64.StdEncoding.EncodeToString(emailCiphertext)
				}
				mailBody := warning + "Tracking ID: " + tracking + "\nEncrypted report (" + bodyAlgorithm + "):\n" + payload
				if err := rt.publicContact.mailer.SendPlain(securityRecipient, fields["email"], subject, mailBody); err == nil {
					notified = true
				}
			}
		} else if adminRecipient := strings.TrimSpace(rt.cfg.Server.Contact.Admin.Email); adminRecipient != "" {
			componentSummary := sanitizeSecuritySummary(fields["affected_component"])
			adminMail := fmt.Sprintf("A security report was received. Read it in Security → Reports or with the authorized security export command.\nTracking ID: %s\nSeverity: %s\nComponent: %s", tracking, fields["severity"], componentSummary)
			if err := rt.publicContact.mailer.SendPlain(adminRecipient, rt.securityReplyAddress(), "[Security report] "+fields["summary"], adminMail); err == nil {
				notified = true
			}
		}
	}
	webhookEvent := notify.WebhookEvent{
		Role: "security", Event: "security.report_received", Subject: "Security report received",
		Body: "A security report was received.", Severity: "warning", Timestamp: time.Now().UTC(),
		ProjectName: appPaths.InternalName(), ProjectVersion: appVersionString,
		AppURL: strings.TrimSuffix(rt.buildURL(r, "/"), "/"), TrackingID: tracking,
		Component: sanitizeSecuritySummary(fields["affected_component"]),
	}
	queued, webhookErr := server.QueueContactWebhooks(rt.db, rt.cfg, webhookEvent, webhookEvent.Timestamp)
	if webhookErr != nil {
		rt.publicContact.securityEvent(`{"event":"notify.webhook_queue_failed","role":"security","event_type":"security.report_received"}`)
	} else if queued > 0 {
		notified = true
	}
	component = sanitizeSecuritySummary(fields["affected_component"])
	rt.publicContact.securityEvent(`{"event":"security.report_received","tracking_id":%q,"notified":%t,"severity":%q,"component":%q}`, tracking, notified, fields["severity"], component)
	acknowledged := rt.sendSecurityResearcherAcknowledgment(fields, researcherKey, tracking, statusURL, researcherLang)
	message := strings.NewReplacer("{tracking_id}", tracking).Replace(rt.Translate("security.notification.form_received", researcherLang))
	if acknowledged {
		message += " " + rt.Translate("security.notification.confirmation_sent", researcherLang)
	}
	if api {
		respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"tracking_id": tracking}})
	} else {
		rt.renderContactSuccess(w, r, message)
	}
}

func sanitizeSecuritySummary(value string) string {
	value = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return -1
	}, value)
	if len(value) > 64 {
		return value[:64]
	}
	return value
}

func (rt *Router) researcherLanguage(r *http.Request) string {
	request := r.Clone(r.Context())
	urlCopy := *r.URL
	query := urlCopy.Query()
	query.Del("lang")
	urlCopy.RawQuery = query.Encode()
	request.URL = &urlCopy
	return rt.i18n.DetectLanguage(request)
}

func (rt *Router) sendSecurityResearcherAcknowledgment(fields contactFields, publicKey []byte, tracking, statusURL, language string) bool {
	if rt.publicContact.mailer == nil || !rt.publicContact.mailer.IsEnabled() {
		return false
	}
	subject := rt.Translate("security.notification.ack.subject", language)
	body := rt.Translate("security.notification.ack.body", language)
	body = strings.NewReplacer("{tracking_id}", tracking, "{status_url}", statusURL).Replace(body)
	return rt.sendResearcherSecurityNotificationWithKey(fields["email"], publicKey, subject, body)
}

func (rt *Router) sendResearcherSecurityNotification(email, keyInput, subject, body string) bool {
	keyInput = strings.TrimSpace(keyInput)
	if keyInput == "" {
		return rt.sendResearcherSecurityNotificationWithKey(email, nil, subject, body)
	}
	publicKey, err := loadResearcherPGPPublicKey(keyInput)
	if err != nil {
		return false
	}
	defer wipeContactBytes(publicKey)
	return rt.sendResearcherSecurityNotificationWithKey(email, publicKey, subject, body)
}

func (rt *Router) sendResearcherSecurityNotificationWithKey(email string, publicKey []byte, subject, body string) bool {
	if rt.publicContact.mailer == nil || !rt.publicContact.mailer.IsEnabled() {
		return false
	}
	if len(publicKey) == 0 {
		return rt.publicContact.mailer.SendPlain(email, rt.securityReplyAddress(), subject, body) == nil
	}
	encrypted, err := serverService.EncryptToPGPPublicKey(publicKey, []byte(body))
	if err != nil {
		return false
	}
	defer wipeContactBytes(encrypted)
	armored, err := serverService.ArmorPGPMessage(encrypted)
	if err != nil {
		return false
	}
	defer wipeContactBytes(armored)
	return rt.publicContact.mailer.SendPlain(email, rt.securityReplyAddress(), subject, string(armored)) == nil
}

func (rt *Router) securityReplyAddress() string {
	if address := strings.TrimSpace(rt.publicContact.securityEmail()); address != "" {
		return address
	}
	return strings.TrimSpace(rt.cfg.Server.Notifications.Email.From.Email)
}

func loadResearcherPGPPublicKey(keyInput string) ([]byte, error) {
	if strings.HasPrefix(keyInput, "https://") {
		return fetchResearcherPGPKey(keyInput)
	}
	return []byte(keyInput), nil
}

func fetchResearcherPGPKey(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("invalid researcher PGP key URL")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	if port != "443" || host == "" {
		return nil, fmt.Errorf("researcher PGP key URL must use HTTPS port 443")
	}
	lookupCtx, cancelLookup := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelLookup()
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("resolve researcher PGP key host")
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if !publicResearcherAddress(address.IP) {
			return nil, fmt.Errorf("researcher PGP key host resolves to a restricted address")
		}
		ips = append(ips, append(net.IP(nil), address.IP...))
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			requestHost, requestPort, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(requestHost, host) || requestPort != port {
				return nil, fmt.Errorf("unexpected researcher key host")
			}
			dialer := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, ip := range ips {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create researcher key request")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch researcher PGP key")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("researcher PGP key server returned %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		wipeContactBytes(data)
		return nil, fmt.Errorf("researcher PGP key response is too large or unreadable")
	}
	return data, nil
}

func publicResearcherAddress(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	return ok && netutil.IsPublicIP(address)
}

func wipeContactBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func buildCommitHash() string { return server.BuildCommitID }

func (rt *Router) securityAPI(w http.ResponseWriter, r *http.Request) {
	base := rt.buildURL(r, "")
	expires := time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
	contacts := []map[string]string{{"type": "github", "value": "https://github.com/webappsgo/cassocial/security"}}
	if base != "" && rt.cfg.Server.Pages.Contact.Enabled {
		contacts = append(contacts, map[string]string{"type": "contact_form", "value": base + rt.publicContact.securityURL()})
	}
	if email := rt.publicContact.securityEmail(); email != "" {
		contacts = append(contacts, map[string]string{"type": "email", "value": "mailto:" + email})
	}
	response := map[string]any{"contacts": contacts, "expires": expires, "pgp": map[string]any{"available": false, "url": nil, "fingerprint": nil}, "policy_url": "", "thanks_url": ""}
	if base != "" {
		response["policy_url"] = base + "/server/security/policy"
		response["thanks_url"] = base + "/server/security/thanks"
	}
	if base != "" && rt.cfg.Server.Pages.Contact.Enabled {
		response["report_url"] = base + "/server/contact"
	}
	respondJSON(w, 200, map[string]any{"ok": true, "data": response})
}

func (rt *Router) serveSecurityPolicyPage(w http.ResponseWriter, r *http.Request) {
	content, _, err := rt.effectiveSecurityPolicy(r)
	if err != nil {
		http.Error(w, "Could not load disclosure policy", http.StatusInternalServerError)
		return
	}
	rt.renderPublicPage(w, r, "Security disclosure policy", "Coordinated vulnerability disclosure policy.", []PublicPageSection{{Title: "Policy", HTML: securityPolicyHTML(content)}}, nil)
}
func (rt *Router) securityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	content, _, err := rt.effectiveSecurityPolicy(r)
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not load disclosure policy")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": content}})
}
func (rt *Router) serveSecurityThanksPage(w http.ResponseWriter, r *http.Request) {
	entries, err := rt.db.ListSecurityThanks()
	if err != nil {
		http.Error(w, "Could not load acknowledgments", 500)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Security acknowledgments"
	renderTemplate(w, "security_thanks", struct {
		BaseTemplateData
		Entries []store.PublicSecurityThanks
	}{base, entries})
}
func (rt *Router) securityThanksAPI(w http.ResponseWriter, r *http.Request) {
	entries, err := rt.db.ListSecurityThanks()
	if err != nil {
		respondError(w, 500, "could not load acknowledgments")
		return
	}
	values := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		values = append(values, map[string]string{"credit": entry.Credit, "severity": entry.Severity, "date": entry.Date})
	}
	respondJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"entries": values}})
}

func (rt *Router) serveSecurityReportStatus(w http.ResponseWriter, r *http.Request) {
	tracking := r.PathValue("tracking_id")
	token := r.URL.Query().Get("token")
	expected, err := rt.db.GetSecurityReportToken(tracking)
	if err != nil || subtle.ConstantTimeCompare([]byte(hashText(token)), []byte(expected)) != 1 {
		http.NotFound(w, r)
		return
	}
	status, err := rt.db.UseSecurityReportStatusToken(tracking, time.Now().UTC())
	if errors.Is(err, store.ErrSecurityStatusExpired) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "This status link has already been used today", http.StatusTooManyRequests)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = "Security report status"
	tmpl := templateCache["security_status"]
	if tmpl == nil {
		http.Error(w, "Page unavailable", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = tmpl.ExecuteTemplate(w, "base", struct {
		BaseTemplateData
		Status, StatusLabel, Comment, DisclosureDate string
	}{base, status.Status, rt.Translate("security.report.status."+status.Status, base.Lang), status.Comment, status.DisclosureDate})
}

func (rt *Router) contactFailure(w http.ResponseWriter, r *http.Request, fields contactFields, api bool, message string, status int) {
	if rt.publicContact.isBanned(remoteIP(r), time.Now().UTC()) {
		status = http.StatusTooManyRequests
		w.Header().Set("Retry-After", strconv.Itoa(rt.cfg.Server.Pages.Contact.Antispam.BanHours*3600))
	}
	if api {
		code := "VALIDATION_FAILED"
		field := "form"
		if status == 429 {
			code = "RATE_LIMITED"
		} else if status >= 500 {
			code = "DELIVERY_FAILED"
		}
		for _, name := range []string{"form_token", "captcha", "email", "name", "subject", "message", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "researcher_gpg", "affected_component", "affected_endpoint", "severity", "summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"} {
			if strings.Contains(message, name) {
				field = name
				break
			}
		}
		if strings.Contains(message, "site") {
			field = "origin"
		}
		payload := map[string]any{"ok": false, "error": map[string]any{"code": code, "field": field, "message": message}}
		if status < 500 && code == "VALIDATION_FAILED" {
			challenge, err := rt.publicContact.issueCaptcha(time.Now())
			if err == nil {
				payload["captcha"] = challenge
			}
			if formToken, tokenErr := rt.publicContact.formToken(time.Now()); tokenErr == nil {
				payload["form_token"] = formToken
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
		return
	}
	rt.renderContactForm(w, r, fields, false, status, message)
}

func (rt *Router) renderContactForm(w http.ResponseWriter, r *http.Request, fields contactFields, api bool, status int, message string) {
	if !api {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		_ = rt.renderContactPage(w, r, fields, status, message)
		return
	}
	respondError(w, status, message)
}

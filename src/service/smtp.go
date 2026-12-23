package service

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	mathrand "math/rand/v2"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	models "github.com/webappsgo/cassocial/src/server/model"
)

var (
	ErrInvalidConfig    = errors.New("invalid SMTP configuration")
	ErrConnectionFailed = errors.New("SMTP connection failed")
	ErrAuthFailed       = errors.New("SMTP authentication failed")
	ErrSendFailed       = errors.New("failed to send email")
	ErrInvalidProvider  = errors.New("invalid SMTP provider")
)

// SMTPProvider represents supported email providers
type SMTPProvider string

const (
	ProviderCustom  SMTPProvider = "CUSTOM"
	ProviderGmail   SMTPProvider = "Gmail"
	ProviderYahoo   SMTPProvider = "Yahoo"
	ProviderOutlook SMTPProvider = "Outlook"
)

// SecurityType represents SMTP security methods
type SecurityType string

const (
	SecurityNone     SecurityType = "NONE"
	SecuritySTARTTLS SecurityType = "STARTTLS"
	SecuritySSLTLS   SecurityType = "SSL/TLS"
)

// PortConfig represents predefined port/security combinations
type PortConfig struct {
	Port     int
	Security SecurityType
	Label    string
}

var (
	// Predefined port configurations matching SPEC dropdown
	PortConfigs = []PortConfig{
		{Port: 25, Security: SecurityNone, Label: "25 (NONE)"},
		{Port: 587, Security: SecuritySTARTTLS, Label: "587 (STARTTLS)"},
		{Port: 465, Security: SecuritySSLTLS, Label: "465 (SSL/TLS)"},
		{Port: 2525, Security: SecuritySTARTTLS, Label: "2525 (STARTTLS)"},
	}

	// Provider host mappings
	ProviderHosts = map[SMTPProvider]string{
		ProviderGmail:   "smtp.gmail.com",
		ProviderYahoo:   "smtp.mail.yahoo.com",
		ProviderOutlook: "smtp-mail.outlook.com",
	}
)

// Client represents an SMTP client
type Client struct {
	config *models.SMTPConfig
	// tlsConfig optionally overrides the default per-connection TLS configuration.
	tlsConfig *tls.Config
	// addressOverride supplies an explicit transport address for deterministic tests.
	addressOverride string
}

type smtpPreSendError struct {
	err error
}

func (e *smtpPreSendError) Error() string { return e.err.Error() }

func (e *smtpPreSendError) Unwrap() error { return e.err }

func isSMTPPreSendNetworkError(err error) bool {
	var networkError net.Error
	var certificateError *tls.CertificateVerificationError
	var recordError *tls.RecordHeaderError
	var unknownAuthority x509.UnknownAuthorityError
	return errors.As(err, &networkError) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.As(err, &certificateError) || errors.As(err, &recordError) || errors.As(err, &unknownAuthority)
}

// NewClient creates a new SMTP client
func NewClient(config *models.SMTPConfig) (*Client, error) {
	if config == nil {
		return nil, ErrInvalidConfig
	}

	// Validate configuration
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	copyConfig := *config
	mode := strings.ToLower(strings.TrimSpace(copyConfig.Security))
	switch mode {
	case "":
		copyConfig.Security = "auto"
	case "auto", "starttls", "tls", "none":
	case "ssl/tls":
		copyConfig.Security = "tls"
	default:
		log.Printf("WARN: invalid SMTP TLS mode %q; using auto", copyConfig.Security)
		copyConfig.Security = "auto"
	}
	return &Client{config: &copyConfig}, nil
}

// GetProviderHost returns the SMTP host for a provider
func GetProviderHost(provider SMTPProvider) (string, error) {
	if provider == ProviderCustom {
		return "", nil // Custom provider requires manual host entry
	}

	host, ok := ProviderHosts[provider]
	if !ok {
		return "", ErrInvalidProvider
	}

	return host, nil
}

// TestConnection tests the SMTP connection and authentication
func (c *Client) TestConnection() error {
	addr := c.serverAddress()
	client, conn, secure, err := c.openSMTP(addr, c.transportMode())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConnectionFailed, err)
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = client.Quit() }()
	return c.authenticate(client, secure)
}

func (c *Client) serverAddress() string {
	if c.addressOverride != "" {
		return c.addressOverride
	}
	return net.JoinHostPort(c.config.Host, strconv.Itoa(c.config.Port))
}

// testTLSConnection tests SSL/TLS connection (port 465)
func (c *Client) testTLSConnection(addr string) error {
	client, conn, secure, err := c.openSMTP(addr, "tls")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConnectionFailed, err)
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = client.Quit() }()
	return c.authenticate(client, secure)
}

// testPlainConnection tests plain or STARTTLS connection (ports 25, 587, 2525)
func (c *Client) testPlainConnection(addr string) error {
	client, conn, secure, err := c.openSMTP(addr, c.transportMode())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConnectionFailed, err)
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = client.Quit() }()
	return c.authenticate(client, secure)
}

func (c *Client) transportMode() string {
	mode := strings.ToLower(strings.TrimSpace(c.config.Security))
	switch mode {
	case "ssl/tls", "tls":
		return "tls"
	case "starttls", "none", "auto":
		return mode
	default:
		return "auto"
	}
}

func (c *Client) tlsConfigForHost() *tls.Config {
	if c.tlsConfig != nil {
		return c.tlsConfig.Clone()
	}
	config := &tls.Config{ServerName: c.config.Host, MinVersion: tls.VersionTLS12}
	if IsPrivateSMTPAddress(c.config.Host) {
		// InsecureSkipVerify is allowed only for a configured private IP literal.
		config.InsecureSkipVerify = true
	}
	return config
}

// IsPrivateSMTPAddress reports whether host is a private or local IP literal.
// Hostnames are deliberately never resolved here, so DNS cannot weaken TLS
// certificate verification.
func IsPrivateSMTPAddress(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return true
	}
	carrierNAT := netip.MustParsePrefix("100.64.0.0/10")
	return carrierNAT.Contains(addr)
}

// SMTPServerAddress is a host and port that can be probed during SMTP
// autodetection.
type SMTPServerAddress struct {
	Host string
	Port int
}

// SMTPDetectionCandidates returns relay candidates in the order required by
// AI.md. Empty gateway/global-IP values are skipped rather than guessed.
func SMTPDetectionCandidates(fqdn, gatewayIP, globalIPv4 string) []SMTPServerAddress {
	hosts := []string{"127.0.0.1", "172.17.0.1", gatewayIP, fqdn, globalIPv4}
	if fqdn != "" {
		hosts = append(hosts, "mail."+fqdn, "smtp."+fqdn)
	}
	seen := make(map[string]bool, len(hosts))
	ports := []int{25, 465, 587}
	var candidates []SMTPServerAddress
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		for _, port := range ports {
			candidates = append(candidates, SMTPServerAddress{Host: host, Port: port})
		}
	}
	return candidates
}

// DetectSMTPServer probes local SMTP candidates in priority order. It returns
// false when no candidate completes the SMTP greeting and EHLO exchange.
func DetectSMTPServer(fqdn string) (string, int, bool) {
	candidates := SMTPDetectionCandidates(fqdn, defaultGatewayIPv4(), firstGlobalIPv4())
	for _, candidate := range candidates {
		config := &models.SMTPConfig{Host: candidate.Host, Port: candidate.Port, Security: "auto"}
		client := &Client{config: config}
		addr := net.JoinHostPort(candidate.Host, strconv.Itoa(candidate.Port))
		smtpClient, conn, _, err := client.openSMTPWithDeadline(addr, "auto", 2*time.Second)
		if err != nil {
			continue
		}
		_ = smtpClient.Quit()
		_ = conn.Close()
		return candidate.Host, candidate.Port, true
	}
	return "", 0, false
}

func firstGlobalIPv4() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || ip.To4() == nil || !ip.IsGlobalUnicast() || IsPrivateSMTPAddress(ip.String()) {
				continue
			}
			return ip.String()
		}
	}
	return ""
}

func defaultGatewayIPv4() string {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return ""
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[1] != "00000000" {
				continue
			}
			flags, err := strconv.ParseUint(fields[3], 16, 16)
			if err != nil || flags&1 == 0 {
				continue
			}
			gateway, err := strconv.ParseUint(fields[2], 16, 32)
			if err != nil {
				continue
			}
			ip := make(net.IP, 4)
			binary.LittleEndian.PutUint32(ip, uint32(gateway))
			return ip.String()
		}
		return ""
	}
	if runtime.GOOS == "windows" {
		output, err := exec.Command("route", "print", "-4").Output()
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
				continue
			}
			if net.ParseIP(fields[2]).To4() != nil {
				return fields[2]
			}
		}
		return ""
	}
	output, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.TrimSpace(key) == "gateway" && net.ParseIP(strings.TrimSpace(value)).To4() != nil {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func (c *Client) openSMTP(addr, mode string) (*smtp.Client, net.Conn, bool, error) {
	return c.openSMTPWithDeadline(addr, mode, 0)
}

func (c *Client) openSMTPWithDeadline(addr, mode string, timeout time.Duration) (*smtp.Client, net.Conn, bool, error) {
	implicitTLS := mode == "tls" || (mode == "auto" && c.config.Port == 465)
	var conn net.Conn
	var err error
	if implicitTLS {
		dialTimeout := timeout
		if dialTimeout <= 0 {
			dialTimeout = 10 * time.Second
		}
		dialer := &net.Dialer{Timeout: dialTimeout}
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, c.tlsConfigForHost())
	} else {
		dialTimeout := timeout
		if dialTimeout <= 0 {
			dialTimeout = 10 * time.Second
		}
		conn, err = net.DialTimeout("tcp", addr, dialTimeout)
	}
	if err != nil {
		return nil, nil, false, err
	}
	deadline := timeout
	if deadline <= 0 {
		deadline = 10 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(deadline)); err != nil {
		_ = conn.Close()
		return nil, nil, false, err
	}
	client, err := smtp.NewClient(conn, c.config.Host)
	if err != nil {
		_ = conn.Close()
		return nil, nil, false, err
	}
	secure := implicitTLS
	if mode == "starttls" {
		if err := client.StartTLS(c.tlsConfigForHost()); err != nil {
			_ = client.Close()
			_ = conn.Close()
			return nil, nil, false, fmt.Errorf("STARTTLS failed: %w", err)
		}
		secure = true
	} else if mode == "auto" && !implicitTLS {
		if supported, _ := client.Extension("STARTTLS"); supported {
			if err := client.StartTLS(c.tlsConfigForHost()); err != nil {
				_ = client.Close()
				_ = conn.Close()
				return nil, nil, false, fmt.Errorf("STARTTLS failed: %w", err)
			}
			secure = true
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = client.Close()
		_ = conn.Close()
		return nil, nil, false, err
	}
	return client, conn, secure, nil
}

func (c *Client) authenticate(client *smtp.Client, secure bool) error {
	if c.config.User == "" {
		return nil
	}
	if !secure {
		return fmt.Errorf("%w: refusing to send credentials without TLS", ErrAuthFailed)
	}
	auth := smtp.PlainAuth("", c.config.User, c.config.Password, c.config.Host)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return nil
}

// Send sends an email
func (c *Client) Send(to []string, subject, body string, isHTML bool) error {
	if !c.config.Enabled {
		return errors.New("SMTP is disabled")
	}

	if len(to) == 0 {
		return fmt.Errorf("%w: recipient is required", ErrSendFailed)
	}
	for _, recipient := range to {
		if _, err := parseAddrSpec(recipient); err != nil {
			return fmt.Errorf("%w: invalid recipient address", ErrSendFailed)
		}
	}
	addr := c.serverAddress()
	for _, recipient := range to {
		message, err := buildMessageChecked(c.config.FQDN, c.config.FromName, c.config.FromAddress, []string{recipient}, subject, body, isHTML)
		if err != nil {
			return err
		}
		if err := c.sendWithPlain(addr, []string{recipient}, message); err != nil {
			return err
		}
	}
	return nil
}

// SendPlain sends one UTF-8 plain-text message with a validated Reply-To.
func (c *Client) SendPlain(to, replyTo, subject, body string) error {
	if !c.config.Enabled {
		return errors.New("SMTP is disabled")
	}
	if len(to) == 0 || strings.ContainsAny(subject+replyTo, "\r\n") || strings.TrimSpace(body) == "" {
		return fmt.Errorf("%w: invalid plain-text message", ErrSendFailed)
	}
	if _, err := parseAddrSpec(replyTo); err != nil {
		return fmt.Errorf("%w: invalid reply-to address", ErrSendFailed)
	}
	if _, err := parseAddrSpec(to); err != nil {
		return fmt.Errorf("%w: invalid recipient address", ErrSendFailed)
	}
	if _, err := parseAddrSpec(c.config.FromAddress); err != nil {
		return fmt.Errorf("%w: invalid sender address", ErrSendFailed)
	}
	if c.config.FQDN == "" || strings.ContainsAny(c.config.FQDN, "<>@ \t\r\n") {
		return fmt.Errorf("%w: configured FQDN is required for Message-ID", ErrSendFailed)
	}
	message, err := buildPlainMessage(c.config.FQDN, c.config.FromName, c.config.FromAddress, to, replyTo, subject, body)
	if err != nil {
		return err
	}
	addr := c.serverAddress()
	return c.sendWithPlain(addr, []string{to}, message)
}

func buildPlainMessage(fqdn, fromName, fromAddress, to, replyTo, subject, body string) ([]byte, error) {
	if strings.ContainsAny(fromName+fromAddress+to+replyTo+subject, "\r\n") || body == "" {
		return nil, fmt.Errorf("%w: invalid plain-text message", ErrSendFailed)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("%w: generating message ID: %v", ErrSendFailed, err)
	}
	var message bytes.Buffer
	from := fromAddress
	if fromName != "" {
		from = encodedDisplayName(fromName) + " <" + from + ">"
	}
	fmt.Fprintf(&message, "From: %s\r\nTo: %s\r\nReply-To: %s\r\n", from, to, replyTo)
	writeEncodedHeader(&message, "Subject", subject)
	fmt.Fprintf(&message, "Date: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", time.Now().Format(time.RFC1123Z), hex.EncodeToString(id[:]), fqdn)
	writeQuotedPrintable(&message, body)
	return message.Bytes(), nil
}

// sendWithTLS sends email using SSL/TLS (port 465)
func (c *Client) sendWithTLS(addr string, to []string, message []byte) error {
	client, conn, secure, err := c.openSMTP(addr, "tls")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSendFailed, err)
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = client.Quit() }()
	if err := c.authenticate(client, secure); err != nil {
		return err
	}
	return c.sendMessage(client, to, message)
}

// sendWithPlain sends email using plain or STARTTLS connection
func (c *Client) sendWithPlain(addr string, to []string, message []byte) error {
	client, conn, secure, err := c.openSMTP(addr, c.transportMode())
	if err != nil {
		sendErr := fmt.Errorf("%w: %v", ErrSendFailed, err)
		if isSMTPPreSendNetworkError(err) {
			return &smtpPreSendError{err: sendErr}
		}
		return sendErr
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = client.Quit() }()
	if err := c.authenticate(client, secure); err != nil {
		return err
	}
	return c.sendMessage(client, to, message)
}

// sendMessage sends the actual message through the SMTP client
func (c *Client) sendMessage(client *smtp.Client, to []string, message []byte) error {
	// Set sender
	if err := client.Mail(c.config.FromAddress); err != nil {
		return fmt.Errorf("%w: setting sender failed: %v", ErrSendFailed, err)
	}

	// Set recipients
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("%w: setting recipient %s failed: %v", ErrSendFailed, recipient, err)
		}
	}

	// Send message data
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("%w: data command failed: %v", ErrSendFailed, err)
	}

	if _, err := w.Write(message); err != nil {
		_ = w.Close()
		return fmt.Errorf("%w: writing message failed: %v", ErrSendFailed, err)
	}

	if err := w.Close(); err != nil {
		return fmt.Errorf("%w: closing message failed: %v", ErrSendFailed, err)
	}

	return nil
}

// buildMessage builds the email message
func buildMessage(fromName, fromAddr string, to []string, subject, body string, isHTML bool) []byte {
	domain := fromAddr[strings.LastIndex(fromAddr, "@")+1:]
	message, _ := buildMessageChecked(domain, fromName, fromAddr, to, subject, body, isHTML)
	return message
}

func buildMessageChecked(fqdn, fromName, fromAddr string, to []string, subject, body string, isHTML bool) ([]byte, error) {
	for _, value := range append(append([]string{fromName, fromAddr, subject}, to...), "") {
		if strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("%w: CR/LF is not allowed in email headers", ErrSendFailed)
		}
	}
	if subject == "" || len(to) == 0 {
		return nil, fmt.Errorf("%w: subject and recipient are required", ErrSendFailed)
	}
	_, err := parseAddrSpec(fromAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid sender address", ErrSendFailed)
	}
	for _, recipient := range to {
		if _, err := parseAddrSpec(recipient); err != nil {
			return nil, fmt.Errorf("%w: invalid recipient address", ErrSendFailed)
		}
	}
	if body == "" && !isHTML {
		return nil, fmt.Errorf("%w: plain-text body is required", ErrSendFailed)
	}
	plain := body
	if isHTML {
		plain = htmlToPlainText(body)
	}
	if strings.TrimSpace(plain) == "" {
		return nil, fmt.Errorf("%w: plain-text body is required", ErrSendFailed)
	}
	if fqdn == "" || strings.ContainsAny(fqdn, "<>@ \t\r\n") {
		return nil, fmt.Errorf("%w: configured FQDN is required for Message-ID", ErrSendFailed)
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return nil, fmt.Errorf("%w: generating message ID: %v", ErrSendFailed, err)
	}
	encodedFrom := fromAddr
	if fromName != "" {
		encodedFrom = encodedDisplayName(fromName) + " <" + fromAddr + ">"
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "From: %s\r\nTo: %s\r\n", encodedFrom, to[0])
	writeEncodedHeader(&out, "Subject", subject)
	fmt.Fprintf(&out, "Date: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n", time.Now().Format(time.RFC1123Z), hex.EncodeToString(randomID[:]), fqdn)
	boundary := "cassocial-" + hex.EncodeToString(randomID[:])
	fmt.Fprintf(&out, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&out, "--%s\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	writeQuotedPrintable(&out, plain)
	fmt.Fprintf(&out, "\r\n--%s\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	html := body
	if !isHTML {
		html = "<pre>" + htmlEscape(body) + "</pre>"
	}
	writeQuotedPrintable(&out, html)
	fmt.Fprintf(&out, "\r\n--%s--\r\n", boundary)
	return out.Bytes(), nil
}

func encodedDisplayName(value string) string {
	if isASCII(value) {
		placeholder := "display@example.com"
		formatted := (&mail.Address{Name: value, Address: placeholder}).String()
		return strings.TrimSuffix(formatted, " <"+placeholder+">")
	}
	return strings.Join(encodedWords(value), " ")
}

func writeEncodedHeader(out *bytes.Buffer, name, value string) {
	if isASCII(value) && len(value) < 900 {
		fmt.Fprintf(out, "%s: %s\r\n", name, value)
		return
	}
	fmt.Fprintf(out, "%s: %s\r\n", name, strings.Join(encodedWords(value), "\r\n "))
}

func encodedWords(value string) []string {
	runes := []rune(value)
	var words []string
	for len(runes) > 0 {
		end := len(runes)
		for end > 0 && len(mime.QEncoding.Encode("UTF-8", string(runes[:end]))) > 60 {
			end--
		}
		if end == 0 {
			end = 1
		}
		words = append(words, mime.QEncoding.Encode("UTF-8", string(runes[:end])))
		runes = runes[end:]
	}
	return words
}

func isASCII(value string) bool {
	for _, r := range value {
		if r > 127 {
			return false
		}
	}
	return true
}

func parseAddrSpec(value string) (string, error) {
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value || strings.ContainsAny(value, " <>\t") {
		return "", fmt.Errorf("invalid addr-spec")
	}
	return parsed.Address, nil
}

func writeQuotedPrintable(out *bytes.Buffer, value string) {
	w := quotedprintable.NewWriter(out)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")))
	_ = w.Close()
}

func htmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return value
}

func htmlToPlainText(value string) string {
	var out strings.Builder
	inTag := false
	for _, r := range value {
		if r == '<' {
			inTag = true
		} else if r == '>' {
			inTag = false
		} else if !inTag {
			out.WriteRune(r)
		}
	}
	return strings.TrimSpace(out.String())
}

// SendWithRetry retries only failures that happened before the SMTP peer could
// receive the message, so an uncertain delivery is never sent twice.
func (c *Client) SendWithRetry(to []string, subject, body string, isHTML bool, retries int) error {
	var lastErr error
	if retries < 0 {
		retries = 0
	}
	for i := 0; i <= retries; i++ {
		err := c.Send(to, subject, body, isHTML)
		if err == nil {
			return nil
		}
		lastErr = err
		var preSendErr *smtpPreSendError
		if !errors.As(err, &preSendErr) || i == retries {
			return err
		}
		wait := smtpRetryDelay(time.Duration(c.config.RetryDelay)*time.Second, i)
		if wait > 0 {
			timer := time.NewTimer(wait)
			<-timer.C
		}
	}

	return fmt.Errorf("%w (after %d retries): %v", ErrSendFailed, retries, lastErr)
}

func smtpRetryDelay(base time.Duration, retryIndex int) time.Duration {
	const maxDelay = 30 * time.Second
	if base < 0 {
		base = 0
	}
	delay := base
	for range retryIndex {
		if delay >= maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if delay == 0 {
		return 0
	}
	half := delay / 2
	return half + time.Duration(mathrand.Int64N(int64(delay-half)+1))
}

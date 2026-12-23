package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/webappsgo/cassocial/src/common/netutil"
)

// WebhookEvent contains only notification summary fields. Contact details and
// report bodies are intentionally not representable in this type.
type WebhookEvent struct {
	Role           string    `json:"role"`
	Event          string    `json:"event"`
	Subject        string    `json:"subject"`
	Body           string    `json:"body"`
	Severity       string    `json:"severity"`
	Timestamp      time.Time `json:"timestamp"`
	ProjectName    string    `json:"project_name"`
	ProjectVersion string    `json:"project_version"`
	AppURL         string    `json:"app_url"`
	TrackingID     string    `json:"tracking_id,omitempty"`
	Component      string    `json:"component,omitempty"`
}

// WebhookTarget is resolved from the current server configuration for each
// delivery attempt. Secret material is never persisted in the event outbox.
type WebhookTarget struct {
	Role      string
	Transport string
	URL       string
	Secret    []byte
	ID        string
}

// DeliveryResult describes whether a delivery succeeded, is retryable, or
// failed permanently. RetryAfter is honored only when it exceeds the next
// configured backoff interval.
type DeliveryResult struct {
	Delivered  bool
	Retryable  bool
	StatusCode int
	RetryAfter time.Duration
	Err        error
}

// FailureLogGate limits background delivery failure logs to one entry per
// role/transport each minute, without including request IPs or endpoint URLs.
type FailureLogGate struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// Allow returns true when a failure for the role/transport may be logged now.
func (g *FailureLogGate) Allow(role, transport string, now time.Time) bool {
	if g == nil || strings.TrimSpace(role) == "" || strings.TrimSpace(transport) == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := role + "." + transport
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = make(map[string]time.Time)
	}
	if last := g.last[key]; !last.IsZero() && now.Sub(last) < time.Minute {
		return false
	}
	g.last[key] = now
	return true
}

var webhookBackoff = [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

var (
	errWebhookDNSFailure   = errors.New("webhook DNS lookup failed")
	errWebhookTargetDenied = errors.New("webhook target is not public")
)

// carrierGradeNATRange is shared address space and cannot be a webhook target.
// NextWebhookRetry returns the next retry delay after failedAttempt (1-based).
// It returns false after the final retry interval has already been used.
func NextWebhookRetry(failedAttempt int, retryAfter time.Duration) (time.Duration, bool) {
	if failedAttempt < 1 || failedAttempt > len(webhookBackoff) {
		return 0, false
	}
	delay := webhookBackoff[failedAttempt-1]
	if retryAfter > delay {
		delay = retryAfter
	}
	return delay, true
}

// DispatchWebhook sends one signed delivery attempt. The caller persists the
// stable event ID and timestamp and supplies the same values on every retry.
func DispatchWebhook(ctx context.Context, target WebhookTarget, event WebhookEvent) DeliveryResult {
	if err := validateEventTarget(target, event); err != nil {
		return DeliveryResult{Err: err}
	}
	event = NormalizeWebhookEvent(event)
	parsed, err := url.Parse(target.URL)
	if err != nil {
		return DeliveryResult{Err: fmt.Errorf("invalid webhook URL: %w", err)}
	}
	requestURL, body, contentType, err := buildWebhookRequest(target.Transport, parsed, event)
	if err != nil {
		return DeliveryResult{Err: err}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return DeliveryResult{Err: fmt.Errorf("create webhook request: %w", err)}
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-Webhook-Signature", webhookSignature(target.Secret, body))
	request.Header.Set("X-Webhook-Timestamp", strconv.FormatInt(time.Now().UTC().Unix(), 10))
	request.Header.Set("X-Webhook-ID", target.ID)
	request.Header.Set("X-Webhook-Event", event.Event)
	request.Header.Set("User-Agent", event.ProjectName+"/"+event.ProjectVersion+" (+"+event.AppURL+")")
	client := &http.Client{Timeout: 15 * time.Second, Transport: safeWebhookTransport()}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return DeliveryResult{Retryable: isRetryableWebhookTransportError(err), Err: errors.New("webhook delivery connection error")}
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	result := DeliveryResult{StatusCode: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now().UTC())}
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		result.Delivered = true
	case response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500:
		result.Retryable = true
		result.Err = fmt.Errorf("webhook returned HTTP %d", response.StatusCode)
	default:
		result.Err = fmt.Errorf("webhook returned permanent HTTP %d", response.StatusCode)
	}
	return result
}

func isRetryableWebhookTransportError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errWebhookTargetDenied) {
		return false
	}
	if errors.Is(err, errWebhookDNSFailure) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var networkError net.Error
	var certificateError *tls.CertificateVerificationError
	var recordError *tls.RecordHeaderError
	var unknownAuthority x509.UnknownAuthorityError
	return errors.As(err, &networkError) || errors.As(err, &certificateError) || errors.As(err, &recordError) || errors.As(err, &unknownAuthority)
}

// NormalizeWebhookEvent removes fields that must not leave the encrypted report
// store and fixes the immutable event timestamp to whole UTC seconds.
func NormalizeWebhookEvent(event WebhookEvent) WebhookEvent {
	event.Timestamp = event.Timestamp.UTC().Truncate(time.Second)
	switch {
	case event.Event == "security.report_received":
		event = securityReportSummary(event)
	case strings.HasPrefix(event.Event, "contact.") || strings.HasPrefix(event.Event, "abuse.") || strings.HasPrefix(event.Event, "dmca.") || strings.HasPrefix(event.Event, "privacy."):
		event.Subject = "Contact report received"
		event.Body = "A contact report is ready for review in the admin panel."
		event.TrackingID = ""
	}
	return event
}

// EncodeWebhookEvent serializes only the stable, summary event fields accepted
// by the webhook outbox.
func EncodeWebhookEvent(event WebhookEvent) ([]byte, error) {
	if event.Role == "" || event.Event == "" || event.Subject == "" || event.Timestamp.IsZero() || !oneOfSeverity(event.Severity) {
		return nil, errors.New("webhook role, event, subject, timestamp, and valid severity are required")
	}
	return json.Marshal(NormalizeWebhookEvent(event))
}

func validateEventTarget(target WebhookTarget, event WebhookEvent) error {
	if target.Role == "" || target.Transport == "" || target.ID == "" || len(target.Secret) < 32 {
		return errors.New("webhook role, transport, ID, and 32-byte secret are required")
	}
	if event.Role != target.Role || event.Event == "" || event.Subject == "" || event.Timestamp.IsZero() || !isUUIDv7(target.ID) || !oneOfSeverity(event.Severity) {
		return errors.New("webhook event role, event name, subject, and timestamp are required")
	}
	if strings.ContainsAny(event.Event, "\r\n") || strings.ContainsAny(event.ProjectName+event.ProjectVersion+event.AppURL, "\r\n") {
		return errors.New("webhook metadata contains invalid header characters")
	}
	parsed, err := url.Parse(target.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("webhook URL must be an HTTPS URL without user information or fragment")
	}
	return nil
}

func oneOfSeverity(value string) bool {
	return value == "info" || value == "warning" || value == "critical"
}

func isUUIDv7(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value[14] != '7' {
		return false
	}
	if !strings.ContainsRune("89ab", rune(value[19])) {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

func buildWebhookRequest(transport string, original *url.URL, event WebhookEvent) (string, []byte, string, error) {
	message := event.Subject + "\n" + event.Body
	switch strings.ToLower(transport) {
	case "telegram":
		if original.Query().Get("chat_id") == "" {
			return "", nil, "", errors.New("telegram webhook URL requires chat_id")
		}
		query := original.Query()
		query.Set("text", message)
		original.RawQuery = query.Encode()
		return original.String(), nil, "application/x-www-form-urlencoded", nil
	case "discord":
		return jsonWebhookURL(original, map[string]string{"content": message, "username": event.ProjectName})
	case "slack", "mattermost":
		return jsonWebhookURL(original, map[string]string{"text": message})
	case "pushover":
		query := original.Query()
		user, token := query.Get("user"), query.Get("token")
		if user == "" || token == "" || original.Hostname() != "api.pushover.net" {
			return "", nil, "", errors.New("pushover URL must use api.pushover.net and include user and token")
		}
		form := url.Values{"user": {user}, "token": {token}, "title": {event.Subject}, "message": {message}, "priority": {pushoverPriority(event.Severity)}}
		return original.String(), []byte(form.Encode()), "application/x-www-form-urlencoded", nil
	case "gotify":
		query := original.Query()
		token := query.Get("token")
		if token == "" {
			return "", nil, "", errors.New("gotify URL requires token")
		}
		original.Path = strings.TrimRight(original.Path, "/") + "/message"
		query.Set("token", token)
		original.RawQuery = query.Encode()
		payload := map[string]any{"title": event.Subject, "message": message, "priority": gotifyPriority(event.Severity)}
		return jsonWebhookURL(original, payload)
	case "generic":
		payload := map[string]any{
			"role": event.Role, "event": event.Event, "subject": event.Subject, "body": event.Body,
			"severity": validSeverity(event.Severity), "timestamp": event.Timestamp.UTC().Truncate(time.Second).Format(time.RFC3339),
			"project_name": event.ProjectName, "project_version": event.ProjectVersion, "app_url": event.AppURL,
		}
		if event.TrackingID != "" {
			payload["tracking_id"] = event.TrackingID
		}
		return jsonWebhookURL(original, payload)
	default:
		return "", nil, "", fmt.Errorf("no webhook adapter registered for transport %q", transport)
	}
}

func jsonWebhookURL(target *url.URL, value any) (string, []byte, string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", nil, "", fmt.Errorf("encode webhook payload: %w", err)
	}
	return target.String(), body, "application/json", nil
}

func validSeverity(value string) string {
	switch value {
	case "info", "warning", "critical":
		return value
	default:
		return "info"
	}
}

func securityReportSummary(event WebhookEvent) WebhookEvent {
	event.Subject = "Security report received"
	event.Body = fmt.Sprintf("Tracking ID: %s\nSeverity: %s\nComponent: %s\nRead the report in Security → Reports or run %s --maintenance security export %s --output FILE.",
		event.TrackingID, validSeverity(event.Severity), safeSummaryComponent(event.Component), event.ProjectName, event.TrackingID)
	return event
}

func safeSummaryComponent(value string) string {
	var result strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '-' || char == ' ' || char == '/' {
			result.WriteRune(char)
		}
	}
	return result.String()
}

func pushoverPriority(severity string) string {
	if severity == "critical" {
		return "1"
	}
	return "0"
}

func gotifyPriority(severity string) int {
	switch severity {
	case "critical":
		return 8
	case "warning":
		return 5
	default:
		return 2
	}
}

func webhookSignature(secret, body []byte) string {
	hash := hmac.New(sha256.New, secret)
	_, _ = hash.Write(body)
	return "sha256=" + hex.EncodeToString(hash.Sum(nil))
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > 0 && seconds <= int64((time.Duration(1<<63-1))/time.Second) {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

func safeWebhookTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errWebhookDNSFailure
			}
			for _, ip := range ips {
				if !publicWebhookIP(ip) {
					return nil, errWebhookTargetDenied
				}
			}
			var lastErr error
			dialer := net.Dialer{Timeout: 5 * time.Second}
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
}

func publicWebhookIP(value netip.Addr) bool {
	return netutil.IsPublicIP(value)
}

package handler

import (
	"encoding/json"
	"io"
	mathrand "math/rand"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

const browserReportBodyLimit = 1 << 20

type reportBucket struct {
	tokens  float64
	updated time.Time
}

var browserReportState = struct {
	sync.Mutex
	buckets map[string]reportBucket
}{buckets: make(map[string]reportBucket)}

var reportSensitiveParam = regexp.MustCompile(`(?i)(?:token|session|code|key|password|secret|auth|pwd|api_key|apikey|access_token|refresh_token)=([^&]*)`)
var reportStackPath = regexp.MustCompile(`(?:[A-Za-z]:)?[/\\][^\s:]+`)
var reportPrivateIP = regexp.MustCompile(`\b(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)\d{1,3}(?:\.\d{1,3}){0,2}\b`)

func (rt *Router) handleBrowserReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1")+"/server/reports/")
	if _, ok := browserReportMedia[name]; !ok {
		http.NotFound(w, r)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !containsReportMedia(browserReportMedia[name], mediaType) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	ip := server.ClientIP(r)
	if !rt.allowBrowserReport(ip, time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, browserReportBodyLimit))
	reports := []map[string]any(nil)
	if err == nil {
		reports = decodeBrowserReports(body, name, mediaType)
	}
	if len(reports) == 0 {
		rt.logBrowserReport(name, ip, map[string]any{})
	}
	for _, report := range reports {
		rt.logBrowserReport(name, ip, report)
	}
	w.WriteHeader(http.StatusNoContent)
}

var browserReportMedia = map[string][]string{
	"csp": {"application/csp-report", "application/reports+json"},
	"nel": {"application/reports+json"}, "deprecation": {"application/reports+json"},
	"intervention": {"application/reports+json"}, "crash": {"application/reports+json"},
	"error": {"application/json"}, "default": {"application/reports+json"},
}

func containsReportMedia(allowed []string, value string) bool {
	for _, item := range allowed {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

func decodeBrowserReports(body []byte, name, mediaType string) []map[string]any {
	var raw any
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	entries := []any{raw}
	if many, ok := raw.([]any); ok {
		entries = many
	}
	out := make([]map[string]any, 0, len(entries))
	for _, item := range entries {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name == "csp" && mediaType == "application/csp-report" {
			if nested, ok := m["csp-report"].(map[string]any); ok {
				m = nested
			} else {
				continue
			}
		} else if name != "error" {
			if nested, ok := m["body"].(map[string]any); ok {
				merged := make(map[string]any, len(nested)+2)
				merged["type"] = m["type"]
				merged["url"] = m["url"]
				for k, v := range nested {
					merged[k] = v
				}
				m = merged
			}
		}
		if name == "csp" {
			m = normalizeModernCSPFields(m)
		}
		allowed := reportAllowedFields(name)
		clean := make(map[string]any)
		for key, value := range m {
			if _, ok := allowed[key]; ok {
				if key == "type" {
					value = name
				}
				clean[key] = sanitizeReportField(key, value)
			}
		}
		if len(clean) > 0 {
			out = append(out, clean)
		}
	}
	return out
}

func normalizeModernCSPFields(report map[string]any) map[string]any {
	aliases := map[string]string{"documentURL": "document-uri", "blockedURL": "blocked-uri", "effectiveDirective": "effective-directive", "violatedDirective": "violated-directive", "originalPolicy": "original-policy", "statusCode": "status-code", "sample": "script-sample", "sourceFile": "source-file", "lineNumber": "line-number", "columnNumber": "column-number"}
	for source, target := range aliases {
		if value, ok := report[source]; ok {
			report[target] = value
			delete(report, source)
		}
	}
	return report
}

func reportAllowedFields(name string) map[string]struct{} {
	var fields []string
	switch name {
	case "csp":
		fields = []string{"document-uri", "referrer", "blocked-uri", "effective-directive", "violated-directive", "original-policy", "disposition", "status-code", "script-sample", "source-file", "line-number", "column-number", "documentURL", "blockedURL", "effectiveDirective", "violatedDirective", "originalPolicy", "statusCode", "sample", "sourceFile", "lineNumber", "columnNumber"}
	case "nel":
		fields = []string{"url", "referrer", "user_agent", "server_ip", "protocol", "method", "status_code", "type", "elapsed_time", "phase", "sampling_fraction"}
	case "error":
		fields = []string{"message", "source", "lineno", "colno", "stack"}
	case "deprecation":
		fields = []string{"type", "url", "id", "anticipatedRemoval", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "intervention":
		fields = []string{"type", "url", "id", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "crash":
		fields = []string{"type", "url", "message", "reason", "status_code"}
	case "default":
		fields = []string{"type", "url", "message", "sourceFile", "lineNumber", "columnNumber", "referrer", "user_agent", "server_ip", "protocol", "method", "status_code", "elapsed_time", "phase", "sampling_fraction", "id", "anticipatedRemoval"}
	}
	result := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		result[field] = struct{}{}
	}
	return result
}

func sanitizeReportField(key string, value any) any {
	switch v := value.(type) {
	case string:
		if reportURLField(key) {
			if parsed, err := url.Parse(v); err == nil && parsed.IsAbs() {
				parsed.RawQuery = ""
				parsed.ForceQuery = false
				parsed.Fragment = ""
				v = reportSensitiveParam.ReplaceAllString(parsed.String(), "")
			} else {
				v = reportSensitiveParam.ReplaceAllString(strings.SplitN(v, "?", 2)[0], "")
			}
		}
		if strings.Contains(strings.ToLower(key), "stack") {
			v = reportStackPath.ReplaceAllStringFunc(v, func(path string) string { return filepath.Base(path) })
			if len(v) > 2048 {
				v = v[:2048]
			}
			return v
		}
		v = reportPrivateIP.ReplaceAllString(v, "[redacted]")
		if strings.Contains(strings.ToLower(key), "message") || key == "script-sample" {
			if len(v) > 200 {
				v = v[:200]
			}
		}
		if !strings.EqualFold(key, "user_agent") && len(v) > 256 {
			v = v[:256]
		}
		return sanitizeString(v)
	case float64:
		if strings.Contains(key, "line") || strings.Contains(key, "col") || strings.Contains(key, "status") {
			if v < 0 || v > 1e9 {
				return nil
			}
		}
		return v
	case bool:
		return v
	case map[string]any:
		clean := map[string]any{}
		for k, x := range v {
			if k == "message" || k == "source" || k == "sourceFile" || k == "lineNumber" || k == "columnNumber" || k == "id" || k == "anticipatedRemoval" || k == "reason" {
				clean[k] = sanitizeReportField(k, x)
			}
		}
		return clean
	default:
		return nil
	}
}

func reportURLField(key string) bool {
	k := strings.ToLower(key)
	return strings.Contains(k, "uri") || strings.Contains(k, "url") || strings.Contains(k, "source-file") || strings.Contains(k, "sourcefile") || k == "referrer" || k == "source"
}

func (rt *Router) allowBrowserReport(ip string, now time.Time) bool {
	capacity := float64(rt.cfg.Web.Reports.RateLimitPerIPBurst)
	if capacity <= 0 {
		capacity = 10
	}
	perMinute := float64(rt.cfg.Web.Reports.RateLimitPerMinute)
	if perMinute <= 0 {
		perMinute = 60
	}
	browserReportState.Lock()
	defer browserReportState.Unlock()
	if len(browserReportState.buckets) > 4096 {
		for key, bucket := range browserReportState.buckets {
			if now.Sub(bucket.updated) > time.Hour {
				delete(browserReportState.buckets, key)
			}
		}
	}
	b, ok := browserReportState.buckets[ip]
	if !ok {
		b = reportBucket{tokens: capacity, updated: now}
	}
	if !ok && len(browserReportState.buckets) >= 10000 {
		return false
	}
	if now.After(b.updated) {
		b.tokens += now.Sub(b.updated).Minutes() * perMinute
		if b.tokens > capacity {
			b.tokens = capacity
		}
		b.updated = now
	}
	if b.tokens < 1 {
		browserReportState.buckets[ip] = b
		return false
	}
	b.tokens--
	browserReportState.buckets[ip] = b
	return true
}

func (rt *Router) logBrowserReport(name, ip string, report map[string]any) {
	if rt.logger == nil {
		return
	}
	if name == "csp" && (!rt.cfg.Web.CSP.ReportsEnabled || (rt.cfg.Web.CSP.ReportsSampleRate < 1 && mathrand.Float64() >= rt.cfg.Web.CSP.ReportsSampleRate)) {
		return
	}
	if name == "nel" && rt.cfg.Web.Headers.NEL.SampleRate < 1 && mathrand.Float64() >= rt.cfg.Web.Headers.NEL.SampleRate {
		return
	}
	event := "security.browser_report"
	message := "Browser report received: " + name
	security := name == "csp" || name == "nel" || name == "error"
	if name == "csp" {
		event = "security.csp_violation"
		message = "Content Security Policy violation"
	}
	if security {
		message += " [ip=" + ip + "] " + safeReportSummary(report)
		rt.logger.LogSecurity(event, message, ip, report)
		return
	}
	rt.logger.LogInfo(event, message+" "+safeReportSummary(report)+" [ip="+ip+"]")
}

func safeReportSummary(report map[string]any) string {
	data, err := json.Marshal(report)
	if err != nil {
		return "{}"
	}
	return string(data)
}

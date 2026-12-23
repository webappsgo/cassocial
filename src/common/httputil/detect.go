package httputil

import (
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// AcceptsExplicit reports whether Accept names the exact media type at a
// positive quality. Wildcards and media-type lookalikes never match.
func AcceptsExplicit(accept, mediaType string) bool {
	for _, part := range strings.Split(accept, ",") {
		got, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil || !strings.EqualFold(got, mediaType) {
			continue
		}
		if quality, ok := params["q"]; ok {
			value, err := strconv.ParseFloat(quality, 64)
			if err != nil || math.IsNaN(value) || value <= 0 || value > 1 {
				continue
			}
		}
		return true
	}
	return false
}

// IsOurCLIClient detects the interactive Cassocial CLI.
func IsOurCLIClient(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.UserAgent()), "cassocial-cli/")
}

// IsTextBrowser detects interactive text browsers that cannot run JavaScript.
func IsTextBrowser(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	for _, browser := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(ua, browser) {
			return true
		}
	}
	return false
}

// IsHTTPTool detects non-interactive clients that need text output.
func IsHTTPTool(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	for _, tool := range []string{
		"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
		"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
		"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
		"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
		"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/",
		"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
	} {
		if strings.Contains(ua, tool) {
			return true
		}
	}
	return false
}

// IsNonInteractiveClient is true only for HTTP tools, not the CLI or text
// browsers, which can interact with the responses they receive.
func IsNonInteractiveClient(r *http.Request) bool {
	return !IsOurCLIClient(r) && !IsTextBrowser(r) && IsHTTPTool(r)
}

func acceptHeader(r *http.Request) string {
	return strings.Join(r.Header.Values("Accept"), ",")
}

// APIResponseFormat applies the API route's JSON-versus-text priority.
func APIResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text"
	}
	accept := acceptHeader(r)
	if AcceptsExplicit(accept, "application/json") {
		return "json"
	}
	if AcceptsExplicit(accept, "text/plain") || IsNonInteractiveClient(r) || IsTextBrowser(r) {
		return "text"
	}
	return "json"
}

// FrontendResponseFormat applies explicit Accept preferences before client
// detection; empty or unknown User-Agent values retain the HTML default.
func FrontendResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text"
	}
	accept := acceptHeader(r)
	switch {
	case AcceptsExplicit(accept, "application/json"):
		return "json"
	case AcceptsExplicit(accept, "text/html"):
		return "html"
	case AcceptsExplicit(accept, "text/plain"):
		return "text"
	case IsOurCLIClient(r):
		return "json"
	case IsNonInteractiveClient(r):
		return "text"
	default:
		return "html"
	}
}

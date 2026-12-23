package handler

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/swagger"
)

type llmsEndpoint struct {
	method, path, summary string
	authenticated         bool
	operation             *swagger.Operation
}

var markdownLinkPattern = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)

func (rt *Router) serveLLMSText(w http.ResponseWriter, r *http.Request) {
	if body, modified, found := rt.llmsFileOverride(); found {
		serveLLMSBody(w, r, body, modified)
		return
	}
	base := rt.buildURL(r, "")
	apiURL := rt.buildURL(r, "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1"))
	if base == "" || apiURL == "" {
		http.Error(w, "Public URL unavailable", http.StatusServiceUnavailable)
		return
	}
	var output strings.Builder
	output.WriteString("# " + rt.cfg.Cassocial.SiteName + "\n\n")
	description := rt.brandingTextForRequest(rt.cfg.Server.Branding.Description, r)
	if strings.TrimSpace(description) == "" {
		description = rt.cfg.Cassocial.SiteDescription
	}
	if description = strings.TrimSpace(description); description != "" {
		output.WriteString("> " + oneLine(description) + "\n\n")
	}
	output.WriteString("## API\n")
	output.WriteString("Base URL: " + apiURL + "\n")
	output.WriteString("Authentication: " + rt.llmsAuthenticationSummary() + "\n")
	requestsPerMinute := rt.cfg.RateLimit.Read.Requests
	if rt.cfg.RateLimit.Read.Window > 0 && rt.cfg.RateLimit.Read.Window != 60 {
		requestsPerMinute = requestsPerMinute * 60 / rt.cfg.RateLimit.Read.Window
	}
	fmt.Fprintf(&output, "Rate limit: %d requests/minute\n", requestsPerMinute)
	output.WriteString("MCP: " + rt.buildURL(r, "/mcp") + " (Streamable HTTP; same Bearer token as the API)\n\n")
	if rt.cfg.Web.LLMS.IncludeEndpoints {
		output.WriteString("## Endpoints\n")
		for _, endpoint := range rt.llmsEndpoints() {
			output.WriteString("- " + endpoint.method + " " + endpoint.path + " - " + endpoint.summary)
			if endpoint.authenticated {
				output.WriteString(" (Bearer authentication required)")
			}
			output.WriteByte('\n')
			if rt.cfg.Web.LLMS.IncludeSchemas && endpoint.operation != nil {
				if endpoint.operation.RequestBody != nil {
					output.WriteString("  Request: " + schemaSummary(endpoint.operation.RequestBody.Content) + "\n")
				}
				if response, ok := endpoint.operation.Responses["200"]; ok {
					output.WriteString("  Response: " + schemaSummary(response.Content) + "\n")
				}
			}
		}
		output.WriteByte('\n')
	}
	capabilities := rt.llmsCapabilities()
	if len(capabilities) > 0 {
		output.WriteString("## Capabilities\n")
		for _, capability := range capabilities {
			output.WriteString("- " + capability + "\n")
		}
		output.WriteByte('\n')
	}
	if email := strings.TrimSpace(rt.cfg.Server.Contact.General.Email); email != "" {
		output.WriteString("## Contact\nAPI issues: " + email + "\n")
		if security := strings.TrimSpace(rt.cfg.Server.Contact.Security.Email); security != "" {
			output.WriteString("Security: " + security + "\n")
		}
		output.WriteByte('\n')
	} else if security := strings.TrimSpace(rt.cfg.Server.Contact.Security.Email); security != "" {
		output.WriteString("## Contact\nSecurity: " + security + "\n\n")
	}
	for index, section := range rt.cfg.Web.LLMS.CustomSections {
		title := strings.TrimSpace(section.Title)
		content := strings.TrimSpace(section.Content)
		if index >= 10 || utf8.RuneCountInString(title) < 1 || utf8.RuneCountInString(title) > 80 || utf8.RuneCountInString(content) > 4096 {
			log.Printf("WARN: skipping invalid web.llms.custom_sections entry")
			continue
		}
		title = html.EscapeString(title)
		content = safeLLMSMarkdown(content)
		output.WriteString("## " + title + "\n\n" + content + "\n\n")
	}
	serveLLMSBody(w, r, []byte(output.String()), time.Time{})
}

func (rt *Router) llmsFileOverride() ([]byte, time.Time, bool) {
	if strings.TrimSpace(rt.cfg.DataDir) == "" {
		return nil, time.Time{}, false
	}
	dataRoot, err := filepath.EvalSymlinks(rt.cfg.DataDir)
	if err != nil {
		return nil, time.Time{}, false
	}
	root := filepath.Join(dataRoot, "web", ".well-known")
	path := filepath.Join(rt.cfg.DataDir, "web", ".well-known", "llms.txt")
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, time.Time{}, false
	}
	relative, err := filepath.Rel(root, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		log.Printf("WARN: ignoring llms.txt override outside the data web directory")
		return nil, time.Time{}, false
	}
	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() {
		log.Printf("WARN: ignoring non-regular llms.txt override")
		return nil, time.Time{}, false
	}
	body, err := os.ReadFile(resolvedPath)
	if err != nil {
		log.Printf("WARN: could not read llms.txt override: %v", err)
		return nil, time.Time{}, false
	}
	return body, info.ModTime(), true
}

func serveLLMSBody(w http.ResponseWriter, r *http.Request, body []byte, modified time.Time) {
	digest := sha256.Sum256(body)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", fmt.Sprintf("\"%x\"", digest))
	http.ServeContent(w, r, "llms.txt", modified, bytes.NewReader(body))
}

func (rt *Router) llmsEndpoints() []llmsEndpoint {
	apiPrefix := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	adminPrefix := apiPrefix + "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
	registeredRoutes := rt.routeRegistry.List()
	endpoints := make([]llmsEndpoint, 0, len(registeredRoutes))
	seen := make(map[string]struct{})
	for _, route := range registeredRoutes {
		method, path := route.Method, route.Path
		if !route.Listed || route.Kind != routeKindAPI || !strings.HasPrefix(path, apiPrefix+"/") || strings.HasPrefix(path, adminPrefix) || strings.HasSuffix(path, ".txt") || strings.HasSuffix(path, "/") {
			continue
		}
		if path == "/api/mcp" || strings.Contains(path, "/metrics") || strings.HasPrefix(path, "/api/debug/") || strings.HasSuffix(path, "/server/mcp") {
			continue
		}
		key := method + " " + path
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		apiPath := strings.TrimPrefix(path, apiPrefix)
		operation := rt.openAPIOperation(method, apiPath)
		if rt.openAPISpec != nil {
			apiPath = canonicalRoutePath(rt.openAPISpec.Paths, apiPath)
		}
		publicPath := "/api/{api_version}" + apiPath
		summary := route.Summary
		if strings.TrimSpace(summary) == "" {
			summary = method + " " + publicPath
		}
		authenticated := route.Auth != "none" && route.Auth != "service"
		endpoints = append(endpoints, llmsEndpoint{method: method, path: publicPath, summary: summary, authenticated: authenticated, operation: operation})
	}
	endpoints = append(endpoints,
		llmsEndpoint{method: "GET", path: "/server/healthz", summary: "Health check (no authentication)"},
		llmsEndpoint{method: "POST", path: "/api/{api_version}/server/mcp", summary: "Model Context Protocol endpoint", authenticated: true},
	)
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].path == endpoints[j].path {
			return endpoints[i].method < endpoints[j].method
		}
		return endpoints[i].path < endpoints[j].path
	})
	return endpoints
}

func (rt *Router) openAPIOperation(method, path string) *swagger.Operation {
	if rt.openAPISpec == nil {
		return nil
	}
	item, ok := rt.openAPISpec.Paths[path]
	if !ok {
		item, ok = rt.openAPISpec.Paths[canonicalRoutePath(rt.openAPISpec.Paths, path)]
	}
	if !ok {
		return nil
	}
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	case http.MethodPut:
		return item.Put
	case http.MethodPatch:
		return item.Patch
	case http.MethodDelete:
		return item.Delete
	default:
		return nil
	}
}

func canonicalRoutePath(paths map[string]swagger.PathItem, path string) string {
	wanted := normalizeOperationPath(path)
	for candidate := range paths {
		if normalizeOperationPath(candidate) == wanted {
			return candidate
		}
	}
	return path
}

func normalizeOperationPath(path string) string {
	segments := strings.Split(path, "/")
	for index, segment := range segments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			segments[index] = "{}"
		}
	}
	return strings.Join(segments, "/")
}

func (rt *Router) llmsAuthenticationSummary() string {
	for _, route := range rt.llmsEndpoints() {
		if route.authenticated {
			return "Bearer token (create via POST /api/{api_version}/users/tokens)"
		}
	}
	return "none"
}

func (rt *Router) llmsCapabilities() []string {
	capabilities := []string{"Server-rendered public profiles and social links"}
	if rt.cfg.Server.Users.Enabled {
		capabilities = append(capabilities, "User accounts, profile management, and authenticated API access")
	}
	if rt.torConfig().Expose {
		capabilities = append(capabilities, "Tor hidden-service access")
	}
	if rt.cfg.Server.I2P.Enabled {
		capabilities = append(capabilities, "I2P eepsite access")
	}
	if rt.cfg.Cassocial.MaxProfilesPerUser > 1 {
		capabilities = append(capabilities, "Multiple named profiles per account")
	}
	return capabilities
}

func schemaSummary(content map[string]swagger.MediaType) string {
	if media, ok := content["application/json"]; ok && media.Schema.Ref != "" {
		return strings.TrimPrefix(media.Schema.Ref, "#/components/schemas/")
	}
	if _, ok := content["application/json"]; ok {
		return "JSON object"
	}
	return "documented response schema unavailable"
}

func safeLLMSMarkdown(value string) string {
	value = html.EscapeString(value)
	return markdownLinkPattern.ReplaceAllStringFunc(value, func(link string) string {
		parts := markdownLinkPattern.FindStringSubmatch(link)
		if len(parts) != 3 {
			return link
		}
		target := strings.TrimSpace(parts[2])
		parsed, err := url.Parse(target)
		if err == nil && ((strings.EqualFold(parsed.Scheme, "https") && parsed.Host != "") || (!parsed.IsAbs() && !strings.HasPrefix(target, "//") && !strings.HasPrefix(target, "\\"))) {
			return "[" + parts[1] + "](" + target + ")"
		}
		return "[" + parts[1] + "]"
	})
}

func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

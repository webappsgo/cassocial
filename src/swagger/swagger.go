package swagger

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"
)

//go:embed openapi.json
var openAPISnapshot []byte

// Handler serves Swagger UI and OpenAPI specification
type Handler struct {
	spec             *OpenAPISpec
	apiBase          string
	serverURLBuilder func(*http.Request) string
}

// NewHandler creates a new Swagger handler
func NewHandler() *Handler {
	return NewHandlerWithServerURL("/api/v1")
}

// NewHandlerWithServerURL creates an OpenAPI handler for the configured API base path.
func NewHandlerWithServerURL(serverURL string) *Handler {
	var spec OpenAPISpec
	if err := json.Unmarshal(openAPISnapshot, &spec); err != nil {
		panic("decode embedded OpenAPI snapshot: " + err.Error())
	}
	if len(spec.Servers) > 0 && serverURL != "" {
		spec.Servers[0].URL = serverURL
	}
	return &Handler{spec: &spec, apiBase: strings.TrimRight(serverURL, "/")}
}

// NewSourceHandlerWithServerURL builds a specification from the source models.
// Snapshot generation uses this constructor; runtime handlers load the embedded snapshot.
func NewSourceHandlerWithServerURL(serverURL string) *Handler {
	spec := generateOpenAPISpec()
	if len(spec.Servers) > 0 && serverURL != "" {
		spec.Servers[0].URL = serverURL
	}
	return &Handler{spec: spec, apiBase: strings.TrimRight(serverURL, "/")}
}

// SetServerURLBuilder supplies the request-specific public origin for served
// OpenAPI documents, including Tor and trusted reverse-proxy requests.
func (h *Handler) SetServerURLBuilder(builder func(*http.Request) string) {
	if h != nil {
		h.serverURLBuilder = builder
	}
}

// ServeSpec serves the OpenAPI JSON specification
func (h *Handler) ServeSpec(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.spec == nil {
		http.Error(w, "OpenAPI specification unavailable", http.StatusServiceUnavailable)
		return
	}
	spec := *h.spec
	if h.serverURLBuilder != nil {
		if origin := h.serverURLBuilder(r); origin != "" {
			spec.Servers = append([]Server(nil), h.spec.Servers...)
			if len(spec.Servers) == 0 {
				spec.Servers = []Server{{Description: "Current request origin"}}
			}
			spec.Servers[0].URL = origin
			paths := make(map[string]PathItem, len(h.spec.Paths))
			for path, item := range h.spec.Paths {
				if !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/cli/") {
					path = h.apiBase + path
				}
				paths[path] = item
			}
			spec.Paths = paths
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(spec)
}

// Spec returns the generated specification so the MCP handler can use the
// exact route definitions served by Swagger.
func (h *Handler) Spec() *OpenAPISpec {
	if h == nil {
		return nil
	}
	return h.spec
}

// OpenAPISpec represents the OpenAPI specification
type OpenAPISpec struct {
	OpenAPI    string              `json:"openapi"`
	Info       Info                `json:"info"`
	Servers    []Server            `json:"servers"`
	Paths      map[string]PathItem `json:"paths"`
	Components Components          `json:"components"`
}

// Info represents API information
type Info struct {
	Title       string  `json:"title"`
	Description string  `json:"description"`
	Version     string  `json:"version"`
	Contact     Contact `json:"contact"`
	License     License `json:"license"`
}

// Contact represents contact information
type Contact struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Email string `json:"email"`
}

// License represents license information
type License struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Server represents an API server
type Server struct {
	URL         string `json:"url"`
	Description string `json:"description"`
}

// PathItem represents an API path
type PathItem struct {
	Get    *Operation `json:"get,omitempty"`
	Post   *Operation `json:"post,omitempty"`
	Put    *Operation `json:"put,omitempty"`
	Patch  *Operation `json:"patch,omitempty"`
	Delete *Operation `json:"delete,omitempty"`
}

// Operation represents an API operation
type Operation struct {
	Summary     string                `json:"summary"`
	Description string                `json:"description,omitempty"`
	OperationID string                `json:"operationId"`
	Tags        []string              `json:"tags"`
	Servers     []Server              `json:"servers,omitempty"`
	Parameters  []Parameter           `json:"parameters,omitempty"`
	RequestBody *RequestBody          `json:"requestBody,omitempty"`
	Responses   map[string]Response   `json:"responses"`
	Security    []map[string][]string `json:"security,omitempty"`
}

// Parameter represents an operation parameter
type Parameter struct {
	Name        string `json:"name"`
	In          string `json:"in"` // query, path, header
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required"`
	Schema      Schema `json:"schema"`
}

// RequestBody represents a request body
type RequestBody struct {
	Description string               `json:"description,omitempty"`
	Required    bool                 `json:"required"`
	Content     map[string]MediaType `json:"content"`
}

// MediaType represents a media type
type MediaType struct {
	Schema Schema `json:"schema"`
}

// Response represents an API response
type Response struct {
	Description string               `json:"description"`
	Headers     map[string]Header    `json:"headers,omitempty"`
	Content     map[string]MediaType `json:"content,omitempty"`
}

type Header struct {
	Description string `json:"description,omitempty"`
	Schema      Schema `json:"schema"`
}

// Schema represents a JSON schema
type Schema struct {
	Type                         string            `json:"type,omitempty"`
	Description                  string            `json:"description,omitempty"`
	Format                       string            `json:"format,omitempty"`
	Nullable                     bool              `json:"nullable,omitempty"`
	Enum                         []string          `json:"enum,omitempty"`
	Pattern                      string            `json:"pattern,omitempty"`
	MinLength                    int               `json:"minLength,omitempty"`
	MaxLength                    int               `json:"maxLength,omitempty"`
	Minimum                      int64             `json:"minimum,omitempty"`
	Properties                   map[string]Schema `json:"properties,omitempty"`
	AdditionalProperties         *Schema           `json:"additionalProperties,omitempty"`
	DisallowAdditionalProperties bool              `json:"-"`
	Required                     []string          `json:"required,omitempty"`
	Items                        *Schema           `json:"items,omitempty"`
	OneOf                        []Schema          `json:"oneOf,omitempty"`
	Ref                          string            `json:"$ref,omitempty"`
}

func (schema Schema) MarshalJSON() ([]byte, error) {
	type schemaAlias Schema
	encoded, err := json.Marshal(schemaAlias(schema))
	if err != nil || !schema.DisallowAdditionalProperties {
		return encoded, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return nil, err
	}
	fields["additionalProperties"] = json.RawMessage("false")
	return json.Marshal(fields)
}

func (schema *Schema) UnmarshalJSON(encoded []byte) error {
	type schemaAlias Schema
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return err
	}
	disallowAdditionalProperties := bytes.Equal(bytes.TrimSpace(fields["additionalProperties"]), []byte("false"))
	if disallowAdditionalProperties {
		delete(fields, "additionalProperties")
	}
	decoded, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var value schemaAlias
	if err := json.Unmarshal(decoded, &value); err != nil {
		return err
	}
	*schema = Schema(value)
	schema.DisallowAdditionalProperties = disallowAdditionalProperties
	return nil
}

// Components represents reusable components
type Components struct {
	Schemas         map[string]Schema         `json:"schemas,omitempty"`
	SecuritySchemes map[string]SecurityScheme `json:"securitySchemes,omitempty"`
}

// SecurityScheme represents a security scheme
type SecurityScheme struct {
	Type   string `json:"type"`
	Scheme string `json:"scheme,omitempty"`
	In     string `json:"in,omitempty"`
	Name   string `json:"name,omitempty"`
}

// generateOpenAPISpec generates the OpenAPI specification
func generateOpenAPISpec() *OpenAPISpec {
	return &OpenAPISpec{
		OpenAPI: "3.0.0",
		Info: Info{
			Title:       "Cassocial API",
			Description: "Self-hosted link aggregator and social profile API",
			Version:     "1.0.0",
			Contact: Contact{
				Name: "casapps",
				URL:  "https://github.com/webappsgo/cassocial",
			},
			License: License{
				Name: "MIT",
				URL:  "https://github.com/webappsgo/cassocial/blob/main/LICENSE.md",
			},
		},
		Servers: []Server{
			{
				URL:         "/api/v1",
				Description: "API v1",
			},
		},
		Paths: generatePaths(),
		Components: Components{
			SecuritySchemes: map[string]SecurityScheme{
				"bearerAuth": {
					Type:   "http",
					Scheme: "bearer",
				},
			},
		},
	}
}

// generatePaths generates API paths
func generatePaths() map[string]PathItem {
	paths := map[string]PathItem{
		"/": {
			Get: &Operation{
				Summary:     "API root discovery",
				Description: "Returns the same discovery envelope and data as /api/autodiscover.",
				OperationID: "apiRoot",
				Tags:        []string{"discovery"},
				Responses: map[string]Response{
					"200": {
						Description: "Discovery metadata",
						Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object", Properties: map[string]Schema{
							"ok": {Type: "boolean"},
							"data": {Type: "object", Properties: map[string]Schema{
								"name": {Type: "string"}, "version": {Type: "string"},
								"api":             {Type: "object", Properties: map[string]Schema{"current_version": {Type: "string"}}},
								"urls":            {Type: "array", Items: &Schema{Type: "string"}},
								"cli_versions":    {Type: "object", AdditionalProperties: &Schema{Type: "object", Properties: map[string]Schema{"version": {Type: "string"}, "sha256": {Type: "string"}}}},
								"agent_versions":  {Type: "object", AdditionalProperties: &Schema{Type: "object", Properties: map[string]Schema{"version": {Type: "string"}, "sha256": {Type: "string"}}}},
								"cli_min_version": {Type: "string"}, "agent_min_version": {Type: "string"},
								"onion": {Type: "string"}, "i2p": {Type: "string"},
							}},
						}}}},
					},
				},
			},
		},
		"/api/autodiscover": {
			Get: &Operation{
				Summary:     "Discover server endpoints and CLI releases",
				Description: "Returns the active API version, public origins, exposed overlay addresses, and checksum-verified CLI release metadata.",
				OperationID: "autodiscover",
				Tags:        []string{"discovery"},
				Servers:     []Server{{URL: "/", Description: "Unversioned discovery endpoint"}},
				Responses: map[string]Response{
					"200": {Description: "Discovery metadata"},
				},
			},
		},
		"/cli/binaries/{filename}": {
			Get: &Operation{
				Summary:     "Download a CLI binary",
				Description: "Streams a provisioned CLI release binary after verifying its SHA-256 checksum.",
				OperationID: "downloadCLIBinary",
				Tags:        []string{"discovery"},
				Servers:     []Server{{URL: "/", Description: "Unversioned binary endpoint"}},
				Parameters:  []Parameter{{Name: "filename", In: "path", Required: true, Schema: Schema{Type: "string"}}},
				Responses: map[string]Response{
					"200": {Description: "Verified CLI binary", Content: map[string]MediaType{"application/octet-stream": {Schema: Schema{Type: "string", Format: "binary"}}}},
					"404": {Description: "Binary unavailable"},
					"401": {Description: "Bearer token required by operator configuration"},
				},
				Security: []map[string][]string{{}, {"bearerAuth": {}}},
			},
		},
		"/server/healthz": {
			Get: &Operation{
				Summary:     "Health check",
				Description: "Check API health status",
				OperationID: "healthCheck",
				Tags:        []string{"health"},
				Responses: map[string]Response{
					"200": {
						Description: "Successful response",
						Content: map[string]MediaType{
							"application/json": {
								Schema: Schema{Type: "object"},
							},
						},
					},
				},
			},
		},
		"/server/help/mcp": {
			Get: &Operation{
				Summary:     "Get MCP connection guidance",
				Description: "Returns the configured MCP endpoint, aliases, authentication scheme, available tools, and project-specific connection guidance.",
				OperationID: "getMCPHelp",
				Tags:        []string{"help"},
				Responses: map[string]Response{
					"200": {Description: "MCP connection guidance", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
				},
			},
		},
		"/profiles/{slug}": {
			Get: &Operation{
				Summary:     "Get profile",
				Description: "Get profile by slug",
				OperationID: "getProfile",
				Tags:        []string{"profiles"},
				Parameters: []Parameter{
					{
						Name:        "slug",
						In:          "path",
						Description: "Profile slug",
						Required:    true,
						Schema:      Schema{Type: "string"},
					},
				},
				Responses: map[string]Response{
					"200": {Description: "Successful response"},
					"404": {Description: "Profile not found"},
				},
			},
		},
		"/users/{username}": {
			Get: &Operation{
				Summary:     "Get public user profile",
				Description: "Return public profile fields; private accounts return 404 to other callers",
				OperationID: "getPublicUserProfile",
				Tags:        []string{"users"},
				Parameters: []Parameter{{
					Name: "username", In: "path", Required: true, Schema: Schema{Type: "string"},
				}},
				Responses: map[string]Response{
					"200": {Description: "Public user profile", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
					"404": {Description: "User not found"},
				},
			},
		},
		"/users/{username}.txt": {
			Get: &Operation{
				Summary:     "Get public user profile as plain text",
				OperationID: "getPublicUserProfileText",
				Tags:        []string{"users"},
				Parameters: []Parameter{{
					Name: "username", In: "path", Required: true, Schema: Schema{Type: "string"},
				}},
				Responses: map[string]Response{
					"200": {Description: "Plain-text public user profile", Content: map[string]MediaType{"text/plain": {Schema: Schema{Type: "string"}}}},
					"404": {Description: "User not found"},
				},
			},
		},
	}
	return addProjectRoutePaths(paths)
}

// getThemePreference gets theme preference from request
func getThemePreference(r *http.Request) string {
	if selected := r.URL.Query().Get("theme"); validTheme(selected) {
		return selected
	}
	if cookie, err := r.Cookie("theme"); err == nil && validTheme(cookie.Value) {
		return cookie.Value
	}
	return "dark"
}

func validTheme(value string) bool {
	return value == "dark" || value == "light" || value == "auto"
}

// renderJSON renders a JSON response
func (h *Handler) renderJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// renderError renders an error response
func (h *Handler) renderError(w http.ResponseWriter, status int, message string) {
	h.renderJSON(w, status, map[string]string{
		"error": message,
	})
}

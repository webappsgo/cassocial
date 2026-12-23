package handler

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/webappsgo/cassocial/src/swagger"
)

const (
	routeKindAPI      = "api"
	routeKindPage     = "page"
	routeKindInternal = "internal"
)

// Route describes one registered HTTP operation and the discovery metadata derived from it.
type Route struct {
	Method      string
	Kind        string
	Path        string
	OperationID string
	Summary     string
	Auth        string
	Listed      bool
	Internal    bool
	MountedWhen string
	Request     any
	Response    any
	Primary     string
	Message     string
	Binary      string
	Handler     http.Handler
}

// RouteRegistry validates and retains the canonical set of registered HTTP routes.
type RouteRegistry struct {
	mu        sync.RWMutex
	routes    []Route
	seen      map[string]struct{}
	adminPath string
}

// Add validates and records one route definition.
func (registry *RouteRegistry) Add(route Route) error {
	_, err := registry.Register(route)
	return err
}

// Register validates, stores, and returns the canonical definition used by the router.
func (registry *RouteRegistry) Register(route Route) (Route, error) {
	method := strings.ToUpper(strings.TrimSpace(route.Method))
	path := strings.TrimSpace(route.Path)
	switch method {
	case http.MethodDelete, http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPatch, http.MethodPost, http.MethodPut:
	default:
		return Route{}, fmt.Errorf("route has unsupported HTTP method %q", method)
	}
	if !strings.HasPrefix(path, "/") {
		return Route{}, fmt.Errorf("route requires an HTTP method and canonical absolute path")
	}
	kind := routeKindForPath(path)
	if route.Kind != "" && route.Kind != kind {
		return Route{}, fmt.Errorf("route %s %s has kind %q; expected %q", method, path, route.Kind, kind)
	}
	auth := routeAuthForPath(path, registry.adminPath)
	if route.Auth != "" && route.Auth != auth {
		return Route{}, fmt.Errorf("route %s %s has auth %q; expected %q", method, path, route.Auth, auth)
	}
	listed := kind != routeKindInternal && !isAdminRoute(path, registry.adminPath)
	if route.Listed && !listed {
		return Route{}, fmt.Errorf("internal or administrator route %s %s cannot be listed", method, path)
	}
	if route.Summary == "" {
		route.Summary = method + " " + path
	}
	if route.OperationID == "" {
		route.OperationID = routeOperationID(method, path)
	}
	route.Method, route.Path, route.Kind, route.Auth, route.Listed = method, path, kind, auth, listed
	route.Internal = kind == routeKindInternal
	key := method + " " + path
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.seen == nil {
		registry.seen = make(map[string]struct{})
	}
	if _, exists := registry.seen[key]; exists {
		return Route{}, fmt.Errorf("duplicate route registration %s", key)
	}
	registry.seen[key] = struct{}{}
	registry.routes = append(registry.routes, route)
	return route, nil
}

func routeOperationID(method, path string) string {
	words := strings.FieldsFunc(strings.ReplaceAll(path, "{", "/by/"), func(value rune) bool {
		return value == '/' || value == '}' || value == '.' || value == '-' || value == '_'
	})
	var builder strings.Builder
	for _, value := range append([]string{strings.ToLower(method)}, words...) {
		if value == "" {
			continue
		}
		builder.WriteString(strings.ToUpper(value[:1]))
		builder.WriteString(value[1:])
	}
	if builder.Len() == 0 {
		return "operation"
	}
	return strings.ToLower(builder.String()[:1]) + builder.String()[1:]
}

// List returns a stable snapshot of registered routes.
func (registry *RouteRegistry) List() []Route {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	return append([]Route(nil), registry.routes...)
}

// Patterns returns the canonical registered method/path inventory used by consumers that need route patterns.
func (registry *RouteRegistry) Patterns() []string {
	routes := registry.List()
	patterns := make([]string, 0, len(routes))
	for _, route := range routes {
		patterns = append(patterns, route.Method+" "+route.Path)
	}
	return patterns
}

// EnrichFromOpenAPI attaches declared request and response contracts to the routes that have schemas.
func (registry *RouteRegistry) EnrichFromOpenAPI(spec *swagger.OpenAPISpec, apiBase string) {
	if spec == nil {
		return
	}
	apiBase = strings.TrimSuffix(apiBase, "/")
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for index := range registry.routes {
		route := &registry.routes[index]
		if route.Kind != routeKindAPI || !strings.HasPrefix(route.Path, apiBase) {
			if route.Path == "/healthz" {
				route.MountedWhen = "server.healthz.root.enabled"
			}
			if route.Path == "/metrics" {
				route.MountedWhen = "server.metrics.root.enabled"
			}
			continue
		}
		path := strings.TrimPrefix(route.Path, apiBase)
		if path == "" {
			path = "/"
		}
		path = canonicalRoutePath(spec.Paths, path)
		item, ok := spec.Paths[path]
		if !ok {
			continue
		}
		operation := operationForRoute(item, route.Method)
		if operation == nil {
			continue
		}
		if operation.OperationID != "" {
			route.OperationID = operation.OperationID
		}
		if operation.Summary != "" {
			route.Summary = operation.Summary
		}
		if route.Auth == "none" && operationRequiresAuthentication(operation) {
			route.Auth = "token"
		}
		if route.Auth == "operator" || route.Auth == "service" {
			route.Listed = false
		}
		switch route.Method {
		case http.MethodGet, http.MethodHead:
			route.Message = "Retrieved successfully"
		case http.MethodPost:
			route.Message = "Created successfully"
		case http.MethodPut, http.MethodPatch:
			route.Message = "Updated successfully"
		case http.MethodDelete:
			route.Message = "Deleted successfully"
		default:
			route.Message = "OK"
		}
		if operation.RequestBody != nil {
			if request, exists := operation.RequestBody.Content["application/json"]; exists {
				route.Request = request.Schema
			}
		}
		for _, status := range []string{"200", "201", "202", "204"} {
			response, exists := operation.Responses[status]
			if !exists {
				continue
			}
			if media, exists := response.Content["application/json"]; exists {
				route.Response = media.Schema
			} else if len(response.Content) == 1 {
				for mediaType, media := range response.Content {
					if strings.HasPrefix(mediaType, "image/") || strings.Contains(mediaType, "octet-stream") || media.Schema.Format == "binary" {
						route.Binary = mediaType
					}
					route.Response = media.Schema
				}
			}
			break
		}
	}
}

func operationRequiresAuthentication(operation *swagger.Operation) bool {
	if operation == nil || len(operation.Security) == 0 {
		return false
	}
	for _, alternative := range operation.Security {
		if len(alternative) == 0 {
			return false
		}
	}
	return true
}

func operationForRoute(item swagger.PathItem, method string) *swagger.Operation {
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return item.Get
	case http.MethodHead:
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

func routeKindForPath(path string) string {
	if strings.Contains(path, "/metrics") || strings.HasPrefix(path, "/metrics") || path == "/debug" || strings.HasPrefix(path, "/debug/") || strings.HasPrefix(path, "/internal/") {
		return routeKindInternal
	}
	if path == "/mcp" || strings.HasPrefix(path, "/api/") {
		return routeKindAPI
	}
	return routeKindPage
}

func routeAuthForPath(path, adminPath string) string {
	apiPath := strings.TrimPrefix(path, "/api/")
	if separator := strings.IndexByte(apiPath, '/'); separator >= 0 {
		apiPath = apiPath[separator:]
	}
	if isAdminRoute(path, adminPath) {
		return "operator"
	}
	if strings.HasPrefix(apiPath, "/users") || strings.HasPrefix(apiPath, "users") || strings.HasPrefix(apiPath, "/agents/") {
		return "owner"
	}
	if path == "/mcp" || path == "/api/mcp" || strings.HasSuffix(path, "/server/mcp") {
		return "token"
	}
	return "none"
}

func isAdminRoute(path, adminPath string) bool {
	if adminPath == "" {
		adminPath = "administration"
	}
	return strings.Contains(path, "/server/"+adminPath+"/") || strings.HasSuffix(path, "/server/"+adminPath)
}

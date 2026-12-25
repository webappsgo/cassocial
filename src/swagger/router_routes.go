package swagger

import (
	"fmt"
	"net/http"
	"strings"
)

// AddRouterRoutes adds API operations registered by the server router while
// preserving richer, hand-authored OpenAPI definitions already present.
func (h *Handler) AddRouterRoutes(routes []string, apiBase, adminPath string) {
	if h == nil || h.spec == nil {
		return
	}
	apiBase = strings.TrimSuffix(apiBase, "/")
	for _, route := range routes {
		method, path, ok := strings.Cut(route, " ")
		if !ok || strings.HasSuffix(path, "/{$}") || (path != apiBase && !strings.HasPrefix(path, apiBase+"/")) {
			continue
		}
		method = strings.ToUpper(method)
		if path == apiBase {
			path = "/"
		} else {
			path = strings.TrimPrefix(path, apiBase)
		}
		adminPrefix := "/server/" + strings.Trim(adminPath, "/")
		if adminPath != "" && (path == adminPrefix || strings.HasPrefix(path, adminPrefix+"/")) {
			path = "/server/{admin_path}" + strings.TrimPrefix(path, adminPrefix)
		}
		if strings.HasSuffix(path, "/server/mcp") {
			continue
		}
		path = canonicalRoutePath(h.spec.Paths, path)
		item := h.spec.Paths[path]
		if openAPIOperation(item, method) != nil {
			continue
		}
		operation := routerOperation(method, path, adminPath)
		switch method {
		case http.MethodGet:
			item.Get = operation
		case http.MethodPost:
			item.Post = operation
		case http.MethodPut:
			item.Put = operation
		case http.MethodPatch:
			item.Patch = operation
		case http.MethodDelete:
			item.Delete = operation
		default:
			continue
		}
		h.spec.Paths[path] = item
	}
}

func canonicalRoutePath(paths map[string]PathItem, candidate string) string {
	normalize := func(path string) string {
		segments := strings.Split(path, "/")
		for index, segment := range segments {
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				segments[index] = "{}"
			}
		}
		return strings.Join(segments, "/")
	}
	wanted := normalize(candidate)
	for path := range paths {
		if normalize(path) == wanted {
			return path
		}
	}
	return candidate
}

func openAPIOperation(item PathItem, method string) *Operation {
	switch method {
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

func routerOperation(method, path, adminPath string) *Operation {
	operation := &Operation{
		Summary:     method + " " + path,
		Description: "API operation registered by the server router.",
		OperationID: routerOperationID(method, path),
		Tags:        []string{strings.Trim(strings.Split(path, "/")[1], "{}")},
		Responses: map[string]Response{
			"200": {Description: "Operation completed", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
			"400": {Description: "Invalid request", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
			"404": {Description: "Resource not found", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
		},
	}
	if method == http.MethodGet && path == "/server/{admin_path}/setup" {
		stepValue := Schema{Type: "string", Enum: []string{"done", "pending"}}
		stepProperties := make(map[string]Schema, 5)
		stepNames := []string{"account", "token", "config", "security", "services"}
		for _, name := range stepNames {
			stepProperties[name] = stepValue
		}
		statusSchema := Schema{
			Type: "object",
			Properties: map[string]Schema{
				"ok": {Type: "boolean"},
				"data": {
					Type: "object",
					Properties: map[string]Schema{
						"steps": {
							Type:                         "object",
							Properties:                   stepProperties,
							DisallowAdditionalProperties: true,
							Required:                     stepNames,
						},
					},
					Required: []string{"steps"},
				},
			},
			Required: []string{"ok", "data"},
		}
		operation.Responses["200"] = Response{
			Description: "Persisted setup progress",
			Content:     map[string]MediaType{"application/json": {Schema: statusSchema}},
		}
	}
	for _, segment := range strings.Split(path, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name := strings.Trim(segment, "{}")
			operation.Parameters = append(operation.Parameters, Parameter{Name: name, In: "path", Required: true, Schema: Schema{Type: "string"}})
		}
	}
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
		operation.RequestBody = &RequestBody{Required: method == http.MethodPost, Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}}
	}
	if strings.HasPrefix(path, "/server/{admin_path}/") || path == "/server/{admin_path}" ||
		strings.HasPrefix(path, "/server/"+adminPath+"/") || path == "/server/"+adminPath {
		operation.Security = []map[string][]string{{"bearerAuth": {}}}
	} else if routerRouteRequiresBearer(path) {
		operation.Security = []map[string][]string{{"bearerAuth": {}}}
	} else if routerRouteAllowsBearer(path) {
		operation.Security = []map[string][]string{{}, {"bearerAuth": {}}}
	}
	return operation
}

func routerRouteRequiresBearer(path string) bool {
	if path == "/users" || strings.HasPrefix(path, "/users/") {
		return path != "/users/{username}" && path != "/users/{username}.txt"
	}
	return strings.HasPrefix(path, "/agents/")
}

func routerRouteAllowsBearer(path string) bool {
	return strings.HasPrefix(path, "/profiles/") || path == "/links/{id}/click"
}

func routerOperationID(method, path string) string {
	words := strings.FieldsFunc(strings.ReplaceAll(path, "{", "/by/"), func(value rune) bool {
		return value == '/' || value == '}' || value == '.' || value == '-' || value == '_'
	})
	var builder strings.Builder
	builder.WriteString(strings.ToLower(method))
	for _, word := range words {
		if word == "" {
			continue
		}
		builder.WriteString(strings.ToUpper(word[:1]))
		builder.WriteString(word[1:])
	}
	if builder.Len() == 0 {
		return fmt.Sprintf("%sOperation", strings.ToLower(method))
	}
	return builder.String()
}

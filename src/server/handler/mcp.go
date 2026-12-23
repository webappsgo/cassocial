package handler

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	swaggerdoc "github.com/webappsgo/cassocial/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

// MCPDispatcher dispatches a synthetic API request through the configured
// in-process API middleware and router.
type MCPDispatcher func(http.ResponseWriter, *http.Request)

type mcpRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
	hasID   bool
}

func (request *mcpRequest) UnmarshalJSON(data []byte) error {
	type requestFields mcpRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var fields requestFields
	if err := decoder.Decode(&fields); err != nil {
		return err
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawFields); err != nil {
		return err
	}
	*request = mcpRequest(fields)
	_, request.hasID = rawFields["id"]
	return nil
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations,omitempty"`
	method      string
	path        string
	operation   swaggerdoc.Operation
}

type mcpHandler struct {
	router   *Router
	dispatch MCPDispatcher
	openAPI  swaggerdoc.OpenAPISpec
}

// newMCPHandler builds the MCP endpoint around the same API authentication
// middleware and a dispatcher supplied by router setup.
func newMCPHandler(rt *Router, dispatch MCPDispatcher) *mcpHandler {
	h := &mcpHandler{router: rt, dispatch: dispatch}
	var spec swaggerdoc.OpenAPISpec
	response := httptest.NewRecorder()
	apiBase := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	swaggerHandler := swaggerdoc.NewHandlerWithServerURL(apiBase)
	swaggerHandler.AddRouterRoutes(rt.routeRegistry.Patterns(), apiBase, routeSegment(rt.cfg.Server.AdminPath, "administration"))
	swaggerHandler.ServeSpec(response, nil)
	_ = json.Unmarshal(response.Body.Bytes(), &spec)
	h.openAPI = spec
	return h
}

func (h *mcpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.router.logger != nil {
		h.router.logger.LogAuditSource("", "mcp.request", r.URL.Path, "mcp", map[string]interface{}{"method": r.Method})
	}
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, nil, -32600, "Method not allowed", nil)
		return
	}
	if !h.validOrigin(r) {
		h.writeError(w, http.StatusForbidden, nil, -32003, "Origin not allowed", nil)
		return
	}
	authenticatedRequest, authenticated, authStatus := h.authenticate(r)
	if !authenticated {
		if authStatus == http.StatusForbidden {
			h.writeError(w, http.StatusForbidden, nil, -32003, "Forbidden", nil)
		} else {
			w.Header().Set("WWW-Authenticate", "Bearer")
			h.writeError(w, http.StatusUnauthorized, nil, -32001, "Unauthorized", nil)
		}
		return
	}
	version := r.Header.Get("MCP-Protocol-Version")
	if version != "" && version != mcpProtocolVersion {
		h.writeError(w, http.StatusBadRequest, nil, -32022, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}, "requested": version})
		return
	}
	var req mcpRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, nil, -32700, "Parse error", nil)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		h.writeError(w, http.StatusBadRequest, req.ID, -32600, "Invalid request", nil)
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		h.writeError(w, http.StatusBadRequest, req.ID, -32600, "Invalid request", nil)
		return
	}
	if req.Method == "initialize" {
		h.writeError(w, http.StatusBadRequest, req.ID, -32022, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}})
		return
	}
	if !req.hasID {
		if version == "" {
			h.writeError(w, http.StatusBadRequest, nil, -32022, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}, "requested": version})
			return
		}
		h.writeError(w, http.StatusBadRequest, nil, -32600, "Invalid Request", nil)
		return
	}
	meta, _ := req.Params["_meta"].(map[string]any)
	if version == "" || meta == nil || meta["io.modelcontextprotocol/protocolVersion"] != version || r.Header.Get("Mcp-Method") != req.Method {
		h.writeError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
		return
	}
	if req.Method == "tools/call" {
		name, _ := req.Params["name"].(string)
		if !mcpNameMatches(r.Header.Get("Mcp-Name"), name) {
			h.writeError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
	}
	if req.Method == "resources/read" || req.Method == "prompts/get" {
		key := "uri"
		if req.Method == "prompts/get" {
			key = "name"
		}
		name, _ := req.Params[key].(string)
		if !mcpNameMatches(r.Header.Get("Mcp-Name"), name) {
			h.writeError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
	}
	switch req.Method {
	case "ping":
		h.writeResult(w, req.ID, map[string]any{})
	case "tools/list":
		h.writeResult(w, req.ID, map[string]any{"tools": h.tools(authenticatedRequest)})
	case "tools/call":
		h.callTool(w, authenticatedRequest, req)
	default:
		h.writeError(w, http.StatusNotFound, req.ID, -32601, "Method not found", nil)
	}
}

func (h *mcpHandler) authenticate(r *http.Request) (*http.Request, bool, int) {
	token := h.router.middleware.ExtractToken(r)
	if token == "" || strings.HasPrefix(token, "agent_") {
		return nil, false, http.StatusUnauthorized
	}
	var authenticatedRequest *http.Request
	next := http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) { authenticatedRequest = request })
	guard := http.Handler(next)
	validationRequest := r.Clone(r.Context())
	validationRequest.Method = http.MethodGet
	validationRequest.URL.Path = "/api/" + routeSegment(h.router.cfg.Server.APIVersion, "v1") + "/profiles"
	if strings.HasPrefix(token, "adm_") {
		guard = h.router.middleware.RequireAdmin(guard)
	} else {
		guard = h.router.middleware.RequireAuth(guard)
	}
	writer := &discardResponseWriter{header: make(http.Header)}
	guard.ServeHTTP(writer, validationRequest)
	status := writer.status
	if authenticatedRequest != nil {
		return authenticatedRequest, true, http.StatusOK
	}
	if status == 0 {
		status = http.StatusUnauthorized
	}
	return nil, false, status
}

type discardResponseWriter struct {
	header http.Header
	status int
}

func (w *discardResponseWriter) Header() http.Header {
	return w.header
}
func (*discardResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (w *discardResponseWriter) WriteHeader(status int)  { w.status = status }

func (h *mcpHandler) validOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	normalized, ok := normalizeExplicitOrigin(origin)
	if !ok {
		return false
	}
	for _, own := range h.router.publicRequestOrigins(r) {
		if normalized == own {
			return true
		}
	}
	configured := strings.TrimSpace(h.router.cfg.Web.CORS)
	if configured != "" && configured != "*" {
		for _, candidate := range strings.Split(configured, ",") {
			if allowed, valid := normalizeExplicitOrigin(strings.TrimSpace(candidate)); valid && normalized == allowed {
				return true
			}
		}
	}
	return false
}

func (h *mcpHandler) tools(r *http.Request) []mcpTool {
	admin := strings.HasPrefix(h.router.middleware.ExtractToken(r), "adm_")
	scope, _ := r.Context().Value(server.ContextKeyTokenScope).(string)
	if scope == "" {
		scope = "read-write"
		if userID, ok := r.Context().Value(server.ContextKeyUserID).(string); ok && userID != "" {
			scope = "global"
		}
	}
	var result []mcpTool
	paths := make([]string, 0, len(h.openAPI.Paths))
	for path := range h.openAPI.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		item := h.openAPI.Paths[path]
		adminPrefix := "/server/" + routeSegment(h.router.cfg.Server.AdminPath, "administration")
		adminRoute := path == adminPrefix || strings.HasPrefix(path, adminPrefix+"/") || strings.Contains(path, "/server/{admin_path}")
		userProtectedRoute := strings.HasPrefix(path, "/users/")
		for _, pair := range []struct {
			method string
			op     *swaggerdoc.Operation
		}{{"GET", item.Get}, {"POST", item.Post}, {"PUT", item.Put}, {"PATCH", item.Patch}, {"DELETE", item.Delete}} {
			if pair.op == nil || pair.op.OperationID == "" || excludedMCPPath(path) || !isVersionedMCPPath(path, *pair.op) {
				continue
			}
			if scope == "read" && pair.method != http.MethodGet {
				continue
			}
			if pair.method == http.MethodDelete && scope != "global" {
				continue
			}
			if adminRoute && (!admin || scope != "global") {
				continue
			}
			if admin && userProtectedRoute && operationNeedsAuth(*pair.op) {
				continue
			}
			properties := make(map[string]any)
			var required []string
			for _, parameter := range pair.op.Parameters {
				properties[parameter.Name] = mcpSchema(parameter.Schema)
				if parameter.Required {
					required = append(required, parameter.Name)
				}
			}
			if pair.op.RequestBody != nil {
				if content, ok := pair.op.RequestBody.Content["application/json"]; ok {
					if bodySchema, ok := mcpSchema(content.Schema).(map[string]any); ok {
						if bodyProperties, ok := bodySchema["properties"].(map[string]any); ok {
							for key, value := range bodyProperties {
								properties[key] = value
							}
						}
						if bodyRequired, ok := bodySchema["required"].([]any); ok {
							for _, value := range bodyRequired {
								if name, ok := value.(string); ok {
									required = append(required, name)
								}
							}
						}
					}
				}
			}
			description := pair.op.Description
			if description == "" {
				description = pair.op.Summary
			}
			schema := map[string]any{"type": "object", "properties": properties}
			if len(required) > 0 {
				schema["required"] = required
			}
			tool := mcpTool{Name: pair.op.OperationID, Description: description, InputSchema: schema, method: pair.method, path: path, operation: *pair.op}
			tool.Annotations = map[string]bool{"readOnlyHint": pair.method == "GET", "destructiveHint": pair.method == "DELETE", "idempotentHint": pair.method == "PUT" || pair.method == "DELETE"}
			result = append(result, tool)
		}
	}
	return result
}

func isVersionedMCPPath(path string, operation swaggerdoc.Operation) bool {
	// OpenAPI operations with a root server override are unversioned endpoints.
	for _, endpoint := range operation.Servers {
		if endpoint.URL == "/" {
			return false
		}
	}
	return true
}

func mcpSchema(schema swaggerdoc.Schema) any {
	encoded, err := json.Marshal(schema)
	if err != nil {
		return map[string]any{}
	}
	var result map[string]any
	if json.Unmarshal(encoded, &result) != nil {
		return map[string]any{}
	}
	return result
}

func operationNeedsAuth(op swaggerdoc.Operation) bool {
	if len(op.Security) == 0 {
		return false
	}
	for _, requirement := range op.Security {
		if len(requirement) == 0 {
			return false
		}
	}
	return true
}

func excludedMCPPath(path string) bool {
	lower := strings.ToLower(path)
	segments := strings.Split(strings.Trim(lower, "/"), "/")
	if lower == "/mcp" || lower == "/api/mcp" || lower == "/server/mcp" || (len(segments) == 4 && segments[0] == "api" && segments[2] == "server" && segments[3] == "mcp") {
		return true
	}
	for _, fragment := range []string{"/preferences", "/auth/", "/login", "/logout", "/register", "/password", "/2fa", "/oauth", "/tokens"} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

var mcpPathParam = regexp.MustCompile(`\{([^}]+)\}`)

func (h *mcpHandler) callTool(w http.ResponseWriter, r *http.Request, req mcpRequest) {
	name, _ := req.Params["name"].(string)
	args, _ := req.Params["arguments"].(map[string]any)
	var selected *mcpTool
	for _, tool := range h.tools(r) {
		if tool.Name == name {
			candidate := tool
			selected = &candidate
			break
		}
	}
	if selected == nil {
		h.writeError(w, http.StatusForbidden, req.ID, -32003, "Tool is not available", nil)
		return
	}
	path := selected.path
	for _, match := range mcpPathParam.FindAllStringSubmatch(path, -1) {
		value, ok := args[match[1]]
		if !ok {
			h.toolError(w, req.ID, "missing required path parameter: "+match[1])
			return
		}
		path = strings.ReplaceAll(path, match[0], url.PathEscape(fmt.Sprint(value)))
		delete(args, match[1])
	}
	query := url.Values{}
	for _, param := range selected.operation.Parameters {
		if param.In == "path" {
			continue
		}
		value, ok := args[param.Name]
		if !ok {
			if param.Required {
				h.toolError(w, req.ID, "missing required parameter: "+param.Name)
				return
			}
			continue
		}
		if param.In == "query" {
			query.Set(param.Name, fmt.Sprint(value))
			delete(args, param.Name)
		}
	}
	apiPath := "/api/" + routeSegment(h.router.cfg.Server.APIVersion, "v1") + path
	if values := query.Encode(); values != "" {
		apiPath += "?" + values
	}
	var body io.Reader
	if selected.method == "POST" || selected.method == "PUT" || selected.method == "PATCH" {
		encoded, err := json.Marshal(args)
		if err != nil {
			h.toolError(w, req.ID, "invalid tool arguments")
			return
		}
		body = bytes.NewReader(encoded)
	}
	apiURL, err := url.ParseRequestURI(apiPath)
	if err != nil {
		h.toolError(w, req.ID, "invalid API request")
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Method = selected.method
	apiRequest.URL = apiURL
	apiRequest.RequestURI = ""
	apiRequest.Body = http.NoBody
	apiRequest.ContentLength = 0
	if body != nil {
		encoded, _ := io.ReadAll(body)
		apiRequest.Body = io.NopCloser(bytes.NewReader(encoded))
		apiRequest.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(encoded)), nil }
		apiRequest.ContentLength = int64(len(encoded))
	}
	apiRequest.Header = r.Header.Clone()
	apiRequest.Header.Set("Authorization", r.Header.Get("Authorization"))
	apiRequest.Header.Del("Cookie")
	if body != nil {
		apiRequest.Header.Set("Content-Type", "application/json")
	}
	if h.dispatch == nil {
		h.toolError(w, req.ID, "API dispatcher is unavailable")
		return
	}
	apiResponse := &mcpCaptureWriter{header: make(http.Header)}
	h.dispatch(apiResponse, apiRequest)
	if h.router.logger != nil {
		status := apiResponse.status
		if status == 0 {
			status = http.StatusOK
		}
		h.router.logger.LogAuditSource("", "mcp.tool_called", selected.Name, "mcp", map[string]interface{}{"method": selected.method, "status": status})
	}
	h.writeResult(w, req.ID, mcpToolResult(apiResponse, selected.Name))
}

func mcpToolResult(response *mcpCaptureWriter, operationID string) map[string]any {
	status := response.status
	if status == 0 {
		status = http.StatusOK
	}
	body := response.body.Bytes()
	if status >= http.StatusBadRequest {
		var result any
		if json.Unmarshal(body, &result) != nil {
			message := strings.TrimSpace(string(body))
			if message == "" {
				message = http.StatusText(status)
			}
			result = map[string]any{"ok": false, "error": "API_ERROR", "message": message}
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			encoded = []byte(`{"ok":false,"error":"INVALID_RESPONSE","message":"Unable to encode API error"}`)
		}
		return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(encoded)}}, "structuredContent": result, "isError": true}
	}
	if len(body) == 0 {
		result := map[string]any{"ok": true}
		encoded, _ := json.Marshal(result)
		return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(encoded)}}, "structuredContent": result, "isError": false}
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(response.header.Get("Content-Type"), ";")[0]))
	if strings.HasPrefix(contentType, "image/") && contentType != "image/svg+xml" {
		return map[string]any{"content": []any{map[string]string{"type": "image", "data": base64.StdEncoding.EncodeToString(body), "mimeType": contentType}}, "isError": false}
	}
	if strings.HasPrefix(contentType, "audio/") {
		return map[string]any{"content": []any{map[string]string{"type": "audio", "data": base64.StdEncoding.EncodeToString(body), "mimeType": contentType}}, "isError": false}
	}
	if strings.HasPrefix(contentType, "text/") || contentType == "image/svg+xml" {
		return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(body)}}, "isError": false}
	}
	var result any
	if strings.HasSuffix(contentType, "+json") || contentType == "application/json" {
		if json.Unmarshal(body, &result) == nil {
			encoded, err := json.Marshal(result)
			if err == nil {
				return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(encoded)}}, "structuredContent": result, "isError": false}
			}
		}
	}
	if contentType == "" || (!strings.HasPrefix(contentType, "text/") && contentType != "image/svg+xml" && contentType != "application/json" && !strings.HasSuffix(contentType, "+json")) {
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		return map[string]any{"content": []any{map[string]any{"type": "resource", "resource": map[string]string{
			"uri": "urn:cassocial:mcp:" + operationID, "mimeType": contentType, "blob": base64.StdEncoding.EncodeToString(body),
		}}}, "isError": false}
	}
	return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(body)}}, "isError": false}
}

type mcpCaptureWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

type mcpRouteResponseWriter struct {
	responseWriter http.ResponseWriter
	requestID      any
	status         int
	body           bytes.Buffer
	hijacked       bool
}

func newMCPRouteResponseWriter(w http.ResponseWriter, r *http.Request) *mcpRouteResponseWriter {
	writer := &mcpRouteResponseWriter{responseWriter: w}
	if r.Body == nil {
		return writer
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	var request struct {
		ID any `json:"id"`
	}
	if json.Unmarshal(body, &request) == nil {
		writer.requestID = request.ID
	}
	return writer
}

func (w *mcpRouteResponseWriter) Header() http.Header { return w.responseWriter.Header() }

func (w *mcpRouteResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *mcpRouteResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *mcpRouteResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.responseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying response writer does not support hijacking")
	}
	w.hijacked = true
	return hijacker.Hijack()
}

func (w *mcpRouteResponseWriter) finish() {
	if w.hijacked {
		return
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	body := w.body.Bytes()
	if status >= http.StatusBadRequest {
		var existing map[string]any
		if json.Unmarshal(body, &existing) != nil || existing["jsonrpc"] != "2.0" || existing["error"] == nil {
			message := http.StatusText(status)
			var data any
			if json.Unmarshal(body, &data) == nil {
				if envelope, ok := data.(map[string]any); ok {
					if value, ok := envelope["message"].(string); ok && value != "" {
						message = value
					}
				}
			}
			code := -32603
			switch status {
			case http.StatusUnauthorized:
				code = -32001
			case http.StatusForbidden:
				code = -32003
			case http.StatusNotFound:
				code = -32601
			case http.StatusMethodNotAllowed:
				code = -32600
			case http.StatusTooManyRequests:
				code = -32004
			}
			response := map[string]any{"jsonrpc": "2.0", "id": w.requestID, "error": map[string]any{"code": code, "message": message}}
			if data != nil {
				response["error"].(map[string]any)["data"] = data
			}
			body, _ = json.Marshal(response)
			body = append(body, '\n')
			w.Header().Set("Content-Type", "application/json")
		}
	}
	w.responseWriter.WriteHeader(status)
	_, _ = w.responseWriter.Write(body)
}

func (w *mcpCaptureWriter) Header() http.Header { return w.header }
func (w *mcpCaptureWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *mcpCaptureWriter) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(value)
}

func mcpNameMatches(header, expected string) bool {
	if strings.HasPrefix(header, "=?base64?") && strings.HasSuffix(header, "?=") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(header, "=?base64?"), "?="))
		if err != nil {
			return false
		}
		header = string(decoded)
	}
	return header != "" && header == expected
}

func (h *mcpHandler) toolError(w http.ResponseWriter, id any, message string) {
	h.writeResult(w, id, map[string]any{"content": []any{map[string]string{"type": "text", "text": message}}, "isError": true})
}
func (h *mcpHandler) writeResult(w http.ResponseWriter, id, result any) {
	h.writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
func (h *mcpHandler) writeError(w http.ResponseWriter, status int, id any, code int, message string, data any) {
	err := map[string]any{"code": code, "message": message}
	if data != nil {
		err["data"] = data
	}
	h.writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": err})
}
func (h *mcpHandler) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

var _ = server.ContextKeyTokenScope

type MCPHelpData struct {
	BaseTemplateData
	URL, APIAlias, RootAlias, Project         string
	ClaudeCommand, GenericConfig, CurlCommand string
	Tools                                     []mcpTool
}

func (rt *Router) mcpHelpData(r *http.Request) MCPHelpData {
	base := newBaseData(rt, r)
	base.MetaTitle = "Connect an AI assistant"
	base.MetaDescription = "Connect an AI assistant to Cassocial through its authenticated MCP endpoint."
	handler := newMCPHandler(rt, nil)
	tools := handler.tools(r)
	project := mcpProjectContent(rt.cfg.Server.Pages, tools)
	endpoint := rt.buildURL(r, "/api/"+routeSegment(rt.cfg.Server.APIVersion, "v1")+"/server/mcp")
	genericConfig, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"cassocial": map[string]any{
		"type": "http", "url": endpoint, "headers": map[string]string{"Authorization": "Bearer $MCP_TOKEN"},
	}}}, "", "  ")
	return MCPHelpData{
		BaseTemplateData: base,
		URL:              endpoint,
		APIAlias:         rt.buildURL(r, "/api/mcp"), RootAlias: rt.buildURL(r, "/mcp"),
		Project:       project,
		ClaudeCommand: "claude mcp add --transport http cassocial " + endpoint + ` --header "Authorization: Bearer $MCP_TOKEN"`,
		GenericConfig: string(genericConfig),
		CurlCommand:   "curl -sS -X POST '" + endpoint + "' -H 'Authorization: Bearer $MCP_TOKEN' -H 'Content-Type: application/json' -H 'MCP-Protocol-Version: " + mcpProtocolVersion + "' -H 'Mcp-Method: tools/list' --data '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"" + mcpProtocolVersion + "\"}}}'",
		Tools:         tools,
	}
}

func mcpProjectContent(pages config.PagesConfig, tools []mcpTool) string {
	if content := strings.TrimSpace(pages.Help.MCP); content != "" {
		return content
	}
	var project strings.Builder
	project.WriteString("# Available MCP tools\n\n")
	for _, tool := range tools {
		summary := strings.TrimSpace(strings.SplitN(tool.Description, "\n", 2)[0])
		if summary == "" {
			summary = tool.Name
		}
		fmt.Fprintf(&project, "- `%s` — %s\n", tool.Name, summary)
	}
	if len(tools) == 0 {
		project.WriteString("No tools are available to this caller.\n")
	}
	project.WriteString("\nThe project has written no guidance yet.\n")
	return project.String()
}

func (rt *Router) serveMCPHelpPage(w http.ResponseWriter, r *http.Request) {
	data := rt.mcpHelpData(r)
	renderTemplate(w, "help_mcp", data)
}

func (rt *Router) serveMCPHelpAPI(w http.ResponseWriter, r *http.Request) {
	data := rt.mcpHelpData(r)
	tools := make([]map[string]string, 0, len(data.Tools))
	for _, tool := range data.Tools {
		tools = append(tools, map[string]string{"name": tool.Name, "description": tool.Description})
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"enabled": true, "url": data.URL, "aliases": []string{data.APIAlias, data.RootAlias},
		"auth": map[string]string{"scheme": "Bearer"}, "tools": tools, "project": data.Project,
	}})
}

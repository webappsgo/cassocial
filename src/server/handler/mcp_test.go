package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
	swaggerdoc "github.com/webappsgo/cassocial/src/swagger"
)

func TestMCPNameMatches(t *testing.T) {
	plain := "list services"
	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(plain)) + "?="
	for _, test := range []struct {
		name   string
		header string
		want   bool
	}{
		{name: "plain match", header: plain, want: true},
		{name: "encoded match", header: encoded, want: true},
		{name: "mismatch", header: "other", want: false},
		{name: "empty", header: "", want: false},
		{name: "invalid encoding", header: "=?base64?%?=", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := mcpNameMatches(test.header, plain); got != test.want {
				t.Fatalf("mcpNameMatches(%q, %q) = %t, want %t", test.header, plain, got, test.want)
			}
		})
	}
}

func TestMCPProjectGuideFallbackUsesAvailableToolRegistry(t *testing.T) {
	pages := config.PagesConfig{}
	tools := []mcpTool{
		{Name: "getPublicProfile", Description: "Read a public profile.\nMore detail."},
		{Name: "createOwnedItem", Description: "Create an item owned by the authenticated account."},
	}
	guide := mcpProjectContent(pages, tools)
	for _, expected := range []string{
		"# Available MCP tools",
		"`getPublicProfile` — Read a public profile.",
		"`createOwnedItem` — Create an item owned by the authenticated account.",
		"The project has written no guidance yet.",
	} {
		if !strings.Contains(guide, expected) {
			t.Errorf("generated MCP guide is missing %q: %s", expected, guide)
		}
	}
	if strings.Contains(guide, "More detail.") || strings.Contains(guide, "listUserProfiles") {
		t.Fatalf("generated MCP guide contains text outside the supplied tool registry: %s", guide)
	}

	pages.Help.MCP = "# Operator guidance\nUse the published profile lookup tools."
	if got := mcpProjectContent(pages, tools); got != pages.Help.MCP {
		t.Fatalf("configured MCP guide = %q, want preserved guide %q", got, pages.Help.MCP)
	}
}

func TestExcludedMCPPaths(t *testing.T) {
	for _, path := range []string{
		"/server/mcp",
		"/users/tokens",
		"/users/tokens/{token_id}/rotate",
		"/server/preferences/sync/import",
		"/server/auth/login",
	} {
		if !excludedMCPPath(path) {
			t.Errorf("excludedMCPPath(%q) = false, want true", path)
		}
	}
	for _, path := range []string{"/profiles/{slug}", "/users/profiles", "/services/search", "/server/help/mcp", "/api/v1/server/help/mcp"} {
		if excludedMCPPath(path) {
			t.Errorf("excludedMCPPath(%q) = true, want false", path)
		}
	}
}

func TestMCPToolsRespectTokenScopeAndOwner(t *testing.T) {
	rt := newTestRouter(t)
	handler := newMCPHandler(rt, nil)
	publicRead := &swaggerdoc.Operation{OperationID: "publicRead"}
	publicWrite := &swaggerdoc.Operation{OperationID: "publicWrite"}
	authRead := &swaggerdoc.Operation{OperationID: "authRead", Security: []map[string][]string{{"BearerAuth": {}}}}
	authWrite := &swaggerdoc.Operation{OperationID: "authWrite", Security: []map[string][]string{{"BearerAuth": {}}}}
	handler.openAPI.Paths = map[string]swaggerdoc.PathItem{
		"/public":                         {Get: publicRead, Post: publicWrite},
		"/users/profiles":                 {Get: authRead, Patch: authWrite, Delete: &swaggerdoc.Operation{OperationID: "authDelete", Security: []map[string][]string{{"BearerAuth": {}}}}},
		"/server/administration/settings": {Get: &swaggerdoc.Operation{OperationID: "adminRead", Security: []map[string][]string{{"BearerAuth": {}}}}},
	}
	for _, test := range []struct {
		name  string
		token string
		scope string
		want  []string
		omit  []string
	}{
		{name: "read user", token: "usr_token", scope: "read", want: []string{"publicRead", "authRead"}, omit: []string{"publicWrite", "authWrite", "authDelete", "adminRead"}},
		{name: "read-write user", token: "usr_token", scope: "read-write", want: []string{"publicRead", "publicWrite", "authRead", "authWrite"}, omit: []string{"authDelete", "adminRead"}},
		{name: "global user", token: "usr_token", scope: "global", want: []string{"publicRead", "publicWrite", "authRead", "authWrite", "authDelete"}, omit: []string{"adminRead"}},
		{name: "global admin", token: "adm_token", scope: "global", want: []string{"adminRead"}, omit: []string{"authRead", "authWrite", "authDelete"}},
		{name: "read-write admin", token: "adm_token", scope: "read-write", want: []string{"publicRead", "publicWrite"}, omit: []string{"adminRead", "authRead", "authWrite", "authDelete"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			request.Header.Set("Authorization", "Bearer "+test.token)
			request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyTokenScope, test.scope))
			tools := handler.tools(request)
			got := make(map[string]bool, len(tools))
			for _, tool := range tools {
				got[tool.Name] = true
			}
			for _, name := range test.want {
				if !got[name] {
					t.Errorf("tool %q missing", name)
				}
			}
			for _, name := range test.omit {
				if got[name] {
					t.Errorf("tool %q unexpectedly listed", name)
				}
			}
		})
	}
}

func TestMCPToolsPreserveLegacyAuthenticatedUserPermissions(t *testing.T) {
	rt := newTestRouter(t)
	handler := newMCPHandler(rt, nil)
	handler.openAPI.Paths = map[string]swaggerdoc.PathItem{
		"/users/profiles": {Delete: &swaggerdoc.Operation{OperationID: "deleteOwnedProfile", Security: []map[string][]string{{"BearerAuth": {}}}}},
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer legacy-user-jwt")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "legacy-user-id"))
	for _, tool := range handler.tools(request) {
		if tool.Name == "deleteOwnedProfile" {
			return
		}
	}
	t.Fatal("legacy authenticated user token lost the REST permissions it has without an explicit scope context")
}

func TestMCPToolsIncludeVersionedOperationsAndExcludeUnversionedOperations(t *testing.T) {
	rt := newTestRouter(t)
	handler := newMCPHandler(rt, nil)
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer usr_token")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyTokenScope, "read-write"))
	got := make(map[string]bool)
	for _, tool := range handler.tools(request) {
		got[tool.Name] = true
	}
	for _, name := range []string{"getMCPHelp", "healthCheck"} {
		if !got[name] {
			t.Errorf("versioned API operation %q is missing from tools", name)
		}
	}
	for _, name := range []string{"autodiscover", "downloadCLIBinary"} {
		if got[name] {
			t.Errorf("unversioned operation %q was exposed as an MCP tool", name)
		}
	}
}

func TestMCPToolsIncludeRegisteredUserAndOperatorAPIRoutes(t *testing.T) {
	rt := newTestRouter(t)
	rt.Handler()
	handler := newMCPHandler(rt, nil)
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer usr_token")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyTokenScope, "read-write"))
	userTools := make(map[string]bool)
	for _, tool := range handler.tools(request) {
		userTools[tool.Name] = true
	}
	if !userTools["getUsersSettings"] {
		t.Fatal("registered user settings API operation is missing from MCP tools")
	}
	if userTools["getServerByAdminPathSettings"] {
		t.Fatal("operator-only API operation was exposed to a user token")
	}
	adminRequest := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	adminRequest.Header.Set("Authorization", "Bearer adm_token")
	adminRequest = adminRequest.WithContext(context.WithValue(adminRequest.Context(), server.ContextKeyTokenScope, "global"))
	adminTools := make(map[string]bool)
	for _, tool := range handler.tools(adminRequest) {
		adminTools[tool.Name] = true
	}
	if !adminTools["getServerByAdminPathSettings"] {
		t.Fatal("operator API operation is missing from the operator tool list")
	}
}

func TestMCPBinaryToolResponsePreservesRequestContextWithoutCookies(t *testing.T) {
	rt := newTestRouter(t)
	var dispatched *http.Request
	handler := newMCPHandler(rt, func(w http.ResponseWriter, r *http.Request) {
		dispatched = r
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x89, 'P', 'N', 'G'})
	})
	operation := &swaggerdoc.Operation{
		OperationID: "getPublicProfileQR",
		Parameters:  []swaggerdoc.Parameter{{Name: "slug", In: "path", Required: true, Schema: swaggerdoc.Schema{Type: "string"}}},
	}
	handler.openAPI.Paths = map[string]swaggerdoc.PathItem{"/profiles/{slug}/qr": {Get: operation}}
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.RemoteAddr = "192.0.2.44:3456"
	request.Header.Set("Authorization", "Bearer usr_token")
	request.Header.Set("Cookie", "session=ambient")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyTokenScope, "read"))
	response := httptest.NewRecorder()
	handler.callTool(response, request, mcpRequest{ID: 1, Params: map[string]any{
		"name": "getPublicProfileQR", "arguments": map[string]any{"slug": "alice"},
	}})
	if dispatched == nil {
		t.Fatalf("API operation was not dispatched: %s", response.Body.String())
	}
	if dispatched.RemoteAddr != request.RemoteAddr {
		t.Errorf("dispatched RemoteAddr = %q, want %q", dispatched.RemoteAddr, request.RemoteAddr)
	}
	if dispatched.Header.Get("Cookie") != "" {
		t.Errorf("ambient cookie reached API operation: %q", dispatched.Header.Get("Cookie"))
	}
	if dispatched.URL.Path != "/api/v1/profiles/alice/qr" {
		t.Errorf("dispatched path = %q", dispatched.URL.Path)
	}
	var envelope struct {
		Result struct {
			Content []map[string]string `json:"content"`
			IsError bool                `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Result.IsError || len(envelope.Result.Content) != 1 {
		t.Fatalf("binary response = %s", response.Body.String())
	}
	if envelope.Result.Content[0]["type"] != "image" || envelope.Result.Content[0]["mimeType"] != "image/png" || envelope.Result.Content[0]["data"] != "iVBORw==" {
		t.Errorf("binary MCP content = %#v", envelope.Result.Content[0])
	}
	audit, err := os.ReadFile(filepath.Join(rt.cfg.LogDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), `"source":"mcp"`) || !strings.Contains(string(audit), "mcp.tool_called on getPublicProfileQR") {
		t.Fatalf("tool call audit record missing MCP source or operation: %s", audit)
	}
}

func TestMCPGenericBinaryResponseUsesEmbeddedResource(t *testing.T) {
	response := &mcpCaptureWriter{header: make(http.Header)}
	response.header.Set("Content-Type", "application/zip")
	_, _ = response.body.Write([]byte("archive"))
	result := mcpToolResult(response, "downloadArchive")
	content, ok := result["content"].([]any)
	if !ok || len(content) != 1 {
		t.Fatalf("resource response content = %#v", result["content"])
	}
	entry, ok := content[0].(map[string]any)
	if !ok || entry["type"] != "resource" {
		t.Fatalf("resource response entry = %#v", content[0])
	}
	resource, ok := entry["resource"].(map[string]string)
	if !ok || resource["mimeType"] != "application/zip" || resource["blob"] != "YXJjaGl2ZQ==" {
		t.Fatalf("embedded resource = %#v", entry["resource"])
	}
}

func TestMCPRootAliasReturnsBearerErrorBeforeCSRF(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"call-1","method":"tools/list"}`))
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Body.String(), `"id":null`) {
		t.Fatalf("root MCP alias response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestMCPRouteMiddlewareErrorsBecomeJSONRPCAndRestoreBody(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"tools/list"}`))
	response := httptest.NewRecorder()
	writer := newMCPRouteResponseWriter(response, request)
	http.Error(writer, "blocked", http.StatusForbidden)
	writer.finish()
	var envelope struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.ID != 42 || envelope.Error.Code != -32003 || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("middleware error response = %d %s", response.Code, response.Body.String())
	}
	body, err := io.ReadAll(request.Body)
	if err != nil || !strings.Contains(string(body), `"id":42`) {
		t.Fatalf("request body after ID inspection = %q err=%v", body, err)
	}
}

func TestMCPRoutesAndHelpPages(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	paths := []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"}
	for _, path := range paths {
		route := "POST " + path
		found := false
		for _, registered := range rt.routes {
			if registered == route {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("MCP route %q is not registered", route)
		}
	}
	for _, path := range paths {
		for _, method := range []string{http.MethodDelete, http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPatch, http.MethodPut} {
			if containsString(rt.routes, method+" "+path) {
				t.Errorf("MCP alias %s is incorrectly registered for %s", path, method)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(method, path, nil))
			if response.Code != http.StatusMethodNotAllowed {
				t.Errorf("MCP alias %s returned %d for %s, want 405", path, response.Code, method)
			}
			if response.Header().Get("Allow") != http.MethodPost {
				t.Errorf("MCP alias %s Allow = %q, want POST", path, response.Header().Get("Allow"))
			}
		}
	}

	for _, test := range []struct {
		method string
		path   string
		status int
		want   string
	}{
		{http.MethodGet, "/api/v1/server/mcp", http.StatusMethodNotAllowed, `"error"`},
		{http.MethodGet, "/server/help/mcp", http.StatusOK, "#project"},
		{http.MethodGet, "/api/v1/server/help/mcp", http.StatusOK, `"enabled":true`},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(test.method, test.path, nil))
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body: %s", response.Code, test.status, response.Body.String())
			}
			if !strings.Contains(response.Header().Get("Content-Type"), "application/json") && strings.HasPrefix(test.path, "/api/") {
				t.Errorf("API response content type = %q, want JSON", response.Header().Get("Content-Type"))
			}
			if !strings.Contains(response.Body.String(), test.want) {
				t.Errorf("response body does not contain %q", test.want)
			}
		})
	}
	help := httptest.NewRecorder()
	handler.ServeHTTP(help, httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil))
	for _, expected := range []string{"#project", "getPublicProfile", "class=\"table-wrapper\"", "data-copy=", "data-copied-label=\"Copied\"", "class=\"copy-icon\"", "aria-live=\"polite\"", "mcpServers"} {
		if !strings.Contains(help.Body.String(), expected) {
			t.Errorf("MCP help page is missing %q", expected)
		}
	}
	for _, forbidden := range []string{"style=", "onclick=", "<style"} {
		if strings.Contains(strings.ToLower(help.Body.String()), forbidden) {
			t.Errorf("MCP help page contains forbidden inline markup %q", forbidden)
		}
	}
	spanish := httptest.NewRecorder()
	handler.ServeHTTP(spanish, httptest.NewRequest(http.MethodGet, "/server/help/mcp?lang=es", nil))
	if !strings.Contains(spanish.Body.String(), "Conectar un asistente de IA") || strings.Contains(spanish.Body.String(), "help.mcp.page_title") {
		t.Fatalf("Spanish MCP help page did not render translated copy: %s", spanish.Body.String())
	}
	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated MCP POST status = %d, want 401", unauthorized.Code)
	}
	audit, err := os.ReadFile(filepath.Join(rt.cfg.LogDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), `"source":"mcp"`) {
		t.Fatal("MCP request was not recorded with the required top-level source")
	}
}

func TestMarkdownTemplateEscapesRawHTMLAndRendersCommonMark(t *testing.T) {
	got := string(markdownTemplate("## Safe heading\n\n**bold** and <script>alert(1)</script>"))
	if !strings.Contains(got, "<h2>Safe heading</h2>") || !strings.Contains(got, "<strong>bold</strong>") {
		t.Fatalf("Markdown was not rendered: %s", got)
	}
	if strings.Contains(got, "<script>") {
		t.Fatalf("raw HTML was not escaped: %s", got)
	}
}

func TestMCPMissingProtocolHeaderReturnsHeaderMismatch(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "mcp-header-admin", Username: "mcpheader", Email: "mcpheader@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	token, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "mcp-header-test", TokenPrefix: token[:8], Scope: "global"}
	if err := rt.db.CreateAdminAPIToken(metadata, server.HashToken(token), admin.ID); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
		"params": map[string]any{"_meta": map[string]string{"io.modelcontextprotocol/protocolVersion": mcpProtocolVersion}},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32020`) {
		t.Fatalf("missing version header response = %d %s, want HeaderMismatch", response.Code, response.Body.String())
	}
}

func TestMCPDifferentProtocolVersionIsRejectedBeforeHeaderMismatch(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "mcp-version-admin", Username: "mcpversion", Email: "mcpversion@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	token, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "mcp-version-test", TokenPrefix: token[:8], Scope: "global"}
	if err := rt.db.CreateAdminAPIToken(metadata, server.HashToken(token), admin.ID); err != nil {
		t.Fatal(err)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	request := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", "2025-06-18")
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32022`) {
		t.Fatalf("unsupported version response = %d %s, want UnsupportedProtocolVersionError", response.Code, response.Body.String())
	}
	malformed := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader("{"))
	malformed.Header.Set("Authorization", "Bearer "+token)
	malformed.Header.Set("MCP-Protocol-Version", "2025-06-18")
	malformedResponse := httptest.NewRecorder()
	rt.Handler().ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest || !strings.Contains(malformedResponse.Body.String(), `"code":-32022`) {
		t.Fatalf("unsupported version with malformed body = %d %s, want UnsupportedProtocolVersionError", malformedResponse.Code, malformedResponse.Body.String())
	}
}

func TestMCPNotificationsFailBeforeRoutingHeaderValidation(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "mcp-notification-admin", Username: "mcpnotification", Email: "mcpnotification@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	token, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "mcp-notification-test", TokenPrefix: token[:8], Scope: "global"}
	if err := rt.db.CreateAdminAPIToken(metadata, server.HashToken(token), admin.ID); err != nil {
		t.Fatal(err)
	}
	handler := rt.Handler()
	body := `{"jsonrpc":"2.0","method":"notifications/cancelled"}`
	for _, test := range []struct {
		name          string
		version       string
		wantCode      string
		wantRequested bool
	}{
		{name: "missing protocol version", wantCode: `"code":-32022`, wantRequested: true},
		{name: "stale protocol version", version: "2025-06-18", wantCode: `"code":-32022`},
		{name: "supported version", version: mcpProtocolVersion, wantCode: `"code":-32600`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			request.Header.Set("Authorization", "Bearer "+token)
			if test.version != "" {
				request.Header.Set("MCP-Protocol-Version", test.version)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusBadRequest || !strings.Contains(body, test.wantCode) || !strings.Contains(body, `"id":null`) {
				t.Fatalf("notification response = %d %s", response.Code, body)
			}
			if test.wantRequested && !strings.Contains(body, `"requested":""`) {
				t.Fatalf("missing-version notification did not report the missing version: %s", body)
			}
			if strings.Contains(body, `"code":-32020`) || strings.Contains(body, `"result"`) {
				t.Fatalf("notification was routed through method/header handling: %s", body)
			}
		})
	}
}

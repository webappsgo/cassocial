package swagger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewHandler(t *testing.T) {
	h := NewHandler()
	if h == nil {
		t.Fatal("NewHandler() returned nil")
	}
	if h.spec == nil {
		t.Error("NewHandler() spec is nil")
	}
}

func TestNewHandlerWithServerURL(t *testing.T) {
	h := NewHandlerWithServerURL("/api/v3")
	if got := h.spec.Servers[0].URL; got != "/api/v3" {
		t.Fatalf("OpenAPI server URL = %q, want configured API base path", got)
	}
}

func TestServeSpec(t *testing.T) {
	h := NewHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	w := httptest.NewRecorder()

	h.ServeSpec(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("ServeSpec() status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "application/json") {
		t.Errorf("ServeSpec() Content-Type = %q, want application/json", ct)
	}

	var spec OpenAPISpec
	if err := json.NewDecoder(resp.Body).Decode(&spec); err != nil {
		t.Fatalf("ServeSpec() response is not valid JSON: %v", err)
	}

	if spec.OpenAPI != "3.0.0" {
		t.Errorf("spec.OpenAPI = %q, want 3.0.0", spec.OpenAPI)
	}
	if spec.Info.Title == "" {
		t.Error("spec.Info.Title is empty")
	}
	if len(spec.Paths) == 0 {
		t.Error("spec.Paths is empty")
	}
}

func TestGetThemePreference_QueryParam(t *testing.T) {
	tests := []struct {
		query string
		want  string
	}{
		{"?theme=dark", "dark"},
		{"?theme=light", "light"},
		{"?theme=invalid", "dark"},
		{"", "dark"},
	}

	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "/"+tt.query, nil)
		got := getThemePreference(req)
		if got != tt.want {
			t.Errorf("getThemePreference with query %q = %q, want %q", tt.query, got, tt.want)
		}
	}
}

func TestGetThemePreference_Cookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	if got := getThemePreference(req); got != "light" {
		t.Errorf("getThemePreference with cookie light = %q, want light", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	if got := getThemePreference(req2); got != "dark" {
		t.Errorf("getThemePreference with cookie dark = %q, want dark", got)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.AddCookie(&http.Cookie{Name: "theme", Value: "invalid"})
	if got := getThemePreference(req3); got != "dark" {
		t.Errorf("getThemePreference with invalid cookie = %q, want dark (default)", got)
	}
}

func TestGetThemePreference_QueryOverridesCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?theme=dark", nil)
	req.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	if got := getThemePreference(req); got != "dark" {
		t.Errorf("query param should override cookie: got %q, want dark", got)
	}
}

func TestRenderJSON(t *testing.T) {
	h := NewHandler()
	w := httptest.NewRecorder()
	h.renderJSON(w, http.StatusCreated, map[string]string{"key": "value"})

	resp := w.Result()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("renderJSON status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}

	var got map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("renderJSON body is not valid JSON: %v", err)
	}
	if got["key"] != "value" {
		t.Errorf("renderJSON body[key] = %q, want value", got["key"])
	}
}

func TestRenderError(t *testing.T) {
	h := NewHandler()
	w := httptest.NewRecorder()
	h.renderError(w, http.StatusBadRequest, "something went wrong")

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("renderError status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}

	var got map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("renderError body is not valid JSON: %v", err)
	}
	if got["error"] != "something went wrong" {
		t.Errorf("renderError body[error] = %q, want %q", got["error"], "something went wrong")
	}
}

func TestGenerateOpenAPISpec(t *testing.T) {
	spec := generateOpenAPISpec()
	if spec == nil {
		t.Fatal("generateOpenAPISpec() returned nil")
	}
	if spec.OpenAPI == "" {
		t.Error("spec.OpenAPI is empty")
	}
	if len(spec.Paths) == 0 {
		t.Error("spec.Paths is empty")
	}
	if _, ok := spec.Components.SecuritySchemes["bearerAuth"]; !ok {
		t.Error("spec.Components.SecuritySchemes missing bearerAuth")
	}
}

func TestGeneratePaths(t *testing.T) {
	paths := generatePaths()
	requiredPaths := []string{"/api/autodiscover", "/cli/binaries/{filename}", "/server/healthz", "/server/help/mcp", "/users/profiles", "/profiles/{slug}", "/profiles/{slug}/links"}
	for _, path := range requiredPaths {
		if _, ok := paths[path]; !ok {
			t.Errorf("generatePaths() missing path %q", path)
		}
	}
	if paths["/api/autodiscover"].Get.Servers[0].URL != "/" {
		t.Fatal("autodiscover OpenAPI route must use the unversioned root server")
	}
	for _, obsoletePath := range []string{"/profiles", "/links"} {
		if _, exists := paths[obsoletePath]; exists {
			t.Errorf("OpenAPI retained obsolete path %q", obsoletePath)
		}
	}
}

func TestModerationAccountIDPathAcceptsStoredKeyShapes(t *testing.T) {
	path := generatePaths()["/server/{admin_path}/moderation/users/{id}"]
	if path.Get == nil {
		t.Fatal("moderation user path is missing")
	}
	for _, parameter := range path.Get.Parameters {
		if parameter.Name != "id" {
			continue
		}
		if len(parameter.Schema.OneOf) != 2 || parameter.Schema.OneOf[0].Type != "integer" || parameter.Schema.OneOf[1].Type != "string" {
			t.Fatalf("moderation account ID schema = %#v, want integer or text", parameter.Schema)
		}
		return
	}
	t.Fatal("moderation user ID path parameter is missing")
}

func TestProjectOpenAPIRequestSchemas(t *testing.T) {
	paths := generatePaths()
	profileBody := paths["/users/profiles"].Post.RequestBody.Content["application/json"].Schema
	for _, field := range []string{"slug", "display_name", "visibility"} {
		if _, exists := profileBody.Properties[field]; !exists {
			t.Errorf("profile creation schema is missing %q", field)
		}
	}
	if values := profileBody.Properties["visibility"].Enum; len(values) != 2 || values[0] != "public" || values[1] != "private" {
		t.Errorf("profile visibility enum = %v, want [public private]", values)
	}
	if len(profileBody.Required) != 2 || profileBody.Required[0] != "slug" || profileBody.Required[1] != "display_name" {
		t.Errorf("profile required fields = %v, want [slug display_name]", profileBody.Required)
	}
	formData := paths["/users/profiles/new"].Get.Responses["200"].Content["application/json"].Schema.Properties["data"]
	if formData.Properties["action"].Type != "string" || formData.Properties["fields"].Type != "array" {
		t.Errorf("profile creation form descriptor schema = %#v", formData)
	}
	orderBody := paths["/users/profiles/{profile_id}/links/order"].Post.RequestBody.Content["application/json"].Schema
	linkIDs, exists := orderBody.Properties["link_ids"]
	if !exists || linkIDs.Type != "array" || linkIDs.Items == nil || linkIDs.Items.Type != "string" {
		t.Errorf("link order schema = %#v, want an array of strings", linkIDs)
	}
	if _, exists := paths["/users/profiles/{profile_id}"].Delete.Responses["204"]; !exists {
		t.Error("profile deletion OpenAPI response is missing 204")
	}
	if _, exists := paths["/users/shortlinks/{code}"].Delete.Responses["204"]; !exists {
		t.Error("shortlink deletion OpenAPI response is missing 204")
	}
	if _, exists := paths["/users/profiles"].Post.Responses["201"]; !exists {
		t.Error("profile creation OpenAPI response is missing 201")
	}
	qrResponse := paths["/profiles/{slug}/qr"].Get.Responses["200"]
	if _, exists := qrResponse.Content["image/png"]; !exists {
		t.Error("profile QR OpenAPI response is missing image/png")
	}
	if _, exists := qrResponse.Content["image/svg+xml"]; !exists {
		t.Error("profile QR OpenAPI response is missing image/svg+xml")
	}
	clickResponse := paths["/links/{link_id}/click"].Get.Responses["307"]
	if _, exists := clickResponse.Headers["Location"]; !exists {
		t.Error("link click OpenAPI response is missing its redirect Location header")
	}
	analyticsResponse := paths["/users/profiles/{profile_id}/analytics/export"].Get.Responses["200"]
	if _, exists := analyticsResponse.Content["application/json"]; !exists {
		t.Error("analytics export OpenAPI response is missing application/json")
	}
	if _, exists := analyticsResponse.Content["text/csv"]; !exists {
		t.Error("analytics export OpenAPI response is missing text/csv")
	}
}

func TestOpenAPISpecSerialization(t *testing.T) {
	spec := generateOpenAPISpec()
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("json.Marshal(spec) error: %v", err)
	}
	if len(data) == 0 {
		t.Error("json.Marshal(spec) produced empty output")
	}

	var decoded OpenAPISpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal round-trip error: %v", err)
	}
	if decoded.OpenAPI != spec.OpenAPI {
		t.Errorf("round-trip OpenAPI = %q, want %q", decoded.OpenAPI, spec.OpenAPI)
	}
}

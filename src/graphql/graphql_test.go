package graphql

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestNewHandler(t *testing.T) {
	h := NewHandler()
	if h == nil || h.resolver == nil {
		t.Fatal("NewHandler() did not initialize the handler")
	}
}

func TestSchemaSDLIsDeterministic(t *testing.T) {
	handler := NewHandler()
	api := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	operation := Operation{
		ID:   "getInventory",
		Path: "/inventory",
		OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{
			"zebra": {Type: "string"},
			"alpha": {Type: "integer"},
		}},
	}
	if err := handler.SetAPIHandler(api, "/api/v1", []Operation{operation}); err != nil {
		t.Fatal(err)
	}
	first, err := handler.SchemaSDL()
	if err != nil {
		t.Fatalf("SchemaSDL() first call: %v", err)
	}
	second, err := handler.SchemaSDL()
	if err != nil {
		t.Fatalf("SchemaSDL() second call: %v", err)
	}
	if first != second {
		t.Fatal("SchemaSDL() returned different output for the same schema")
	}
	if strings.Index(first, "alpha:") > strings.Index(first, "zebra:") {
		t.Fatalf("schema fields are not sorted deterministically:\n%s", first)
	}
}

func TestServeGraphQLRejectsMutatingMethod(t *testing.T) {
	h := NewHandler()
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, httptest.NewRequest(http.MethodPut, "/api/graphql", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}
}

func TestServeGraphQLExecutesQueryField(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("REST method = %s, want GET", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":7}]}`))
	})
	listSchema := &OutputSchema{Type: "object", Properties: map[string]OutputSchema{
		"items": {Type: "array", Items: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"id": {Type: "integer"}}}},
	}}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{{ID: "listProfiles", Path: "/profiles", OutputSchema: listSchema}}); err != nil {
		t.Fatal(err)
	}
	body := `{"query":"{ profiles { items { id } } }"}`
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(body)))
	var response map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || response["data"] == nil {
		t.Fatalf("status=%d response=%v", w.Code, response)
	}
}

func TestGraphQLInt64AndUInt64PreserveJSONNumberPrecision(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"signed":9007199254740993,"unsigned":18446744073709551615,"count":12,"ratio":1.5}}`))
	})
	output := &OutputSchema{Type: "object", Properties: map[string]OutputSchema{
		"signed":   {Type: "integer", Format: "int64"},
		"unsigned": {Type: "integer", Format: "uint64"},
		"count":    {Type: "integer"},
		"ratio":    {Type: "number"},
	}}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{{ID: "getCounters", Path: "/counters", OutputSchema: output}}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ counters { signed unsigned count ratio } }"}`)))
	if response.Code != http.StatusOK {
		t.Fatalf("GraphQL status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{`"signed":9007199254740993`, `"unsigned":18446744073709551615`, `"count":12`, `"ratio":1.5`} {
		if !strings.Contains(body, want) {
			t.Fatalf("GraphQL JSON number %s lost precision or changed type: %s", want, body)
		}
	}
	sdl, err := h.SchemaSDL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sdl, "signed: Int64") || !strings.Contains(sdl, "unsigned: UInt64") || !strings.Contains(sdl, "count: Int") || !strings.Contains(sdl, "ratio: Float") {
		t.Fatalf("GraphQL scalar mapping is incorrect:\n%s", sdl)
	}
}

func TestAbsolutePublicReadUsesUnversionedAPIRoute(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("REST path = %q, want /api/autodiscover", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"name":"cassocial"}`))
	})
	operation := Operation{ID: "autodiscover", Path: "/api/autodiscover", AbsolutePath: true, OutputType: PublicOutputType("autodiscover")}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{operation}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ autodiscover { name } }"}`))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestResolverPreservesOriginContextWithoutForwardingUntrustedHeaders(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "docs.example.test" {
			t.Errorf("internal REST Host = %q, want incoming host", r.Host)
		}
		if r.TLS == nil {
			t.Error("internal REST request lost the incoming TLS state")
		}
		if got := r.Header.Get("X-Forwarded-Host"); got != "" {
			t.Errorf("untrusted X-Forwarded-Host was propagated: %q", got)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"ready"}}`))
	})
	originSchema := &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"status": {Type: "string"}}}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{{ID: "originProbe", Path: "/origin", OutputSchema: originSchema}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ originProbe { status } }"}`))
	request.Host = "docs.example.test"
	request.TLS = &tls.ConnectionState{}
	request.RemoteAddr = "203.0.113.10:8080"
	request.Header.Set("X-Forwarded-Host", "attacker.example")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestResolverForwardsProxyOriginOnlyFromTrustedPeer(t *testing.T) {
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"203.0.113.0/24"}}, "127.0.0.1:8080")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "127.0.0.1:8080") })
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !server.IsTrustedProxyRequest(r) {
			t.Error("trusted peer identity was not preserved")
		}
		for header, want := range map[string]string{
			"X-Forwarded-Host":   "public.example.test",
			"X-Forwarded-Proto":  "https",
			"X-Forwarded-Prefix": "/edge",
		} {
			if got := r.Header.Get(header); got != want {
				t.Errorf("forwarded %s = %q, want %q", header, got, want)
			}
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"ready"}}`))
	})
	originSchema := &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"status": {Type: "string"}}}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{{ID: "originProbe", Path: "/origin", OutputSchema: originSchema}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/edge/api/v1/server/graphql", strings.NewReader(`{"query":"{ originProbe { status } }"}`))
	request.RemoteAddr = "203.0.113.10:8080"
	request.Header.Set("X-Forwarded-Host", "public.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Prefix", "/edge")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestOperationFilters(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	ops := []Operation{
		{ID: "publicRead", Path: "/public", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"status": {Type: "string"}}}},
		{ID: "binaryRead", Path: "/file", Binary: true},
		{ID: "internalRead", Path: "/debug", Internal: true},
		{ID: "agentRead", Path: "/agents/jobs", ServiceAuth: true},
	}
	if err := h.SetAPIHandler(api, "/api/v1", ops); err != nil {
		t.Fatal(err)
	}
	fields := h.schema.QueryType().Fields()
	if _, ok := fields["publicRead"]; !ok {
		t.Fatal("eligible GET operation missing from GraphQL schema")
	}
	for _, name := range []string{"binaryRead", "internalRead", "agentRead"} {
		if _, ok := fields[name]; ok {
			t.Errorf("excluded operation %s appeared in GraphQL schema", name)
		}
	}
}

func TestGraphQLOperationsRequireUniqueOpenAPIOperationIDs(t *testing.T) {
	for _, test := range []struct {
		name       string
		operations []Operation
	}{
		{name: "missing id", operations: []Operation{{Path: "/internal", Internal: true}}},
		{name: "duplicate ids", operations: []Operation{{ID: "getStatus", Path: "/one"}, {ID: "getStatus", Path: "/two", Internal: true}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateGraphQLOperationMetadata(test.operations); err == nil {
				t.Fatal("validateGraphQLOperationMetadata() = nil, want operationId error")
			}
		})
	}
}

func TestGraphQLFieldNamesFollowOpenAPIOperationIDContract(t *testing.T) {
	tests := []struct {
		name       string
		operations []Operation
		want       map[string]string
	}{
		{
			name: "leading read verbs are stripped",
			operations: []Operation{
				{ID: "getHealth", Path: "/health"},
				{ID: "listItems", Path: "/items"},
				{ID: "readItem", Path: "/item"},
				{ID: "fetchCatalog", Path: "/catalog"},
				{ID: "get", Path: "/get"},
			},
			want: map[string]string{"getHealth": "health", "listItems": "items", "readItem": "item", "fetchCatalog": "catalog", "get": "get"},
		},
		{
			name: "collision retains operation verbs",
			operations: []Operation{
				{ID: "getProfile", Path: "/profiles/{slug}"},
				{ID: "profile", Path: "/profile"},
			},
			want: map[string]string{"getProfile": "getProfile", "profile": "profile"},
		},
		{
			name:       "verb matching is case-sensitive",
			operations: []Operation{{ID: "GetProfile", Path: "/profiles"}},
			want:       map[string]string{"GetProfile": "GetProfile"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := graphFieldNames(test.operations); !reflect.DeepEqual(got, test.want) {
				t.Errorf("graphFieldNames() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestGraphQLMapsOpenAPIPathAndQueryParametersToTypedArguments(t *testing.T) {
	h := NewHandler()
	called := false
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.URL.Path != "/api/v1/profiles/7" || r.URL.Query().Get("include_private") != "true" {
			t.Errorf("REST request = %s, want /api/v1/profiles/7?include_private=true", r.URL.String())
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"display_name":"Alice"}}`))
	})
	operation := Operation{
		ID:   "getProfile",
		Path: "/profiles/{profile_id}",
		Parameters: []OperationParameter{
			{Name: "profile_id", Location: "path", Required: true, Type: "integer"},
			{Name: "include_private", Location: "query", Type: "boolean"},
		},
		OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"display_name": {Type: "string"}}},
	}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{operation}); err != nil {
		t.Fatal(err)
	}
	query := `{"query":"{ profile(profileId: 7, includePrivate: true) { displayName } }"}`
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(query)))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) || !strings.Contains(response.Body.String(), `"displayName":"Alice"`) {
		t.Fatalf("typed GraphQL arguments response = %d %s", response.Code, response.Body.String())
	}
	if !called {
		t.Fatal("GraphQL query did not reach the mapped REST read")
	}

	called = false
	wrongType := `{"query":"{ profile(profileId: \"7\") { displayName } }"}`
	invalidResponse := httptest.NewRecorder()
	h.ServeGraphQL(invalidResponse, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(wrongType)))
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), `"errors"`) {
		t.Fatalf("wrong argument type response = %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	if called {
		t.Fatal("invalid GraphQL argument type reached the REST handler")
	}
}

func TestGraphQLRejectsInvalidOperationAndPathParameterMetadata(t *testing.T) {
	api := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	tests := []struct {
		name      string
		operation Operation
	}{
		{name: "operationId must be lowerCamelCase", operation: Operation{ID: "GetProfile", Path: "/profiles", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"slug": {Type: "string"}}}}},
		{name: "path placeholder must have parameter metadata", operation: Operation{ID: "getProfile", Path: "/profiles/{slug}", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"slug": {Type: "string"}}}}},
		{name: "path parameter must be required", operation: Operation{ID: "getProfile", Path: "/profiles/{slug}", Parameters: []OperationParameter{{Name: "slug", Location: "path", Type: "string"}}, OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"slug": {Type: "string"}}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := NewHandler()
			if err := h.SetAPIHandler(api, "/api/v1", []Operation{test.operation}); err == nil {
				t.Fatal("SetAPIHandler() error = nil, want invalid metadata error")
			}
		})
	}
}

func TestGraphQLOperationNamesAndRESTErrorExtensions(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"PROFILE_NOT_FOUND"}}`))
	})
	operations := []Operation{
		{ID: "getHealth", Path: "/health", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"status": {Type: "string"}}}},
		{ID: "health", Path: "/health-alias", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"status": {Type: "string"}}}},
		{ID: "getProfile", Path: "/profile", OutputSchema: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"slug": {Type: "string"}}}},
	}
	if err := h.SetAPIHandler(api, "/api/v1", operations); err != nil {
		t.Fatal(err)
	}
	fields := h.schema.QueryType().Fields()
	for _, name := range []string{"getHealth", "health", "profile"} {
		if _, exists := fields[name]; !exists {
			t.Errorf("GraphQL field %q is missing", name)
		}
	}
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ profile { slug } }"}`)))
	var body struct {
		Errors []struct {
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Errors) != 1 || body.Errors[0].Extensions["code"] != "PROFILE_NOT_FOUND" || body.Errors[0].Extensions["status"] != float64(http.StatusNotFound) {
		t.Fatalf("GraphQL errors = %#v", body.Errors)
	}
}

func TestGraphQLBuildsSelectableResultsFromOpenAPISchema(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"items":[{"id":"one","label":"First"}],"counts":{"zeta":2,"alpha":1}}}`))
	})
	operation := Operation{
		ID:   "getCatalog",
		Path: "/catalog",
		OutputSchema: &OutputSchema{
			Type: "object",
			Properties: map[string]OutputSchema{
				"items":  {Type: "array", Items: &OutputSchema{Type: "object", Properties: map[string]OutputSchema{"id": {Type: "string"}, "label": {Type: "string"}}, Required: []string{"id"}}},
				"counts": {Type: "object", AdditionalProperties: &OutputSchema{Type: "integer"}},
			},
		},
	}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{operation}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ catalog { items { id } counts { key value } } }"}`)))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) || !strings.Contains(response.Body.String(), `"id":"one"`) {
		t.Fatalf("GraphQL schema result = %d %s", response.Code, response.Body.String())
	}
	if got := response.Body.String(); !strings.Contains(got, `"counts":[{"key":"alpha","value":1},{"key":"zeta","value":2}]`) {
		t.Fatalf("GraphQL map entries were not converted to key order: %s", got)
	}
}

func TestPublicProfileSupportsTypedFieldSelectionWithoutCredentials(t *testing.T) {
	h := NewHandler()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization was forwarded to public REST read: %q", got)
		}
		if got := r.Header.Get("Cookie"); got != "" {
			t.Errorf("Cookie was forwarded to public REST read: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"slug":"alice","display_name":"Alice","bio":"Public profile","is_public":true}}`))
	})
	operation := Operation{
		ID: "getPublicProfile", Path: "/profiles/{slug}",
		Parameters: []OperationParameter{{Name: "slug", Location: "path", Required: true, Type: "string"}},
		OutputType: PublicOutputType("getPublicProfile"),
	}
	if err := h.SetAPIHandler(api, "/api/v1", []Operation{operation}); err != nil {
		t.Fatal(err)
	}
	body := `{"query":"query { publicProfile(slug: \"alice\") { slug displayName bio } }"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer should-not-forward")
	request.Header.Set("Cookie", "admin_session=should-not-forward")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	var payload struct {
		Data struct {
			Profile struct {
				Slug        string `json:"slug"`
				DisplayName string `json:"displayName"`
				Bio         string `json:"bio"`
			} `json:"publicProfile"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode GraphQL response: %v", err)
	}
	if response.Code != http.StatusOK || len(payload.Errors) != 0 {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
	if payload.Data.Profile.Slug != "alice" || payload.Data.Profile.DisplayName != "Alice" || payload.Data.Profile.Bio != "Public profile" {
		t.Fatalf("selected profile = %+v", payload.Data.Profile)
	}
	privateFieldBody, err := json.Marshal(GraphQLRequest{Query: `{ publicProfile(slug: "alice") { userId } }`})
	if err != nil {
		t.Fatal(err)
	}
	privateFieldRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(string(privateFieldBody)))
	privateFieldResponse := httptest.NewRecorder()
	h.ServeGraphQL(privateFieldResponse, privateFieldRequest)
	if !strings.Contains(privateFieldResponse.Body.String(), "Cannot query field") {
		t.Fatalf("GraphQL schema accepted private userId field: %s", privateFieldResponse.Body.String())
	}
}

func TestGraphQLGetWithoutQueryProvidesUsage(t *testing.T) {
	h := NewHandler()
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Usage:") {
		t.Fatalf("GET without query response = %d %q", response.Code, response.Body.String())
	}
}

func TestServeGraphQLRejectsExcessiveFieldCount(t *testing.T) {
	h := NewHandler()
	fields := make([]string, maxQueryFields+1)
	for i := range fields {
		fields[i] = "f" + strings.Repeat("x", i+1) + ": __typename"
	}
	query := "{" + strings.Join(fields, " ") + "}"
	body, err := json.Marshal(GraphQLRequest{Query: query})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(string(body))))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "100 field limit") {
		t.Fatalf("field limit response = %d %s", response.Code, response.Body.String())
	}
}

func TestServeGraphQLRejectsExcessiveDepth(t *testing.T) {
	h := NewHandler()
	query := "{"
	for i := 0; i <= maxQueryDepth; i++ {
		query += " f" + strings.Repeat("x", i+1) + " {"
	}
	query += " __typename"
	for i := 0; i <= maxQueryDepth; i++ {
		query += " }"
	}
	query += " }"
	body, err := json.Marshal(GraphQLRequest{Query: query})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(string(body))))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "8 level depth limit") {
		t.Fatalf("depth limit response = %d %s", response.Code, response.Body.String())
	}
}

package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	swaggerdoc "github.com/webappsgo/cassocial/src/swagger"
)

type projectAPIRoute struct {
	method        string
	path          string
	authenticated bool
}

type projectPageRoute struct {
	method         string
	path           string
	pageOrAction   string
	authentication string
	purpose        string
	formFields     string
	pairedAPI      string
}

var routeParameterPattern = regexp.MustCompile(`\{[^}]+\}`)

func TestIDEAAPIRoutesMatchRouterAndOpenAPI(t *testing.T) {
	idea, err := os.ReadFile(filepath.Join("../../../", "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md API route inventory: %v", err)
	}
	routes := parseIDEAAPIRoutes(string(idea))
	if len(routes) == 0 {
		t.Fatal("IDEA.md contains no API routes in its API routes section")
	}

	router := newTestRouter(t)
	_ = router.Handler()
	routerRoutes := make(map[string]bool)
	if err := chi.Walk(router.mux, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		path = strings.TrimPrefix(path, "/api/v1")
		routerRoutes[method+" "+normalizeContractPath(path)] = true
		return nil
	}); err != nil {
		t.Fatalf("walk registered router routes: %v", err)
	}

	var openAPI struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	response := httptest.NewRecorder()
	swaggerdoc.NewHandler().ServeSpec(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("serve generated OpenAPI: status %d", response.Code)
	}
	if err := json.Unmarshal(response.Body.Bytes(), &openAPI); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}

	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			canonical := normalizeContractPath(strings.TrimPrefix(route.path, "/api/{api_version}"))
			if !routerRoutes[route.method+" "+canonical] {
				t.Errorf("route %s %s from IDEA.md is not registered", route.method, route.path)
			}
			var operations map[string]json.RawMessage
			for path, candidate := range openAPI.Paths {
				if normalizeContractPath(path) == canonical {
					operations = candidate
					break
				}
			}
			operation, exists := operations[strings.ToLower(route.method)]
			if !exists {
				t.Errorf("route %s %s from IDEA.md is missing from OpenAPI", route.method, route.path)
				return
			}
			if route.authenticated && !strings.Contains(string(operation), "bearerAuth") {
				t.Errorf("authenticated route %s %s has no bearer security scheme in OpenAPI", route.method, route.path)
			}
		})
	}
}

func TestIDEAPageRoutesMatchRouter(t *testing.T) {
	idea, err := os.ReadFile(filepath.Join("../../../", "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md page route inventory: %v", err)
	}
	routes := parseIDEAAPageRoutes(string(idea))
	if len(routes) == 0 {
		t.Fatal("IDEA.md must declare Cassocial-specific pages and actions in a ### Page routes subsection")
	}
	apiRoutes := make(map[string]bool)
	for _, route := range parseIDEAAPIRoutes(string(idea)) {
		apiRoutes[route.method+" "+route.path] = true
	}
	router := newTestRouter(t)
	_ = router.Handler()
	registered := make(map[string]bool)
	for _, route := range router.routeRegistry.List() {
		registered[route.Method+" "+normalizeContractPath(route.Path)] = true
	}
	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			if route.pageOrAction == "" || route.authentication == "" || route.purpose == "" || route.formFields == "" || route.pairedAPI == "" {
				t.Errorf("page route %s %s is missing required inventory details", route.method, route.path)
			}
			if route.method == http.MethodPost && route.formFields == "N/A" {
				t.Errorf("HTML form action %s %s must list its form fields", route.method, route.path)
			}
			if route.pairedAPI != "N/A" {
				method, path, ok := strings.Cut(strings.Trim(route.pairedAPI, "`"), " ")
				if !ok || !apiRoutes[method+" "+path] {
					t.Errorf("page route %s %s names an API pair absent from IDEA.md: %q (parsed %d API routes)", route.method, route.path, route.pairedAPI, len(apiRoutes))
				} else if route.method == http.MethodGet {
					if method != http.MethodGet {
						t.Errorf("GET page %s pairs with non-GET API operation %s", route.path, method)
					}
					pagePath := routeParameterPattern.ReplaceAllString(route.path, "sample")
					apiVersion := routeSegment(router.cfg.Server.APIVersion, "v1")
					got := pairedFrontendAPIPath(router.routeRegistry.List(), pagePath, apiVersion)
					want := strings.ReplaceAll(path, "{api_version}", apiVersion)
					want = strings.ReplaceAll(want, "{admin_path}", router.cfg.Server.AdminPath)
					want = routeParameterPattern.ReplaceAllString(want, "sample")
					if got != want {
						t.Errorf("frontend JSON mapping for %s = %q, want inventory pair %q", route.path, got, want)
					}
				}
			}
			if !registered[route.method+" "+normalizeContractPath(route.path)] {
				t.Errorf("page route %s %s from IDEA.md is not registered", route.method, route.path)
			}
		})
	}
}

func parseIDEAAPIRoutes(content string) []projectAPIRoute {
	var routes []projectAPIRoute
	insideRoutes := false
	var columns map[string]int
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "### API routes") {
			insideRoutes = true
			continue
		}
		if insideRoutes && strings.HasPrefix(line, "### ") {
			break
		}
		if !insideRoutes {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			columns = nil
			continue
		}
		cells := splitMarkdownTableRow(line)
		if len(cells) < 2 {
			continue
		}
		if columns == nil {
			columns = make(map[string]int, len(cells))
			for index, cell := range cells {
				name := strings.ToLower(strings.TrimSpace(cell))
				columns[name] = index
			}
			if !hasAnyColumn(columns, "method", "methods") || !hasAnyColumn(columns, "path", "route", "endpoint", "api route") {
				columns = nil
			}
			continue
		}
		if len(cells) != len(columns) {
			continue
		}
		methodIndex := firstColumn(columns, "method", "methods")
		pathIndex := firstColumn(columns, "path", "route", "endpoint", "api route")
		methodCell := strings.TrimSpace(cells[methodIndex])
		methods := strings.FieldsFunc(methodCell, func(r rune) bool { return r == '/' || r == ',' })
		pathCell := strings.TrimSpace(cells[pathIndex])
		if len(pathCell) < 3 || pathCell[0] != '`' || pathCell[len(pathCell)-1] != '`' || strings.Contains(pathCell[1:len(pathCell)-1], "`") {
			continue
		}
		path := pathCell[1 : len(pathCell)-1]
		if !strings.HasPrefix(path, "/api/{api_version}/") {
			continue
		}
		authentication := ""
		if authIndex, ok := columns["authentication"]; ok && authIndex < len(cells) {
			authentication = strings.ToLower(cells[authIndex])
		}
		for _, method := range methods {
			method = strings.Trim(strings.TrimSpace(method), "`")
			if !isInventoryHTTPMethod(method) {
				continue
			}
			routes = append(routes, projectAPIRoute{method: method, path: path, authenticated: strings.Contains(authentication, "token")})
		}
	}
	return routes
}

func parseIDEAAPageRoutes(content string) []projectPageRoute {
	var routes []projectPageRoute
	insidePages := false
	var columns map[string]int
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "### Page routes") {
			insidePages = true
			continue
		}
		if insidePages && strings.HasPrefix(line, "### ") {
			break
		}
		if !insidePages {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			columns = nil
			continue
		}
		cells := splitMarkdownTableRow(line)
		if columns == nil {
			columns = make(map[string]int, len(cells))
			for index, cell := range cells {
				columns[strings.ToLower(strings.TrimSpace(cell))] = index
			}
			if firstColumn(columns, "path", "route", "endpoint") < 0 ||
				firstColumn(columns, "method", "methods") < 0 ||
				firstColumn(columns, "page or action", "page/action", "page") < 0 ||
				firstColumn(columns, "authentication", "auth") < 0 ||
				firstColumn(columns, "purpose") < 0 ||
				firstColumn(columns, "form fields", "fields") < 0 ||
				firstColumn(columns, "paired api route", "paired api") < 0 {
				columns = nil
			}
			continue
		}
		if len(cells) != len(columns) {
			continue
		}
		pathCell := strings.TrimSpace(cells[firstColumn(columns, "path", "route", "endpoint")])
		if len(pathCell) < 3 || pathCell[0] != '`' || pathCell[len(pathCell)-1] != '`' || strings.Contains(pathCell[1:len(pathCell)-1], "`") {
			continue
		}
		path := pathCell[1 : len(pathCell)-1]
		methodCell := strings.TrimSpace(cells[firstColumn(columns, "method", "methods")])
		methods := strings.FieldsFunc(methodCell, func(r rune) bool { return r == '/' || r == ',' })
		pageOrAction := strings.TrimSpace(cells[firstColumn(columns, "page or action", "page/action", "page")])
		authentication := strings.TrimSpace(cells[firstColumn(columns, "authentication", "auth")])
		purpose := strings.TrimSpace(cells[firstColumn(columns, "purpose")])
		formFields := strings.TrimSpace(cells[firstColumn(columns, "form fields", "fields")])
		pairedAPI := strings.TrimSpace(cells[firstColumn(columns, "paired api route", "paired api")])
		for _, method := range methods {
			method = strings.Trim(strings.TrimSpace(method), "`")
			if !isInventoryHTTPMethod(method) {
				continue
			}
			routes = append(routes, projectPageRoute{
				method: method, path: path, pageOrAction: pageOrAction,
				authentication: authentication, purpose: purpose,
				formFields: formFields, pairedAPI: pairedAPI,
			})
		}
	}
	return routes
}

func splitMarkdownTableRow(line string) []string {
	return strings.Split(strings.Trim(line, "|"), "|")
}

func hasAnyColumn(columns map[string]int, names ...string) bool {
	return firstColumn(columns, names...) >= 0
}

func firstColumn(columns map[string]int, names ...string) int {
	for _, name := range names {
		if index, ok := columns[name]; ok {
			return index
		}
	}
	return -1
}

func isInventoryHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func normalizeContractPath(path string) string {
	path = strings.Replace(path, "/server/administration", "/server/{admin_path}", 1)
	return routeParameterPattern.ReplaceAllString(path, "{}")
}

func TestParseIDEAAPIRoutesUsesHeaderNamesAndMultipleMethods(t *testing.T) {
	content := "## API\n### API routes\n" +
		"| Description | Path | Methods | Authentication |\n" +
		"|---|---|---|---|\n" +
		"| Discovery | `/api/{api_version}/items` | `GET, HEAD` | None |\n" +
		"### Page routes\n"
	routes := parseIDEAAPIRoutes(content)
	if len(routes) != 2 {
		t.Fatalf("parsed %d routes, want GET and HEAD: %#v", len(routes), routes)
	}
	if routes[0].method != http.MethodGet || routes[0].path != "/api/{api_version}/items" || routes[1].method != http.MethodHead {
		t.Fatalf("parsed routes = %#v", routes)
	}
}

func TestParseIDEAAPIRoutesReadsEveryTableInSubsection(t *testing.T) {
	content := "### API routes\n" +
		"| Method | Route | Authentication | Purpose |\n" +
		"|---|---|---|---|\n" +
		"| `GET` | `/api/{api_version}/profiles` | None | List profiles. |\n\n" +
		"Import and export use JSON payloads.\n\n" +
		"| Route | Request and response | Method | Authentication |\n" +
		"|---|---|---|---|\n" +
		"| `/api/{api_version}/profiles/import` | Import profile data. | `POST` | Regular User token |\n" +
		"### Page routes\n"
	routes := parseIDEAAPIRoutes(content)
	if len(routes) != 2 {
		t.Fatalf("parsed %d routes from two API tables, want 2: %#v", len(routes), routes)
	}
	if routes[0].path != "/api/{api_version}/profiles" || routes[1].method != http.MethodPost || routes[1].path != "/api/{api_version}/profiles/import" {
		t.Fatalf("parsed routes = %#v", routes)
	}
}

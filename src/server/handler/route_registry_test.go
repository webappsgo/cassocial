package handler

import (
	"net/http"
	"testing"
)

func TestRouteRegistryClassifiesVisibilityAndAuthentication(t *testing.T) {
	registry := RouteRegistry{adminPath: "ops"}
	cases := []struct {
		method, path, kind, auth string
		listed                   bool
	}{
		{"GET", "/api/v1/profiles/{slug}", routeKindAPI, "none", true},
		{"PATCH", "/api/v1/users/settings", routeKindAPI, "owner", true},
		{"GET", "/api/v1/server/ops/settings", routeKindAPI, "operator", false},
		{"GET", "/api/v1/server/metrics/prometheus", routeKindInternal, "none", false},
		{"GET", "/debug/config", routeKindInternal, "none", false},
		{"GET", "/server/about", routeKindPage, "none", true},
		{"POST", "/api/v1/server/mcp", routeKindAPI, "token", true},
		{"POST", "/api/mcp", routeKindAPI, "token", true},
		{"POST", "/mcp", routeKindAPI, "token", true},
	}
	for _, test := range cases {
		if err := registry.Add(Route{Method: test.method, Path: test.path, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}); err != nil {
			t.Fatalf("Add(%s %s): %v", test.method, test.path, err)
		}
	}
	registered := registry.List()
	if len(registered) != len(cases) {
		t.Fatalf("List() returned %d routes, want %d", len(registered), len(cases))
	}
	for index, test := range cases {
		route := registered[index]
		if route.Kind != test.kind || route.Auth != test.auth || route.Listed != test.listed {
			t.Errorf("route %s %s metadata = kind %q, auth %q, listed %t", test.method, test.path, route.Kind, route.Auth, route.Listed)
		}
	}
}

func TestRouteRegistryRejectsUnsupportedMethods(t *testing.T) {
	registry := RouteRegistry{}
	for _, method := range []string{http.MethodConnect, http.MethodTrace} {
		if err := registry.Add(Route{Method: method, Path: "/api/v1/server/mcp", Handler: http.NotFoundHandler()}); err == nil {
			t.Errorf("Add(%s route) succeeded, want unsupported-method error", method)
		}
	}
}

func TestRouteRegistryRejectsDuplicateAndContradictoryDefinitions(t *testing.T) {
	registry := RouteRegistry{adminPath: "administration"}
	definition := Route{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v1/server/healthz"}
	if err := registry.Add(definition); err != nil {
		t.Fatalf("Add(valid route): %v", err)
	}
	if err := registry.Add(definition); err == nil {
		t.Fatal("Add(duplicate route) succeeded")
	}
	if err := registry.Add(Route{Method: http.MethodGet, Kind: routeKindInternal, Path: "/api/v1/profiles/{slug}"}); err == nil {
		t.Fatal("Add(route with contradictory kind) succeeded")
	}
}

func TestRouteRegistryPatternsUseCanonicalRegisteredDefinitions(t *testing.T) {
	registry := RouteRegistry{}
	for _, route := range []Route{
		{Method: http.MethodGet, Path: "/", Handler: http.NotFoundHandler()},
		{Method: http.MethodPost, Path: "/api/v1/users", Handler: http.NotFoundHandler()},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatalf("Add(%s %s): %v", route.Method, route.Path, err)
		}
	}
	want := []string{"GET /", "POST /api/v1/users"}
	got := registry.Patterns()
	if len(got) != len(want) {
		t.Fatalf("Patterns() = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("Patterns() = %v, want %v", got, want)
		}
	}
}

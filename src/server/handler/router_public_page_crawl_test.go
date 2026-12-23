package handler

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestRegisteredPublicPagesDoNotReturnServerErrors(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	pageCount := 0
	for _, pattern := range rt.routes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || method != http.MethodGet || path != "/" && !strings.HasPrefix(path, "/server/") {
			continue
		}
		if path == rt.authHandlers.adminBase || strings.HasPrefix(path, rt.authHandlers.adminBase+"/") {
			continue
		}
		path = parameter.ReplaceAllString(path, "not-found")
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		pageCount++
		if response.Code >= http.StatusInternalServerError {
			t.Errorf("GET %s returned %d: %s", path, response.Code, strings.TrimSpace(response.Body.String()))
		}
	}
	if pageCount < 15 {
		t.Fatalf("public page crawl visited only %d pages", pageCount)
	}
}

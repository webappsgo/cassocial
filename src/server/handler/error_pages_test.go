package handler

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoverMiddlewareReturnsNegotiatedFallback(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("test panic")
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusInternalServerError)
	}
	if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("content type = %q, want JSON", got)
	}
	if !strings.Contains(response.Body.String(), `"error":"SERVER_ERROR"`) || strings.Contains(response.Body.String(), "test panic") {
		t.Fatalf("fallback body is not safe JSON: %q", response.Body.String())
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if got := apiResponse.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("API fallback content type = %q, want JSON", got)
	}

	htmlRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	htmlResponse := httptest.NewRecorder()
	handler.ServeHTTP(htmlResponse, htmlRequest)
	if got := htmlResponse.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("browser fallback content type = %q, want HTML", got)
	}
}

func TestRecoverMiddlewareUsesExactJSONAcceptMediaType(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("test panic")
	}))
	for _, test := range []struct {
		accept   string
		wantJSON bool
	}{
		{accept: "application/jsonp"},
		{accept: "application/json;q=0"},
		{accept: "text/html, application/json; charset=utf-8", wantJSON: true},
	} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Accept", test.accept)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		isJSON := strings.HasPrefix(response.Header().Get("Content-Type"), "application/json")
		if isJSON != test.wantJSON {
			t.Errorf("Accept %q returned JSON=%t; want %t", test.accept, isJSON, test.wantJSON)
		}
	}
}

func TestTemplateFailureReturnsNegotiatedFallback(t *testing.T) {
	previous, existed := templateCache["broken_test"]
	templateCache["broken_test"] = template.Must(template.New("base").Parse(`{{.Missing.Method}}`))
	t.Cleanup(func() {
		if existed {
			templateCache["broken_test"] = previous
		} else {
			delete(templateCache, "broken_test")
		}
	})

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	renderTemplate(response, "broken_test", BaseTemplateData{Request: request})
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusInternalServerError)
	}
	if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("content type = %q, want JSON", got)
	}
	if !strings.Contains(response.Body.String(), `"error":"SERVER_ERROR"`) {
		t.Fatalf("fallback body is not JSON: %q", response.Body.String())
	}
}

package handler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestRequestLimitsMiddlewareRejectsOversizedDeclaredBody(t *testing.T) {
	limit := "1KB"
	router := &Router{cfg: &config.Config{Limit: config.LimitConfig{MaxBodySize: limit}}}
	var called atomic.Bool
	handler := router.requestLimitsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called.Store(true)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	request.ContentLength = 1025
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
	if called.Load() {
		t.Fatal("handler ran for an oversized request")
	}
}

func TestRequestLimitsMiddlewareRejectsWhenAtCapacity(t *testing.T) {
	limit := 1
	router := &Router{cfg: &config.Config{Limit: config.LimitConfig{MaxActiveRequests: &limit}}}
	entered := make(chan struct{})
	release := make(chan struct{})
	handler := router.requestLimitsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		<-firstDone
		t.Fatal("first request did not enter handler")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "1" {
		t.Fatalf("at-capacity response = %d, Retry-After %q; want 503 and 1", response.Code, response.Header().Get("Retry-After"))
	}
	close(release)
	<-firstDone
}

func TestRequestLimitsMiddlewareUsesPublishedRuntimeSnapshot(t *testing.T) {
	active := 1
	router := &Router{cfg: &config.Config{}}
	router.SetRuntimeLimits(config.LimitConfig{MaxBodySize: "1KB", MaxActiveRequests: &active})
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	handler := router.requestLimitsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		<-firstDone
		t.Fatal("first request did not enter handler")
	}

	active = 2
	updated := config.LimitConfig{MaxBodySize: "2KB", MaxActiveRequests: &active}
	router.SetRuntimeLimits(updated)
	active = 1
	updated.MaxBodySize = "1KB"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.ContentLength = 1500
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		handler.ServeHTTP(response, request)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		<-firstDone
		<-secondDone
		t.Fatal("published limits were not used for the next request")
	}
	close(release)
	<-firstDone
	<-secondDone
	if response.Code != http.StatusOK {
		t.Fatalf("request accepted by updated limits returned %d, want %d", response.Code, http.StatusOK)
	}
}

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

func TestAdminClusterAddNodeDeliversJoinTokenOnce(t *testing.T) {
	router := newTestRouter(t)
	router.db.Driver = "postgres"
	router.cfg.Cluster.NodeID = "primary"
	router.cfg.Server.Cache.Type = "valkey"
	router.cfg.Server.Security.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	router.SetCacheBackend(&rateLimitCacheFake{})
	if _, err := router.db.Exec(`CREATE TABLE cluster_join_tokens (
		id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL,
		label TEXT NOT NULL, created_by TEXT NOT NULL, created_on TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP,
		used_by TEXT, lockout_until TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), server.ContextKeyUserID, "1")
	ctx = context.WithValue(ctx, server.ContextKeyUserType, "admin")
	post := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", strings.NewReader("hostname=node2.example.com&label=Node+2"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(ctx)
	created := httptest.NewRecorder()
	router.createAdminClusterAddNodeToken(created, post)
	if created.Code != http.StatusSeeOther || created.Header().Get("Location") != "/server/administration/nodes/add" {
		t.Fatalf("create response = %d, location %q, body %s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		if cookie.Name == deliveryViewCookieName() {
			deliveryCookie = cookie
		}
	}
	if deliveryCookie == nil || !deliveryCookie.HttpOnly || deliveryCookie.SameSite != http.SameSiteStrictMode || deliveryCookie.MaxAge != 60 || deliveryCookie.Path != "/server/administration/nodes/add" {
		t.Fatalf("delivery cookie = %#v", deliveryCookie)
	}

	get := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/add", nil).WithContext(ctx)
	get.AddCookie(deliveryCookie)
	shown := httptest.NewRecorder()
	router.serveAdminClusterAddNodePage(shown, get)
	if shown.Code != http.StatusOK || shown.Header().Get("Cache-Control") != "no-store" || !strings.Contains(shown.Body.String(), "node2.example.com") || !strings.Contains(shown.Body.String(), "node_") {
		t.Fatalf("delivery response = %d, cache %q, body %s", shown.Code, shown.Header().Get("Cache-Control"), shown.Body.String())
	}
	clearFound := false
	for _, cookie := range shown.Result().Cookies() {
		if cookie.Name == deliveryViewCookieName() && cookie.MaxAge < 0 {
			clearFound = true
		}
	}
	if !clearFound {
		t.Fatal("delivery cookie was not cleared")
	}
	second := httptest.NewRecorder()
	router.serveAdminClusterAddNodePage(second, get)
	if strings.Contains(second.Body.String(), "node_") || strings.Contains(second.Body.String(), "node2.example.com") {
		t.Fatal("join token was rendered more than once")
	}
}

func TestAdminClusterAddNodeGETDoesNotRevealDeliveryToAnotherAdmin(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Security.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	cookieValue, err := router.db.CreateDeliveryView(context.Background(), "admin", "1", "/server/administration/nodes/add", `{"token":"node_secret"}`, router.cfg.Server.Security.EncryptionKey, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), server.ContextKeyUserID, "2")
	ctx = context.WithValue(ctx, server.ContextKeyUserType, "admin")
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/add", nil).WithContext(ctx)
	request.AddCookie(&http.Cookie{Name: deliveryViewCookieName(), Value: cookieValue})
	response := httptest.NewRecorder()
	router.serveAdminClusterAddNodePage(response, request)
	if strings.Contains(response.Body.String(), "node_secret") {
		t.Fatal("delivery was revealed to a different admin")
	}
}

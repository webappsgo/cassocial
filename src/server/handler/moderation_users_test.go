package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestMaskModerationEmail(t *testing.T) {
	tests := []struct {
		name, email, want string
	}{
		{"standard address", "johndoe@example.invalid", "j***e@e***.invalid"},
		{"single character local part", "j@example.com", "j***@e***.com"},
		{"unicode address", "é用户@example.com", "é***户@e***.com"},
		{"invalid address", "invalid", "•••"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := maskModerationEmail(test.email); got != test.want {
				t.Fatalf("maskModerationEmail(%q) = %q, want %q", test.email, got, test.want)
			}
		})
	}
}

func TestModerationUserStatus(t *testing.T) {
	tests := []struct {
		name                                          string
		status                                        string
		enabled, verified, pendingActivation, deleted bool
		want                                          string
	}{
		{"active", "active", true, true, false, false, "active"},
		{"verification pending", "pending", true, false, false, false, "pending_verification"},
		{"activation pending", "active", true, true, true, false, "pending_verification"},
		{"disabled", "suspended", false, true, false, false, "disabled"},
		{"deleted", "suspended", false, true, false, true, "deleted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := moderationUserStatus(test.status, test.enabled, test.verified, test.pendingActivation, test.deleted); got != test.want {
				t.Fatalf("moderationUserStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestListModerationUsersFiltersPendingVerification(t *testing.T) {
	rt := newTestRouter(t)
	pendingUser := &store.User{Username: "pendinguser", Email: "pending@example.invalid", PasswordHash: "hash", Role: "user", Status: "pending", EmailVerified: false}
	if err := rt.db.CreateUser(pendingUser); err != nil {
		t.Fatal(err)
	}
	users, _, err := rt.listModerationUsers("", "pending_verification", "", 10)
	if err != nil {
		t.Fatalf("list pending verification users: %v", err)
	}
	if len(users) != 1 || users[0].ID != pendingUser.ID || users[0].Status != "pending_verification" {
		t.Fatalf("pending users = %#v, want user %s", users, pendingUser.ID)
	}
}

func TestModerationBodylessAPIActionRejectsRequestBody(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/moderation/users/user-id/disable", strings.NewReader(`{"unexpected":true}`))
	request.SetPathValue("id", "user-id")
	response := httptest.NewRecorder()
	rt.moderateUser(response, request, "disable")
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("body-bearing disable returned %d, want %d: %s", response.Code, http.StatusUnprocessableEntity, response.Body.String())
	}
}

func TestModerationPagesRenderMaskedEmail(t *testing.T) {
	rt := newTestRouter(t)
	pageUser := &store.User{Username: "moderationpage", Email: "johndoe@example.invalid", PasswordHash: "hash", Role: "user", Status: "active", EmailVerified: true}
	if err := rt.db.CreateUser(pageUser); err != nil {
		t.Fatal(err)
	}
	for _, page := range []struct {
		name string
		run  func(http.ResponseWriter, *http.Request)
		path string
	}{
		{"list", rt.serveModerationUsers, "/server/administration/moderation/users"},
		{"detail", rt.serveModerationUser, "/server/administration/moderation/users/" + pageUser.ID},
	} {
		t.Run(page.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, page.path, nil)
			if page.name == "detail" {
				request.SetPathValue("id", pageUser.ID)
			}
			response := httptest.NewRecorder()
			page.run(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("render returned %d: %s", response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), "j***e@e***.invalid") {
				t.Fatal("rendered page does not show the masked email")
			}
			if strings.Contains(response.Body.String(), "johndoe@example.invalid") {
				t.Fatal("rendered page exposed the full email address")
			}
		})
	}
}

func TestModerationAPIsRenderMaskedEmail(t *testing.T) {
	rt := newTestRouter(t)
	apiUser := &store.User{Username: "moderationapi", Email: "johndoe@example.invalid", PasswordHash: "hash", Role: "user", Status: "active", EmailVerified: true}
	if err := rt.db.CreateUser(apiUser); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []struct {
		name string
		hand func(http.ResponseWriter, *http.Request)
		path string
	}{
		{"list", rt.getModerationUsersAPI, "/api/v1/server/admin/moderation/users"},
		{"detail", rt.getModerationUserAPI, "/api/v1/server/admin/moderation/users/" + apiUser.ID},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, endpoint.path, nil)
			if endpoint.name == "detail" {
				request.SetPathValue("id", apiUser.ID)
			}
			response := httptest.NewRecorder()
			endpoint.hand(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("API returned %d: %s", response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), "j***e@e***.invalid") {
				t.Fatal("API response does not show the masked email")
			}
			if strings.Contains(response.Body.String(), "johndoe@example.invalid") {
				t.Fatal("API response exposed the full email address")
			}
		})
	}
}

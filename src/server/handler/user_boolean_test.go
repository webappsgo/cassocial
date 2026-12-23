package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestSaveProfileFormRejectsInvalidBooleanValues(t *testing.T) {
	rt := newTestRouter(t)
	for _, form := range []url.Values{
		{"is_public": {"maybe"}, "show_usernames": {"on"}},
		{"is_public": {"on"}, "show_usernames": {"maybe"}},
	} {
		request := httptest.NewRequest(http.MethodPost, "/users/profiles/new", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetPathValue("id", "new")
		request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "boolean-user"))
		response := httptest.NewRecorder()
		rt.saveProfileForm(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("form %q status = %d, want %d", form.Encode(), response.Code, http.StatusBadRequest)
		}
	}
}

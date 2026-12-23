package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestRotateAdminEncryptionKeyRejectsInvalidConfirmationInputs(t *testing.T) {
	rt := newTestRouter(t)
	password := "Encryption rotation test password 123!"
	hash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "encryption-rotation-admin", Username: "keyadmin", Email: "keyadmin@cassocial.invalid", PasswordHash: hash, IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		form   url.Values
		status int
	}{
		{name: "wrong password", form: url.Values{"current_password": {"wrong"}, "confirm": {"ROTATE"}, "reason": {"Routine security key rotation"}}, status: http.StatusUnauthorized},
		{name: "missing typed confirmation", form: url.Values{"current_password": {password}, "confirm": {"rotate"}, "reason": {"Routine security key rotation"}}, status: http.StatusUnprocessableEntity},
		{name: "short reason", form: url.Values{"current_password": {password}, "confirm": {"ROTATE"}, "reason": {"short"}}, status: http.StatusUnprocessableEntity},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/admin/security/encryption/rotate", strings.NewReader(test.form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
			response := httptest.NewRecorder()
			rt.rotateAdminEncryptionKey(response, request)
			if response.Code != test.status {
				t.Fatalf("rotation request returned %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

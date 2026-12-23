package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

// newTestProfileHandlers creates a ProfileHandlers backed by an in-memory SQLite database.
func newTestProfileHandlers(t *testing.T) (*ProfileHandlers, *store.DB) {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	return NewProfileHandlers(db), db
}

// withUserID adds a user ID to the request context to simulate an authenticated request.
func withUserID(r *http.Request, userID string) *http.Request {
	ctx := context.WithValue(r.Context(), server.ContextKeyUserID, userID)
	return r.WithContext(ctx)
}

// createTestUser inserts a user directly into the DB via SQL and returns its ID.
func createTestUser(t *testing.T, db *store.DB, username, email string) string {
	t.Helper()

	user := &store.User{Username: username, Email: email, PasswordHash: "argon2id-placeholder", Role: "user", Status: "active", EmailVerified: true}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("createTestUser: create returned error: %v", err)
	}
	return user.ID
}

func createTestStoreUser(t *testing.T, db *store.DB, username, email, passwordHash, status string, verified bool) string {
	t.Helper()
	user := &store.User{Username: username, Email: email, PasswordHash: passwordHash, Role: "user", Status: status, EmailVerified: verified}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("createTestStoreUser: %v", err)
	}
	return user.ID
}

func testProfileUserID(t *testing.T, db *store.DB, profileID string) string {
	t.Helper()
	var userID string
	if err := db.QueryRowR(`SELECT user_id FROM profiles WHERE id = ?`, profileID).Scan(&userID); err != nil {
		t.Fatalf("read profile owner %s: %v", profileID, err)
	}
	return userID
}

// createTestProfile inserts a profile for the given user and returns the profile ID.
func createTestProfile(t *testing.T, h *ProfileHandlers, userID, slug string) string {
	t.Helper()

	body := map[string]interface{}{
		"slug":         slug,
		"display_name": "Test Profile",
		"is_public":    true,
	}
	data, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/profiles", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req = withUserID(req, userID)

	rr := httptest.NewRecorder()
	h.CreateProfile(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("createTestProfile: CreateProfile returned %d, want %d; body: %s",
			rr.Code, http.StatusCreated, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("createTestProfile: failed to decode response: %v", err)
	}
	id, _ := resp["id"].(string)
	return id
}

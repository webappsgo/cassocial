package handler

import (
	"encoding/json"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAccountUserJSONPreservesStoredIDShape(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	user := &store.User{Username: "accountshape", Email: "shape@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	response, err := accountRecordJSON(db, "user", user.ID, map[string]any{"id": user.ID})
	if err != nil {
		t.Fatalf("serialize account: %v", err)
	}
	encoded, err := json.Marshal(response["id"])
	if err != nil {
		t.Fatalf("encode account ID: %v", err)
	}
	if string(encoded) != user.ID {
		t.Fatalf("fresh account ID JSON = %s, want numeric %s", encoded, user.ID)
	}
}

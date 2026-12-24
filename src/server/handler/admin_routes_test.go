package handler

import (
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestValidateAdminRoute(t *testing.T) {
	tests := []struct {
		path    string
		wantErr bool
	}{
		{path: ""},
		{path: "/"},
		{path: "/settings"},
		{path: "/security/reports/{tracking_id}"},
		{path: "/{admin_username}/profile"},
		{path: "/misc", wantErr: true},
		{path: "/config/settings", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			err := validateAdminRoute(test.path)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateAdminRoute(%q) error = %v, wantErr %t", test.path, err, test.wantErr)
			}
		})
	}
}

func TestMigrateAdminSectionUsernameConflicts(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "route-section-admin", Username: "services", Email: "services@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	occupied := &store.ServerAdmin{ID: "route-section-admin-one", Username: "Services1", Email: "services1@cassocial.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServerAdmin(occupied); err != nil {
		t.Fatal(err)
	}
	sessions, err := server.NewPersistentSessionManager(0, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	session, err := sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateAdminSectionUsernameConflicts(db); err != nil {
		t.Fatal(err)
	}
	renamed, err := db.GetServerAdminByID(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if renamed.Username != "services2" {
		t.Fatalf("migrated admin username = %q, want %q", renamed.Username, "services2")
	}
	updatedSession, err := sessions.GetTypedSession(session.CookieToken, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if updatedSession.Username != renamed.Username {
		t.Fatalf("session username = %q, want %q", updatedSession.Username, renamed.Username)
	}
}

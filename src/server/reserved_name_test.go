package server

import "testing"

func TestIsReservedName(t *testing.T) {
	for _, name := range []string{"admin", "ADMINISTRATOR", "admin12", "root2", "@administrator", "ａｄｍｉｎ", "_internal", ".well-known", "photo.jpg", "security.txt"} {
		if !IsReservedName(name) {
			t.Errorf("IsReservedName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"steward", "administer", "rooted", "person1", "hello-world"} {
		if IsReservedName(name) {
			t.Errorf("IsReservedName(%q) = true, want false", name)
		}
	}
}

func TestIsBlockedUsername(t *testing.T) {
	for _, name := range []string{"support", "news-admin-team", "unverified", "ｃａｓｓｏｃｉａｌ", "@readonly"} {
		if !IsBlockedUsername(name, []string{"readonly"}) {
			t.Errorf("IsBlockedUsername(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"steward", "person1", "hello-world"} {
		if IsBlockedUsername(name, nil) {
			t.Errorf("IsBlockedUsername(%q) = true, want false", name)
		}
	}
}

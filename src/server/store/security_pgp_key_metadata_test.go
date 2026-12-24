package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSetSecurityPGPPublishedKeyserversUpdatesCurrentFingerprint(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure test schema: %v", err)
	}
	created := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	if err := db.StoreSecurityPGPKeyMetadata(SecurityPGPKeyMetadata{Fingerprint: "AABB", CreatedAt: created}); err != nil {
		t.Fatalf("store initial PGP metadata: %v", err)
	}
	publishedAt := created.Add(time.Minute)
	if err := db.SetSecurityPGPPublishedKeyservers("aabb", []SecurityPGPPublishedKeyserver{
		{Host: "keys.example.test", PublishedAt: publishedAt},
		{Host: "keys2.example.test", PublishedAt: publishedAt.Add(time.Minute)},
	}); err != nil {
		t.Fatalf("set published keyservers: %v", err)
	}
	metadata, err := db.GetSecurityPGPKeyMetadata()
	if err != nil {
		t.Fatalf("read PGP metadata: %v", err)
	}
	var keyservers []SecurityPGPPublishedKeyserver
	if err := json.Unmarshal([]byte(metadata.KeyserversPublished), &keyservers); err != nil {
		t.Fatalf("decode published keyservers: %v", err)
	}
	if len(keyservers) != 2 || keyservers[0].Host != "keys.example.test" || !keyservers[0].PublishedAt.Equal(publishedAt) || keyservers[1].Host != "keys2.example.test" {
		t.Fatalf("published keyservers = %v", keyservers)
	}
	if err := db.SetSecurityPGPPublishedKeyservers("CCDD", []SecurityPGPPublishedKeyserver{{Host: "keys.example.test", PublishedAt: publishedAt}}); err == nil {
		t.Fatal("updated publication state for a different fingerprint")
	}
}

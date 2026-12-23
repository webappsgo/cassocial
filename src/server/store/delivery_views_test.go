package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDeliveryViewIsEncryptedOwnerBoundAndSingleUse(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	cookie, err := db.CreateDeliveryView(ctx, "admin", "42", "/server/admin/nodes/add", "node_secret_value", key, now)
	if err != nil {
		t.Fatalf("create delivery view: %v", err)
	}
	if len(cookie) != 43 {
		t.Fatalf("opaque cookie length = %d, want 43", len(cookie))
	}
	var encrypted string
	if err := db.QueryRowR(`SELECT value_enc FROM delivery_views WHERE id_hash = ?`, deliveryViewIDHash(cookie)).Scan(&encrypted); err != nil {
		t.Fatalf("read delivery view storage: %v", err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") || strings.Contains(encrypted, "node_secret_value") {
		t.Fatalf("delivery value was not encrypted at rest: %q", encrypted)
	}
	if value, found, err := db.ConsumeDeliveryView(ctx, cookie, "admin", "43", "/server/admin/nodes/add", key, now); err != nil || found || value != "" {
		t.Fatalf("other owner consumed delivery view: value=%q found=%t error=%v", value, found, err)
	}
	if value, found, err := db.ConsumeDeliveryView(ctx, cookie, "admin", "42", "/server/admin/nodes/add/other", key, now); err != nil || found || value != "" {
		t.Fatalf("other page consumed delivery view: value=%q found=%t error=%v", value, found, err)
	}
	value, found, err := db.ConsumeDeliveryView(ctx, cookie, "admin", "42", "/server/admin/nodes/add", key, now)
	if err != nil || !found || value != "node_secret_value" {
		t.Fatalf("consume delivery view: value=%q found=%t error=%v", value, found, err)
	}
	if value, found, err := db.ConsumeDeliveryView(ctx, cookie, "admin", "42", "/server/admin/nodes/add", key, now); err != nil || found || value != "" {
		t.Fatalf("delivery view was consumed more than once: value=%q found=%t error=%v", value, found, err)
	}
}

func TestDeliveryViewConcurrentConsumptionHasOneWinner(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	cookie, err := db.CreateDeliveryView(ctx, "user", "51", "/users/tokens", "usr_one_time_secret", key, now)
	if err != nil {
		t.Fatalf("create delivery view: %v", err)
	}
	var wait sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, found, err := db.ConsumeDeliveryView(ctx, cookie, "user", "51", "/users/tokens", key, now)
			if err != nil {
				t.Errorf("consume delivery view: %v", err)
				return
			}
			if found {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wait.Wait()
	if winners != 1 {
		t.Fatalf("concurrent delivery view winners = %d, want 1", winners)
	}
}

func TestDeliveryViewExpiryAndInputValidation(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	cookie, err := db.CreateDeliveryView(ctx, "admin", "42", "/server/admin/nodes/add", "node_secret_value", key, now.Add(-deliveryViewLifetime-time.Second))
	if err != nil {
		t.Fatalf("create expired delivery view: %v", err)
	}
	if value, found, err := db.ConsumeDeliveryView(ctx, cookie, "admin", "42", "/server/admin/nodes/add", key, now); err != nil || found || value != "" {
		t.Fatalf("expired delivery view consumed: value=%q found=%t error=%v", value, found, err)
	}
	deleted, err := db.DeleteExpiredDeliveryViews(ctx, now)
	if err != nil || deleted != 1 {
		t.Fatalf("expired delivery cleanup = %d, %v; want 1, nil", deleted, err)
	}
	if _, err := db.CreateDeliveryView(ctx, "service", "42", "/server/admin/nodes/add", "secret", key, now); err == nil {
		t.Fatal("delivery view accepted an unsupported owner type")
	}
	if _, err := db.CreateDeliveryView(ctx, "admin", "42", "https://example.com/", "secret", key, now); err == nil {
		t.Fatal("delivery view accepted an absolute page URL")
	}
	if _, found, err := db.ConsumeDeliveryView(ctx, "bad-cookie", "admin", "42", "/server/admin/nodes/add", key, now); err != nil || found {
		t.Fatalf("invalid cookie should not be an operational error: %v", err)
	}
}

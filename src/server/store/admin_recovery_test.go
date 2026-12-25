package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestClusterPrimaryAdminRecoveryMarkerAndClaimLifecycle(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`CREATE TABLE srv_cluster_state (
		key TEXT NOT NULL,
		node_id TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatalf("create cluster state test table: %v", err)
	}
	ctx := context.Background()
	marker := PrimaryAdminRecoveryMarker{Scope: "credentials", Hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", ReplacesRestore: true}
	if err := db.SetPrimaryAdminRecoveryMarker(ctx, marker); err != nil {
		t.Fatalf("set recovery marker: %v", err)
	}
	loaded, err := db.GetPrimaryAdminRecoveryMarker()
	if err != nil || *loaded != marker {
		t.Fatalf("loaded recovery marker = %+v, %v", loaded, err)
	}
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	claimed, err := db.TryClaimPrimaryAdminRecovery(ctx, "request-one", now)
	if err != nil || !claimed {
		t.Fatalf("initial recovery claim = %t, %v", claimed, err)
	}
	claimed, err = db.TryClaimPrimaryAdminRecovery(ctx, "request-two", now.Add(time.Second))
	if err != nil || claimed {
		t.Fatalf("concurrent recovery claim = %t, %v; want rejection", claimed, err)
	}
	renewed, err := db.RenewPrimaryAdminRecoveryClaim(ctx, "request-one", now.Add(4*time.Minute))
	if err != nil || !renewed {
		t.Fatalf("active recovery claim renewal = %t, %v; want success", renewed, err)
	}
	claimed, err = db.TryClaimPrimaryAdminRecovery(ctx, "request-two", now.Add(8*time.Minute))
	if err != nil || claimed {
		t.Fatalf("renewed recovery claim takeover = %t, %v; want rejection", claimed, err)
	}
	claimed, err = db.TryClaimPrimaryAdminRecovery(ctx, "request-two", now.Add(10*time.Minute))
	if err != nil || !claimed {
		t.Fatalf("expired recovery claim takeover = %t, %v", claimed, err)
	}
	renewed, err = db.RenewPrimaryAdminRecoveryClaim(ctx, "request-one", now.Add(10*time.Minute))
	if err != nil || renewed {
		t.Fatalf("lost recovery claim renewal = %t, %v; want rejection", renewed, err)
	}
	if err := db.ReleasePrimaryAdminRecoveryClaim(ctx, "request-one"); err != nil {
		t.Fatalf("old claim release: %v", err)
	}
	state, err := db.GetClusterState("recovery.claim", "")
	if err != nil {
		t.Fatalf("read current recovery claim: %v", err)
	}
	var claim primaryAdminRecoveryClaim
	if err := json.Unmarshal(state.Value, &claim); err != nil || claim.RequestID != "request-two" {
		t.Fatalf("stale takeover claim = %+v, %v", claim, err)
	}
	if err := db.DeletePrimaryAdminRecoveryMarkerWithClaim(ctx, "request-one", now.Add(10*time.Minute)); err == nil {
		t.Fatal("stale claim owner removed the recovery marker")
	}
	if err := db.DeletePrimaryAdminRecoveryMarkerWithClaim(ctx, "request-two", now.Add(10*time.Minute)); err != nil {
		t.Fatalf("current claim owner could not complete recovery: %v", err)
	}
	if _, err := db.GetPrimaryAdminRecoveryMarker(); err == nil {
		t.Fatal("recovery marker remains after fenced deletion")
	}
	if err := db.ReleasePrimaryAdminRecoveryClaim(ctx, "request-two"); err != nil {
		t.Fatalf("current claim release: %v", err)
	}
}

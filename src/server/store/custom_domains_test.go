package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestCustomDomainSchemaAndLifecycle(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.December, 21, 12, 0, 0, 0, time.UTC)
	domain, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, 7, " Example.COM ", true, false, "user", sql.NullInt64{Int64: 7, Valid: true}, now)
	if err != nil {
		t.Fatalf("CreateCustomDomain: %v", err)
	}
	if domain.ID <= 0 || domain.Domain != "example.com" || len(domain.VerificationToken) != 64 {
		t.Fatalf("created domain has unexpected values: %#v", domain)
	}
	if domain.Status != "pending" || domain.VerificationStatus != "pending" || domain.SSLStatus != "none" {
		t.Fatalf("created domain has unexpected state: %#v", domain)
	}

	listed, err := db.ListCustomDomainsForOwner(CustomDomainOwnerUser, 7)
	if err != nil {
		t.Fatalf("ListCustomDomainsForOwner: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != domain.ID || listed[0].Domain != domain.Domain {
		t.Fatalf("unexpected owner listing: %#v", listed)
	}

	if err := db.RecordCustomDomainVerification(context.Background(), domain.ID, true, now.Add(time.Minute)); err != nil {
		t.Fatalf("RecordCustomDomainVerification: %v", err)
	}
	active, err := db.GetActiveCustomDomain("EXAMPLE.COM")
	if err != nil {
		t.Fatalf("GetActiveCustomDomain: %v", err)
	}
	if active.VerificationStatus != "verified" || active.Status != "active" || !active.VerifiedAt.Valid || active.CheckCount != 1 {
		t.Fatalf("verification update was not persisted: %#v", active)
	}

	if err := db.DeleteCustomDomain(context.Background(), domain.ID, "user", sql.NullInt64{Int64: 7, Valid: true}, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("DeleteCustomDomain: %v", err)
	}
	if _, err := db.GetCustomDomainByID(domain.ID); err != sql.ErrNoRows {
		t.Fatalf("GetCustomDomainByID after deletion error = %v, want sql.ErrNoRows", err)
	}
	rows, err := db.QueryR(`SELECT domain_id, domain_name, action FROM custom_domain_audit WHERE domain_name = ? ORDER BY id`, domain.Domain)
	if err != nil {
		t.Fatalf("query custom domain audit: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var events []struct {
		id     sql.NullInt64
		name   string
		action string
	}
	for rows.Next() {
		var event struct {
			id     sql.NullInt64
			name   string
			action string
		}
		if err := rows.Scan(&event.id, &event.name, &event.action); err != nil {
			t.Fatalf("scan custom domain audit: %v", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read custom domain audit: %v", err)
	}
	if len(events) != 3 || events[0].action != "created" || events[1].action != "verified" || events[2].action != "deleted" {
		t.Fatalf("unexpected retained audit events: %#v", events)
	}
	for index, event := range events {
		if event.name != domain.Domain {
			t.Errorf("audit event %d domain name = %q", index, event.name)
		}
		if event.id.Valid {
			t.Errorf("audit event %d retained domain ID after deletion: %d", index, event.id.Int64)
		}
	}
}

func TestCustomDomainAdminListingAndStatusAudit(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.December, 21, 12, 0, 0, 0, time.UTC)
	domain, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, 7, "admin.example.com", false, false, "user", 7, now)
	if err != nil {
		t.Fatalf("CreateCustomDomain: %v", err)
	}
	page, err := db.ListCustomDomains(1, 0)
	if err != nil || len(page) != 1 || page[0].ID != domain.ID {
		t.Fatalf("ListCustomDomains() = %#v, %v", page, err)
	}
	if err := db.SetCustomDomainStatus(context.Background(), domain.ID, "suspended", "abuse report", 9, now.Add(time.Minute)); err != nil {
		t.Fatalf("suspend custom domain: %v", err)
	}
	suspended, err := db.GetCustomDomainByID(domain.ID)
	if err != nil || suspended.Status != "suspended" || !suspended.SuspendedReason.Valid || suspended.SuspendedReason.String != "abuse report" {
		t.Fatalf("suspended domain = %#v, %v", suspended, err)
	}
	if err := db.SetCustomDomainStatus(context.Background(), domain.ID, "active", "", 9, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("unsuspend custom domain: %v", err)
	}
	active, err := db.GetCustomDomainByID(domain.ID)
	if err != nil || active.Status != "active" || active.SuspendedReason.Valid {
		t.Fatalf("active domain = %#v, %v", active, err)
	}
	rows, err := db.QueryR(`SELECT action, details FROM custom_domain_audit WHERE domain_id = ? ORDER BY id`, domain.ID)
	if err != nil {
		t.Fatalf("query domain audit: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var actions []string
	for rows.Next() {
		var action string
		var details sql.NullString
		if err := rows.Scan(&action, &details); err != nil {
			t.Fatal(err)
		}
		if action == "suspended" && !details.Valid {
			t.Fatal("status audit is missing details")
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(actions) != 3 || actions[1] != "suspended" || actions[2] != "suspended" {
		t.Fatalf("audit actions = %v", actions)
	}
}

func TestCustomDomainSchemaLivesInUsersDatabase(t *testing.T) {
	db := newTestDB(t)
	domainRows, err := db.userWrite.Query(`SELECT id FROM custom_domains`)
	if err != nil {
		t.Fatalf("custom_domains missing from users database: %v", err)
	}
	if err := domainRows.Close(); err != nil {
		t.Fatalf("close custom_domains schema query: %v", err)
	}
	auditRows, err := db.userWrite.Query(`SELECT id FROM custom_domain_audit`)
	if err != nil {
		t.Fatalf("custom_domain_audit missing from users database: %v", err)
	}
	if err := auditRows.Close(); err != nil {
		t.Fatalf("close custom_domain_audit schema query: %v", err)
	}
	serverRows, err := db.writeDB.Query(`SELECT id FROM custom_domains`)
	if err == nil {
		_ = serverRows.Close()
		t.Fatal("custom_domains unexpectedly exists in server database")
	}
	var ownerIDType string
	rows, err := db.userWrite.Query(`PRAGMA table_info(custom_domains)`)
	if err != nil {
		t.Fatalf("inspect custom_domains owner key type: %v", err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			t.Fatalf("scan custom_domains schema: %v", err)
		}
		if name == "owner_id" {
			ownerIDType = dataType
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close custom_domains schema inspection: %v", err)
	}
	if ownerIDType != "INTEGER" {
		t.Fatalf("owner_id type = %q, want INTEGER for the fresh account-key schema", ownerIDType)
	}
	userID := createAccountIDTestUser(t, db, "", "domainowner", "domainowner@example.invalid", "hash")
	if _, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, userID, "fresh.example.com", false, false, "user", userID, time.Now().UTC()); err != nil {
		t.Fatalf("CreateCustomDomain with generated owner key: %v", err)
	}
}

func TestCreateCustomDomainRejectsInvalidOwner(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.CreateCustomDomain(context.Background(), "admin", 7, "example.com", false, false, "admin", sql.NullInt64{}, time.Time{}); err != ErrInvalidCustomDomain {
		t.Fatalf("CreateCustomDomain error = %v, want ErrInvalidCustomDomain", err)
	}
	if _, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, 0, "example.com", false, false, "user", sql.NullInt64{}, time.Time{}); err != ErrInvalidCustomDomain {
		t.Fatalf("CreateCustomDomain invalid owner ID error = %v", err)
	}
	if _, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, 7, "", false, false, "user", sql.NullInt64{}, time.Time{}); err != ErrInvalidCustomDomain {
		t.Fatalf("CreateCustomDomain empty domain error = %v", err)
	}
}

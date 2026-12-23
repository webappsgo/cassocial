package store

import (
	"database/sql"
	"testing"
	"time"
)

func TestConsumeCaptchaChallengeDeletesChallengeAtomically(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("EnsurePublicSecuritySchema: %v", err)
	}
	now := time.Now().UTC()
	if err := db.CreateCaptchaChallenge("challenge-once", "answer-hash", now.Add(10*time.Minute)); err != nil {
		t.Fatalf("CreateCaptchaChallenge: %v", err)
	}

	got, err := db.ConsumeCaptchaChallenge("challenge-once", now)
	if err != nil {
		t.Fatalf("ConsumeCaptchaChallenge: %v", err)
	}
	if got != "answer-hash" {
		t.Fatalf("ConsumeCaptchaChallenge() = %q, want answer hash", got)
	}
	if _, err := db.ConsumeCaptchaChallenge("challenge-once", now); err != sql.ErrNoRows {
		t.Fatalf("second ConsumeCaptchaChallenge error = %v, want sql.ErrNoRows", err)
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM captcha_challenges WHERE id = ?`, "challenge-once").Scan(&count); err != nil {
		t.Fatalf("count consumed challenge: %v", err)
	}
	if count != 0 {
		t.Fatalf("consumed challenge rows = %d, want 0", count)
	}
}

func TestDeleteExpiredSecurityReportsKeepsOpenAndRetainedReports(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("EnsurePublicSecuritySchema: %v", err)
	}
	now := time.Now().UTC()
	reports := []struct {
		id       string
		closedAt *time.Time
	}{
		{id: "sec_expired", closedAt: timePtr(now.AddDate(0, 0, -366))},
		{id: "sec_retained", closedAt: timePtr(now.AddDate(0, 0, -300))},
		{id: "sec_open"},
	}
	for _, report := range reports {
		if err := db.StoreSecurityReport(report.id, 1, "low", "component", "aes-256-gcm", []byte("ciphertext"), nil, "en", "no", "", false, "hash", now); err != nil {
			t.Fatalf("StoreSecurityReport(%s): %v", report.id, err)
		}
		if report.closedAt != nil {
			if _, err := db.ExecR(`UPDATE security_reports SET closed_at = ? WHERE tracking_id = ?`, report.closedAt.Unix(), report.id); err != nil {
				t.Fatalf("set closed_at for %s: %v", report.id, err)
			}
		}
	}
	if err := db.DeleteExpiredSecurityReports(now.AddDate(0, 0, -365)); err != nil {
		t.Fatalf("DeleteExpiredSecurityReports: %v", err)
	}
	for _, want := range []struct {
		id      string
		present bool
	}{{"sec_expired", false}, {"sec_retained", true}, {"sec_open", true}} {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = ?`, want.id).Scan(&count); err != nil {
			t.Fatalf("count report %s: %v", want.id, err)
		}
		if got := count == 1; got != want.present {
			t.Errorf("report %s present = %t, want %t", want.id, got, want.present)
		}
	}
}

func TestStoreSecurityReportPersistsEncryptionAlgorithmAndResearcherLocale(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("EnsurePublicSecuritySchema: %v", err)
	}
	if err := db.StoreSecurityReport("sec_0011223344556677", 7, "high", "api", "pgp", []byte("ciphertext"), []byte("contact-ciphertext"), "fr", "handle", "researcher", true, "token-hash", time.Now().UTC()); err != nil {
		t.Fatalf("StoreSecurityReport: %v", err)
	}
	var algorithm, language string
	var cveRequested bool
	if err := db.QueryRowR(`SELECT body_alg,researcher_language,cve_requested FROM security_reports WHERE tracking_id = ?`, "sec_0011223344556677").Scan(&algorithm, &language, &cveRequested); err != nil {
		t.Fatalf("read persisted report metadata: %v", err)
	}
	if algorithm != "pgp" || language != "fr" || !cveRequested {
		t.Fatalf("report metadata=(%q,%q,%t), want (pgp,fr,true)", algorithm, language, cveRequested)
	}
}

func timePtr(value time.Time) *time.Time {
	return &value
}

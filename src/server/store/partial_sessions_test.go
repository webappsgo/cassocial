package store

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPartialSessionIsHashedAndConsumedOnce(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA schema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	token := "partial-session-secret"
	expires := now.Add(5 * time.Minute)
	user := &User{Username: "partialowner", Email: "partialowner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := db.CreatePartialSession(token, "user", user.ID, expires); err != nil {
		t.Fatalf("create partial session: %v", err)
	}
	var persistedHash string
	ownerID, err := db.AccountIDArg("user", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowR(`SELECT token_hash FROM partial_sessions WHERE user_id = ?`, ownerID).Scan(&persistedHash); err != nil {
		t.Fatalf("read partial session hash: %v", err)
	}
	if persistedHash == token || persistedHash != partialSessionHash(token) {
		t.Fatalf("stored partial token hash = %q", persistedHash)
	}
	session, err := db.GetPartialSession(token, now)
	if err != nil || session.UserType != "user" || session.UserID != user.ID || !session.Expires.Equal(expires) {
		t.Fatalf("get partial session = %#v, err=%v", session, err)
	}
	consumed, err := db.ConsumePartialSession(token, now)
	if err != nil || consumed.UserID != session.UserID {
		t.Fatalf("consume partial session = %#v, err=%v", consumed, err)
	}
	if _, err := db.ConsumePartialSession(token, now); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("replayed partial session error = %v", err)
	}
}

func TestEnsureMFACredentialSchemaMigratesLegacyBackupCodes(t *testing.T) {
	db := newTestDB(t)
	user := &User{Username: "legacybackupowner", Email: "legacybackupowner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if _, err := db.userWrite.Exec(`CREATE TABLE two_factor_backup_codes (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		code_hash TEXT NOT NULL,
		used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	)`); err != nil {
		t.Fatalf("create legacy backup-code table: %v", err)
	}
	usedAt := time.Now().UTC().Truncate(time.Second)
	createdAt := usedAt.Add(-time.Hour)
	for _, code := range []struct {
		id     string
		hash   string
		usedAt any
	}{{"unused", hashToken("unused-code"), nil}, {"used", hashToken("used-code"), usedAt}} {
		if _, err := db.userWrite.Exec(`INSERT INTO two_factor_backup_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, ?, ?)`, code.id, user.ID, code.hash, code.usedAt, createdAt); err != nil {
			t.Fatalf("insert legacy backup code %q: %v", code.id, err)
		}
	}
	for range 2 {
		if err := db.EnsureMFACredentialSchema(); err != nil {
			t.Fatalf("migrate legacy backup codes: %v", err)
		}
	}
	ownerID := accountTestID(t, db, "user", user.ID)
	var total, used int
	if err := db.QueryRowR(`SELECT COUNT(*), SUM(CASE WHEN used_at IS NOT NULL THEN 1 ELSE 0 END) FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND set_id = 'legacy'`, ownerID).Scan(&total, &used); err != nil {
		t.Fatalf("inspect migrated recovery keys: %v", err)
	}
	if total != 2 || used != 1 {
		t.Fatalf("migrated total=%d used=%d, want total=2 used=1", total, used)
	}
	var retained int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM two_factor_backup_codes`).Scan(&retained); err != nil || retained != 2 {
		t.Fatalf("legacy rows retained=%d err=%v, want 2", retained, err)
	}
}

func TestPartialSessionRejectsExpiredToken(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA schema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.CreatePartialSession("expired-secret", "admin", "19", now.Add(time.Second)); err != nil {
		t.Fatalf("create partial session: %v", err)
	}
	if _, err := db.GetPartialSession("expired-secret", now.Add(2*time.Second)); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("expired partial session error = %v", err)
	}
}

func TestPartialSessionConcurrentConsumptionHasOneWinner(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA schema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	user := &User{Username: "concurrentowner", Email: "concurrentowner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := db.CreatePartialSession("concurrent-partial", "user", user.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("create partial session: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, err := db.ConsumePartialSession("concurrent-partial", now)
			results <- err
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("successful concurrent consumes = %d, want exactly one", winners)
	}
}

func TestPartialSessionConsumeRejectsExpiredToken(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA schema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	user := &User{Username: "expiryowner", Email: "expiryowner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := db.CreatePartialSession("expire-before-consume", "user", user.ID, now.Add(time.Second)); err != nil {
		t.Fatalf("create partial session: %v", err)
	}
	if _, err := db.ConsumePartialSession("expire-before-consume", now.Add(2*time.Second)); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("expired consume error = %v, want ErrPartialSessionInvalid", err)
	}
}

func TestPartialSessionRecoveryConsumptionIsAtomic(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureMFACredentialSchema(); err != nil {
		t.Fatalf("ensure MFA schema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	user := &User{Username: "atomicrecoveryowner", Email: "atomicrecoveryowner@example.invalid", PasswordHash: "hash", Role: "user", Status: "active"}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	userID := user.ID
	keys := []string{
		"00000000-0001", "00000000-0002", "00000000-0003", "00000000-0004", "00000000-0005",
		"00000000-0006", "00000000-0007", "00000000-0008", "00000000-0009", "00000000-0010",
	}
	if err := db.ReplaceRecoveryKeys("user", userID, keys, now); err != nil {
		t.Fatalf("create recovery keys: %v", err)
	}
	if err := db.CreatePartialSession("recovery-partial", "user", userID, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("create partial session: %v", err)
	}
	if _, err := db.ConsumePartialSessionRecovery("recovery-partial", "user", userID, "00000000-0099", now); !errors.Is(err, ErrPartialSessionRecoveryInvalid) {
		t.Fatalf("wrong recovery key error = %v", err)
	}
	if _, err := db.GetPartialSession("recovery-partial", now); err != nil {
		t.Fatalf("wrong recovery key consumed partial session: %v", err)
	}
	remaining, err := db.ConsumePartialSessionRecovery("recovery-partial", "user", userID, keys[0], now)
	if err != nil || remaining != 9 {
		t.Fatalf("consume valid recovery key returned remaining=%d err=%v", remaining, err)
	}
	if _, err := db.ConsumePartialSessionRecovery("recovery-partial", "user", userID, keys[1], now); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("replayed recovery partial session error = %v", err)
	}
}

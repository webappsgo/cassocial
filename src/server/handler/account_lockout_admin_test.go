package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func TestLockedAccountAPIListAndUnlock(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "locked-api-user", "locked-api-user@example.invalid")
	policy := store.AccountLockoutPolicy{
		SoftAttempts: 1, SoftWindow: time.Minute, SoftDuration: time.Minute,
		HardAttempts: 2, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 3, PermanentWindow: 24 * time.Hour,
	}
	if _, err := rt.db.RecordAccountLoginFailure(context.Background(), "user", userID, time.Now().UTC(), policy); err != nil {
		t.Fatalf("record account failure: %v", err)
	}
	rt.cfg.Server.Security.AccountLockout.PermanentLockAttempts = policy.PermanentAttempts
	list := httptest.NewRecorder()
	rt.listLockedAccounts(list, httptest.NewRequest(http.MethodGet, "/", nil))
	if list.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", list.Code, list.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Accounts []struct {
				Kind        string     `json:"kind"`
				ID          string     `json:"id"`
				LockedUntil *time.Time `json:"locked_until"`
			} `json:"accounts"`
		} `json:"data"`
	}
	if err := json.NewDecoder(list.Body).Decode(&response); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if !response.OK || len(response.Data.Accounts) != 1 || response.Data.Accounts[0].Kind != "user" || response.Data.Accounts[0].ID != userID || response.Data.Accounts[0].LockedUntil == nil {
		t.Fatalf("list response = %#v", response)
	}

	unlock := httptest.NewRequest(http.MethodDelete, "/", nil)
	unlock.SetPathValue("kind", "user")
	unlock.SetPathValue("id", userID)
	result := httptest.NewRecorder()
	rt.unlockAccount(result, unlock)
	if result.Code != http.StatusNoContent {
		t.Fatalf("unlock status=%d body=%s", result.Code, result.Body.String())
	}
	state, err := rt.db.AccountLoginLockout("user", userID, policy.PermanentAttempts)
	if err != nil || state.FailedAttempts != 0 || state.LockedUntil != nil {
		t.Fatalf("state after unlock = %#v, err=%v", state, err)
	}
}

func TestLockedAccountPathsRequireDecimalIntegerIDs(t *testing.T) {
	for _, rawID := range []string{"", "0", "-1", "+1", "1.0", "1x", " 1", "9223372036854775808"} {
		if _, _, err := parseLockedAccountPath("user", rawID); err == nil {
			t.Errorf("parseLockedAccountPath(%q) unexpectedly succeeded", rawID)
		}
	}
	if _, _, err := parseLockedAccountPath("service", "1"); err == nil {
		t.Fatal("unsupported account kind unexpectedly succeeded")
	}
	if _, _, err := parseLockedAccountPath("user", "42"); err != nil {
		t.Fatalf("valid account path rejected: %v", err)
	}
}

func TestLockedAccountsPageRendersUnlockForm(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "locked-page-user", "locked-page-user@example.invalid")
	data := lockedAccountsPageData{
		BaseTemplateData: newBaseData(rt, httptest.NewRequest(http.MethodGet, "/", nil)),
		Accounts:         []store.LockedAccount{{Kind: "user", ID: userID}},
	}
	if err := initTemplates(); err != nil {
		t.Fatalf("initialize templates: %v", err)
	}
	var output strings.Builder
	if err := templateCache["admin_locked_accounts"].ExecuteTemplate(&output, "admin", data); err != nil {
		t.Fatalf("render locked accounts page: %v", err)
	}
	for _, want := range []string{"admin.locked_accounts.title", "locked-accounts/user/", "/unlock", "csrf_token"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("rendered page missing %q", want)
		}
	}
}

package store

import (
	"context"
	"strings"
	"testing"
)

func TestRateLimitCounterSnapshotRoundTripAndPrune(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initialize schema: %v", err)
	}

	initial := []RateLimitCounter{
		{Key: "read:192.0.2.1", Count: 8, PrevCount: 3, WindowStart: 100, UpdatedAt: 110},
		{Key: "write:192.0.2.1", Count: 2, PrevCount: 0, WindowStart: 200, UpdatedAt: 210},
	}
	if err := db.SaveRateLimitCounters(context.Background(), initial, 50); err != nil {
		t.Fatalf("save initial counters: %v", err)
	}

	updated := []RateLimitCounter{
		{Key: "read:192.0.2.1", Count: 9, PrevCount: 4, WindowStart: 300, UpdatedAt: 310},
	}
	if err := db.SaveRateLimitCounters(context.Background(), updated, 150); err != nil {
		t.Fatalf("save updated counters: %v", err)
	}

	counters, err := db.LoadRateLimitCounters(150, 100)
	if err != nil {
		t.Fatalf("load counters: %v", err)
	}
	want := []RateLimitCounter{updated[0], initial[1]}
	if len(counters) != len(want) || counters[0] != want[0] || counters[1] != want[1] {
		t.Fatalf("loaded counters = %#v, want %#v", counters, want)
	}
	limited, err := db.LoadRateLimitCounters(150, 1)
	if err != nil || len(limited) != 1 || limited[0] != updated[0] {
		t.Fatalf("bounded load = %#v, %v; want newest counter %#v", limited, err, updated[0])
	}
}

func TestRateLimitCounterSaveRollsBackOnWriteFailure(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initialize schema: %v", err)
	}

	prior := RateLimitCounter{Key: "read:192.0.2.2", Count: 2, WindowStart: 100, UpdatedAt: 110}
	if err := db.SaveRateLimitCounters(context.Background(), []RateLimitCounter{prior}, 0); err != nil {
		t.Fatalf("save prior counter: %v", err)
	}
	if _, err := db.ExecR(`CREATE TRIGGER fail_rate_limit_snapshot BEFORE INSERT ON rate_limits WHEN NEW.key = 'fail' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}

	changed := RateLimitCounter{Key: prior.Key, Count: 20, WindowStart: 200, UpdatedAt: 210}
	err = db.SaveRateLimitCounters(context.Background(), []RateLimitCounter{changed, {Key: "fail", Count: 1, WindowStart: 200, UpdatedAt: 210}}, 0)
	if err == nil {
		t.Fatal("save with failing row succeeded")
	}
	counters, loadErr := db.LoadRateLimitCounters(0, 100)
	if loadErr != nil {
		t.Fatalf("load counters after failed save: %v", loadErr)
	}
	if len(counters) != 1 || counters[0] != prior {
		t.Fatalf("failed snapshot changed persisted counters: %#v", counters)
	}
}

func TestRateLimitCounterUpsertUsesDriverTableAndKeySyntax(t *testing.T) {
	for _, test := range []struct {
		driver string
		want   string
		avoid  []string
	}{
		{driver: "sqlite", want: "INSERT INTO rate_limits (key,", avoid: []string{"ON DUPLICATE KEY", "MERGE "}},
		{driver: "postgres", want: "ON CONFLICT (key) DO UPDATE", avoid: []string{"ON DUPLICATE KEY", "MERGE "}},
		{driver: "mysql", want: "ON DUPLICATE KEY UPDATE", avoid: []string{"ON CONFLICT", "MERGE "}},
		{driver: "sqlserver", want: "MERGE dbo.srv_rate_limits WITH (HOLDLOCK)", avoid: []string{"ON CONFLICT", "ON DUPLICATE KEY"}},
	} {
		table := "rate_limits"
		if test.driver == "sqlserver" {
			table = "dbo.srv_rate_limits"
		}
		query := rateLimitCounterUpsertSQL(table, test.driver)
		if !strings.Contains(query, test.want) {
			t.Errorf("%s upsert %q does not contain %q", test.driver, query, test.want)
		}
		for _, fragment := range test.avoid {
			if strings.Contains(query, fragment) {
				t.Errorf("%s upsert %q contains %q", test.driver, query, fragment)
			}
		}
	}
}

func TestRateLimitCounterLoadOrdersDriverArguments(t *testing.T) {
	for _, test := range []struct {
		driver string
		want   []any
		query  string
	}{
		{driver: "sqlite", want: []any{int64(100), 50}, query: "WHERE window_start > ? ORDER BY updated_at DESC, key LIMIT ?"},
		{driver: "postgres", want: []any{int64(100), 50}, query: "WHERE window_start > ? ORDER BY updated_at DESC, key LIMIT ?"},
		{driver: "mysql", want: []any{int64(100), 50}, query: "WHERE window_start > ? ORDER BY updated_at DESC, `key` LIMIT ?"},
		{driver: "sqlserver", want: []any{50, int64(100)}, query: "TOP (?) [key]"},
	} {
		gotArgs := rateLimitCounterLoadArgs(test.driver, 100, 50)
		if len(gotArgs) != len(test.want) || gotArgs[0] != test.want[0] || gotArgs[1] != test.want[1] {
			t.Errorf("%s load args = %#v, want %#v", test.driver, gotArgs, test.want)
		}
		query := rateLimitCounterLoadSQL("rate_limits", rateLimitKeyColumn(test.driver), test.driver)
		if !strings.Contains(query, test.query) {
			t.Errorf("%s load query %q does not contain %q", test.driver, query, test.query)
		}
	}
}

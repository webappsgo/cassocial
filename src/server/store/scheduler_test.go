package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func newSchedulerStore(t *testing.T) *DB {
	t.Helper()
	db, err := Connect("sqlite", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.backupDir = t.TempDir()
	if err := db.EnsureSchema(); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSchedulerStorePersistsTaskAndHistory(t *testing.T) {
	db := newSchedulerStore(t)
	task := SchedulerTask{ID: "backup_daily", Name: "Daily Backup", TaskType: "local", Enabled: true, Schedule: "0 2 * * *", NextRun: 2_000_000_000, LastStatus: "pending"}
	if err := db.SaveSchedulerTask(task); err != nil {
		t.Fatal(err)
	}
	task.LastStatus = "running"
	task.LastRun = 1_900_000_000
	if err := db.UpdateSchedulerTaskState(task); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.ListSchedulerTasks()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].ID != task.ID || loaded[0].LastStatus != "running" || loaded[0].LastRun != task.LastRun {
		t.Fatalf("persisted scheduler task = %#v", loaded)
	}

	started := time.Unix(1_900_000_000, 0).UTC()
	runID, err := db.BeginSchedulerRun(task.ID, "node-a", started)
	if err != nil {
		t.Fatal(err)
	}
	finished := started.Add(3 * time.Second)
	run := SchedulerRun{ID: runID, TaskID: task.ID, NodeID: "node-a", StartedAt: started.Unix(), FinishedAt: finished.Unix(), Status: "success", DurationMS: 3000, RunCount: 1}
	if err := db.FinishSchedulerRun(run); err != nil {
		t.Fatal(err)
	}
	history, err := db.ListSchedulerRuns(task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Status != "success" || history[0].NodeID != "node-a" || history[0].DurationMS != 3000 {
		t.Fatalf("scheduler history = %#v", history)
	}
}

func TestSchedulerStoreLocksGlobalAndLocalTasks(t *testing.T) {
	db := newSchedulerStore(t)
	for _, task := range []SchedulerTask{
		{ID: "geoip_update", Name: "GeoIP Update", TaskType: "global", Enabled: true, Schedule: "0 3 * * 0"},
		{ID: "backup_daily", Name: "Daily Backup", TaskType: "local", Enabled: true, Schedule: "0 2 * * *"},
	} {
		if err := db.SaveSchedulerTask(task); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(2_000_000_000, 0)
	claimed, err := db.AcquireSchedulerTaskLock(context.Background(), "geoip_update", "node-a", "global", now, 5*time.Minute)
	if err != nil || !claimed {
		t.Fatalf("global lock node-a claimed=%v err=%v", claimed, err)
	}
	claimed, err = db.AcquireSchedulerTaskLock(context.Background(), "geoip_update", "node-b", "global", now, 5*time.Minute)
	if err != nil || claimed {
		t.Fatalf("global lock node-b claimed=%v err=%v; want locked", claimed, err)
	}
	claimed, err = db.AcquireSchedulerTaskLock(context.Background(), "backup_daily", "node-a", "local", now, 5*time.Minute)
	if err != nil || !claimed {
		t.Fatalf("local lock node-a claimed=%v err=%v", claimed, err)
	}
	claimed, err = db.AcquireSchedulerTaskLock(context.Background(), "backup_daily", "node-b", "local", now, 5*time.Minute)
	if err != nil || !claimed {
		t.Fatalf("local lock node-b claimed=%v err=%v; per-node locks should not contend", claimed, err)
	}
	claimed, err = db.AcquireSchedulerTaskLock(context.Background(), "backup_daily", "node-a", "local", now, 5*time.Minute)
	if err != nil || claimed {
		t.Fatalf("duplicate local lock node-a claimed=%v err=%v; want locked", claimed, err)
	}
}

func TestSchedulerStoreRecoversOnlyNodeRuns(t *testing.T) {
	db := newSchedulerStore(t)
	for _, task := range []SchedulerTask{
		{ID: "backup_daily", Name: "Daily Backup", TaskType: "local", Enabled: true, Schedule: "0 2 * * *", LastStatus: "running"},
		{ID: "geoip_update", Name: "GeoIP Update", TaskType: "global", Enabled: true, Schedule: "0 3 * * 0", LastStatus: "running"},
	} {
		if err := db.SaveSchedulerTask(task); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(2_000_000_000, 0)
	for _, row := range []struct{ task, node string }{{"backup_daily", "node-a"}, {"geoip_update", "node-b"}} {
		if _, err := db.BeginSchedulerRun(row.task, row.node, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.AcquireSchedulerTaskLock(context.Background(), "geoip_update", "node-b", "global", now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := db.RecoverSchedulerTasks("node-a", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	history, err := db.ListSchedulerRuns("backup_daily", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Status != "interrupted" {
		t.Fatalf("node-a history = %#v", history)
	}
	other, err := db.ListSchedulerRuns("geoip_update", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Status != "running" {
		t.Fatalf("node-b history changed during node-a recovery: %#v", other)
	}
}

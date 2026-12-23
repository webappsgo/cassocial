package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SchedulerTask stores the durable state for one built-in scheduled task.
type SchedulerTask struct {
	ID         string
	Name       string
	TaskType   string
	Enabled    bool
	Schedule   string
	LastRun    int64
	NextRun    int64
	LastStatus string
	LastError  string
	RunCount   int64
	FailCount  int64
	LockedBy   string
	LockedAt   int64
}

// SchedulerRun stores one execution in the scheduler's bounded history.
type SchedulerRun struct {
	ID         int64
	TaskID     string
	NodeID     string
	StartedAt  int64
	FinishedAt int64
	Status     string
	Error      string
	DurationMS int64
	RunCount   int64
	FailCount  int64
}

// ListSchedulerTasks returns durable task definitions and their last known state.
func (db *DB) ListSchedulerTasks() ([]SchedulerTask, error) {
	rows, err := db.QueryR(`SELECT id, name, task_type, enabled, schedule, last_run, next_run,
		last_status, last_error, run_count, fail_count, locked_by, locked_at
		FROM scheduler_tasks ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list scheduler tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	tasks := make([]SchedulerTask, 0)
	for rows.Next() {
		var task SchedulerTask
		var enabled int
		var lastRun, nextRun, lockedAt sql.NullInt64
		var lastStatus, lastError, lockedBy sql.NullString
		if err := rows.Scan(&task.ID, &task.Name, &task.TaskType, &enabled, &task.Schedule,
			&lastRun, &nextRun, &lastStatus, &lastError, &task.RunCount, &task.FailCount,
			&lockedBy, &lockedAt); err != nil {
			return nil, fmt.Errorf("scan scheduler task: %w", err)
		}
		task.Enabled = enabled != 0
		task.LastRun = lastRun.Int64
		task.NextRun = nextRun.Int64
		task.LastStatus = lastStatus.String
		task.LastError = lastError.String
		task.LockedBy = lockedBy.String
		task.LockedAt = lockedAt.Int64
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduler tasks: %w", err)
	}
	return tasks, nil
}

// SaveSchedulerTask inserts or updates one task's durable definition and state.
func (db *DB) SaveSchedulerTask(task SchedulerTask) error {
	const columns = `id, name, task_type, enabled, schedule, last_run, next_run,
		last_status, last_error, run_count, fail_count, locked_by, locked_at`
	const values = `?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?`
	query := `INSERT INTO scheduler_tasks (` + columns + `) VALUES (` + values + `)`
	enabled := 0
	if task.Enabled {
		enabled = 1
	}
	switch db.Driver {
	case "mysql":
		query += ` ON DUPLICATE KEY UPDATE name=VALUES(name), task_type=VALUES(task_type),
			enabled=VALUES(enabled), schedule=VALUES(schedule), last_run=VALUES(last_run),
			next_run=VALUES(next_run), last_status=VALUES(last_status), last_error=VALUES(last_error),
			run_count=VALUES(run_count), fail_count=VALUES(fail_count)`
	case "sqlserver":
		query = `MERGE ` + db.tableName("scheduler_tasks") + ` WITH (HOLDLOCK) AS target
		USING (SELECT ? AS id, ? AS name, ? AS task_type, ? AS enabled, ? AS schedule, ? AS last_run, ? AS next_run,
			? AS last_status, ? AS last_error, ? AS run_count, ? AS fail_count, ? AS locked_by, ? AS locked_at) AS source
		ON target.id = source.id
		WHEN MATCHED THEN UPDATE SET name=source.name, task_type=source.task_type, enabled=source.enabled,
			schedule=source.schedule, last_run=source.last_run, next_run=source.next_run, last_status=source.last_status,
			last_error=source.last_error, run_count=source.run_count, fail_count=source.fail_count
		WHEN NOT MATCHED THEN INSERT (` + columns + `)
			VALUES (source.id, source.name, source.task_type, source.enabled, source.schedule, source.last_run, source.next_run,
				source.last_status, source.last_error, source.run_count, source.fail_count, source.locked_by, source.locked_at);`
	default:
		query += ` ON CONFLICT (id) DO UPDATE SET name=excluded.name, task_type=excluded.task_type,
			enabled=excluded.enabled, schedule=excluded.schedule, last_run=excluded.last_run,
			next_run=excluded.next_run, last_status=excluded.last_status, last_error=excluded.last_error,
			run_count=excluded.run_count, fail_count=excluded.fail_count`
	}
	_, err := db.ExecR(query, task.ID, task.Name, task.TaskType, enabled, task.Schedule,
		schedulerNullableUnix(task.LastRun), schedulerNullableUnix(task.NextRun), nullableString(task.LastStatus),
		nullableString(task.LastError), task.RunCount, task.FailCount,
		nullableString(task.LockedBy), schedulerNullableUnix(task.LockedAt))
	if err != nil {
		return fmt.Errorf("save scheduler task %q: %w", task.ID, err)
	}
	return nil
}

// UpdateSchedulerTaskState atomically replaces the mutable status fields.
func (db *DB) UpdateSchedulerTaskState(task SchedulerTask) error {
	enabled := 0
	if task.Enabled {
		enabled = 1
	}
	result, err := db.ExecR(`UPDATE scheduler_tasks SET task_type=?, enabled=?, schedule=?, last_run=?, next_run=?,
		last_status=?, last_error=?, run_count=?, fail_count=? WHERE id=?`,
		task.TaskType, enabled, task.Schedule, schedulerNullableUnix(task.LastRun), schedulerNullableUnix(task.NextRun),
		nullableString(task.LastStatus), nullableString(task.LastError), task.RunCount, task.FailCount, task.ID)
	if err != nil {
		return fmt.Errorf("update scheduler task %q: %w", task.ID, err)
	}
	if count, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("count updated scheduler task %q: %w", task.ID, err)
	} else if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// AcquireSchedulerTaskLock claims an expired or available distributed task lock.
func (db *DB) AcquireSchedulerTaskLock(ctx context.Context, taskID, nodeID, taskType string, now time.Time, lease time.Duration) (bool, error) {
	if taskID == "" || nodeID == "" || lease <= 0 {
		return false, fmt.Errorf("scheduler lock requires task ID, node ID, and positive lease")
	}
	if taskType != "global" && taskType != "local" {
		return false, fmt.Errorf("scheduler task type %q is invalid", taskType)
	}
	nowUnix := now.UTC().Unix()
	expiresBefore := now.Add(-lease).UTC().Unix()
	var claimed bool
	err := db.Write(ctx, func(tx *sql.Tx) error {
		if taskType == "global" {
			result, err := tx.Exec(db.Rebind(`UPDATE scheduler_tasks SET locked_by=?, locked_at=? WHERE id=? AND
				(locked_by IS NULL OR locked_by='' OR locked_at IS NULL OR locked_at<=?)`), nodeID, nowUnix, taskID, expiresBefore)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			claimed = count == 1
			return err
		}
		lockKey := taskID + ":" + nodeID
		query := `INSERT INTO scheduler_task_locks(lock_key,task_id,owner,locked_at) VALUES(?,?,?,?)
			ON CONFLICT(lock_key) DO UPDATE SET owner=excluded.owner,locked_at=excluded.locked_at
			WHERE scheduler_task_locks.locked_at<=?`
		switch db.Driver {
		case "mysql":
			query = `INSERT INTO scheduler_task_locks(lock_key,task_id,owner,locked_at) VALUES(?,?,?,?)
				ON DUPLICATE KEY UPDATE owner=IF(locked_at<=?,VALUES(owner),owner),
				locked_at=IF(locked_at<=?,VALUES(locked_at),locked_at)`
		case "sqlserver":
			query = `MERGE ` + db.tableName("scheduler_task_locks") + ` WITH (HOLDLOCK) AS target
				USING (SELECT ? AS lock_key, ? AS task_id, ? AS owner, ? AS locked_at) AS source
				ON target.lock_key = source.lock_key
				WHEN MATCHED AND target.locked_at <= ? THEN UPDATE SET owner=source.owner, locked_at=source.locked_at
				WHEN NOT MATCHED THEN INSERT (lock_key, task_id, owner, locked_at)
					VALUES (source.lock_key, source.task_id, source.owner, source.locked_at);`
		}
		args := []any{lockKey, taskID, nodeID, nowUnix, expiresBefore}
		if db.Driver == "mysql" {
			args = []any{lockKey, taskID, nodeID, nowUnix, expiresBefore, expiresBefore}
		}
		result, err := tx.Exec(db.Rebind(query), args...)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		claimed = count > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("acquire scheduler lock for %q: %w", taskID, err)
	}
	return claimed, nil
}

// ReleaseSchedulerTaskLock releases a task lock only when it is still owned by nodeID.
func (db *DB) ReleaseSchedulerTaskLock(taskID, nodeID, taskType string) error {
	var err error
	if taskType == "local" {
		_, err = db.ExecR(`DELETE FROM scheduler_task_locks WHERE lock_key=? AND owner=?`, taskID+":"+nodeID, nodeID)
	} else {
		_, err = db.ExecR(`UPDATE scheduler_tasks SET locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`, taskID, nodeID)
	}
	if err != nil {
		return fmt.Errorf("release scheduler lock for %q: %w", taskID, err)
	}
	return nil
}

// BeginSchedulerRun records an execution before invoking its handler.
func (db *DB) BeginSchedulerRun(taskID, nodeID string, startedAt time.Time) (int64, error) {
	if taskID == "" {
		return 0, fmt.Errorf("scheduler run requires task ID")
	}
	query := `INSERT INTO scheduler_history (task_id, node_id, started_at, status) VALUES (?, ?, ?, 'running')`
	if db.Driver == "pgx" {
		var id int64
		if err := db.QueryRowR(query+` RETURNING id`, taskID, nodeID, startedAt.UTC().Unix()).Scan(&id); err != nil {
			return 0, fmt.Errorf("start scheduler run for %q: %w", taskID, err)
		}
		return id, nil
	}
	if db.Driver == "sqlserver" {
		var id int64
		insert := strings.Replace(query, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
		if err := db.QueryRowR(insert, taskID, nodeID, startedAt.UTC().Unix()).Scan(&id); err != nil {
			return 0, fmt.Errorf("start scheduler run for %q: %w", taskID, err)
		}
		return id, nil
	}
	result, err := db.ExecR(query, taskID, nodeID, startedAt.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("start scheduler run for %q: %w", taskID, err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get scheduler history ID for %q: %w", taskID, err)
	}
	return id, nil
}

// FinishSchedulerRun records the outcome and prunes history beyond 100 runs for the task.
func (db *DB) FinishSchedulerRun(run SchedulerRun) error {
	if run.ID <= 0 || run.TaskID == "" || run.FinishedAt <= 0 || run.Status == "" {
		return fmt.Errorf("scheduler run completion requires run ID, task ID, finish time, and status")
	}
	if run.StartedAt <= 0 {
		return fmt.Errorf("scheduler run completion requires a start time and status")
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(`UPDATE scheduler_history SET finished_at=?, status=?, error=?, duration_ms=?
			WHERE id=? AND task_id=? AND status='running'`), run.FinishedAt, run.Status,
			nullableString(run.Error), run.DurationMS, run.ID, run.TaskID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind(`UPDATE scheduler_tasks SET last_status=?, last_error=?, run_count=?, fail_count=? WHERE id=?`),
			run.Status, nullableString(run.Error), run.RunCount, run.FailCount, run.TaskID)
		if err != nil {
			return err
		}
		prune := `DELETE FROM scheduler_history WHERE task_id=? AND id NOT IN
			(SELECT id FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC, id DESC LIMIT 100)`
		if db.Driver == "sqlserver" {
			table := db.tableName("scheduler_history")
			prune = `DELETE FROM ` + table + ` WHERE task_id=? AND id NOT IN
				(SELECT TOP (100) id FROM ` + table + ` WHERE task_id=? ORDER BY started_at DESC, id DESC)`
		}
		_, err = tx.Exec(db.Rebind(prune), run.TaskID, run.TaskID)
		return err
	}); err != nil {
		return fmt.Errorf("record scheduler run for %q: %w", run.TaskID, err)
	}
	return nil
}

// ListSchedulerRuns returns the newest execution history for a task.
func (db *DB) ListSchedulerRuns(taskID string, limit int) ([]SchedulerRun, error) {
	if limit < 1 || limit > 100 {
		limit = 100
	}
	query := `SELECT id, task_id, node_id, started_at, finished_at, status, error, duration_ms
		FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC, id DESC LIMIT ?`
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (?) id, task_id, node_id, started_at, finished_at, status, error, duration_ms
			FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC, id DESC`
	}
	args := []any{taskID, limit}
	if db.Driver == "sqlserver" {
		args = []any{limit, taskID}
	}
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list scheduler history for %q: %w", taskID, err)
	}
	defer func() { _ = rows.Close() }()
	var history []SchedulerRun
	for rows.Next() {
		var run SchedulerRun
		var finishedAt, duration sql.NullInt64
		var runError sql.NullString
		if err := rows.Scan(&run.ID, &run.TaskID, &run.NodeID, &run.StartedAt, &finishedAt, &run.Status, &runError, &duration); err != nil {
			return nil, fmt.Errorf("scan scheduler history for %q: %w", taskID, err)
		}
		run.FinishedAt = finishedAt.Int64
		run.Error = runError.String
		run.DurationMS = duration.Int64
		history = append(history, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduler history for %q: %w", taskID, err)
	}
	return history, nil
}

// RecoverSchedulerTasks marks this node's unfinished runs interrupted after a restart.
func (db *DB) RecoverSchedulerTasks(nodeID string, now time.Time) error {
	if nodeID == "" {
		return fmt.Errorf("scheduler recovery requires a node ID")
	}
	nowUnix := now.UTC().Unix()
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(`UPDATE scheduler_history SET status='interrupted', finished_at=?,
			error='task interrupted by process shutdown' WHERE status='running' AND node_id=?`), nowUnix, nodeID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind(`UPDATE scheduler_tasks SET last_status='interrupted',
			last_error='task interrupted by process shutdown', locked_by=NULL, locked_at=NULL
			WHERE last_status='running' AND (locked_by=? OR id IN
			(SELECT task_id FROM scheduler_history WHERE node_id=? AND status='interrupted'))`), nodeID, nodeID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind(`DELETE FROM scheduler_task_locks WHERE owner=?`), nodeID)
		return err
	}); err != nil {
		return fmt.Errorf("recover scheduler tasks for node %q: %w", nodeID, err)
	}
	return nil
}

func schedulerNullableUnix(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

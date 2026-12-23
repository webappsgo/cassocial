package scheduler

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	s := New()
	if s == nil {
		t.Fatal("New() returned nil")
	}
	if s.tasks == nil {
		t.Error("New() tasks map is nil")
	}
}

func TestScheduler_RegisterTask_Valid(t *testing.T) {
	s := New()
	err := s.RegisterTask("test-task", "* * * * * *", func() error { return nil })
	if err != nil {
		t.Errorf("RegisterTask() with valid schedule = %v, want nil", err)
	}
}

func TestScheduler_RegisterTask_AcceptsStandardFiveFieldCron(t *testing.T) {
	s := New()
	if err := s.RegisterTask("daily", "0 2 * * *", func() error { return nil }); err != nil {
		t.Fatalf("RegisterTask() rejected standard cron expression: %v", err)
	}
	if err := ValidateSchedule("not-a-schedule"); err == nil {
		t.Fatal("ValidateSchedule accepted an invalid expression")
	}
}

func TestSchedulerShortestTaskIntervalUsesEnabledTasks(t *testing.T) {
	s := New()
	if err := s.RegisterTask("daily", "@daily", func() error { return nil }); err != nil {
		t.Fatalf("RegisterTask(daily): %v", err)
	}
	if err := s.RegisterTask("fast", "@every 10s", func() error { return nil }); err != nil {
		t.Fatalf("RegisterTask(fast): %v", err)
	}
	if got := s.ShortestTaskInterval(); got != 10*time.Second {
		t.Fatalf("ShortestTaskInterval() = %s, want 10s", got)
	}
	if err := s.DisableTask("fast"); err != nil {
		t.Fatalf("DisableTask(fast): %v", err)
	}
	if got := s.ShortestTaskInterval(); got < 23*time.Hour {
		t.Fatalf("ShortestTaskInterval() after disabling fast = %s, want daily interval", got)
	}
}

func TestParseScheduleSupportsBuiltInDescriptors(t *testing.T) {
	start := time.Date(2026, time.November, 27, 4, 23, 10, 0, time.UTC)
	tests := []struct {
		spec string
		want time.Time
	}{
		{"@hourly", time.Date(2026, time.November, 27, 5, 0, 0, 0, time.UTC)},
		{"@daily", time.Date(2026, time.November, 28, 0, 0, 0, 0, time.UTC)},
		{"@weekly", time.Date(2026, time.November, 29, 0, 0, 0, 0, time.UTC)},
		{"@monthly", time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, test := range tests {
		t.Run(test.spec, func(t *testing.T) {
			schedule, err := parseSchedule(test.spec)
			if err != nil {
				t.Fatalf("parseSchedule(%q): %v", test.spec, err)
			}
			if got := schedule.next(start); !got.Equal(test.want) {
				t.Errorf("next(%s) = %s, want %s", start, got, test.want)
			}
		})
	}
}

func TestParseScheduleSupportsAndBoundsIntervals(t *testing.T) {
	start := time.Date(2026, time.November, 27, 4, 23, 10, 0, time.UTC)
	schedule, err := parseSchedule("@every 30s")
	if err != nil {
		t.Fatalf("parseSchedule(@every 30s): %v", err)
	}
	if got, want := schedule.next(start), start.Add(30*time.Second); !got.Equal(want) {
		t.Errorf("interval next = %s, want %s", got, want)
	}
	if err := ValidateSchedule("@every 5s"); err == nil {
		t.Fatal("ValidateSchedule accepted an interval shorter than 10s")
	}
}

func TestScheduler_RegisterTask_InvalidSchedule(t *testing.T) {
	s := New()
	err := s.RegisterTask("bad-task", "not-a-schedule", func() error { return nil })
	if err == nil {
		t.Error("RegisterTask() with invalid schedule should return error")
	}
}

func TestSchedulerRecoversTaskPanicAndRunsOtherTasks(t *testing.T) {
	s := New()
	if err := s.RegisterTask("panic-task", "@every 1h", func() error { panic("private task detail") }); err != nil {
		t.Fatalf("RegisterTask(panic-task): %v", err)
	}
	completed := false
	if err := s.RegisterTask("healthy-task", "@every 1h", func() error { completed = true; return nil }); err != nil {
		t.Fatalf("RegisterTask(healthy-task): %v", err)
	}

	panicTask, _ := s.GetTaskStatus("panic-task")
	s.taskWG.Add(1)
	s.runTask(panicTask)
	if panicTask.ErrorCount != 1 || !strings.Contains(panicTask.LastError, "panicked") {
		t.Fatalf("panic task state = (errors %d, last error %q), want one recorded panic", panicTask.ErrorCount, panicTask.LastError)
	}
	if strings.Contains(panicTask.LastError, "private task detail") {
		t.Fatal("panic value was copied into task state")
	}

	healthyTask, _ := s.GetTaskStatus("healthy-task")
	s.taskWG.Add(1)
	s.runTask(healthyTask)
	if !completed || healthyTask.ErrorCount != 0 || healthyTask.LastError != "" {
		t.Fatalf("healthy task state = (completed %t, errors %d, last error %q)", completed, healthyTask.ErrorCount, healthyTask.LastError)
	}
}

func TestScheduler_GetTaskStatus_Exists(t *testing.T) {
	s := New()
	_ = s.RegisterTask("mytask", "* * * * * *", func() error { return nil })

	task, err := s.GetTaskStatus("mytask")
	if err != nil {
		t.Errorf("GetTaskStatus() = %v, want nil", err)
	}
	if task == nil {
		t.Fatal("GetTaskStatus() returned nil task")
	}
	if task.Name != "mytask" {
		t.Errorf("task.Name = %q, want mytask", task.Name)
	}
	if !task.Enabled {
		t.Error("newly registered task should be enabled")
	}
}

func TestScheduler_GetTaskStatus_NotFound(t *testing.T) {
	s := New()
	_, err := s.GetTaskStatus("nonexistent")
	if err == nil {
		t.Error("GetTaskStatus() for nonexistent task should return error")
	}
}

func TestScheduler_ListTasks(t *testing.T) {
	s := New()
	_ = s.RegisterTask("task1", "* * * * * *", func() error { return nil })
	_ = s.RegisterTask("task2", "* * * * * *", func() error { return nil })

	tasks := s.ListTasks()
	if len(tasks) != 2 {
		t.Errorf("ListTasks() len = %d, want 2", len(tasks))
	}
}

func TestScheduler_EnableDisableTask(t *testing.T) {
	s := New()
	_ = s.RegisterTask("toggle", "* * * * * *", func() error { return nil })

	if err := s.DisableTask("toggle"); err != nil {
		t.Errorf("DisableTask() = %v, want nil", err)
	}
	task, _ := s.GetTaskStatus("toggle")
	if task.Enabled {
		t.Error("DisableTask() did not disable task")
	}

	if err := s.EnableTask("toggle"); err != nil {
		t.Errorf("EnableTask() = %v, want nil", err)
	}
	task, _ = s.GetTaskStatus("toggle")
	if !task.Enabled {
		t.Error("EnableTask() did not enable task")
	}
}

func TestScheduler_EnableTask_NotFound(t *testing.T) {
	s := New()
	if err := s.EnableTask("ghost"); err == nil {
		t.Error("EnableTask() on nonexistent task should return error")
	}
}

func TestScheduler_DisableTask_NotFound(t *testing.T) {
	s := New()
	if err := s.DisableTask("ghost"); err == nil {
		t.Error("DisableTask() on nonexistent task should return error")
	}
}

func TestScheduler_UpdateTaskSchedule(t *testing.T) {
	s := New()
	if err := s.RegisterTask("rescheduled", "0 * * * * *", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTaskSchedule("rescheduled", "30 * * * * *"); err != nil {
		t.Fatalf("UpdateTaskSchedule() = %v, want nil", err)
	}
	task, err := s.GetTaskStatus("rescheduled")
	if err != nil {
		t.Fatal(err)
	}
	if task.Schedule != "30 * * * * *" || task.NextRun.IsZero() {
		t.Errorf("updated task = schedule %q, next run %v", task.Schedule, task.NextRun)
	}
}

func TestScheduler_UpdateTaskScheduleRejectsInvalidInput(t *testing.T) {
	s := New()
	if err := s.RegisterTask("rescheduled", "0 * * * * *", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTaskSchedule("rescheduled", "not a cron schedule"); err == nil {
		t.Fatal("UpdateTaskSchedule() with invalid schedule returned nil error")
	}
	if err := s.UpdateTaskSchedule("missing", "30 * * * * *"); err == nil {
		t.Fatal("UpdateTaskSchedule() with unknown task returned nil error")
	}
	task, _ := s.GetTaskStatus("rescheduled")
	if task.Schedule != "0 * * * * *" {
		t.Errorf("invalid schedule changed task to %q", task.Schedule)
	}
}

func TestScheduler_RunTaskNow_NotFound(t *testing.T) {
	s := New()
	if err := s.RunTaskNow("ghost"); err == nil {
		t.Error("RunTaskNow() on nonexistent task should return error")
	}
}

func TestScheduler_RunTaskNow_Success(t *testing.T) {
	s := New()
	executed := make(chan bool, 1)
	_ = s.RegisterTask("nowrun", "0 0 0 1 1 *", func() error {
		executed <- true
		return nil
	})

	if err := s.RunTaskNow("nowrun"); err != nil {
		t.Errorf("RunTaskNow() = %v, want nil", err)
	}

	select {
	case <-executed:
		// task ran
	case <-time.After(2 * time.Second):
		t.Error("RunTaskNow() task did not execute within timeout")
	}
}

func TestRunTask_TracksErrorCount(t *testing.T) {
	s := New()
	taskErr := errors.New("task failure")
	_ = s.RegisterTask("failing", "0 0 0 1 1 *", func() error { return taskErr })

	done := make(chan struct{})
	task, _ := s.GetTaskStatus("failing")
	// Override handler to signal when done
	origHandler := task.Handler
	task.Handler = func() error {
		err := origHandler()
		close(done)
		return err
	}

	s.taskWG.Add(1)
	go s.runTask(task)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runTask timed out")
	}

	if task.ErrorCount != 1 {
		t.Errorf("ErrorCount = %d, want 1", task.ErrorCount)
	}
	if task.LastError != taskErr.Error() {
		t.Errorf("LastError = %q, want %q", task.LastError, taskErr.Error())
	}
}

func TestRunTask_DisabledSkips(t *testing.T) {
	s := New()
	ran := false
	_ = s.RegisterTask("skip-disabled", "0 0 0 1 1 *", func() error {
		ran = true
		return nil
	})
	_ = s.DisableTask("skip-disabled")
	task, _ := s.GetTaskStatus("skip-disabled")

	s.taskWG.Add(1)
	s.runTask(task)

	if ran {
		t.Error("disabled task should not run")
	}
}

func TestScheduler_StartStop(t *testing.T) {
	s := New()
	_ = s.RegisterTask("heartbeat", "* * * * * *", func() error { return nil })
	s.Start()
	// Give it a moment to confirm it runs without panic
	time.Sleep(100 * time.Millisecond)
	s.Stop()
}

// TestScheduler_CronFires waits for a registered "every second" task to be
// invoked by the cron scheduler, exercising the wrappedHandler closure created
// inside RegisterTask.
func TestScheduler_CronFires(t *testing.T) {
	s := New()
	fired := make(chan struct{}, 1)
	_ = s.RegisterTask("cron-fire", "* * * * * *", func() error {
		select {
		case fired <- struct{}{}:
		default:
		}
		return nil
	})
	s.Start()
	defer s.Stop()

	select {
	case <-fired:
		// wrappedHandler closure was called — success
	case <-time.After(3 * time.Second):
		t.Error("cron task did not fire within 3 seconds")
	}
}

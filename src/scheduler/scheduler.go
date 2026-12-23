package scheduler

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/cassocial/src/server/store"
)

// Scheduler manages background tasks using the built-in cron implementation.
// It requires no external scheduler (PART 19).
type Scheduler struct {
	tasks         map[string]*Task
	mu            sync.RWMutex
	logMu         sync.RWMutex
	logEvent      func(level, message string)
	stateStore    StateStore
	stateByName   map[string]store.SchedulerTask
	nodeID        string
	catchUpWindow time.Duration
	location      *time.Location
	shuttingDown  bool
	stopping      bool
	lastTick      time.Time

	stop    chan struct{}
	wg      sync.WaitGroup
	taskWG  sync.WaitGroup
	running bool
}

// Task represents a scheduled task
type Task struct {
	Name           string
	Schedule       string
	Handler        func() error
	ContextHandler func(context.Context) error
	LastRun        time.Time
	NextRun        time.Time
	RunCount       int
	ErrorCount     int
	LastError      string
	Enabled        bool
	Status         string
	TaskType       string
	Timeout        time.Duration
	Skippable      bool

	sched            *taskSchedule
	lastFired        time.Time
	catchUpDue       bool
	catchUpAt        time.Time
	scheduledFor     time.Time
	inFlight         bool
	executionStarted bool
	RetryOnFail      bool
	RetryDelay       time.Duration
	retryCount       int
	retryDue         bool
	retryAt          time.Time
}

// StateStore is the store-layer persistence boundary required by Scheduler.
type StateStore = store.SchedulerStore

// New creates a new scheduler
func New() *Scheduler {
	return &Scheduler{
		tasks:         make(map[string]*Task),
		stateByName:   make(map[string]store.SchedulerTask),
		catchUpWindow: time.Hour,
		location:      time.Local,
	}
}

// ConfigurePersistence loads task state and marks this node's unfinished prior runs interrupted.
func (s *Scheduler) ConfigurePersistence(state StateStore, nodeID string, catchUpWindow time.Duration, location *time.Location) error {
	if state == nil {
		return fmt.Errorf("scheduler state store is required")
	}
	if nodeID == "" {
		return fmt.Errorf("scheduler node ID is required")
	}
	if catchUpWindow < 0 {
		return fmt.Errorf("scheduler catch-up window cannot be negative")
	}
	if location == nil {
		location = time.UTC
	}
	if err := state.RecoverSchedulerTasks(nodeID, time.Now()); err != nil {
		return err
	}
	persisted, err := state.ListSchedulerTasks()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.stateStore = state
	s.nodeID = nodeID
	s.catchUpWindow = catchUpWindow
	s.location = location
	s.stateByName = make(map[string]store.SchedulerTask, len(persisted))
	for _, task := range persisted {
		s.stateByName[task.ID] = task
	}
	s.mu.Unlock()
	return nil
}

// SetLogger routes scheduler events through the application's file logger.
func (s *Scheduler) SetLogger(logEvent func(level, message string)) {
	s.logMu.Lock()
	s.logEvent = logEvent
	s.logMu.Unlock()
}

func (s *Scheduler) log(level, format string, args ...any) {
	s.logMu.RLock()
	logEvent := s.logEvent
	s.logMu.RUnlock()
	if logEvent != nil {
		logEvent(level, fmt.Sprintf(format, args...))
	}
}

// Start starts the scheduler tick loop
func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.running || s.shuttingDown {
		s.mu.Unlock()
		return
	}
	s.stopping = false
	s.running = true
	s.lastTick = time.Now()
	s.stop = make(chan struct{})
	taskNames := make([]string, 0, len(s.tasks))
	for name := range s.tasks {
		taskNames = append(taskNames, name)
	}
	sort.Strings(taskNames)
	s.mu.Unlock()

	s.wg.Add(1)
	go s.loop()

	s.log("info", "scheduler started with tasks: %s", strings.Join(taskNames, ", "))
}

// Running reports whether the scheduler tick loop is active.
func (s *Scheduler) Running() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running && !s.stopping && !s.shuttingDown
}

// Heartbeat returns the most recent scheduler loop tick.
func (s *Scheduler) Heartbeat() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastTick
}

// ShortestTaskInterval reports the shortest gap between runs of any enabled task.
func (s *Scheduler) ShortestTaskInterval() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().In(s.location)
	var shortest time.Duration
	for _, task := range s.tasks {
		if !task.Enabled || task.sched == nil {
			continue
		}
		first := task.sched.next(now)
		second := task.sched.next(first)
		interval := second.Sub(first)
		if interval > 0 && (shortest == 0 || interval < shortest) {
			shortest = interval
		}
	}
	return shortest
}

// Stop stops the scheduler tick loop
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.stopping = true
	close(s.stop)
	s.mu.Unlock()

	s.wg.Wait()
	done := make(chan struct{})
	go func() {
		s.taskWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(30 * time.Second)
	select {
	case <-done:
		s.mu.Lock()
		s.shuttingDown = true
		s.stopping = false
		s.mu.Unlock()
	case <-timer.C:
		s.mu.Lock()
		s.shuttingDown = true
		s.stopping = false
		stateStore, nodeID := s.stateStore, s.nodeID
		s.mu.Unlock()
		if stateStore != nil {
			if err := stateStore.RecoverSchedulerTasks(nodeID, time.Now()); err != nil {
				s.log("warn", "mark interrupted scheduler tasks: %v", err)
			}
		}
		s.log("warn", "scheduler shutdown timed out after 30 seconds; unfinished tasks marked interrupted")
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	s.log("debug", "scheduler stopped")
}

// loop ticks once per second and dispatches any tasks whose schedule matches.
func (s *Scheduler) loop() {
	defer s.wg.Done()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stop:
			return
		case now := <-ticker.C:
			s.tick(now)
		}
	}
}

// tick dispatches all tasks whose schedule matches the truncated current second.
func (s *Scheduler) tick(now time.Time) {
	now = now.In(s.location).Truncate(time.Second)

	s.mu.Lock()
	s.lastTick = now
	var due []*Task
	for _, task := range s.tasks {
		retryReady := task.retryDue && !now.Before(task.retryAt)
		if !task.Enabled || task.inFlight || task.executionStarted || task.sched == nil || (!retryReady && !task.catchUpDue && !task.sched.matches(now, task.NextRun)) {
			continue
		}
		// Guard against dispatching the same task twice within one second.
		if task.lastFired.Equal(now) {
			continue
		}
		task.lastFired = now
		task.scheduledFor = now
		if retryReady {
			task.scheduledFor = task.retryAt
			task.retryDue = false
		} else if task.catchUpDue {
			task.scheduledFor = task.catchUpAt
		}
		task.catchUpDue = false
		task.NextRun = task.sched.next(now)
		task.inFlight = true
		task.Status = "running"
		due = append(due, task)
	}
	s.mu.Unlock()
	sort.SliceStable(due, func(i, j int) bool {
		return due[i].scheduledFor.Before(due[j].scheduledFor)
	})

	for _, task := range due {
		s.taskWG.Add(1)
		go s.runTask(task)
	}
}

// RegisterTask registers a new task
func (s *Scheduler) RegisterTask(name, schedule string, handler func() error) error {
	sched, err := parseSchedule(schedule)
	if err != nil {
		return fmt.Errorf("failed to register task %s: %w", name, err)
	}

	s.mu.RLock()
	state, hasState := s.stateByName[name]
	location := s.location
	stateStore := s.stateStore
	s.mu.RUnlock()
	if hasState && state.Schedule != "" && state.Schedule != schedule {
		sched, err = parseSchedule(state.Schedule)
		if err != nil {
			return fmt.Errorf("invalid persisted schedule for task %s: %w", name, err)
		}
		schedule = state.Schedule
	}
	now := time.Now().In(location)
	task := &Task{
		Name:      name,
		Schedule:  schedule,
		Handler:   handler,
		Enabled:   !hasState || state.Enabled,
		Status:    "pending",
		TaskType:  "global",
		Timeout:   time.Hour,
		Skippable: true,
		sched:     sched,
		NextRun:   sched.next(now),
	}
	if hasState {
		if state.LastRun > 0 {
			task.LastRun = time.Unix(state.LastRun, 0).In(location)
		}
		task.RunCount = int(state.RunCount)
		task.ErrorCount = int(state.FailCount)
		task.LastError = state.LastError
		if state.LastStatus != "" {
			task.Status = state.LastStatus
		}
		if state.TaskType == "local" {
			task.TaskType = "local"
		}
		if state.NextRun > 0 {
			task.NextRun = time.Unix(state.NextRun, 0).In(location)
			if task.NextRun.Before(now) {
				if now.Sub(task.NextRun) <= s.catchUpWindow {
					task.catchUpDue = true
					task.catchUpAt = task.NextRun
					task.LastRun = task.NextRun
				} else {
					task.NextRun = sched.next(now)
				}
			}
		}
	}

	s.mu.Lock()
	if _, exists := s.tasks[name]; exists {
		s.mu.Unlock()
		return fmt.Errorf("task %s is already registered", name)
	}
	s.tasks[name] = task
	s.mu.Unlock()
	if stateStore != nil {
		if err := stateStore.SaveSchedulerTask(s.taskRecord(task)); err != nil {
			s.mu.Lock()
			delete(s.tasks, name)
			s.mu.Unlock()
			return err
		}
	}
	s.log("debug", "registered task %s (schedule: %s)", name, schedule)

	return nil
}

// runTask executes a task and tracks its status
func (s *Scheduler) runTask(task *Task) {
	defer s.taskWG.Done()
	s.mu.Lock()
	if !task.Enabled || task.executionStarted || s.shuttingDown {
		if !task.executionStarted {
			task.inFlight = false
		}
		s.mu.Unlock()
		return
	}
	task.inFlight = true
	task.executionStarted = true
	task.Status = "running"
	start := time.Now()
	task.LastRun = start
	stateStore := s.stateStore
	nodeID := s.nodeID
	s.mu.Unlock()
	if stateStore != nil {
		claimed, err := stateStore.AcquireSchedulerTaskLock(context.Background(), task.Name, nodeID, task.TaskType, start, 5*time.Minute)
		if err != nil || !claimed {
			s.mu.Lock()
			task.Status = "skipped"
			task.inFlight = false
			task.executionStarted = false
			record := s.taskRecordLocked(task)
			s.mu.Unlock()
			if err != nil {
				s.log("warn", "acquire cluster lock for task %s: %v", task.Name, err)
			}
			if updateErr := stateStore.UpdateSchedulerTaskState(record); updateErr != nil {
				s.log("warn", "persist skipped state for task %s: %v", task.Name, updateErr)
			}
			return
		}
	}
	s.mu.RLock()
	record := s.taskRecordLocked(task)
	s.mu.RUnlock()
	if stateStore != nil {
		if err := stateStore.UpdateSchedulerTaskState(record); err != nil {
			s.log("warn", "persist running state for task %s: %v", task.Name, err)
		}
	}
	var runID int64
	if stateStore != nil {
		id, err := stateStore.BeginSchedulerRun(task.Name, nodeID, start)
		if err != nil {
			s.log("warn", "persist start for task %s: %v", task.Name, err)
		} else {
			runID = id
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), task.Timeout)
	runErr := executeTask(func() error {
		if task.ContextHandler != nil {
			return task.ContextHandler(ctx)
		}
		return task.Handler()
	})
	contextErr := ctx.Err()
	cancel()
	if runErr == nil && contextErr != nil {
		runErr = contextErr
	}
	s.mu.Lock()
	interrupted := s.shuttingDown
	if interrupted {
		task.Status = "interrupted"
		task.LastError = "task interrupted by process shutdown"
		task.inFlight = false
		task.executionStarted = false
	}
	interruptRecord := s.taskRecordLocked(task)
	s.mu.Unlock()
	if interrupted {
		if stateStore != nil {
			if updateErr := stateStore.UpdateSchedulerTaskState(interruptRecord); updateErr != nil {
				s.log("warn", "persist interrupted state for task %s: %v", task.Name, updateErr)
			}
		}
		if stateStore != nil {
			if err := stateStore.ReleaseSchedulerTaskLock(task.Name, nodeID, task.TaskType); err != nil {
				s.log("warn", "release interrupted task lock for %s: %v", task.Name, err)
			}
		}
		return
	}
	if runErr != nil {
		s.mu.Lock()
		task.ErrorCount++
		task.LastError = runErr.Error()
		task.Status = "failed"
		if task.RetryOnFail && task.retryCount < 3 {
			delay := task.RetryDelay
			if delay <= 0 {
				delay = 5 * time.Minute
			}
			task.retryCount++
			task.retryAt = time.Now().Add(delay * time.Duration(1<<(task.retryCount-1))).In(s.location)
			task.retryDue = true
			task.NextRun = task.retryAt
		}
		task.inFlight = false
		task.executionStarted = false
		failed := task.ErrorCount
		record := s.taskRecordLocked(task)
		s.mu.Unlock()

		s.log("warn", "task %s failed: %v", task.Name, runErr)
		if stateStore != nil {
			if saveErr := stateStore.UpdateSchedulerTaskState(record); saveErr != nil {
				s.log("warn", "persist failed state for task %s: %v", task.Name, saveErr)
			}
			s.finishRun(stateStore, task, runID, start, "failed", runErr.Error(), failed)
		}
	} else {
		s.mu.Lock()
		task.LastError = ""
		task.Status = "success"
		task.RunCount++
		task.retryCount = 0
		task.retryDue = false
		task.inFlight = false
		task.executionStarted = false
		record := s.taskRecordLocked(task)
		s.mu.Unlock()

		duration := time.Since(start)
		s.log("debug", "task %s completed in %s", task.Name, duration)
		if stateStore != nil {
			if saveErr := stateStore.UpdateSchedulerTaskState(record); saveErr != nil {
				s.log("warn", "persist successful state for task %s: %v", task.Name, saveErr)
			}
			s.finishRun(stateStore, task, runID, start, "success", "", 0)
		}
	}
	if stateStore != nil {
		if err := stateStore.ReleaseSchedulerTaskLock(task.Name, nodeID, task.TaskType); err != nil {
			s.log("warn", "release cluster lock for task %s: %v", task.Name, err)
		}
	}
}

func executeTask(handler func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task handler panicked (%T)", recovered)
		}
	}()
	return handler()
}

// GetTaskStatus returns the status of a task
func (s *Scheduler) GetTaskStatus(name string) (*Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	task, exists := s.tasks[name]
	if !exists {
		return nil, fmt.Errorf("task %s not found", name)
	}

	return task, nil
}

// ListTasks returns all registered tasks
func (s *Scheduler) ListTasks() []*Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tasks := make([]*Task, 0, len(s.tasks))
	for _, task := range s.tasks {
		tasks = append(tasks, task)
	}

	return tasks
}

// EnableTask enables a task
func (s *Scheduler) EnableTask(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}

	task.Enabled = true
	record := s.taskRecordLocked(task)
	stateStore := s.stateStore
	s.log("debug", "task %s enabled", name)
	if stateStore != nil {
		if err := stateStore.UpdateSchedulerTaskState(record); err != nil {
			return err
		}
	}
	return nil
}

// DisableTask disables a task
func (s *Scheduler) DisableTask(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	if !task.Skippable {
		return fmt.Errorf("task %s cannot be disabled", name)
	}

	task.Enabled = false
	record := s.taskRecordLocked(task)
	stateStore := s.stateStore
	s.log("debug", "task %s disabled", name)
	if stateStore != nil {
		if err := stateStore.UpdateSchedulerTaskState(record); err != nil {
			return err
		}
	}
	return nil
}

// UpdateTaskSchedule validates and replaces a task's cron schedule.
func (s *Scheduler) UpdateTaskSchedule(name, schedule string) error {
	parsed, err := parseSchedule(schedule)
	if err != nil {
		return fmt.Errorf("invalid schedule for task %s: %w", name, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.Schedule = schedule
	task.sched = parsed
	task.NextRun = parsed.next(time.Now())
	task.lastFired = time.Time{}
	stateStore := s.stateStore
	record := s.taskRecordLocked(task)
	s.log("debug", "task %s schedule updated to %s", name, schedule)
	if stateStore != nil {
		if err := stateStore.UpdateSchedulerTaskState(record); err != nil {
			return err
		}
	}
	return nil
}

// SetTaskType marks a registered task as cluster-global or node-local.
func (s *Scheduler) SetTaskType(name, taskType string) error {
	if taskType != "global" && taskType != "local" {
		return fmt.Errorf("invalid task type %q", taskType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.TaskType = taskType
	if s.stateStore != nil {
		return s.stateStore.UpdateSchedulerTaskState(s.taskRecordLocked(task))
	}
	return nil
}

// SetTaskRetry configures bounded retries for a task's failed runs.
func (s *Scheduler) SetTaskRetry(name string, enabled bool, delay time.Duration) error {
	if enabled && delay <= 0 {
		return fmt.Errorf("task %s retry delay must be positive", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.RetryOnFail = enabled
	task.RetryDelay = delay
	if enabled && task.Status == "failed" && !task.NextRun.IsZero() {
		task.retryAt = task.NextRun
		task.retryDue = true
		task.catchUpDue = false
	}
	return nil
}

// SetTaskTimeout sets the maximum cooperative runtime for a task handler.
func (s *Scheduler) SetTaskTimeout(name string, timeout time.Duration) error {
	if timeout <= 0 {
		return fmt.Errorf("task %s timeout must be positive", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.Timeout = timeout
	return nil
}

// SetTaskSkippable applies the built-in task's disable policy.
func (s *Scheduler) SetTaskSkippable(name string, skippable bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.Skippable = skippable
	if !skippable {
		task.Enabled = true
	}
	if s.stateStore != nil {
		return s.stateStore.UpdateSchedulerTaskState(s.taskRecordLocked(task))
	}
	return nil
}

// SetTaskContextHandler installs a cancellation-aware task handler.
func (s *Scheduler) SetTaskContextHandler(name string, handler func(context.Context) error) error {
	if handler == nil {
		return fmt.Errorf("task %s handler is required", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[name]
	if !exists {
		return fmt.Errorf("task %s not found", name)
	}
	task.ContextHandler = handler
	return nil
}

// RunTaskNow runs a task immediately (outside its schedule)
func (s *Scheduler) RunTaskNow(name string) error {
	s.mu.Lock()
	if s.shuttingDown || s.stopping {
		s.mu.Unlock()
		return fmt.Errorf("scheduler is stopping")
	}
	task, exists := s.tasks[name]
	if exists && (task.executionStarted || task.inFlight) {
		s.mu.Unlock()
		return fmt.Errorf("task %s is already running", name)
	}
	if exists {
		task.inFlight = true
	}
	s.mu.Unlock()

	if !exists {
		return fmt.Errorf("task %s not found", name)
	}

	s.log("debug", "running task on demand: %s", name)
	s.taskWG.Add(1)
	go s.runTask(task)

	return nil
}

func (s *Scheduler) taskRecord(task *Task) store.SchedulerTask {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.taskRecordLocked(task)
}

func (s *Scheduler) taskRecordLocked(task *Task) store.SchedulerTask {
	record := store.SchedulerTask{
		ID: task.Name, Name: task.Name, TaskType: task.TaskType, Enabled: task.Enabled,
		Schedule: task.Schedule, LastStatus: task.Status, LastError: task.LastError,
		RunCount: int64(task.RunCount), FailCount: int64(task.ErrorCount),
	}
	if !task.LastRun.IsZero() {
		record.LastRun = task.LastRun.Unix()
	}
	if !task.NextRun.IsZero() {
		record.NextRun = task.NextRun.Unix()
	}
	return record
}

func (s *Scheduler) finishRun(stateStore StateStore, task *Task, runID int64, start time.Time, status, runError string, failures int) {
	if runID == 0 {
		return
	}
	s.mu.RLock()
	runCount := task.RunCount
	failCount := task.ErrorCount
	s.mu.RUnlock()
	finished := time.Now()
	run := store.SchedulerRun{
		ID: runID, TaskID: task.Name, NodeID: s.nodeID, StartedAt: start.Unix(), FinishedAt: finished.Unix(),
		Status: status, Error: runError, DurationMS: finished.Sub(start).Milliseconds(),
		RunCount: int64(runCount), FailCount: int64(failCount),
	}
	if err := stateStore.FinishSchedulerRun(run); err != nil {
		s.log("warn", "persist %s history for task %s: %v", status, task.Name, err)
	}
}

package handler

import (
	"bufio"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/webappsgo/cassocial/src/scheduler"
)

const (
	adminLogTailBytes = 2 << 20
	adminLogTailLines = 200
)

type adminLogFileView struct {
	Name      string
	Lines     []string
	Available bool
	Truncated bool
}

type adminLogsPageData struct {
	BaseTemplateData
	Files []adminLogFileView
}

type adminSchedulerTaskView struct {
	Name       string
	Schedule   string
	Enabled    bool
	Status     string
	LastRun    string
	NextRun    string
	RunCount   int
	ErrorCount int
	LastError  string
}

type adminSchedulerPageData struct {
	BaseTemplateData
	Tasks     []adminSchedulerTaskView
	Available bool
}

// AdminOperationalPages renders the server's operational log and scheduler views.
type AdminOperationalPages struct {
	router    *Router
	scheduler *scheduler.Scheduler
}

// NewAdminOperationalPages creates operational page handlers for an existing router.
func NewAdminOperationalPages(rt *Router, taskScheduler *scheduler.Scheduler) *AdminOperationalPages {
	return &AdminOperationalPages{router: rt, scheduler: taskScheduler}
}

// Logs renders the last 200 lines of each supported operational log.
func (pages *AdminOperationalPages) Logs(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(pages.router, r)
	base.MetaTitle = base.T("admin.logs.title")
	base.ActiveNav = "logs"
	data := adminLogsPageData{BaseTemplateData: base}
	for _, name := range []string{"access.log", "error.log", "audit.log", "security.log", "server.log"} {
		data.Files = append(data.Files, readAdminLogTail(pages.router.cfg.LogDir, name))
	}
	renderTemplate(w, "admin_logs", data)
}

// Scheduler renders the registered task state, next run, and recent result summary.
func (pages *AdminOperationalPages) Scheduler(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(pages.router, r)
	base.MetaTitle = base.T("admin.scheduler.title")
	base.ActiveNav = "scheduler"
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = "Scheduled task settings were updated."
	}
	if r.URL.Query().Get("run") == "1" {
		base.FlashSuccess = "Scheduled task was queued to run."
	}
	if r.URL.Query().Get("error") == "1" {
		base.FlashError = "Scheduled task change failed. Check the task name and schedule."
	}
	data := adminSchedulerPageData{BaseTemplateData: base, Available: pages.scheduler != nil}
	if pages.scheduler != nil {
		for _, task := range pages.scheduler.ListTasks() {
			status := "Pending"
			lastRun := "Never"
			if !task.LastRun.IsZero() {
				lastRun = formatSchedulerTimestamp(task.LastRun, base)
				status = "Success"
				if task.LastError != "" {
					status = "Failed"
				}
			}
			nextRun := "Not scheduled"
			if !task.NextRun.IsZero() {
				nextRun = formatSchedulerTimestamp(task.NextRun, base)
			}
			data.Tasks = append(data.Tasks, adminSchedulerTaskView{
				Name: task.Name, Schedule: task.Schedule, Enabled: task.Enabled,
				Status: status, LastRun: lastRun, NextRun: nextRun,
				RunCount: task.RunCount, ErrorCount: task.ErrorCount, LastError: task.LastError,
			})
		}
		sort.Slice(data.Tasks, func(i, j int) bool { return data.Tasks[i].Name < data.Tasks[j].Name })
	}
	renderTemplate(w, "admin_scheduler", data)
}

func formatSchedulerTimestamp(value time.Time, base BaseTemplateData) string {
	return formatTemplateTime(value, base.AdminDateFormat, base.AdminTimeFormat, base.Lang, templateZone(base), base.T)
}

func (pages *AdminOperationalPages) UpdateScheduler(w http.ResponseWriter, r *http.Request) {
	if pages.scheduler == nil {
		http.Error(w, "Scheduler is unavailable", http.StatusServiceUnavailable)
		return
	}
	name := r.PathValue("name")
	var err error
	switch r.FormValue("action") {
	case "enable":
		err = pages.scheduler.EnableTask(name)
	case "disable":
		err = pages.scheduler.DisableTask(name)
	case "run":
		err = pages.scheduler.RunTaskNow(name)
	case "schedule":
		err = pages.scheduler.UpdateTaskSchedule(name, r.FormValue("schedule"))
	default:
		http.Error(w, "Invalid scheduler action", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Redirect(w, r, adminPageBase(pages.router)+"/scheduler?error=1", http.StatusSeeOther)
		return
	}
	result := "saved=1"
	if r.FormValue("action") == "run" {
		result = "run=1"
	}
	http.Redirect(w, r, adminPageBase(pages.router)+"/scheduler?"+result, http.StatusSeeOther)
}

func adminPageBase(rt *Router) string {
	return "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
}

func readAdminLogTail(logDir, name string) adminLogFileView {
	view := adminLogFileView{Name: name}
	file, err := os.Open(filepath.Join(logDir, name))
	if err != nil {
		return view
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return view
	}
	view.Available = true
	start := int64(0)
	if info.Size() > adminLogTailBytes {
		start = info.Size() - adminLogTailBytes
		view.Truncated = true
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		view.Available = false
		return view
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), adminLogTailBytes)
	if start > 0 {
		// Discard the first partial line when the bounded tail begins mid-record.
		_ = scanner.Scan()
	}
	for scanner.Scan() {
		view.Lines = append(view.Lines, scanner.Text())
		if len(view.Lines) > adminLogTailLines {
			view.Lines = view.Lines[1:]
			view.Truncated = true
		}
	}
	if scanner.Err() != nil {
		view.Available = false
		view.Lines = nil
	}
	return view
}

package handler

import (
	"net/http"
	"runtime"
)

type adminInfoDependency struct {
	Name   string
	Kind   string
	Status string
}

type adminInfoPageData struct {
	BaseTemplateData
	Version         string
	BuildCommit     string
	BuildDate       string
	GoVersion       string
	OperatingSystem string
	Architecture    string
	Mode            string
	DatabaseDriver  string
	Dependencies    []adminInfoDependency
}

func (rt *Router) serveAdminInfo(w http.ResponseWriter, r *http.Request) {
	_, _, health := rt.healthDocument()
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.info.title")
	base.ActiveNav = "info"

	i2pStatus := health.Features.I2P.Status
	if health.Features.I2P.Provider != "none" {
		i2pStatus = health.Features.I2P.Provider + ": " + i2pStatus
	}
	data := adminInfoPageData{
		BaseTemplateData: base,
		Version:          appVersionString,
		BuildCommit:      health.Build.Commit,
		BuildDate:        health.Build.Date,
		GoVersion:        runtime.Version(),
		OperatingSystem:  runtime.GOOS,
		Architecture:     runtime.GOARCH,
		Mode:             rt.cfg.Server.Mode,
		DatabaseDriver:   rt.db.Driver,
		Dependencies: []adminInfoDependency{
			{Name: "Application runtime", Kind: "Embedded", Status: "Available"},
			{Name: "Database", Kind: "Configured driver", Status: rt.db.Driver},
			{Name: "Tor", Kind: "Optional overlay", Status: health.Features.Tor.Status},
			{Name: "I2P", Kind: "Optional overlay", Status: i2pStatus},
		},
	}
	renderTemplate(w, "admin_info", data)
}

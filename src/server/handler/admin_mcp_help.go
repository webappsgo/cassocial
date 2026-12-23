package handler

import (
	"net/http"
	"strings"
)

type adminMCPHelpPageData struct {
	BaseTemplateData
	Guide       string
	GuideSource string
}

func (rt *Router) serveAdminMCPHelp(w http.ResponseWriter, r *http.Request) {
	data, err := rt.adminMCPHelpPageData(r)
	if err != nil {
		http.Error(w, "Could not read MCP project guide setting ownership", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.pages.help.saved")
	}
	renderTemplate(w, "admin_mcp_help", data)
}

func (rt *Router) saveAdminMCPHelp(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		data, dataErr := rt.adminMCPHelpPageData(r)
		if dataErr != nil {
			http.Error(w, "Could not read MCP project guide setting ownership", http.StatusInternalServerError)
			return
		}
		data.FlashError = data.T("admin.pages.help.invalid")
		renderTemplateStatus(w, "admin_mcp_help", data, http.StatusBadRequest)
		return
	}
	guide := strings.TrimSpace(r.FormValue("mcp_guide"))
	if guide == "" {
		data, dataErr := rt.adminMCPHelpPageData(r)
		if dataErr != nil {
			http.Error(w, "Could not read MCP project guide setting ownership", http.StatusInternalServerError)
			return
		}
		data.FlashError = data.T("admin.pages.help.required")
		renderTemplateStatus(w, "admin_mcp_help", data, http.StatusBadRequest)
		return
	}
	previous := rt.cfg.Server.Pages.Help.MCP
	rt.cfg.Server.Pages.Help.MCP = guide
	if err := rt.cfg.WriteConfigPath([]string{"server", "pages", "help", "mcp"}, guide, false); err != nil {
		rt.cfg.Server.Pages.Help.MCP = previous
		data, dataErr := rt.adminMCPHelpPageData(r)
		if dataErr != nil {
			http.Error(w, "Could not read MCP project guide setting ownership", http.StatusInternalServerError)
			return
		}
		data.Guide = guide
		data.FlashError = data.T("admin.pages.help.save_failed")
		renderTemplateStatus(w, "admin_mcp_help", data, http.StatusInternalServerError)
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource("", "pages.help.mcp_updated", "server.pages.help.mcp", "web", nil)
	}
	http.Redirect(w, r, adminPageBase(rt)+"/pages/help/mcp?saved=1", http.StatusSeeOther)
}

func (rt *Router) adminMCPHelpPageData(r *http.Request) (adminMCPHelpPageData, error) {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.pages.help.title")
	base.ActiveNav = "pages/help/mcp"
	source, err := rt.cfg.ConfigPathOwner([]string{"server", "pages", "help", "mcp"})
	if err != nil {
		return adminMCPHelpPageData{}, err
	}
	return adminMCPHelpPageData{BaseTemplateData: base, Guide: rt.cfg.Server.Pages.Help.MCP, GuideSource: source}, nil
}

package handler

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

var blocklistIDPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

type blocklistPageData struct {
	BaseTemplateData
	Settings     config.BlocklistConfig
	Sources      []server.BlocklistSourceStatus
	TotalRules   int
	BlockedToday int
}

type blocklistSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	AutoUpdate    *bool   `json:"auto_update"`
	Action        *string `json:"action"`
	RejectMessage *string `json:"reject_message"`
	LogBlocked    *bool   `json:"log_blocked"`
}

type blocklistSourceInput struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	URL     string `json:"url"`
	Enabled *bool  `json:"enabled"`
}

type blocklistSourcePatch struct {
	Type    *string `json:"type"`
	URL     *string `json:"url"`
	Enabled *bool   `json:"enabled"`
}

func (rt *Router) getBlocklists(w http.ResponseWriter, _ *http.Request) {
	cfg := rt.cfg.Server.Security.Blocklists
	sources := rt.blocklists.Sources()
	totalRules, active := 0, 0
	for _, source := range sources {
		totalRules += source.RuleCount
		if source.Enabled && source.LastUpdated != nil {
			active++
		}
	}
	renderJSONStatus(w, map[string]any{
		"enabled": cfg.Enabled, "action": cfg.Action, "auto_update": cfg.AutoUpdate,
		"total_rules": totalRules, "blocked_today": rt.blocklists.BlockedToday(),
		"total_sources": len(sources), "active_sources": active, "sources": sources,
	}, http.StatusOK)
}

func (rt *Router) getBlocklistStats(w http.ResponseWriter, _ *http.Request) {
	totalRules, active := 0, 0
	for _, source := range rt.blocklists.Sources() {
		totalRules += source.RuleCount
		if source.Enabled && source.LastUpdated != nil {
			active++
		}
	}
	renderJSONStatus(w, map[string]any{"enabled": rt.cfg.Server.Security.Blocklists.Enabled, "total_rules": totalRules, "total_sources": len(rt.blocklists.Sources()), "active_sources": active, "blocked_today": rt.blocklists.BlockedToday()}, http.StatusOK)
}

func (rt *Router) patchBlocklistSettings(w http.ResponseWriter, r *http.Request) {
	var patch blocklistSettingsPatch
	if err := decodeRequest(r, &patch); err != nil {
		http.Error(w, "Invalid blocklist settings", http.StatusBadRequest)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
	}
	if patch.AutoUpdate != nil {
		next.AutoUpdate = *patch.AutoUpdate
	}
	if patch.Action != nil {
		next.Action = strings.TrimSpace(*patch.Action)
	}
	if patch.RejectMessage != nil {
		next.RejectMessage = strings.TrimSpace(*patch.RejectMessage)
	}
	if patch.LogBlocked != nil {
		next.LogBlocked = *patch.LogBlocked
	}
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Invalid blocklist settings", http.StatusBadRequest)
		return
	}
	renderJSONStatus(w, map[string]any{"enabled": next.Enabled, "action": next.Action, "auto_update": next.AutoUpdate}, http.StatusOK)
}

func (rt *Router) addBlocklistSource(w http.ResponseWriter, r *http.Request) {
	var input blocklistSourceInput
	if err := decodeRequest(r, &input); err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	input.ID = strings.TrimSpace(input.ID)
	input.Type = strings.TrimSpace(input.Type)
	input.URL = strings.TrimSpace(input.URL)
	if !blocklistIDPattern.MatchString(input.ID) || input.ID == "firehol_level1" {
		http.Error(w, "Invalid blocklist source ID", http.StatusBadRequest)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	for _, source := range next.ExtraSources {
		if source.ID == input.ID {
			http.Error(w, "Blocklist source already exists", http.StatusConflict)
			return
		}
	}
	if input.Enabled == nil {
		enabled := true
		input.Enabled = &enabled
	}
	next.ExtraSources = append(next.ExtraSources, config.BlocklistSourceConfig{ID: input.ID, Type: input.Type, URL: input.URL, Enabled: input.Enabled})
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	renderJSONStatus(w, map[string]any{"id": input.ID, "type": input.Type, "url": input.URL, "enabled": input.Enabled == nil || *input.Enabled}, http.StatusCreated)
}

func (rt *Router) patchBlocklistSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("name")
	if id == "firehol_level1" {
		http.Error(w, "Built-in blocklist is read-only", http.StatusForbidden)
		return
	}
	var patch blocklistSourcePatch
	if err := decodeRequest(r, &patch); err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	index := findBlocklistSource(next.ExtraSources, id)
	if index < 0 {
		http.Error(w, "Blocklist source not found", http.StatusNotFound)
		return
	}
	if patch.Type != nil {
		next.ExtraSources[index].Type = strings.TrimSpace(*patch.Type)
	}
	if patch.URL != nil {
		next.ExtraSources[index].URL = strings.TrimSpace(*patch.URL)
	}
	if patch.Enabled != nil {
		next.ExtraSources[index].Enabled = patch.Enabled
	}
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	renderJSONStatus(w, map[string]any{"id": id, "type": next.ExtraSources[index].Type, "url": next.ExtraSources[index].URL, "enabled": next.ExtraSources[index].Enabled == nil || *next.ExtraSources[index].Enabled}, http.StatusOK)
}

func (rt *Router) deleteBlocklistSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("name")
	if id == "firehol_level1" {
		http.Error(w, "Built-in blocklist is read-only", http.StatusForbidden)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	index := findBlocklistSource(next.ExtraSources, id)
	if index < 0 {
		http.Error(w, "Blocklist source not found", http.StatusNotFound)
		return
	}
	next.ExtraSources = append(next.ExtraSources[:index], next.ExtraSources[index+1:]...)
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Could not save blocklist settings", http.StatusInternalServerError)
		return
	}
	if err := rt.blocklists.RemoveSourceData(id); err != nil {
		http.Error(w, "Blocklist source was removed but its stored copy could not be deleted", http.StatusInternalServerError)
		return
	}
	rt.refreshHealthProbe(context.Background())
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) updateBlocklists(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var err error
	if id := r.PathValue("name"); id != "" {
		err = rt.blocklists.UpdateSource(ctx, id)
	} else {
		err = rt.blocklists.Update(ctx)
	}
	if err != nil {
		http.Error(w, "Blocklist update failed; last good data remains active", http.StatusBadGateway)
		return
	}
	rt.refreshHealthProbe(context.Background())
	renderJSONStatus(w, map[string]any{"updated": true, "sources": rt.blocklists.Sources()}, http.StatusOK)
}

func (rt *Router) checkBlocklistIP(w http.ResponseWriter, r *http.Request) {
	address, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return
	}
	source, blocked := rt.blocklists.Lookup().MatchedList(address)
	renderJSONStatus(w, map[string]any{"ip": address.Unmap().String(), "blocked": blocked, "source": source}, http.StatusOK)
}

func (rt *Router) serveAdminBlocklists(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	base.MetaTitle, base.ActiveNav = "Blocklists", "blocklists"
	sources := rt.blocklists.Sources()
	totalRules := 0
	for _, source := range sources {
		totalRules += source.RuleCount
	}
	renderTemplate(w, "admin_blocklists", blocklistPageData{BaseTemplateData: base, Settings: rt.cfg.Server.Security.Blocklists, Sources: sources, TotalRules: totalRules, BlockedToday: rt.blocklists.BlockedToday()})
}

func (rt *Router) saveAdminBlocklistSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	var err error
	if next.Enabled, err = config.ParseBool(r.FormValue("enabled"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if next.AutoUpdate, err = config.ParseBool(r.FormValue("auto_update"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	if next.LogBlocked, err = config.ParseBool(r.FormValue("log_blocked"), false); err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	next.Action = strings.TrimSpace(r.FormValue("action"))
	next.RejectMessage = strings.TrimSpace(r.FormValue("reject_message"))
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Invalid blocklist settings", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, baseAdminPath(rt)+"/network/blocklists", http.StatusSeeOther)
}

func (rt *Router) addAdminBlocklistSource(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	enabled := true
	next.ExtraSources = append(next.ExtraSources, config.BlocklistSourceConfig{ID: r.FormValue("id"), Type: r.FormValue("type"), URL: r.FormValue("url"), Enabled: &enabled})
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, baseAdminPath(rt)+"/network/blocklists", http.StatusSeeOther)
}

func (rt *Router) deleteAdminBlocklistSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("name")
	if id == "firehol_level1" {
		http.Error(w, "Built-in blocklist is read-only", http.StatusForbidden)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	index := findBlocklistSource(next.ExtraSources, id)
	if index < 0 {
		http.Error(w, "Blocklist source not found", http.StatusNotFound)
		return
	}
	next.ExtraSources = append(next.ExtraSources[:index], next.ExtraSources[index+1:]...)
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Could not save blocklist settings", http.StatusInternalServerError)
		return
	}
	if err := rt.blocklists.RemoveSourceData(id); err != nil {
		http.Error(w, "Blocklist source was removed but its stored copy could not be deleted", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, baseAdminPath(rt)+"/network/blocklists", http.StatusSeeOther)
}

func (rt *Router) toggleAdminBlocklistSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("name")
	if id == "firehol_level1" {
		http.Error(w, "Built-in blocklist is read-only", http.StatusForbidden)
		return
	}
	next := rt.cfg.Server.Security.Blocklists
	index := findBlocklistSource(next.ExtraSources, id)
	if index < 0 {
		http.Error(w, "Blocklist source not found", http.StatusNotFound)
		return
	}
	enabled := next.ExtraSources[index].Enabled == nil || *next.ExtraSources[index].Enabled
	next.ExtraSources[index].Enabled = new(bool)
	*next.ExtraSources[index].Enabled = !enabled
	if err := rt.saveBlocklistConfig(next); err != nil {
		http.Error(w, "Could not save blocklist settings", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, baseAdminPath(rt)+"/network/blocklists", http.StatusSeeOther)
}

func (rt *Router) updateAdminBlocklists(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := rt.blocklists.Update(ctx); err != nil {
		http.Error(w, "Blocklist update failed; last good data remains active", http.StatusBadGateway)
		return
	}
	rt.refreshHealthProbe(context.Background())
	http.Redirect(w, r, baseAdminPath(rt)+"/network/blocklists", http.StatusSeeOther)
}

func (rt *Router) saveBlocklistConfig(next config.BlocklistConfig) error {
	previous := rt.cfg.Server.Security.Blocklists
	rt.cfg.Server.Security.Blocklists = next
	if err := rt.cfg.Validate(); err != nil {
		rt.cfg.Server.Security.Blocklists = previous
		return err
	}
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.Security.Blocklists = previous
		return err
	}
	if err := rt.blocklists.Reload(next); err != nil {
		return err
	}
	rt.refreshHealthProbe(context.Background())
	return nil
}

func (rt *Router) refreshHealthProbe(ctx context.Context) {
	if rt.healthProbe != nil {
		if err := rt.healthProbe.ReplaceDatasetChecks(rt.datasetHealthChecks()); err != nil {
			log.Printf("ERROR: register health dataset checks: %v", err)
		}
		rt.healthProbe.Refresh(ctx)
	}
}

func findBlocklistSource(sources []config.BlocklistSourceConfig, id string) int {
	for index, source := range sources {
		if source.ID == id {
			return index
		}
	}
	return -1
}

func baseAdminPath(rt *Router) string {
	return "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration")
}

package handler

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type ipBlockRequest struct {
	IP       string `json:"ip"`
	CIDR     string `json:"cidr"`
	Type     string `json:"type"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"`
}

type ipBlockPageData struct {
	BaseTemplateData
	Blocks        []ipBlockPageRow
	History       []ipBlockHistoryRow
	Detail        *server.IPBlock
	DetailPath    string
	DetailTypeKey string
	Error         string
	Success       string
}

type ipBlockPageRow struct {
	Block   server.IPBlock
	Target  string
	Path    string
	Expiry  string
	Never   bool
	TypeKey string
}

type ipBlockHistoryRow struct {
	Record  store.IPBlockRecord
	TypeKey string
	Target  string
}

func (rt *Router) listBlockedIPs(w http.ResponseWriter, r *http.Request) {
	blocks, err := rt.ipBlocks.List()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not load IP blocks")
		return
	}
	renderJSONStatus(w, map[string]any{"blocks": blocks, "count": len(blocks)}, http.StatusOK)
}

func (rt *Router) createBlockedIP(w http.ResponseWriter, r *http.Request) {
	var request ipBlockRequest
	if err := decodeRequest(r, &request); err != nil {
		respondError(w, http.StatusBadRequest, "invalid IP block request")
		return
	}
	input := request.CIDR
	if input == "" {
		input = request.IP
	}
	block, err := rt.createManualIPBlock(r, input, request.Type, request.Reason, request.Duration)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	renderJSONStatus(w, block, http.StatusCreated)
}

func (rt *Router) getBlockedIP(w http.ResponseWriter, r *http.Request) {
	input := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
	block, err := rt.ipBlocks.Get(input)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid IP address or CIDR")
		return
	}
	if block == nil {
		respondError(w, http.StatusNotFound, "IP block not found")
		return
	}
	renderJSONStatus(w, block, http.StatusOK)
}

func (rt *Router) deleteBlockedIP(w http.ResponseWriter, r *http.Request) {
	input := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
	changed, err := rt.ipBlocks.Unblock(r.Context(), input, ipBlockActor(r), "manual unblock")
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid IP address or CIDR")
		return
	}
	if !changed {
		respondError(w, http.StatusNotFound, "IP block not found")
		return
	}
	rt.logIPBlockEvent("security.ip_unblocked", input, ipBlockActor(r), "manual unblock", ipBlockActor(r))
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) purgeExpiredIPBlocks(w http.ResponseWriter, r *http.Request) {
	blocks, err := rt.ipBlocks.CleanupExpired(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not purge expired IP blocks")
		return
	}
	for _, block := range blocks {
		rt.logIPBlockEvent("security.ip_unblocked", ipBlockTarget(block), "system", "expired", "system")
	}
	renderJSONStatus(w, map[string]any{"expired": blocks, "count": len(blocks)}, http.StatusOK)
}

func (rt *Router) serveAdminIPBlocks(w http.ResponseWriter, r *http.Request) {
	blocks, err := rt.ipBlocks.List()
	if err != nil {
		http.Error(w, "Could not load IP blocks", http.StatusInternalServerError)
		return
	}
	history, err := rt.db.ListIPBlockHistory(100)
	if err != nil {
		http.Error(w, "Could not load IP block history", http.StatusInternalServerError)
		return
	}
	data := ipBlockPageData{BaseTemplateData: newBaseData(rt, r), Blocks: ipBlockPageRows(blocks), History: ipBlockHistoryRows(history)}
	data.MetaTitle = data.T("admin.ip_block.title")
	data.ActiveNav = "security/blocked-ips"
	if r.PathValue("ip") != "" {
		input := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
		data.Detail, err = rt.ipBlocks.Get(input)
		if err != nil {
			http.Error(w, "Invalid IP address or CIDR", http.StatusBadRequest)
			return
		}
		if data.Detail == nil {
			http.NotFound(w, r)
			return
		}
		detailTarget := data.Detail.CIDR
		if detailTarget == "" {
			detailTarget = data.Detail.IP
		}
		data.DetailPath = strings.ReplaceAll(detailTarget, "/", "_")
		data.DetailTypeKey = translatedIPBlockType(string(data.Detail.Type))
	}
	renderTemplate(w, "admin_ip_blocks", data)
}

func (rt *Router) addAdminIPBlock(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.invalid")
		return
	}
	if _, err := rt.createManualIPBlock(r, r.FormValue("cidr"), r.FormValue("type"), r.FormValue("reason"), r.FormValue("duration")); err != nil {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.invalid")
		return
	}
	http.Redirect(w, r, rt.ipBlocksAdminURL(), http.StatusSeeOther)
}

func (rt *Router) unblockAdminIP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	input := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
	changed, err := rt.ipBlocks.Unblock(r.Context(), input, ipBlockActor(r), "manual unblock")
	if err != nil || !changed {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.unblock_failed")
		return
	}
	rt.logIPBlockEvent("security.ip_unblocked", input, ipBlockActor(r), "manual unblock", ipBlockActor(r))
	http.Redirect(w, r, rt.ipBlocksAdminURL(), http.StatusSeeOther)
}

func (rt *Router) updateAdminIPBlock(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	input := strings.ReplaceAll(r.PathValue("ip"), "_", "/")
	current, err := rt.ipBlocks.Get(input)
	if err != nil || current == nil {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.update_failed")
		return
	}
	blockType, duration, event := "", "", ""
	switch r.FormValue("operation") {
	case "extend":
		blockType, duration = "extended", "24h"
		event = "security.ip_block_extended"
	case "permanent":
		blockType = "permanent"
		event = "security.ip_blocked"
	default:
		rt.renderIPBlockFormError(w, r, "admin.ip_block.update_failed")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		reason = current.Reason
	}
	if len(reason) > 255 || strings.ContainsAny(reason, "\x00\r\n") {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.update_failed")
		return
	}
	parsedDuration := time.Duration(0)
	if duration != "" {
		parsedDuration, err = time.ParseDuration(duration)
		if err != nil {
			rt.renderIPBlockFormError(w, r, "admin.ip_block.update_failed")
			return
		}
	}
	block, err := rt.ipBlocks.BlockManually(r.Context(), ipBlockTarget(*current), blockType, reason, ipBlockActor(r), parsedDuration)
	if err != nil {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.update_failed")
		return
	}
	length := "permanent"
	if block.ExpiresAt != nil {
		length = "24h"
	}
	rt.logIPBlockEvent(event, ipBlockTarget(*block), reason, length, ipBlockActor(r))
	http.Redirect(w, r, rt.ipBlocksAdminURL(), http.StatusSeeOther)
}

func (rt *Router) bulkUnblockAdminIPs(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	for _, input := range r.Form["cidr"] {
		changed, err := rt.ipBlocks.Unblock(r.Context(), input, ipBlockActor(r), "bulk manual unblock")
		if err != nil {
			rt.renderIPBlockFormError(w, r, "admin.ip_block.unblock_failed")
			return
		}
		if changed {
			rt.logIPBlockEvent("security.ip_unblocked", input, ipBlockActor(r), "bulk manual unblock", ipBlockActor(r))
		}
	}
	http.Redirect(w, r, rt.ipBlocksAdminURL(), http.StatusSeeOther)
}

func (rt *Router) purgeExpiredAdminIPBlocks(w http.ResponseWriter, r *http.Request) {
	blocks, err := rt.ipBlocks.CleanupExpired(r.Context())
	if err != nil {
		rt.renderIPBlockFormError(w, r, "admin.ip_block.purge_failed")
		return
	}
	for _, block := range blocks {
		rt.logIPBlockEvent("security.ip_unblocked", ipBlockTarget(block), "system", "expired", "system")
	}
	http.Redirect(w, r, rt.ipBlocksAdminURL(), http.StatusSeeOther)
}

func (rt *Router) exportAdminIPBlocks(w http.ResponseWriter, r *http.Request) {
	blocks, err := rt.ipBlocks.List()
	if err != nil {
		http.Error(w, "Could not export IP blocks", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ip-blocks.csv"`)
	csvWriter := csv.NewWriter(w)
	if err := csvWriter.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"}); err != nil {
		return
	}
	for _, block := range blocks {
		expires := ""
		if block.ExpiresAt != nil {
			expires = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if err := csvWriter.Write([]string{block.IP, block.CIDR, string(block.Type), block.Reason, block.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(block.OffenseCount), strconv.FormatBool(block.AutoBlocked), block.BlockedBy}); err != nil {
			return
		}
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		return
	}
}

func (rt *Router) createManualIPBlock(r *http.Request, input, blockType, reason, durationText string) (*server.IPBlock, error) {
	input = strings.TrimSpace(input)
	if input == "" || len(input) > 128 {
		return nil, errors.New("enter a valid IP address or CIDR")
	}
	if strings.TrimSpace(reason) == "" || len(reason) > 255 || strings.ContainsAny(reason, "\x00\r\n") {
		return nil, errors.New("reason must contain 1 to 255 characters")
	}
	duration := time.Duration(0)
	if durationText != "" {
		var err error
		duration, err = time.ParseDuration(durationText)
		if err != nil || duration <= 0 || duration > 7*24*time.Hour {
			return nil, errors.New("duration must be positive and no longer than 7 days")
		}
	}
	if blockType == "extended" && duration != 0 && duration != 24*time.Hour {
		return nil, errors.New("extended blocks last 24 hours")
	}
	if blockType == "permanent" && duration != 0 {
		return nil, errors.New("permanent blocks do not have a duration")
	}
	block, err := rt.ipBlocks.BlockManually(r.Context(), input, blockType, strings.TrimSpace(reason), ipBlockActor(r), duration)
	if err != nil {
		return nil, err
	}
	length := "permanent"
	if block.ExpiresAt != nil {
		length = time.Until(*block.ExpiresAt).Round(time.Second).String()
	}
	rt.logIPBlockEvent("security.ip_blocked", ipBlockTarget(*block), block.Reason, length, ipBlockActor(r))
	return block, nil
}

func (rt *Router) renderIPBlockFormError(w http.ResponseWriter, r *http.Request, messageKey string) {
	blocks, listErr := rt.ipBlocks.List()
	if listErr != nil {
		http.Error(w, "Could not load IP blocks", http.StatusInternalServerError)
		return
	}
	history, historyErr := rt.db.ListIPBlockHistory(100)
	if historyErr != nil {
		http.Error(w, "Could not load IP block history", http.StatusInternalServerError)
		return
	}
	data := ipBlockPageData{BaseTemplateData: newBaseData(rt, r), Blocks: ipBlockPageRows(blocks), History: ipBlockHistoryRows(history)}
	data.MetaTitle = data.T("admin.ip_block.title")
	data.ActiveNav = "security/blocked-ips"
	data.Error = data.T(messageKey)
	renderTemplateStatus(w, "admin_ip_blocks", data, http.StatusBadRequest)
}

func ipBlockPageRows(blocks []server.IPBlock) []ipBlockPageRow {
	rows := make([]ipBlockPageRow, 0, len(blocks))
	for _, block := range blocks {
		target := ipBlockTarget(block)
		path := strings.ReplaceAll(target, "/", "_")
		expiry := ""
		never := block.ExpiresAt == nil
		if block.ExpiresAt != nil {
			remaining := time.Until(*block.ExpiresAt).Round(time.Second)
			if remaining < 0 {
				remaining = 0
			}
			expiry = remaining.String()
		}
		rows = append(rows, ipBlockPageRow{Block: block, Target: target, Path: path, Expiry: expiry, Never: never, TypeKey: translatedIPBlockType(string(block.Type))})
	}
	return rows
}

func ipBlockHistoryRows(records []store.IPBlockRecord) []ipBlockHistoryRow {
	rows := make([]ipBlockHistoryRow, 0, len(records))
	for _, record := range records {
		target := record.CIDR
		if target == "" {
			target = record.IP
		}
		rows = append(rows, ipBlockHistoryRow{Record: record, TypeKey: translatedIPBlockType(record.Type), Target: target})
	}
	return rows
}

func translatedIPBlockType(blockType string) string {
	return "admin.ip_block." + blockType
}

func ipBlockTarget(block server.IPBlock) string {
	if block.CIDR != "" {
		return block.CIDR
	}
	return block.IP
}

func (rt *Router) ipBlocksAdminURL() string {
	return "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration") + "/security/blocked-ips"
}

func ipBlockActor(r *http.Request) string {
	if actor, ok := server.GetUserIDFromContext(r.Context()); ok && strings.TrimSpace(actor) != "" {
		return actor
	}
	return "admin"
}

func (rt *Router) logIPBlockEvent(action, cidr, reason, duration, actor string) {
	if rt.logger == nil {
		return
	}
	details := map[string]interface{}{"ip": cidr, "reason": reason, "duration": duration, "auto": false, "manual": true, "blocked_by": actor}
	if action == "security.ip_unblocked" {
		details = map[string]interface{}{"ip": cidr, "unblocked_by": actor, "reason": duration}
	}
	rt.logger.LogAudit(actor, action, cidr, details)
}

func (rt *Router) applyAutomaticIPBlock(r *http.Request, address, reason string) error {
	if rt.ipBlocks == nil {
		return fmt.Errorf("IP block manager is unavailable")
	}
	block, alertAdmins, err := rt.ipBlocks.BlockAutomatically(context.Background(), address, reason)
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "automatically block abusive IP", err)
		}
		return err
	}
	if block == nil {
		return nil
	}
	target := ipBlockTarget(*block)
	duration := "permanent"
	if block.ExpiresAt != nil {
		duration = time.Until(*block.ExpiresAt).Round(time.Second).String()
	}
	if rt.logger != nil {
		details := map[string]interface{}{"ip": target, "reason": reason, "duration": duration, "auto": true, "manual": false, "offense_count": block.OffenseCount}
		rt.logger.LogAudit("system", "security.ip_blocked", target, details)
		rt.logger.LogSecurity("security.threat_blocked", "Automatically blocked abusive source", target, details)
	}
	if !alertAdmins {
		return nil
	}
	admins, err := rt.db.ListServerAdmins()
	if err != nil {
		if rt.logger != nil {
			rt.logger.LogError("security", "load admins for repeated-offender alert", err)
		}
		return err
	}
	language := rt.i18n.DetectLanguage(r)
	for _, admin := range admins {
		message := fmt.Sprintf(rt.i18n.Translate("admin.ip_block.alert", language), target, block.OffenseCount)
		if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{Type: "warning", Title: rt.i18n.Translate("admin.ip_block.alert_title", language), Message: message, Link: rt.ipBlocksAdminURL()}); err != nil && rt.logger != nil {
			rt.logger.LogError("security", "write repeated-offender admin alert", err)
		}
	}
	return nil
}

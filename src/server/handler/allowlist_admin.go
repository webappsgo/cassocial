package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/webappsgo/cassocial/src/server"
)

type allowlistRequest struct {
	CIDR        string `json:"cidr"`
	Description string `json:"description"`
}

type adminAllowlistPageData struct {
	BaseTemplateData
	Entries    []server.AllowlistEntry
	CheckedIP  string
	Match      *server.AllowlistEntry
	CheckError string
}

func (rt *Router) listIPAllowlist(w http.ResponseWriter, r *http.Request) {
	entries, err := rt.listAllowlistEntries()
	if err != nil {
		http.Error(w, "Could not load IP allowlist", http.StatusInternalServerError)
		return
	}
	renderJSONStatus(w, map[string]any{"entries": entries, "count": len(entries)}, http.StatusOK)
}

func (rt *Router) addIPAllowlist(w http.ResponseWriter, r *http.Request) {
	var input allowlistRequest
	if err := decodeRequest(r, &input); err != nil {
		http.Error(w, "Invalid allowlist request", http.StatusBadRequest)
		return
	}
	entry, err := rt.createIPAllowlist(input, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	renderJSONStatus(w, entry, http.StatusCreated)
}

func (rt *Router) deleteIPAllowlist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entry := rt.findDynamicAllowlistEntry(id)
	if err := rt.db.DeleteIPAllowlistEntry(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Allowlist entry not found", http.StatusNotFound)
		} else {
			http.Error(w, "Could not remove allowlist entry", http.StatusInternalServerError)
		}
		return
	}
	if err := rt.loadAllowlist(); err != nil {
		http.Error(w, "Allowlist changed but could not refresh the active list", http.StatusInternalServerError)
		return
	}
	if entry != nil {
		rt.logAllowlistEvent(`{"event":"security.ip_allowlist_removed","cidr":%q,"removed_by":%q}`, entry.CIDR, allowlistActor(r))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) checkIPAllowlist(w http.ResponseWriter, r *http.Request) {
	address, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return
	}
	entry := rt.allowlist.Match(address)
	renderJSONStatus(w, map[string]any{"ip": address.Unmap().String(), "allowlisted": entry != nil, "entry": entry}, http.StatusOK)
}

func (rt *Router) serveAdminIPAllowlist(w http.ResponseWriter, r *http.Request) {
	entries, err := rt.listAllowlistEntries()
	if err != nil {
		http.Error(w, "Could not load IP allowlist", http.StatusInternalServerError)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle, base.ActiveNav = base.T("admin.allowlist.title"), "allowlist"
	data := adminAllowlistPageData{BaseTemplateData: base, Entries: entries}
	data.CheckedIP = strings.TrimSpace(r.URL.Query().Get("check_ip"))
	if data.CheckedIP != "" {
		address, parseErr := netip.ParseAddr(data.CheckedIP)
		if parseErr != nil {
			data.CheckError = base.T("admin.allowlist.invalid_ip")
		} else {
			data.CheckedIP = address.Unmap().String()
			data.Match = rt.allowlist.Match(address)
		}
	}
	renderTemplate(w, "admin_allowlist", data)
}

func (rt *Router) addAdminIPAllowlist(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	if _, err := rt.createIPAllowlist(allowlistRequest{CIDR: r.FormValue("cidr"), Description: r.FormValue("description")}, r); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/security/allowlist", http.StatusSeeOther)
}

func (rt *Router) deleteAdminIPAllowlist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entry := rt.findDynamicAllowlistEntry(id)
	if err := rt.db.DeleteIPAllowlistEntry(id); err != nil {
		http.Error(w, "Could not remove allowlist entry", http.StatusBadRequest)
		return
	}
	if err := rt.loadAllowlist(); err != nil {
		http.Error(w, "Allowlist changed but could not refresh the active list", http.StatusInternalServerError)
		return
	}
	if entry != nil {
		rt.logAllowlistEvent(`{"event":"security.ip_allowlist_removed","cidr":%q,"removed_by":%q}`, entry.CIDR, allowlistActor(r))
	}
	http.Redirect(w, r, "/server/"+routeSegment(rt.cfg.Server.AdminPath, "administration")+"/security/allowlist", http.StatusSeeOther)
}

func (rt *Router) createIPAllowlist(input allowlistRequest, r *http.Request) (*server.AllowlistEntry, error) {
	canonical, err := server.CanonicalAllowlistCIDR(input.CIDR)
	if err != nil {
		return nil, err
	}
	prefix, _ := netip.ParsePrefix(canonical)
	minimumBits := 8
	if prefix.Addr().Is6() {
		minimumBits = 16
	}
	if prefix.Bits() < minimumBits {
		return nil, fmt.Errorf("allowlist prefixes must be /8 or narrower for IPv4 and /16 or narrower for IPv6")
	}
	input.Description = strings.TrimSpace(input.Description)
	if input.Description == "" {
		input.Description = "Admin added IP allowlist entry"
	}
	if len(input.Description) > 255 {
		return nil, fmt.Errorf("description must contain 1 to 255 characters")
	}
	actor := allowlistActor(r)
	created, err := rt.db.CreateIPAllowlistEntry(canonical, input.Description, actor)
	if err != nil {
		return nil, fmt.Errorf("could not add allowlist entry: %w", err)
	}
	if err := rt.loadAllowlist(); err != nil {
		return nil, fmt.Errorf("entry saved but active allowlist could not reload: %w", err)
	}
	rt.logAllowlistEvent(`{"event":"security.ip_allowlisted","cidr":%q,"description":%q,"added_by":%q}`, created.CIDR, created.Description, created.AddedBy)
	return &server.AllowlistEntry{ID: created.ID, CIDR: created.CIDR, Description: created.Description, AddedAt: created.AddedAt, AddedBy: created.AddedBy}, nil
}

func allowlistActor(r *http.Request) string {
	actor, ok := server.GetUsernameFromContext(r.Context())
	if !ok || strings.TrimSpace(actor) == "" {
		return "admin"
	}
	return actor
}

func (rt *Router) findDynamicAllowlistEntry(id string) *server.AllowlistEntry {
	entries, err := rt.listAllowlistEntries()
	if err != nil {
		return nil
	}
	for index := range entries {
		if entries[index].ID == id {
			return &entries[index]
		}
	}
	return nil
}

func (rt *Router) logAllowlistEvent(format string, args ...any) {
	if rt.publicContact != nil {
		rt.publicContact.securityEvent(format, args...)
	}
}

func (rt *Router) listAllowlistEntries() ([]server.AllowlistEntry, error) {
	entries := make([]server.AllowlistEntry, 0, len(rt.cfg.Server.Security.Allowlist))
	for _, entry := range rt.cfg.Server.Security.Allowlist {
		entries = append(entries, server.AllowlistEntry{CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"})
	}
	dynamic, err := rt.db.ListIPAllowlistEntries()
	if err != nil {
		return nil, err
	}
	for _, entry := range dynamic {
		entries = append(entries, server.AllowlistEntry{ID: entry.ID, CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: entry.AddedBy})
	}
	return entries, nil
}

func renderJSONStatus(w http.ResponseWriter, value any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

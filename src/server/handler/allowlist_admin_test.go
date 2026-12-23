package handler

import (
	"encoding/json"
	"github.com/webappsgo/cassocial/src/server"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAdminAPIAllowlistCRUDAndCheck(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest("POST", "/api/v1/server/administration/security/allowlist", nil)
	entry, err := rt.createIPAllowlist(allowlistRequest{CIDR: "192.0.2.40/24"}, request)
	if err != nil {
		t.Fatal(err)
	}
	if entry.CIDR != "192.0.2.0/24" || entry.Description == "" || entry.AddedBy != "admin" {
		t.Fatalf("created entry = %#v", entry)
	}
	if rt.allowlist.Match(netip.MustParseAddr("192.0.2.10")) == nil {
		t.Fatal("created IP range did not become active")
	}
	if _, err := rt.createIPAllowlist(allowlistRequest{CIDR: "0.0.0.0/0", Description: "broad"}, request); err == nil {
		t.Fatal("accepted an overly broad dynamic entry")
	}

	list := httptest.NewRecorder()
	rt.listIPAllowlist(list, httptest.NewRequest("GET", "/", nil))
	var payload struct {
		Entries []map[string]any `json:"entries"`
		Count   int              `json:"count"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &payload); err != nil || list.Code != 200 || payload.Count != 1 {
		t.Fatalf("list response status=%d count=%d err=%v body=%s", list.Code, payload.Count, err, list.Body.String())
	}

	delete := httptest.NewRecorder()
	deleteRequest := httptest.NewRequest("DELETE", "/", nil)
	deleteRequest.SetPathValue("id", entry.ID)
	rt.deleteIPAllowlist(delete, deleteRequest)
	if delete.Code != 204 || rt.allowlist.Contains(netip.MustParseAddr("192.0.2.10")) {
		t.Fatalf("delete status=%d active=%v", delete.Code, rt.allowlist.Contains(netip.MustParseAddr("192.0.2.10")))
	}
}

func TestAdminAllowlistPageRendersCheckResult(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest("POST", "/", nil)
	if _, err := rt.createIPAllowlist(allowlistRequest{CIDR: "192.0.2.0/24", Description: "Office"}, request); err != nil {
		t.Fatal(err)
	}
	getRequest := httptest.NewRequest("GET", "/?check_ip=192.0.2.10", nil)
	data := adminAllowlistPageData{BaseTemplateData: newBaseData(rt, getRequest), Entries: []server.AllowlistEntry{{CIDR: "192.0.2.0/24", Description: "Office", AddedBy: "admin"}}}
	data.CheckedIP = "192.0.2.10"
	data.Match = rt.allowlist.Match(netip.MustParseAddr(data.CheckedIP))
	var debugOutput strings.Builder
	if err := templateCache["admin_allowlist"].ExecuteTemplate(&debugOutput, "admin", data); err != nil {
		t.Fatalf("render admin allowlist template: %v", err)
	}
	response := httptest.NewRecorder()
	rt.serveAdminIPAllowlist(response, getRequest)
	body := response.Body.String()
	for _, want := range []string{"IP allowlist", "192.0.2.10", "192.0.2.0/24", "Office", "Allowlisted"} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered allowlist page missing %q (status=%d body=%s)", want, response.Code, body)
		}
	}
}

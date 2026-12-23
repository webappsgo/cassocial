package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminClusterNodesPageShowsStandaloneStateWithoutJavaScript(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.serveAdminClusterNodesPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/nodes", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("cluster nodes page status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, "Cluster node details are available") || !strings.Contains(body, "/server/administration/nodes/settings") {
		t.Fatalf("cluster nodes page is missing standalone guidance or settings link: %s", body)
	}
}

func TestAdminClusterNodesPageRouteRequiresAdminSession(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/nodes", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated cluster nodes page status/location = %d/%q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminClusterNodesPageLinksNodeNameToDetails(t *testing.T) {
	newTestRouter(t)
	response := httptest.NewRecorder()
	data := adminClusterNodesPageData{
		BaseTemplateData: BaseTemplateData{
			SiteName: "Cassocial", Lang: "en", Direction: "ltr",
			AdminBase: "/server/administration", AdminPath: "administration",
			AdminTheme: "light", AdminFontSize: "medium",
			T: func(key string) string { return key },
		},
		Nodes: []clusterNodeListItem{{ID: "node-a", Hostname: "node-a.example.com"}},
	}
	renderTemplate(response, "admin_cluster_nodes", data)
	if response.Code != http.StatusOK {
		t.Fatalf("cluster nodes template status = %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `href="/server/administration/nodes/node-a">node-a.example.com</a>`) {
		t.Fatalf("node hostname does not link to its detail page: %s", response.Body.String())
	}
}

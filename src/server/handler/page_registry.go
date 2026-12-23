package handler

import "sort"

type registeredHubPage struct {
	Hub            string
	Path           string
	TitleKey       string
	DescriptionKey string
	Order          int
	IsHub          bool
	Enabled        func(*Router) bool
}

type registeredEmailTemplateRoute struct {
	Method string
	Path   string
	Action string
	API    bool
}

var adminEmailTemplateRoutes = []registeredEmailTemplateRoute{
	{Method: "GET", Path: "/email/templates", Action: "page"},
	{Method: "POST", Path: "/email/templates/{name}", Action: "save"},
	{Method: "POST", Path: "/email/templates/{name}/reset", Action: "reset"},
	{Method: "GET", Path: "/email/templates", Action: "list", API: true},
	{Method: "GET", Path: "/email/templates/{name}", Action: "get", API: true},
	{Method: "PUT", Path: "/email/templates/{name}", Action: "update", API: true},
	{Method: "POST", Path: "/email/templates/{name}/reset", Action: "reset", API: true},
	{Method: "POST", Path: "/email/templates/{name}/preview", Action: "preview", API: true},
	{Method: "POST", Path: "/email/templates/{name}/test", Action: "test", API: true},
}

func alwaysEnabled(*Router) bool { return true }

var pageRegistry = []registeredHubPage{
	{Hub: "preferences", Path: "/server/preferences", TitleKey: "navigation.preferences", DescriptionKey: "preferences.hub.description", Order: 10, IsHub: true, Enabled: alwaysEnabled},
	{Hub: "preferences", Path: guestSyncPath, TitleKey: "preferences.sync.title", DescriptionKey: "preferences.sync.description", Order: 100, Enabled: alwaysEnabled},
	{Hub: "help", Path: "/server/help", TitleKey: "navigation.help", DescriptionKey: "help.hub.description", Order: 20, IsHub: true, Enabled: alwaysEnabled},
	{Hub: "help", Path: "/server/help/mcp", TitleKey: "help.mcp.title", DescriptionKey: "help.mcp.description", Order: 100, Enabled: alwaysEnabled},
}

func (rt *Router) registeredHubPages(hub string) []registeredHubPage {
	pages := make([]registeredHubPage, 0)
	for _, page := range pageRegistry {
		if page.Hub == hub && !page.IsHub && page.Enabled != nil && page.Enabled(rt) {
			pages = append(pages, page)
		}
	}
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].Order < pages[j].Order })
	return pages
}

func (rt *Router) registeredHubs() []registeredHubPage {
	hubs := make([]registeredHubPage, 0)
	for _, page := range pageRegistry {
		if page.IsHub && page.Enabled != nil && page.Enabled(rt) {
			hubs = append(hubs, page)
		}
	}
	sort.SliceStable(hubs, func(i, j int) bool { return hubs[i].Order < hubs[j].Order })
	return hubs
}

func (rt *Router) registeredPagePaths() map[string]struct{} {
	paths := make(map[string]struct{})
	for _, page := range pageRegistry {
		if page.Enabled != nil && page.Enabled(rt) {
			paths[page.Path] = struct{}{}
		}
	}
	return paths
}

package swagger

import "strings"

type projectRoute struct {
	method          string
	path            string
	summary         string
	operationID     string
	tag             string
	authenticated   bool
	optionalAuth    bool
	queryParameters []string
}

var projectRoutes = []projectRoute{
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance", summary: "Get compliance status", operationID: "getComplianceStatus", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/standards", summary: "Get compliance standards", operationID: "getComplianceStandards", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/compliance/standards", summary: "Update a compliance standard", operationID: "updateComplianceStandard", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/report", summary: "Generate a compliance report", operationID: "createComplianceReport", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/report/{report_id}", summary: "Get a compliance report", operationID: "getComplianceReport", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/breaches", summary: "List compliance breaches", operationID: "listComplianceBreaches", tag: "server-admin", authenticated: true, queryParameters: []string{"status", "limit", "offset"}},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/breaches", summary: "Report a compliance breach", operationID: "createComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}", summary: "Get a compliance breach", operationID: "getComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}", summary: "Update a compliance breach", operationID: "updateComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/investigate", summary: "Investigate a compliance breach", operationID: "investigateComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/contain", summary: "Contain a compliance breach", operationID: "containComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/notify", summary: "Notify users affected by a compliance breach", operationID: "notifyComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/resolve", summary: "Resolve a compliance breach", operationID: "resolveComplianceBreach", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/affected", summary: "Get aggregate breach impact", operationID: "getComplianceBreachAffectedSummary", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/timeline", summary: "Get a breach timeline", operationID: "getComplianceBreachTimeline", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/report", summary: "Download an authority report draft", operationID: "getComplianceBreachAuthorityReport", tag: "server-admin", authenticated: true, queryParameters: []string{"authority", "format"}},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/announcements", summary: "Get site announcements", operationID: "getAdminAnnouncements", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/announcements", summary: "Replace site announcements", operationID: "updateAdminAnnouncements", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/users", summary: "Update the authenticated user's settings", operationID: "updateCurrentUserSettings", tag: "users", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/auth/password/forgot", summary: "Request a one-time password reset link", operationID: "requestPasswordReset", tag: "auth"},
	{method: "POST", path: "/api/{api_version}/server/auth/username/forgot", summary: "Request a username reminder for a verified email address", operationID: "requestUsernameReminder", tag: "auth"},
	{method: "POST", path: "/api/{api_version}/server/auth/password/reset", summary: "Set a password using a one-time reset token", operationID: "resetPassword", tag: "auth"},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/moderation/users", summary: "List regular users for moderation", operationID: "listModerationUsers", tag: "server-admin", authenticated: true, queryParameters: []string{"q", "status", "cursor", "limit"}},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}", summary: "Get masked user details for moderation", operationID: "getModerationUser", tag: "server-admin", authenticated: true},
	{method: "DELETE", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}", summary: "Schedule a confirmed user deletion", operationID: "deleteModerationUser", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/disable", summary: "Disable a regular user and revoke sessions", operationID: "disableModeratedUser", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/enable", summary: "Enable a regular user", operationID: "enableModeratedUser", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/sessions/revoke", summary: "Revoke all sessions for a regular user", operationID: "revokeModeratedUserSessions", tag: "server-admin", authenticated: true},
	{method: "PUT", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/role", summary: "Assign an existing role to a regular user", operationID: "assignModeratedUserRole", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/password-reset", summary: "Send a one-time password reset link", operationID: "sendModeratedUserPasswordReset", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/{admin_username}/profile/password", summary: "Change the authenticated Server Admin password", operationID: "changeAdminProfilePassword", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/url/settings", summary: "Get public URL and domain detection settings", operationID: "getAdminURLSettings", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/url/settings", summary: "Update public URL and domain detection settings", operationID: "updateAdminURLSettings", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/nodes", summary: "List cluster nodes", operationID: "getServerNodes", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/nodes/{node}", summary: "Get cluster node details", operationID: "getServerNode", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/nodes/tokens", summary: "Generate a one-time cluster join token", operationID: "createServerNodeJoinToken", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/nodes/settings", summary: "Get this node's identity settings", operationID: "getServerNodeIdentitySettings", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/nodes/settings", summary: "Update this node's identity settings", operationID: "patchServerNodeIdentitySettings", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/ssl", summary: "Get SSL settings and certificate status", operationID: "getSSLSettings", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/ssl", summary: "Update SSL settings", operationID: "updateSSLSettings", tag: "server-admin", authenticated: true},
	{method: "POST", path: "/api/{api_version}/server/{admin_path}/ssl/renew", summary: "Renew an app-managed certificate", operationID: "renewSSLCertificate", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/server/{admin_path}/ssl/dns-credentials", summary: "List DNS-01 credential variable status", operationID: "getDNSCredentials", tag: "server-admin", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/server/{admin_path}/ssl/dns-credentials", summary: "Store write-only DNS-01 credentials", operationID: "updateDNSCredentials", tag: "server-admin", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles", summary: "List the caller's profiles", operationID: "listUserProfiles", tag: "profiles", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/new", summary: "Describe the profile creation form", operationID: "getUserProfileCreateForm", tag: "profiles", authenticated: true},
	{method: "POST", path: "/api/{api_version}/users/profiles", summary: "Create a profile", operationID: "createUserProfile", tag: "profiles", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/{profile_id}", summary: "Get an owned profile", operationID: "getUserProfile", tag: "profiles", authenticated: true},
	{method: "PATCH", path: "/api/{api_version}/users/profiles/{profile_id}", summary: "Update an owned profile", operationID: "updateUserProfile", tag: "profiles", authenticated: true},
	{method: "DELETE", path: "/api/{api_version}/users/profiles/{profile_id}", summary: "Delete an owned profile", operationID: "deleteUserProfile", tag: "profiles", authenticated: true},
	{method: "GET", path: "/api/{api_version}/profiles/{slug}", summary: "Get a public profile", operationID: "getPublicProfile", tag: "profiles"},
	{method: "GET", path: "/api/{api_version}/profiles/{slug}/links", summary: "List public profile links", operationID: "listPublicProfileLinks", tag: "profiles"},
	{method: "GET", path: "/api/{api_version}/users/{username}", summary: "Get a public user's profile", operationID: "getPublicUserProfile", tag: "profiles"},
	{method: "GET", path: "/api/{api_version}/users/{username}.txt", summary: "Get a public user's profile as text", operationID: "getPublicUserProfileText", tag: "profiles"},
	{method: "GET", path: "/api/{api_version}/profiles/{slug}/qr", summary: "Generate a profile QR code", operationID: "getPublicProfileQR", tag: "profiles", authenticated: true, optionalAuth: true, queryParameters: []string{"format", "size"}},
	{method: "GET", path: "/api/{api_version}/users/profiles/{profile_id}/links", summary: "List links for an owned profile", operationID: "listProfileLinks", tag: "links", authenticated: true},
	{method: "POST", path: "/api/{api_version}/users/profiles/{profile_id}/links", summary: "Create a profile link", operationID: "createProfileLink", tag: "links", authenticated: true},
	{method: "PUT", path: "/api/{api_version}/users/links/{link_id}", summary: "Update an owned link", operationID: "updateUserLink", tag: "links", authenticated: true},
	{method: "DELETE", path: "/api/{api_version}/users/links/{link_id}", summary: "Delete an owned link", operationID: "deleteUserLink", tag: "links", authenticated: true},
	{method: "POST", path: "/api/{api_version}/users/profiles/{profile_id}/links/order", summary: "Reorder profile links", operationID: "reorderProfileLinks", tag: "links", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/{profile_id}/analytics", summary: "Read profile analytics", operationID: "getProfileAnalytics", tag: "analytics", authenticated: true, queryParameters: []string{"period"}},
	{method: "GET", path: "/api/{api_version}/users/profiles/{profile_id}/analytics/links", summary: "Read link analytics", operationID: "getLinkAnalytics", tag: "analytics", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/{profile_id}/analytics/export", summary: "Export profile analytics", operationID: "exportProfileAnalytics", tag: "analytics", authenticated: true, queryParameters: []string{"format"}},
	{method: "GET", path: "/api/{api_version}/services", summary: "List active services", operationID: "listServices", tag: "services", queryParameters: []string{"category", "limit", "offset"}},
	{method: "GET", path: "/api/{api_version}/services/search", summary: "Search active services", operationID: "searchServices", tag: "services", queryParameters: []string{"query", "category", "limit", "offset"}},
	{method: "GET", path: "/api/{api_version}/services/categories", summary: "List service categories", operationID: "listServiceCategories", tag: "services"},
	{method: "GET", path: "/api/{api_version}/services/popular", summary: "List popular services", operationID: "listPopularServices", tag: "services"},
	{method: "GET", path: "/api/{api_version}/services/{service_id}", summary: "Get an active service", operationID: "getService", tag: "services"},
	{method: "GET", path: "/api/{api_version}/users/shortlinks", summary: "List the caller's short links", operationID: "listUserShortlinks", tag: "shortlinks", authenticated: true},
	{method: "POST", path: "/api/{api_version}/users/shortlinks", summary: "Create a short link", operationID: "createUserShortlink", tag: "shortlinks", authenticated: true},
	{method: "DELETE", path: "/api/{api_version}/users/shortlinks/{code}", summary: "Delete an owned short link", operationID: "deleteUserShortlink", tag: "shortlinks", authenticated: true},
	{method: "GET", path: "/api/{api_version}/shortlinks/{code}", summary: "Get public short-link metadata", operationID: "getShortlink", tag: "shortlinks"},
	{method: "GET", path: "/api/{api_version}/links/{link_id}/click", summary: "Record an allowed link click", operationID: "recordLinkClick", tag: "links"},
	{method: "POST", path: "/api/{api_version}/users/profiles/import", summary: "Import a profile", operationID: "importUserProfile", tag: "profiles", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/import/{job_id}", summary: "Read an import result", operationID: "getUserProfileImport", tag: "profiles", authenticated: true},
	{method: "GET", path: "/api/{api_version}/users/profiles/export/{profile_id}", summary: "Export an owned profile", operationID: "exportUserProfile", tag: "profiles", authenticated: true},
}

func addProjectRoutePaths(paths map[string]PathItem) map[string]PathItem {
	for _, route := range projectRoutes {
		path := strings.TrimPrefix(route.path, "/api/{api_version}")
		item := paths[path]
		operation := projectRouteOperation(route)
		switch route.method {
		case "GET":
			item.Get = operation
		case "POST":
			item.Post = operation
		case "PUT":
			item.Put = operation
		case "PATCH":
			item.Patch = operation
		case "DELETE":
			item.Delete = operation
		}
		paths[path] = item
	}
	return paths
}

func projectRouteOperation(route projectRoute) *Operation {
	operation := &Operation{
		Summary:     route.summary,
		Description: "Request and response fields follow the project API route contract in IDEA.md.",
		OperationID: route.operationID,
		Tags:        []string{route.tag},
		Parameters:  append(projectPathParameters(strings.TrimPrefix(route.path, "/api/{api_version}"), route.operationID), projectQueryParameters(route.queryParameters)...),
		Responses: map[string]Response{
			"200": {Description: "Successful response", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
			"400": {Description: "Invalid request", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
			"404": {Description: "Resource not found", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
			"422": {Description: "Request values failed validation", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}},
		},
	}
	if route.authenticated {
		operation.Responses["401"] = Response{Description: "Bearer token required"}
		if route.optionalAuth {
			operation.Security = []map[string][]string{{}, {"bearerAuth": {}}}
		} else {
			operation.Security = []map[string][]string{{"bearerAuth": {}}}
		}
	}
	if route.operationID == "createUserProfile" || route.operationID == "createProfileLink" || route.operationID == "createUserShortlink" {
		operation.Responses["201"] = Response{Description: "Resource created", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}}
	}
	if route.operationID == "getUserProfileCreateForm" {
		field := Schema{Type: "object", Properties: map[string]Schema{
			"name": {Type: "string"}, "type": {Type: "string"}, "required": {Type: "boolean"},
			"min_length": {Type: "integer"}, "max_length": {Type: "integer"},
			"pattern": {Type: "string"}, "enum": {Type: "array", Items: &Schema{Type: "string"}},
		}}
		operation.Responses["200"] = Response{Description: "Profile creation form descriptor", Content: map[string]MediaType{
			"application/json": {Schema: Schema{Type: "object", Properties: map[string]Schema{
				"ok": {Type: "boolean"},
				"data": {Type: "object", Properties: map[string]Schema{
					"method": {Type: "string"}, "action": {Type: "string"},
					"fields": {Type: "array", Items: &field},
				}},
			}}},
		}}
	}
	if route.operationID == "changeAdminProfilePassword" {
		delete(operation.Responses, "200")
		operation.Responses["204"] = Response{Description: "Password changed"}
	}
	if route.operationID == "updateCurrentUserSettings" {
		operation.Description = "Updates the same five account settings as PATCH /users/settings. The email field is rejected because account email changes use the verification flow."
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{
			"application/json": {Schema: userAccountSettingsRequestSchema()},
		}}
		operation.Responses = map[string]Response{
			"200": {Description: "Account settings updated", Content: map[string]MediaType{"application/json": {Schema: userAccountSettingsEnvelopeSchema()}}},
			"400": {Description: "Invalid or unknown setting", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"401": {Description: "Bearer token required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"413": {Description: "Request body is too large", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Setting value is invalid", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Account settings could not be saved", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	switch route.operationID {
	case "getComplianceStatus":
		operation.Responses["200"] = Response{Description: "Current compliance scores and findings", Content: map[string]MediaType{"application/json": {Schema: complianceSnapshotEnvelopeSchema()}}}
	case "getComplianceStandards":
		operation.Responses["200"] = Response{Description: "Every supported compliance standard and its enabled state", Content: map[string]MediaType{"application/json": {Schema: complianceStandardsEnvelopeSchema()}}}
	case "updateComplianceStandard":
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: complianceStandardUpdateSchema()}}}
		operation.Responses = map[string]Response{
			"200": {Description: "Current standard states", Content: map[string]MediaType{"application/json": {Schema: complianceStandardsEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Unknown standard or malformed request", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Standard could not be saved", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	case "createComplianceReport":
		operation.RequestBody = &RequestBody{Content: map[string]MediaType{"application/json": {Schema: complianceReportCreateSchema()}}}
		operation.Responses = map[string]Response{
			"202": {Description: "Compliance report queued", Content: map[string]MediaType{"application/json": {Schema: complianceReportQueuedEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"409": {Description: "A compliance report is already being generated", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Unknown standard or malformed request", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Compliance report could not be queued", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	case "getComplianceReport":
		operation.Responses = map[string]Response{
			"200": {Description: "Immutable compliance snapshot", Content: map[string]MediaType{"application/json": {Schema: complianceSnapshotEnvelopeSchema()}}},
			"202": {Description: "Report queued or running", Content: map[string]MediaType{"application/json": {Schema: complianceReportQueuedEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"404": {Description: "Report not found or expired", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Report generation failed", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	case "listComplianceBreaches":
		operation.Responses["200"] = Response{Description: "Compliance breach records", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object", Properties: map[string]Schema{"data": {Type: "array", Items: ptrSchema(complianceBreachSchema())}}, Required: []string{"data"}}}}}
	case "createComplianceBreach":
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: complianceBreachCreateSchema()}}}
		operation.Responses = map[string]Response{
			"201": {Description: "Compliance breach created", Content: map[string]MediaType{"application/json": {Schema: complianceBreachEnvelopeSchema()}}},
			"400": {Description: "Malformed request", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Breach fields or detector trigger failed validation", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Breach could not be saved", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	case "updateComplianceBreach":
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: complianceBreachUpdateSchema()}}}
		operation.Responses["200"] = Response{Description: "Updated compliance breach", Content: map[string]MediaType{"application/json": {Schema: complianceBreachEnvelopeSchema()}}}
		operation.Responses["422"] = Response{Description: "Breach update or lifecycle transition failed validation", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}}
	case "resolveComplianceBreach":
		operation.RequestBody = &RequestBody{Content: map[string]MediaType{"application/json": {Schema: complianceBreachUpdateSchema()}}}
		operation.Responses["200"] = Response{Description: "Updated compliance breach", Content: map[string]MediaType{"application/json": {Schema: complianceBreachEnvelopeSchema()}}}
	case "investigateComplianceBreach", "containComplianceBreach", "notifyComplianceBreach":
		operation.Responses["200"] = Response{Description: "Updated compliance breach", Content: map[string]MediaType{"application/json": {Schema: complianceBreachEnvelopeSchema()}}}
	case "getComplianceBreach":
		operation.Responses["200"] = Response{Description: "Compliance breach", Content: map[string]MediaType{"application/json": {Schema: complianceBreachEnvelopeSchema()}}}
	case "getComplianceBreachAffectedSummary":
		operation.Responses["200"] = Response{Description: "Aggregate impact without user identities", Content: map[string]MediaType{"application/json": {Schema: complianceBreachAffectedEnvelopeSchema()}}}
	case "getComplianceBreachTimeline":
		operation.Responses["200"] = Response{Description: "Append-only breach timeline", Content: map[string]MediaType{"application/json": {Schema: complianceBreachTimelineEnvelopeSchema()}}}
	case "getComplianceBreachAuthorityReport":
		operation.Responses = map[string]Response{
			"200": {Description: "Authority report draft; JSON by default or Markdown when format=md", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}, "text/markdown": {Schema: Schema{Type: "string"}}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"404": {Description: "Breach not found", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Authority is not enabled or format is invalid", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	case "getAdminAnnouncements":
		operation.Responses["200"] = Response{Description: "Current site announcement configuration", Content: map[string]MediaType{"application/json": {Schema: announcementConfigEnvelopeSchema()}}}
	case "updateAdminAnnouncements":
		operation.Description = "Replaces web.announcements. Message IDs are unique lowercase letters, digits, or hyphens, 1 to 64 characters."
		operation.Responses = map[string]Response{
			"200": {Description: "Stored site announcement configuration", Content: map[string]MediaType{"application/json": {Schema: announcementConfigEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Announcement fields failed validation", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Announcement configuration could not be saved", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	if (route.method == "POST" || route.method == "PUT" || route.method == "PATCH") && !moderationBodylessOperation(route.operationID) && !strings.HasSuffix(route.operationID, "ComplianceBreach") && route.operationID != "updateComplianceStandard" && route.operationID != "createComplianceReport" {
		operation.RequestBody = &RequestBody{
			Required: route.method == "POST",
			Content: map[string]MediaType{
				"application/json": {Schema: projectRequestSchema(route.operationID)},
			},
		}
	}
	if route.operationID == "updateCurrentUserSettings" {
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{
			"application/json": {Schema: userAccountSettingsRequestSchema()},
		}}
	}
	if route.operationID == "updateAdminAnnouncements" {
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: projectRequestSchema(route.operationID)}}}
	}
	if route.method == "DELETE" && route.operationID != "deleteModerationUser" {
		delete(operation.Responses, "200")
		operation.Responses["204"] = Response{Description: "Resource deleted"}
	}
	if route.operationID == "deleteModerationUser" {
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: projectRequestSchema(route.operationID)}}}
	}
	if route.operationID == "deleteModerationUser" || route.operationID == "sendModeratedUserPasswordReset" {
		operation.Responses["202"] = Response{Description: "Accepted", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}}
	}
	if route.operationID == "requestUsernameReminder" {
		operation.Description = "Always returns the same accepted response. Sends the username only when the submitted email matches a verified account and SMTP is enabled."
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: Schema{
			Type: "object", Properties: map[string]Schema{"email": {Type: "string", Format: "email"}}, Required: []string{"email"},
		}}}}
		operation.Responses = map[string]Response{
			"202": {Description: "A username reminder will be sent when a verified account matches", Content: map[string]MediaType{"application/json": {Schema: Schema{
				Type: "object", Properties: map[string]Schema{"message": {Type: "string"}}, Required: []string{"message"},
			}}}},
			"400": {Description: "Invalid request body", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	if route.operationID == "deleteModerationUser" {
		operation.Responses["409"] = Response{Description: "Organization ownership must be transferred or removed first", Content: map[string]MediaType{"application/json": {Schema: Schema{Type: "object"}}}}
	}
	if route.operationID == "patchServerNodeIdentitySettings" {
		operation.Description = "Update this node's identity. The node ID can be changed only before the first successful cluster join. Display names contain 1 to 80 characters. Public URLs must pass the cluster health and public DNS validation contract."
		operation.RequestBody = &RequestBody{Content: map[string]MediaType{
			"application/json": {Schema: projectRequestSchema(route.operationID)},
		}}
		operation.Responses = map[string]Response{
			"200": {Description: "Node identity settings updated", Content: map[string]MediaType{"application/json": {Schema: clusterNodeIdentityEnvelopeSchema()}}},
			"400": {Description: "Invalid node identity or public URL", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"403": {Description: "Server Admin role required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"409": {Description: "Node ID conflict or node identity is immutable", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Node identity could not be persisted", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	if route.operationID == "getServerNodeIdentitySettings" {
		operation.Responses = map[string]Response{
			"200": {Description: "Current node identity settings", Content: map[string]MediaType{"application/json": {Schema: clusterNodeIdentityEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"403": {Description: "Server Admin role required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	switch route.operationID {
	case "getPublicProfileQR":
		operation.Responses["200"] = Response{Description: "Profile QR image", Content: map[string]MediaType{
			"image/png":     {Schema: Schema{Type: "string", Format: "binary"}},
			"image/svg+xml": {Schema: Schema{Type: "string"}},
		}}
	case "exportProfileAnalytics":
		operation.Responses["200"] = Response{Description: "Profile analytics export", Content: map[string]MediaType{
			"application/json": {Schema: Schema{Type: "object"}},
			"text/csv":         {Schema: Schema{Type: "string"}},
		}}
	case "recordLinkClick":
		delete(operation.Responses, "200")
		operation.Responses["307"] = Response{
			Description: "Temporary redirect to the validated link destination",
			Headers: map[string]Header{
				"Location": {Description: "Validated target URL", Schema: Schema{Type: "string", Format: "uri"}},
			},
		}
	}
	if route.operationID == "getServerNodes" {
		operation.Description = "Lists registered cluster nodes without disclosing private IP addresses."
		operation.Responses = map[string]Response{
			"200": {Description: "Registered cluster nodes", Content: map[string]MediaType{"application/json": {Schema: clusterNodeListEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"403": {Description: "Server Admin role required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"409": {Description: "Cluster node registry is unavailable in standalone mode", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Cluster nodes could not be loaded", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	if route.operationID == "getServerNode" {
		operation.Description = "Returns the node's latest heartbeat data only. Missing or stale fields are null and their section is degraded; the server does not probe remote nodes. Private IP addresses are omitted."
		operation.Responses = map[string]Response{
			"200": {Description: "Cluster node details from its latest heartbeat", Content: map[string]MediaType{"application/json": {Schema: clusterNodeDetailEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"403": {Description: "Server Admin role required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"404": {Description: "Cluster node not found", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"409": {Description: "Cluster node registry is unavailable in standalone mode", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Cluster node could not be loaded", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	if route.operationID == "createServerNodeJoinToken" {
		operation.Description = "Creates a single-use cluster enrollment token. Plaintext is returned only in this response and only its SHA-256 hash is stored."
		operation.RequestBody = &RequestBody{Required: true, Content: map[string]MediaType{"application/json": {Schema: projectRequestSchema(route.operationID)}}}
		operation.Responses = map[string]Response{
			"201": {Description: "One-use cluster join token created", Content: map[string]MediaType{"application/json": {Schema: clusterJoinTokenEnvelopeSchema()}}},
			"400": {Description: "Malformed request", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"401": {Description: "Server Admin authorization required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"403": {Description: "Server Admin role required", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"409": {Description: "Remote database and shared cache are not ready", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"422": {Description: "Hostname or label failed validation", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
			"500": {Description: "Join token could not be created", Content: map[string]MediaType{"application/json": {Schema: apiErrorEnvelopeSchema()}}},
		}
	}
	return operation
}

func ptrSchema(schema Schema) *Schema { return &schema }

func complianceBreachCreateSchema() Schema {
	stringSchema := Schema{Type: "string"}
	return Schema{Type: "object", Properties: map[string]Schema{
		"occurred_at": {Type: "string", Format: "date-time"}, "discovered_at": {Type: "string", Format: "date-time"},
		"severity": {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"type":     {Type: "string", MinLength: 1, MaxLength: 200}, "summary": {Type: "string", MinLength: 1, MaxLength: 1000},
		"description":   {Type: "string", MinLength: 1, MaxLength: 20000},
		"affected_data": {Type: "array", Items: &stringSchema}, "affected_count": {Type: "integer", Minimum: 0},
		"detection_method": {Type: "string", Enum: []string{"automated", "manual", "external"}},
		"trigger":          {Type: "string", Enum: []string{"brute_force", "credential_stuffing", "unusual_access", "mass_export", "privilege_escalation", "api_abuse", "session_anomaly", "database_anomaly", "file_access_anomaly"}, Description: "Required when detection_method is automated; omit for manual or external reports. Invalid config changes are log-only and cannot create an automated breach."},
		"containment":      {Type: "string", MaxLength: 4000},
	}, Required: []string{"occurred_at", "discovered_at", "severity", "type", "summary", "description", "affected_data", "detection_method"}}
}

func complianceBreachUpdateSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"status":      {Type: "string", Enum: []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}},
		"containment": {Type: "string", MaxLength: 4000}, "root_cause": {Type: "string", MaxLength: 4000}, "remediation": {Type: "string", MaxLength: 4000},
	}}
}

func complianceBreachEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{"data": complianceBreachSchema()}, Required: []string{"data"}}
}

func complianceBreachSchema() Schema {
	stringSchema := Schema{Type: "string"}
	return Schema{Type: "object", Properties: map[string]Schema{
		"id": stringSchema, "status": {Type: "string", Enum: []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}},
		"severity": {Type: "string", Enum: []string{"critical", "high", "medium", "low"}}, "type": stringSchema, "summary": stringSchema,
		"description": stringSchema, "occurred_at": {Type: "string", Format: "date-time"}, "discovered_at": {Type: "string", Format: "date-time"},
		"detected_by": stringSchema, "detection_method": stringSchema, "affected_data": {Type: "array", Items: &stringSchema},
		"affected_count": {Type: "integer"}, "containment": stringSchema, "root_cause": stringSchema, "remediation": stringSchema,
		"notify_deadline": {Type: "string", Format: "date-time"},
	}}
}

func complianceBreachAffectedEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{"data": {Type: "object", Properties: map[string]Schema{
		"affected_count": {Type: "integer"}, "affected_data": {Type: "array", Items: &Schema{Type: "string"}},
		"notifications": {Type: "object", Properties: map[string]Schema{"queued": {Type: "integer"}, "sent": {Type: "integer"}, "failed": {Type: "integer"}}},
	}}}, Required: []string{"data"}}
}

func complianceBreachTimelineEnvelopeSchema() Schema {
	event := Schema{Type: "object", Properties: map[string]Schema{
		"id": {Type: "integer"}, "breach_id": {Type: "string"}, "at": {Type: "string", Format: "date-time"},
		"event": {Type: "string"}, "actor": {Type: "string"}, "details": {Type: "object", AdditionalProperties: &Schema{}},
	}}
	return Schema{Type: "object", Properties: map[string]Schema{"data": {Type: "array", Items: &event}}, Required: []string{"data"}}
}

func userAccountSettingsRequestSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"display_name": {Type: "string"},
		"bio":          {Type: "string"},
		"location":     {Type: "string"},
		"website":      {Type: "string"},
		"timezone":     {Type: "string"},
	}}
}

func userAccountSettingsEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"},
		"data": {Type: "object", Properties: map[string]Schema{
			"display_name": {Type: "string"},
			"bio":          {Type: "string"},
			"location":     {Type: "string"},
			"website":      {Type: "string"},
			"timezone":     {Type: "string"},
		}, Required: []string{"display_name", "bio", "location", "website", "timezone"}},
	}, Required: []string{"ok", "data"}}
}

func moderationBodylessOperation(operationID string) bool {
	switch operationID {
	case "disableModeratedUser", "enableModeratedUser", "revokeModeratedUserSessions":
		return true
	default:
		return false
	}
}

func projectQueryParameters(names []string) []Parameter {
	parameters := make([]Parameter, 0, len(names))
	for _, name := range names {
		typeName := "string"
		if name == "limit" || name == "offset" || name == "size" {
			typeName = "integer"
		}
		parameters = append(parameters, Parameter{Name: name, In: "query", Schema: Schema{Type: typeName}})
	}
	return parameters
}

func projectRequestSchema(operationID string) Schema {
	stringSchema := Schema{Type: "string"}
	booleanSchema := Schema{Type: "boolean"}
	integerSchema := Schema{Type: "integer"}
	switch operationID {
	case "requestPasswordReset":
		return Schema{Type: "object", Properties: map[string]Schema{"email": stringSchema}, Required: []string{"email"}}
	case "resetPassword":
		return Schema{Type: "object", Properties: map[string]Schema{"token": stringSchema, "password": stringSchema}, Required: []string{"token", "password"}}
	case "changeAdminProfilePassword":
		return Schema{Type: "object", Properties: map[string]Schema{
			"current_password": stringSchema, "new_password": stringSchema, "confirm_password": stringSchema,
		}, Required: []string{"current_password", "new_password", "confirm_password"}}
	case "deleteModerationUser":
		return Schema{Type: "object", Properties: map[string]Schema{
			"confirm": booleanSchema, "username": stringSchema, "reason": stringSchema,
		}, Required: []string{"confirm", "username", "reason"}}
	case "assignModeratedUserRole":
		return Schema{Type: "object", Properties: map[string]Schema{"role": stringSchema}, Required: []string{"role"}}
	case "sendModeratedUserPasswordReset":
		return Schema{Type: "object", Properties: map[string]Schema{"reason": stringSchema}, Required: []string{"reason"}}
	case "updateAdminURLSettings":
		return Schema{Type: "object", Properties: map[string]Schema{
			"settings": {Type: "object", Properties: map[string]Schema{
				"public_origin": stringSchema,
				"url_detection": {Type: "object", Properties: map[string]Schema{
					"learning": booleanSchema, "min_samples": integerSchema,
					"sample_window": stringSchema, "log_changes": booleanSchema,
					"live_reload": booleanSchema,
				}},
			}},
		}, Required: []string{"settings"}}
	case "updateAdminAnnouncements":
		return announcementConfigRequestSchema()
	case "patchServerNodeIdentitySettings":
		return Schema{Type: "object", Properties: map[string]Schema{
			"id":           {Type: "string", Pattern: `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`},
			"display_name": {Type: "string", MinLength: 1, MaxLength: 80}, "public_url": {Type: "string", Format: "uri"},
		}}
	case "createServerNodeJoinToken":
		return Schema{Type: "object", Properties: map[string]Schema{
			"hostname": {Type: "string", Pattern: `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`, MinLength: 1, MaxLength: 253},
			"label":    {Type: "string", MinLength: 1, MaxLength: 80},
		}, Required: []string{"hostname"}}
	case "createUserProfile":
		return Schema{Type: "object", Properties: map[string]Schema{
			"slug": stringSchema, "display_name": stringSchema, "bio": stringSchema,
			"avatar_url": stringSchema, "header_image_url": stringSchema,
			"show_usernames": booleanSchema, "visibility": {Type: "string", Enum: []string{"public", "private"}},
			"meta_title": stringSchema, "meta_description": stringSchema,
		}, Required: []string{"slug", "display_name"}}
	case "updateUserProfile":
		return Schema{Type: "object", Properties: map[string]Schema{
			"slug": stringSchema, "display_name": stringSchema, "bio": stringSchema,
			"avatar_url": stringSchema, "header_image_url": stringSchema,
			"show_usernames": booleanSchema, "visibility": {Type: "string", Enum: []string{"public", "private"}},
			"meta_title": stringSchema, "meta_description": stringSchema,
		}}
	case "createProfileLink":
		return Schema{Type: "object", Properties: map[string]Schema{
			"title": stringSchema, "url": stringSchema, "service_id": stringSchema,
			"username": stringSchema, "icon_url": stringSchema,
			"background_color": stringSchema, "text_color": stringSchema,
		}, Required: []string{"title", "url"}}
	case "updateUserLink":
		return Schema{Type: "object", Properties: map[string]Schema{
			"title": stringSchema, "url": stringSchema, "service_id": stringSchema,
			"username": stringSchema, "icon_url": stringSchema,
			"background_color": stringSchema, "text_color": stringSchema,
		}}
	case "reorderProfileLinks":
		return Schema{Type: "object", Properties: map[string]Schema{
			"link_ids": {Type: "array", Items: &stringSchema},
		}, Required: []string{"link_ids"}}
	case "createUserShortlink":
		return Schema{Type: "object", Properties: map[string]Schema{
			"profile_id": stringSchema, "url": stringSchema,
			"custom_code": stringSchema, "expires_in": integerSchema,
		}, Required: []string{"profile_id", "url"}}
	case "importUserProfile":
		return Schema{Type: "object", Properties: map[string]Schema{
			"source": stringSchema, "data": {Type: "object"},
		}, Required: []string{"source", "data"}}
	default:
		return Schema{Type: "object"}
	}
}

func clusterNodeIdentityEnvelopeSchema() Schema {
	stringSchema := Schema{Type: "string"}
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"},
		"data": {Type: "object", Properties: map[string]Schema{
			"id": stringSchema, "display_name": stringSchema, "public_url": stringSchema,
		}, Required: []string{"id", "display_name", "public_url"}},
	}, Required: []string{"ok", "data"}}
}

func clusterNodeListEnvelopeSchema() Schema {
	stringSchema := Schema{Type: "string"}
	nodeSchema := Schema{Type: "object", Properties: map[string]Schema{
		"id": stringSchema, "display_name": stringSchema, "public_url": stringSchema,
		"hostname": stringSchema, "version": stringSchema, "commit_hash": stringSchema,
		"status":         {Type: "string", Enum: []string{"healthy", "degraded", "offline"}},
		"last_heartbeat": {Type: "string", Format: "date-time"},
		"joined_at":      {Type: "string", Format: "date-time"}, "uptime_seconds": {Type: "integer", Format: "int64"},
	}, Required: []string{"id", "display_name", "public_url", "hostname", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds"}}
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"}, "data": {Type: "object", Properties: map[string]Schema{
			"nodes": {Type: "array", Items: &nodeSchema},
		}, Required: []string{"nodes"}},
	}, Required: []string{"ok", "data"}}
}

func clusterNodeDetailEnvelopeSchema() Schema {
	stringSchema := Schema{Type: "string"}
	numberSchema := Schema{Type: "number", Format: "double"}
	integerSchema := Schema{Type: "integer", Format: "int64"}
	system := Schema{Type: "object", Properties: map[string]Schema{
		"status":             {Type: "string", Enum: []string{"healthy", "degraded"}},
		"cpu_percent":        {Type: numberSchema.Type, Format: numberSchema.Format, Nullable: true},
		"memory_used_bytes":  {Type: integerSchema.Type, Format: integerSchema.Format, Nullable: true},
		"memory_total_bytes": {Type: integerSchema.Type, Format: integerSchema.Format, Nullable: true},
		"disk_used_bytes":    {Type: integerSchema.Type, Format: integerSchema.Format, Nullable: true},
		"disk_total_bytes":   {Type: integerSchema.Type, Format: integerSchema.Format, Nullable: true},
	}, Required: []string{"status", "cpu_percent", "memory_used_bytes", "memory_total_bytes", "disk_used_bytes", "disk_total_bytes"}}
	database := Schema{Type: "object", Properties: map[string]Schema{
		"status":     {Type: "string", Enum: []string{"healthy", "degraded", "unavailable"}},
		"latency_ms": {Type: numberSchema.Type, Format: numberSchema.Format, Nullable: true},
	}, Required: []string{"status", "latency_ms"}}
	tor := Schema{Type: "object", Properties: map[string]Schema{
		"status":        {Type: "string", Enum: []string{"enabled", "disabled", "unavailable", "degraded"}},
		"onion_address": {Type: stringSchema.Type, Format: "hostname", Nullable: true},
	}, Required: []string{"status", "onion_address"}}
	node := Schema{Type: "object", Properties: map[string]Schema{
		"id": stringSchema, "display_name": stringSchema, "hostname": stringSchema,
		"public_url": {Type: "string", Format: "uri"}, "version": stringSchema, "commit_hash": stringSchema,
		"status":         {Type: "string", Enum: []string{"healthy", "degraded", "offline"}},
		"last_heartbeat": {Type: "string", Format: "date-time"},
		"joined_at":      {Type: "string", Format: "date-time"}, "uptime_seconds": integerSchema,
		"system": system, "database": database, "tor": tor,
	}, Required: []string{"id", "display_name", "hostname", "public_url", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds", "system", "database", "tor"}}
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"}, "data": node,
	}, Required: []string{"ok", "data"}}
}

func clusterJoinTokenEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"}, "data": {Type: "object", Properties: map[string]Schema{
			"token": {Type: "string", Pattern: `^node_[A-Za-z0-9_-]{32}$`}, "hostname": {Type: "string"},
			"label": {Type: "string"}, "expires_at": {Type: "string", Format: "date-time"},
		}, Required: []string{"token", "hostname", "label", "expires_at"}},
	}, Required: []string{"ok", "data"}}
}

func apiErrorEnvelopeSchema() Schema {
	return Schema{Type: "object", Properties: map[string]Schema{
		"ok": {Type: "boolean"}, "error": {Type: "string"}, "message": {Type: "string"},
	}, Required: []string{"ok", "error", "message"}}
}

func announcementConfigRequestSchema() Schema {
	return announcementConfigSchema([]string{"id", "type", "start", "end"})
}

func announcementConfigEnvelopeSchema() Schema {
	return announcementConfigSchema([]string{"id", "type", "title", "message", "start", "end", "dismissible"})
}

func announcementConfigSchema(requiredMessageFields []string) Schema {
	message := Schema{Type: "object", Properties: map[string]Schema{
		"id":          {Type: "string", Pattern: `^[a-z0-9-]{1,64}$`, MinLength: 1, MaxLength: 64},
		"type":        {Type: "string", Enum: []string{"warning", "info", "error", "success"}},
		"title":       {Type: "string"},
		"message":     {Type: "string"},
		"start":       {Type: "string", Format: "date-time", Pattern: `Z$`},
		"end":         {Type: "string", Format: "date-time", Pattern: `Z$`},
		"dismissible": {Type: "boolean"},
	}, Required: requiredMessageFields, DisallowAdditionalProperties: true}
	announcements := Schema{Type: "object", Properties: map[string]Schema{
		"enabled":  {Type: "boolean"},
		"messages": {Type: "array", Items: ptrSchema(message)},
	}, Required: []string{"enabled", "messages"}, DisallowAdditionalProperties: true}
	return Schema{Type: "object", Properties: map[string]Schema{
		"web": {Type: "object", Properties: map[string]Schema{"announcements": announcements}, Required: []string{"announcements"}, DisallowAdditionalProperties: true},
	}, Required: []string{"web"}, DisallowAdditionalProperties: true}
}

func projectPathParameters(path, operationID string) []Parameter {
	var parameters []Parameter
	for start := strings.IndexByte(path, '{'); start >= 0; start = strings.IndexByte(path, '{') {
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			break
		}
		name := path[start+1 : start+end]
		schema := Schema{Type: "string"}
		if name == "id" && moderationAccountIDOperation(operationID) {
			schema = Schema{OneOf: []Schema{{Type: "integer", Format: "int64", Minimum: 1}, {Type: "string", MinLength: 1}}}
		}
		parameters = append(parameters, Parameter{Name: name, In: "path", Required: true, Schema: schema})
		path = path[start+end+1:]
	}
	return parameters
}

func moderationAccountIDOperation(operationID string) bool {
	switch operationID {
	case "getModerationUser", "deleteModerationUser", "disableModeratedUser", "enableModeratedUser",
		"revokeModeratedUserSessions", "assignModeratedUserRole", "sendModeratedUserPasswordReset":
		return true
	default:
		return false
	}
}

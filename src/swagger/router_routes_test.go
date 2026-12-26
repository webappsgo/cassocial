package swagger

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAddRouterRoutesBuildsOpenAPIFromRegisteredVersionedRoutes(t *testing.T) {
	handler := NewSourceHandlerWithServerURL("/api/v1")
	handler.AddRouterRoutes([]string{
		"GET /api/v1",
		"GET /api/v1/{$}",
		"GET /api/v1/server/administration/settings",
		"PATCH /api/v1/users/settings",
		"GET /api/v1/users/profiles/{id}",
		"GET /api/v1/profiles/{username}/links",
		"GET /api/autodiscover",
		"POST /api/v1/server/mcp",
		"GET /server/help",
	}, "/api/v1", "administration")
	spec := handler.Spec()
	admin := spec.Paths["/server/{admin_path}/settings"].Get
	if admin == nil || admin.OperationID != "getServerByAdminPathSettings" || len(admin.Security) != 1 {
		t.Fatalf("generated admin operation = %#v", admin)
	}
	if _, exists := spec.Paths["/server/administration/settings"]; exists {
		t.Fatal("configured admin path was emitted as a literal OpenAPI path")
	}
	settings := spec.Paths["/users/settings"].Patch
	if settings == nil || settings.OperationID != "patchUsersSettings" || settings.RequestBody == nil || len(settings.Security) != 1 {
		t.Fatalf("generated user operation = %#v", settings)
	}
	if _, exists := spec.Paths["/users/profiles/{id}"]; exists {
		t.Fatal("route parameters were not canonicalized to the existing OpenAPI path")
	}
	if profile := spec.Paths["/profiles/{slug}/links"].Get; profile == nil || profile.OperationID != "listPublicProfileLinks" {
		t.Fatalf("hand-authored operation was not preserved: %#v", profile)
	}
	if _, exists := spec.Paths["/server/mcp"]; exists {
		t.Fatal("MCP transport was added as a REST operation")
	}
	if _, exists := spec.Paths["/api/autodiscover"]; !exists {
		t.Fatal("unversioned OpenAPI operation was removed")
	}
	if root := spec.Paths["/"].Get; root == nil || root.OperationID != "apiRoot" {
		t.Fatalf("versioned API root operation = %#v", root)
	}
	if _, exists := spec.Paths["/{$}"]; exists {
		t.Fatal("trailing-slash redirect was added as an API operation")
	}
	if _, exists := spec.Paths["/server/help"]; exists {
		t.Fatal("non-API web route was added to OpenAPI")
	}
	if openAPIOperation(spec.Paths["/users/settings"], http.MethodPatch) == nil {
		t.Fatal("versioned route was not registered")
	}
	urlSettings := spec.Paths["/server/{admin_path}/url/settings"]
	if _, exists := spec.Paths["/server/{admin_path}/url"]; exists {
		t.Fatal("stale URL settings route without /settings remains in the OpenAPI document")
	}
	if urlSettings.Get == nil || urlSettings.Get.OperationID != "getAdminURLSettings" || urlSettings.Patch == nil || urlSettings.Patch.OperationID != "updateAdminURLSettings" {
		t.Fatalf("URL settings operations = %#v", urlSettings)
	}
	if urlSettings.Patch.RequestBody == nil {
		t.Fatal("URL settings update is missing its request schema")
	}
	requestSchema := urlSettings.Patch.RequestBody.Content["application/json"].Schema
	settingsSchema, exists := requestSchema.Properties["settings"]
	if !exists {
		t.Fatal("URL settings request schema is missing the settings envelope")
	}
	properties := settingsSchema.Properties
	if _, exists := properties["public_origin"]; !exists {
		t.Error("URL settings request schema is missing public_origin")
	}
	detectionSchema, exists := properties["url_detection"]
	if !exists {
		t.Fatal("URL settings request schema is missing nested url_detection settings")
	}
	for _, field := range []string{"learning", "min_samples", "sample_window", "log_changes", "live_reload"} {
		if _, exists := detectionSchema.Properties[field]; !exists {
			t.Errorf("URL settings request schema is missing %q", field)
		}
	}
	if _, exists := urlSettings.Patch.Responses["422"]; !exists {
		t.Fatal("URL settings update is missing its validation response")
	}
}

func TestComplianceReportOpenAPIContract(t *testing.T) {
	spec := NewSourceHandlerWithServerURL("/api/v1").Spec()
	standards := spec.Paths["/server/{admin_path}/compliance/standards"]
	if standards.Get == nil || standards.Get.OperationID != "getComplianceStandards" || standards.Patch == nil || standards.Patch.OperationID != "updateComplianceStandard" {
		t.Fatalf("compliance standards operations = %#v", standards)
	}
	if standards.Patch.RequestBody == nil || !standards.Patch.RequestBody.Required {
		t.Fatal("compliance standard update body is not required")
	}
	update := standards.Patch.RequestBody.Content["application/json"].Schema
	if len(update.Required) != 2 || update.Properties["enabled"].Type != "boolean" || len(update.Properties["standard"].Enum) != 11 || !update.DisallowAdditionalProperties {
		t.Fatalf("compliance standard update schema = %#v", update)
	}
	report := spec.Paths["/server/{admin_path}/compliance/report"]
	if report.Post == nil || report.Post.OperationID != "createComplianceReport" || report.Post.RequestBody == nil || report.Post.RequestBody.Required {
		t.Fatalf("compliance report create operation = %#v", report.Post)
	}
	if _, ok := report.Post.Responses["202"]; !ok {
		t.Fatalf("compliance report create responses = %#v", report.Post.Responses)
	}
	if _, ok := report.Post.Responses["409"]; !ok {
		t.Fatalf("compliance report create responses = %#v", report.Post.Responses)
	}
	status := spec.Paths["/server/{admin_path}/compliance/report/{report_id}"].Get
	if status == nil || status.OperationID != "getComplianceReport" {
		t.Fatalf("compliance report status operation = %#v", status)
	}
	for _, code := range []string{"200", "202", "404", "500"} {
		if _, ok := status.Responses[code]; !ok {
			t.Errorf("compliance report status is missing %s response", code)
		}
	}
}

func TestAnnouncementsOpenAPIContract(t *testing.T) {
	spec := NewSourceHandlerWithServerURL("/api/v1").Spec()
	path := spec.Paths["/server/{admin_path}/announcements"]
	if path.Get == nil || path.Get.OperationID != "getAdminAnnouncements" || path.Patch == nil || path.Patch.OperationID != "updateAdminAnnouncements" {
		t.Fatalf("announcement operations = %#v", path)
	}
	update := path.Patch
	if update.RequestBody == nil || !update.RequestBody.Required {
		t.Fatal("announcement update body is not required")
	}
	request := update.RequestBody.Content["application/json"].Schema
	web := request.Properties["web"]
	announcements := web.Properties["announcements"]
	messages := announcements.Properties["messages"]
	if messages.Items == nil {
		t.Fatal("announcement message array has no item schema")
	}
	message := *messages.Items
	id := message.Properties["id"]
	if id.Pattern != `^[a-z0-9-]{1,64}$` || id.MinLength != 1 || id.MaxLength != 64 || !message.DisallowAdditionalProperties {
		t.Fatalf("announcement ID/message schema = %#v / %#v", id, message)
	}
	if len(message.Required) != 4 || len(announcements.Required) != 2 || len(request.Required) != 1 {
		t.Fatalf("announcement required fields = request:%v config:%v message:%v", request.Required, announcements.Required, message.Required)
	}
	if message.Properties["start"].Pattern != `Z$` || message.Properties["end"].Pattern != `Z$` {
		t.Fatalf("announcement timestamps do not require UTC: %#v", message.Properties)
	}
	if _, exists := update.Responses["422"]; !exists {
		t.Fatal("announcement update is missing its validation response")
	}
	getSchema := path.Get.Responses["200"].Content["application/json"].Schema
	if _, exists := getSchema.Properties["web"]; !exists {
		t.Fatalf("announcement GET response does not contain web configuration: %#v", getSchema)
	}
	getMessage := getSchema.Properties["web"].Properties["announcements"].Properties["messages"].Items
	if getMessage == nil || len(getMessage.Required) != 7 {
		t.Fatalf("announcement GET response message fields = %#v", getMessage)
	}
}

func TestRouterSetupStatusDocumentsFiveStepResponse(t *testing.T) {
	handler := NewSourceHandlerWithServerURL("/api/v1")
	handler.AddRouterRoutes([]string{"GET /api/v1/server/administration/setup"}, "/api/v1", "administration")
	operation := handler.Spec().Paths["/server/{admin_path}/setup"].Get
	if operation == nil {
		t.Fatal("setup status route is missing from OpenAPI")
	}
	response := operation.Responses["200"].Content["application/json"].Schema
	if response.Type != "object" || response.Properties["ok"].Type != "boolean" {
		t.Fatalf("setup status response envelope = %#v", response)
	}
	steps, ok := response.Properties["data"].Properties["steps"]
	if !ok || steps.Type != "object" {
		t.Fatalf("setup status steps schema = %#v", steps)
	}
	if !steps.DisallowAdditionalProperties || steps.AdditionalProperties != nil {
		t.Fatalf("setup status additional properties schema = %#v; want false", steps)
	}
	wantNames := []string{"account", "token", "config", "security", "services"}
	if len(steps.Required) != len(wantNames) {
		t.Fatalf("setup status required steps = %#v; want %#v", steps.Required, wantNames)
	}
	for _, name := range wantNames {
		step, exists := steps.Properties[name]
		if !exists || step.Type != "string" || len(step.Enum) != 2 || step.Enum[0] != "done" || step.Enum[1] != "pending" {
			t.Errorf("setup status %s schema = %#v; want required done/pending string", name, step)
		}
	}
	for i, name := range wantNames {
		if steps.Required[i] != name {
			t.Fatalf("setup status required steps = %#v; want %#v", steps.Required, wantNames)
		}
	}
	encoded, err := json.Marshal(steps)
	if err != nil {
		t.Fatalf("marshal setup status schema: %v", err)
	}
	var decoded Schema
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal setup status schema: %v", err)
	}
	if !decoded.DisallowAdditionalProperties || len(decoded.Required) != len(wantNames) {
		t.Fatalf("round-tripped setup status schema = %#v", decoded)
	}
}

func TestProjectRouteDocumentsAdminProfilePasswordChange(t *testing.T) {
	handler := NewHandlerWithServerURL("/api/v1")
	path := "/server/{admin_path}/{admin_username}/profile/password"
	operation := handler.Spec().Paths[path].Post
	if operation == nil || operation.OperationID != "changeAdminProfilePassword" || len(operation.Security) != 1 {
		t.Fatalf("admin password operation = %#v", operation)
	}
	request := operation.RequestBody
	if request == nil {
		t.Fatal("admin password operation has no request body")
	}
	schema := request.Content["application/json"].Schema
	for _, field := range []string{"current_password", "new_password", "confirm_password"} {
		if _, exists := schema.Properties[field]; !exists {
			t.Errorf("admin password request schema missing %q", field)
		}
	}
	if len(schema.Required) != 3 {
		t.Fatalf("admin password required fields = %v, want all three fields", schema.Required)
	}
	if _, exists := operation.Responses["204"]; !exists {
		t.Fatal("admin password operation is missing its 204 response")
	}
	if _, exists := operation.Responses["200"]; exists {
		t.Fatal("admin password operation must not document a response body")
	}
}

func TestProjectRouteDocumentsCurrentUserSettingsAlias(t *testing.T) {
	operation := NewSourceHandlerWithServerURL("/api/v1").Spec().Paths["/users"].Patch
	if operation == nil || operation.OperationID != "updateCurrentUserSettings" || len(operation.Security) != 1 {
		t.Fatalf("current user settings alias = %#v", operation)
	}
	if operation.RequestBody == nil {
		t.Fatal("current user settings alias is missing its request body")
	}
	requestFields := operation.RequestBody.Content["application/json"].Schema.Properties
	for _, field := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if _, exists := requestFields[field]; !exists {
			t.Errorf("current user settings request is missing %q", field)
		}
	}
	if _, exists := requestFields["email"]; exists {
		t.Fatal("current user settings request must not expose email updates")
	}
	if _, exists := operation.Responses["200"]; !exists {
		t.Fatal("current user settings alias is missing its success response")
	}
	responseFields := operation.Responses["200"].Content["application/json"].Schema.Properties["data"].Properties
	for _, field := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if _, exists := responseFields[field]; !exists {
			t.Errorf("current user settings response is missing %q", field)
		}
	}
	responseRequired := operation.Responses["200"].Content["application/json"].Schema.Properties["data"].Required
	if len(responseRequired) != 5 {
		t.Errorf("current user settings required response fields = %v, want all five settings", responseRequired)
	}
	for _, status := range []string{"400", "401", "413", "422", "500"} {
		if _, exists := operation.Responses[status]; !exists {
			t.Errorf("current user settings operation is missing %s response", status)
		}
	}
}

func TestProjectRouteDocumentsComplianceBreachContracts(t *testing.T) {
	spec := NewSourceHandlerWithServerURL("/api/v1").Spec()
	base := "/server/{admin_path}/compliance/breaches"
	create := spec.Paths[base].Post
	if create == nil || create.OperationID != "createComplianceBreach" || create.RequestBody == nil {
		t.Fatalf("breach create operation = %#v", create)
	}
	request := create.RequestBody.Content["application/json"].Schema
	for _, field := range []string{"occurred_at", "discovered_at", "severity", "type", "summary", "description", "affected_data", "detection_method", "trigger"} {
		if _, exists := request.Properties[field]; !exists {
			t.Errorf("breach create request is missing %q", field)
		}
	}
	trigger := request.Properties["trigger"]
	if len(trigger.Enum) != 9 || trigger.Description == "" {
		t.Fatalf("breach trigger contract = %#v", trigger)
	}
	if _, exists := create.Responses["201"]; !exists {
		t.Fatal("breach create is missing its 201 response")
	}
	if _, exists := create.Responses["200"]; exists {
		t.Fatal("breach create must not be documented as a 200 response")
	}
	update := spec.Paths[base+"/{breach_id}"].Patch
	if update == nil || update.RequestBody == nil {
		t.Fatalf("breach update operation = %#v", update)
	}
	status := update.RequestBody.Content["application/json"].Schema.Properties["status"]
	if len(status.Enum) != 6 || status.Enum[0] != "detected" || status.Enum[5] != "resolved" {
		t.Fatalf("breach status contract = %#v", status)
	}
	report := spec.Paths[base+"/{breach_id}/report"].Get
	if report == nil {
		t.Fatal("breach authority report route is absent")
	}
	parameters := map[string]bool{}
	for _, parameter := range report.Parameters {
		parameters[parameter.Name] = true
	}
	if !parameters["authority"] || !parameters["format"] {
		t.Fatalf("breach authority report parameters = %#v", report.Parameters)
	}
	if _, exists := report.Responses["200"].Content["text/markdown"]; !exists {
		t.Fatal("breach authority report is missing Markdown output")
	}
}

func TestProjectRoutesDocumentClusterNodeIdentitySettings(t *testing.T) {
	spec := NewSourceHandlerWithServerURL("/api/v1").Spec()
	path := spec.Paths["/server/{admin_path}/nodes/settings"]
	if path.Get == nil || path.Get.OperationID != "getServerNodeIdentitySettings" || len(path.Get.Security) != 1 {
		t.Fatalf("cluster node identity GET = %#v", path.Get)
	}
	if path.Patch == nil || path.Patch.OperationID != "patchServerNodeIdentitySettings" || len(path.Patch.Security) != 1 {
		t.Fatalf("cluster node identity PATCH = %#v", path.Patch)
	}
	request := path.Patch.RequestBody
	if request == nil {
		t.Fatal("cluster node identity PATCH has no request body")
	}
	for _, field := range []string{"id", "display_name", "public_url"} {
		if _, ok := request.Content["application/json"].Schema.Properties[field]; !ok {
			t.Errorf("cluster node identity request is missing %q", field)
		}
	}
	requestFields := request.Content["application/json"].Schema.Properties
	if requestFields["id"].Pattern != `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$` {
		t.Errorf("node ID pattern = %q", requestFields["id"].Pattern)
	}
	if requestFields["display_name"].MinLength != 1 || requestFields["display_name"].MaxLength != 80 {
		t.Errorf("display name bounds = %d..%d", requestFields["display_name"].MinLength, requestFields["display_name"].MaxLength)
	}
	if requestFields["public_url"].Format != "uri" {
		t.Errorf("public URL format = %q", requestFields["public_url"].Format)
	}
	for _, status := range []string{"200", "400", "401", "403", "409", "500"} {
		if _, ok := path.Patch.Responses[status]; !ok {
			t.Errorf("cluster node identity PATCH is missing %s response", status)
		}
	}
	response := path.Patch.Responses["200"].Content["application/json"].Schema
	data, ok := response.Properties["data"]
	if !ok {
		t.Fatal("cluster node identity response is missing data")
	}
	for _, field := range []string{"id", "display_name", "public_url"} {
		if _, ok := data.Properties[field]; !ok {
			t.Errorf("cluster node identity response is missing %q", field)
		}
	}
}

func TestProjectRoutesDocumentClusterNodeListAndJoinToken(t *testing.T) {
	spec := NewSourceHandlerWithServerURL("/api/v1").Spec()
	nodeList := spec.Paths["/server/{admin_path}/nodes"].Get
	if nodeList == nil || nodeList.OperationID != "getServerNodes" || len(nodeList.Security) != 1 {
		t.Fatalf("cluster node list operation = %#v", nodeList)
	}
	listResponse, exists := nodeList.Responses["200"]
	if !exists {
		t.Fatal("cluster node list has no 200 response")
	}
	nodes := listResponse.Content["application/json"].Schema.Properties["data"].Properties["nodes"]
	if nodes.Type != "array" || nodes.Items == nil {
		t.Fatalf("cluster node list nodes schema = %#v", nodes)
	}
	for _, field := range []string{"id", "display_name", "public_url", "hostname", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds"} {
		if _, ok := nodes.Items.Properties[field]; !ok {
			t.Errorf("cluster node list item is missing %q", field)
		}
	}
	if _, exists := nodes.Items.Properties["ip_address"]; exists {
		t.Fatal("cluster node list schema exposes a private IP address")
	}
	if _, exists := nodeList.Responses["409"]; !exists {
		t.Fatal("cluster node list is missing its standalone conflict response")
	}
	nodeDetail := spec.Paths["/server/{admin_path}/nodes/{node}"].Get
	if nodeDetail == nil || nodeDetail.OperationID != "getServerNode" || len(nodeDetail.Security) != 1 {
		t.Fatalf("cluster node detail operation = %#v", nodeDetail)
	}
	detailData := nodeDetail.Responses["200"].Content["application/json"].Schema.Properties["data"]
	for _, field := range []string{"system", "database", "tor"} {
		if _, ok := detailData.Properties[field]; !ok {
			t.Errorf("cluster node detail response is missing %q", field)
		}
	}
	if !detailData.Properties["system"].Properties["cpu_percent"].Nullable {
		t.Fatal("cluster node CPU percentage is not documented as nullable")
	}
	if len(detailData.Properties["status"].Enum) != 3 {
		t.Fatalf("cluster node status enum = %#v", detailData.Properties["status"].Enum)
	}
	databaseStatus := detailData.Properties["database"].Properties["status"]
	if len(databaseStatus.Enum) != 3 {
		t.Fatalf("cluster node database status enum = %#v", databaseStatus.Enum)
	}
	if _, exists := detailData.Properties["ip_address"]; exists {
		t.Fatal("cluster node detail schema exposes a private IP address")
	}

	joinToken := spec.Paths["/server/{admin_path}/nodes/tokens"].Post
	if joinToken == nil || joinToken.OperationID != "createServerNodeJoinToken" || len(joinToken.Security) != 1 {
		t.Fatalf("cluster join token operation = %#v", joinToken)
	}
	if joinToken.RequestBody == nil || !joinToken.RequestBody.Required {
		t.Fatal("cluster join token request body is missing or optional")
	}
	requestFields := joinToken.RequestBody.Content["application/json"].Schema.Properties
	if requestFields["hostname"].MaxLength != 253 || requestFields["label"].MaxLength != 80 {
		t.Fatalf("cluster join token request bounds = %#v", requestFields)
	}
	if _, ok := joinToken.Responses["201"]; !ok {
		t.Fatal("cluster join token is missing its 201 response")
	}
	for _, status := range []string{"400", "401", "403", "409", "422", "500"} {
		if _, ok := joinToken.Responses[status]; !ok {
			t.Errorf("cluster join token is missing %s response", status)
		}
	}
}

func TestProjectRoutesDocumentPasswordResetEndpoints(t *testing.T) {
	spec := NewHandlerWithServerURL("/api/v1").Spec()
	for _, route := range []struct{ path, method string }{
		{"/server/auth/password/forgot", "post"},
		{"/server/auth/password/reset", "post"},
	} {
		path, ok := spec.Paths[route.path]
		if !ok || path.Post == nil {
			t.Errorf("OpenAPI route %s %s is missing", route.method, route.path)
		}
	}
	reset := spec.Paths["/server/auth/password/reset"].Post
	if reset.RequestBody == nil {
		t.Fatal("password reset API has no request body")
	}
	fields := reset.RequestBody.Content["application/json"].Schema.Properties
	if _, ok := fields["token"]; !ok {
		t.Error("password reset request schema is missing token")
	}
	if _, ok := fields["password"]; !ok {
		t.Error("password reset request schema is missing password")
	}
}

func TestProjectRoutesDocumentUserModerationContracts(t *testing.T) {
	spec := NewHandlerWithServerURL("/api/v1").Spec()
	base := "/server/{admin_path}/moderation/users"
	list := spec.Paths[base].Get
	if list == nil || list.OperationID != "listModerationUsers" || len(list.Security) != 1 {
		t.Fatalf("moderation list operation = %#v", list)
	}
	if len(list.Parameters) < 4 {
		t.Fatalf("moderation list query parameters = %#v", list.Parameters)
	}
	detail := spec.Paths[base+"/{id}"].Get
	if detail == nil || detail.OperationID != "getModerationUser" {
		t.Fatalf("moderation detail operation = %#v", detail)
	}
	remove := spec.Paths[base+"/{id}"].Delete
	if remove == nil || remove.RequestBody == nil || !remove.RequestBody.Required {
		t.Fatalf("moderation delete operation = %#v", remove)
	}
	if _, exists := remove.Responses["202"]; !exists {
		t.Fatal("moderation delete operation is missing its scheduled response")
	}
	deleteSchema := remove.RequestBody.Content["application/json"].Schema
	for _, field := range []string{"confirm", "username", "reason"} {
		if _, exists := deleteSchema.Properties[field]; !exists {
			t.Errorf("moderation delete schema missing %q", field)
		}
	}
	for _, suffix := range []string{"/disable", "/enable", "/sessions/revoke"} {
		operation := spec.Paths[base+"/{id}"+suffix].Post
		if operation == nil || operation.RequestBody != nil {
			t.Errorf("bodyless moderation route %s operation = %#v", suffix, operation)
		}
	}
	role := spec.Paths[base+"/{id}/role"].Put
	if role == nil || role.RequestBody == nil || len(role.RequestBody.Content["application/json"].Schema.Required) != 1 {
		t.Fatalf("moderation role operation = %#v", role)
	}
	reset := spec.Paths[base+"/{id}/password-reset"].Post
	if reset == nil || reset.RequestBody == nil || reset.Responses["202"].Description == "" {
		t.Fatalf("moderation password reset operation = %#v", reset)
	}
}

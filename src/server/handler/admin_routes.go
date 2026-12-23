package handler

import (
	"fmt"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var validAdminRootPaths = map[string]bool{
	"": true, "admins": true, "agents": true, "announcements": true, "backup": true,
	"branding": true, "breaches": true, "cache": true, "cluster": true, "compliance": true,
	"database": true, "domains": true, "email": true, "footer": true,
	"info": true, "logs": true, "maintenance": true, "metrics": true,
	"moderation": true, "network": true, "nodes": true, "notifications": true,
	"notify": true, "orgs": true, "pages": true, "privacy": true,
	"reports": true, "restart": true, "roles": true, "scheduler": true,
	"security": true, "seo": true, "services": true, "settings": true,
	"setup": true, "ssl": true, "stats": true, "status": true, "tracking": true,
	"update": true, "updates": true, "url": true, "users": true,
	"web": true,
}

func isAdminSectionUsername(value string) bool {
	return validAdminRootPaths[normalizeAdminSectionName(value)]
}

func normalizeAdminSectionName(value string) string {
	name := strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
	return strings.TrimPrefix(name, "@")
}

func validateAdminRoute(path string) error {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 1 && parts[0] == "" {
		return nil
	}
	if validAdminRootPaths[parts[0]] || parts[0] == "{admin_username}" {
		return nil
	}
	return fmt.Errorf("unknown first path segment %q; use an admin section or {admin_username}", parts[0])
}

package handler

import "net/url"

func validAdminProfileTokenForm(form url.Values, includeExisting bool) bool {
	allowed := map[string]bool{"csrf_token": true, "current_password": true, "totp_code": true}
	if includeExisting {
		allowed["existing_token"] = true
	}
	for key, values := range form {
		if !allowed[key] || len(values) != 1 {
			return false
		}
	}
	for _, required := range []string{"csrf_token", "current_password"} {
		values, ok := form[required]
		if !ok || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	if includeExisting {
		values, ok := form["existing_token"]
		if !ok || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

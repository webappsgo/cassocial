package store

import (
	"database/sql"
	"fmt"
)

type privacyOwnerKind string

const (
	privacyOwnerUser         privacyOwnerKind = "user"
	privacyOwnerProfile      privacyOwnerKind = "profile"
	privacyOwnerLink         privacyOwnerKind = "link"
	privacyOwnerTypedUser    privacyOwnerKind = "typed_user"
	privacyOwnerTypedToken   privacyOwnerKind = "typed_token"
	privacyOwnerAccountKind  privacyOwnerKind = "account_kind"
	privacyOwnerAdmin        privacyOwnerKind = "admin"
	privacyOwnerRequest      privacyOwnerKind = "request"
	privacyOwnerSubject      privacyOwnerKind = "subject"
	privacyOwnerOrganization privacyOwnerKind = "organization"
	privacyOwnerAudit        privacyOwnerKind = "audit"
	privacyOwnerDomain       privacyOwnerKind = "domain"
	privacyOwnerDomainAudit  privacyOwnerKind = "domain_audit"
	privacyOwnerDelivery     privacyOwnerKind = "delivery"
)

type privacyOwnershipEntry struct {
	Table           string
	OwnerKind       privacyOwnerKind
	Database        string
	ReferenceColumn string
	CleanupAction   string
	ExportGroup     string
	ExportOrderBy   string
	ExemptionReason string
}

var userPrivacyOwnershipRegistry = []privacyOwnershipEntry{
	{Table: "users", OwnerKind: privacyOwnerUser, ExemptionReason: "The account row is the subject record and is deleted last."},
	{Table: "profiles", OwnerKind: privacyOwnerUser, ExportGroup: "profiles", ExportOrderBy: "id"},
	{Table: "profile_views", OwnerKind: privacyOwnerProfile, ExemptionReason: "View rows describe other subjects and are excluded from the profile owner's export."},
	{Table: "link_clicks", OwnerKind: privacyOwnerLink, ExemptionReason: "Click rows describe other subjects and are excluded from the profile owner's export."},
	{Table: "analytics", OwnerKind: privacyOwnerProfile, ExemptionReason: "Raw analytics can contain other subjects' activity and is excluded from export."},
	{Table: "analytics_sessions", OwnerKind: privacyOwnerProfile, ExemptionReason: "Analytics sessions describe visitors and are excluded from the profile owner's export."},
	{Table: "analytics_hourly", OwnerKind: privacyOwnerProfile, ExportGroup: "analytics_hourly", ExportOrderBy: "profile_id, hour"},
	{Table: "links", OwnerKind: privacyOwnerProfile, ExportGroup: "links", ExportOrderBy: "id"},
	{Table: "profile_themes", OwnerKind: privacyOwnerProfile, ExportGroup: "profile_themes", ExportOrderBy: "profile_id"},
	{Table: "qr_code_settings", OwnerKind: privacyOwnerProfile, ExportGroup: "qr_code_settings", ExportOrderBy: "profile_id"},
	{Table: "footer_items", OwnerKind: privacyOwnerProfile, ExportGroup: "footer_items", ExportOrderBy: "profile_id, position, id"},
	{Table: "profile_tags", OwnerKind: privacyOwnerProfile, ExportGroup: "profile_tags", ExportOrderBy: "profile_id, tag"},
	{Table: "profile_verification", OwnerKind: privacyOwnerProfile, ExportGroup: "profile_verification", ExportOrderBy: "profile_id"},
	{Table: "profile_maintenance", OwnerKind: privacyOwnerProfile, ExportGroup: "profile_maintenance", ExportOrderBy: "profile_id"},
	{Table: "featured_profiles", OwnerKind: privacyOwnerProfile, ExportGroup: "featured_profiles", ExportOrderBy: "profile_id"},
	{Table: "shortlinks", OwnerKind: privacyOwnerProfile, ExportGroup: "shortlinks", ExportOrderBy: "id"},
	{Table: "api_keys", OwnerKind: privacyOwnerUser, ExportGroup: "api_keys", ExportOrderBy: "id"},
	{Table: "api_webhooks", OwnerKind: privacyOwnerUser, ExportGroup: "api_webhooks", ExportOrderBy: "id"},
	{Table: "data_exports", OwnerKind: privacyOwnerUser, ExportGroup: "legacy_data_exports", ExportOrderBy: "id"},
	{Table: "import_jobs", OwnerKind: privacyOwnerUser, ExportGroup: "import_jobs", ExportOrderBy: "id"},
	{Table: "user_preferences", OwnerKind: privacyOwnerUser, ExportGroup: "account_preferences", ExportOrderBy: "user_id"},
	{Table: "user_consent", OwnerKind: privacyOwnerUser, ExportGroup: "consent_history", ExportOrderBy: "user_id"},
	{Table: "user_consents", OwnerKind: privacyOwnerUser, ExportGroup: "consent_history", ExportOrderBy: "occurred_at, id"},
	{Table: "user_notifications", OwnerKind: privacyOwnerUser, ExportGroup: "notifications", ExportOrderBy: "created_at, id"},
	{Table: "breach_notifications", OwnerKind: privacyOwnerUser, ExemptionReason: "Delivery bookkeeping about an incident is excluded from the user's export."},
	{Table: "user_sessions", OwnerKind: privacyOwnerUser, ExemptionReason: "Session credentials and activity are excluded from export and all sessions are revoked on deletion."},
	{Table: "user_activity", OwnerKind: privacyOwnerUser, ExemptionReason: "Security and abuse activity is internal and excluded from privacy exports."},
	{Table: "user_activations", OwnerKind: privacyOwnerUser, ExemptionReason: "Activation token hashes are credentials and excluded from privacy exports."},
	{Table: "reauth_proofs", OwnerKind: privacyOwnerUser, ExemptionReason: "Short-lived authentication proof is a credential and excluded from export."},
	{Table: "trusted_devices", OwnerKind: privacyOwnerUser, ExemptionReason: "Trusted-device credentials are excluded from privacy exports."},
	{Table: "password_resets", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Password reset credentials are excluded from privacy exports."},
	{Table: "password_reset_tokens", OwnerKind: privacyOwnerUser, ExemptionReason: "Password reset credentials are excluded from privacy exports."},
	{Table: "email_verification_tokens", OwnerKind: privacyOwnerUser, ExemptionReason: "Email verification credentials are excluded from privacy exports."},
	{Table: "external_identities", OwnerKind: privacyOwnerUser, ExemptionReason: "External identity credentials are excluded from privacy exports."},
	{Table: "custom_domain_audit", OwnerKind: privacyOwnerDomainAudit, ExemptionReason: "Domain audit history is removed with the account to avoid retaining its domain or actor identifiers."},
	{Table: "custom_domains", OwnerKind: privacyOwnerDomain, ExportGroup: "custom_domains", ExportOrderBy: "id"},
	{Table: "user_reauth_proofs", OwnerKind: privacyOwnerUser, ExemptionReason: "Short-lived authentication proof is a credential and excluded from export."},
	{Table: "passkeys", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Passkey private material is a credential and excluded from privacy exports."},
	{Table: "passkey_challenges", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Short-lived authentication challenges are credentials and excluded from privacy exports."},
	{Table: "webauthn_challenges", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Short-lived authentication challenges are credentials and excluded from privacy exports."},
	{Table: "email_verifications", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Email verification credentials are excluded from privacy exports."},
	{Table: "totp_secrets", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "TOTP secrets are credentials and excluded from privacy exports."},
	{Table: "recovery_keys", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Recovery-key hashes are credentials and excluded from privacy exports."},
	{Table: "recovery_acknowledgements", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Recovery acknowledgement credentials are excluded from privacy exports."},
	{Table: "partial_sessions", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "Partial authentication sessions are credentials and excluded from privacy exports."},
	{Table: "delivery_views", OwnerKind: privacyOwnerDelivery, ExemptionReason: "Short-lived encrypted token delivery values are credentials and excluded from privacy exports."},
	{Table: "webauthn_users", OwnerKind: privacyOwnerTypedUser, ExemptionReason: "WebAuthn account handles are credentials and excluded from privacy exports."},
	{Table: "tokens", OwnerKind: privacyOwnerTypedToken, ExemptionReason: "API token hashes and credential metadata are excluded from privacy exports."},
	{Table: "password_history", OwnerKind: privacyOwnerAccountKind, ExemptionReason: "Password history is credential security data and excluded from privacy exports."},
	{Table: "two_factor_backup_codes", OwnerKind: privacyOwnerUser, ExemptionReason: "Legacy backup-code hashes are credentials and excluded from privacy exports."},
	{Table: "privacy_requests", OwnerKind: privacyOwnerRequest, ExemptionReason: "Request metadata follows its own lifecycle and is retained without account identity after deletion."},
	{Table: "privacy_subjects", OwnerKind: privacyOwnerSubject, ExemptionReason: "The subject mapping is deleted atomically with account deletion."},
	{Table: "audit_log", OwnerKind: privacyOwnerAudit, Database: "server.db", ReferenceColumn: "id", CleanupAction: "anonymize", ExemptionReason: "The append-only audit file is authoritative; its queryable mirror replaces the account ID with the opaque subject reference."},
	{Table: "admin_preferences", OwnerKind: privacyOwnerAdmin, ExemptionReason: "Server Admins are separate accounts and are not Regular User subjects."},
	{Table: "admin_notifications", OwnerKind: privacyOwnerAdmin, ExemptionReason: "Server Admins are separate accounts and are not Regular User subjects."},
	{Table: "admin_sessions", OwnerKind: privacyOwnerAdmin, ExemptionReason: "Server Admins are separate accounts and are not Regular User subjects."},
	{Table: "server_admin_backup_codes", OwnerKind: privacyOwnerAdmin, ExemptionReason: "Server Admins are separate accounts and are not Regular User subjects."},
	{Table: "organizations", OwnerKind: privacyOwnerOrganization, ExemptionReason: "Organization-owned data is retained; account deletion is refused until ownership is transferred."},
}

func getPrivacyOwnershipEntry(table string) (privacyOwnershipEntry, bool) {
	for _, entry := range userPrivacyOwnershipRegistry {
		if entry.Table == table {
			return entry, true
		}
	}
	return privacyOwnershipEntry{}, false
}

func (db *DB) privacyUserIDParam(userID string) (any, error) {
	return db.AccountIDArg("user", userID)
}

func (db *DB) privacyUserIDParamTx(tx *sql.Tx, userID string) (any, error) {
	if tx == nil || userID == "" {
		return nil, fmt.Errorf("user ID and active transaction are required")
	}
	return db.AccountIDArg("user", userID)
}

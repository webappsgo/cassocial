## Project description

Cassocial is a self-hosted, open-source link aggregator and social profile platform. Users create a public profile page with links to their social media accounts, websites, and content — think Linktree, but self-hosted and fully open. Each user can own one or more named profiles, each with a unique URL slug, a customizable theme, an avatar, a bio, and an ordered list of links. A built-in admin panel lets server administrators manage users, profiles, services, and system settings. The application is distributed as a single self-contained binary.

## Project variables

```
project_name:        cassocial
project_org:         webappsgo
internal_name:       cassocial
internal_org:        casapps
app_name:            Cassocial
maintainer_email:    casjay@yahoo.com
```

### Homepage

- Title: `app_name`
- Description: `server.branding.tagline`, falling back to the project description
- Actions: Sign Up at `/server/auth/register` when registration is open, then Log In at `/server/auth/login`
- Sections:
  - `explore` (title: Explore Cassocial):
    - `about`: About Cassocial — Learn about the self-hosted social profile platform. `/server/about`
    - `help`: Help — Find help for profiles, accounts, and using this server. `/server/help`

## Business logic

### Product scope & non-goals

**In scope:**
- Public profile pages reachable at `/{slug}` (or a verified custom domain)
- Per-profile ordered link cards with title, icon, click tracking, and optional username display
- Per-profile theming: background color/gradient/image, button style, font override, custom CSS
- QR code generation for any profile URL (PNG/SVG, configurable size and error-correction)
- Short-link creation tied to a profile
- Per-profile analytics: view count, click count, geographic breakdown (GeoIP), device type
- Import/export of profile link data (JSON)
- First-run setup wizard that creates the initial admin account and persists settings to the database
- Admin panel: user management (create, list, suspend, delete), system settings, backup, aggregate stats, cache clearing under `cache`, service catalog administration under `services`, and scheduled site-wide announcements visitors can dismiss
- Compliance breach management: incident reports, append-only timelines, forward-only lifecycle, aggregate-only impact summaries, user notices, admin alerts, and downloadable authority report drafts
- Compliance standards assessment: deterministic per-standard scores and findings with immutable downloadable reports
- Browser-session anomaly detection: invalidate sessions used from a different network address, record a high-severity breach, and notify the account and Server Admins
- Unusual-access detection: require a second factor for sensitive reauthentication from a country absent from the account's other stored browser sessions, record a medium breach, and notify the account and Server Admins
- Backup and user-export file-access checks: block unauthenticated backup downloads and user exports without a ready, owner-matched request, then alert Server Admins
- Database anomaly detection: check storage integrity, foreign keys, and the binary's expected schema; classify only allow-listed typed engine errors, enter read-only maintenance, and alert Server Admins
- PGP security key lifecycle: encrypted key generation/import, rotation/revocation metadata, and keyserver publication tracking
- SMTP email for registration verification, password reset, and admin notifications
- Maintenance mode (system-wide or per-profile) with a bypass token
- 2FA (TOTP) for user accounts
- Accessibility pass (WCAG 2.1 AA): skip links, ARIA labels, keyboard navigation, reduced-motion support

**Non-goals:**
- Paid tiers, feature gating, or subscription billing
- Federation or ActivityPub
- Native mobile apps (responsive web only)
- Multi-tenancy with isolated database schemas per tenant
- Real-time collaboration or multi-user editing of a single profile
- Serving user-uploaded binary files (only URLs to external images are stored; avatars are external URLs)

### Authentication dependency decision

SAML Service Provider support uses `github.com/supatype/saml` rather than the
upstream `github.com/crewjam/saml` module. This maintained fork originates
from crewjam/saml and includes the namespace-binding fixes for GO-2026-6909,
which affects every upstream crewjam/saml release. Keep the fork pinned and
require the PART 28 `govulncheck` gate to pass before release.

### MCP project guide

Cassocial MCP tools operate on public profiles and on the authenticated user's own profiles, links, analytics, imports, exports, and short links. The live tool list is filtered by the caller's token scope.

Example prompts:

- Find a public profile with `getPublicProfile` and list its links with `listPublicProfileLinks`. Only public profile data is returned.
- Review an account's profiles with `listUserProfiles`, then read an owned profile with `getUserProfile` or its links with `listProfileLinks`.
- Create or update a profile with `createUserProfile` or `updateUserProfile`; create and reorder links with `createProfileLink` and `reorderProfileLinks`. These operations are limited to resources owned by the authenticated account.
- Review profile traffic with `getProfileAnalytics` and `getLinkAnalytics`; use `exportProfileAnalytics` for a structured export.
- Create a short link with `createUserShortlink` and inspect public metadata with `getShortlink`.

Use a `read` token for reads and `read-write` for permitted account changes. Delete operations require the API's `global` scope. Server-admin tools require an operator token. Cassocial exposes no MCP resources or prompts.

### Roles & permissions

| Role | Description | Key Permissions |
|------|-------------|-----------------|
| **Server Admin** | Administrative account, separate from Regular Users | Manages installation settings and server operations; this account is stored separately and only Server Admin authentication grants access |
| **admin** | Regular User role | `read`, `write`, `delete`, and `moderate` on authorized project resources; does not grant Server Admin access |
| **moderator** | Regular User role | `read`, `write`, and `moderate` on authorized project resources; cannot delete other users' resources |
| **user** | Default Regular User role | `read` on authorized project resources and the account self-service baseline |
| **Custom Regular User role** | Operator-defined role | A configured subset of `read`, `write`, `delete`, and `moderate`; the account self-service baseline always remains available |
| **public** (unauthenticated) | Anyone on the internet | View public profiles at `/{slug}` and follow redirect links; cannot access signed-in account or Server Admin routes |

Server Admin accounts are separate from Regular User accounts. The first Server Admin is created by the setup wizard; additional Server Admins are managed through the admin panel. Built-in Regular User role permissions are immutable. Organization roles are defined separately by PART 35.

A valid Regular User API token used against a Server Admin API endpoint is denied and revoked. Cassocial records a critical automated privilege-escalation breach and alerts Server Admins; an invalid token does not create a breach record.

An active user (`status = "active"`, `email_verified = true`) can log in. Suspended users (`status = "suspended"`) receive a clear error on login. Pending users (`status = "pending"`) must verify their email before the first login.

### Data model & sensitivity

**users** — regular-user credentials and profile metadata. Password credentials, 2FA secrets, and password-reset credentials are sensitive and never exposed in responses or logs.

**profiles** — public-facing landing pages. Each profile belongs to one user via `user_id`. Visibility is public or private; private profiles return 404 to anyone other than their owner. Profiles do not have password protection. Custom domains are separate owner-scoped records in `custom_domains`; a user may target a verified domain at one of their public profiles, and an untargeted domain serves the user's public account profile. Domain ownership is verified through the custom-domain TXT flow.

**links** — ordered list of clickable cards on a profile. Only safe web destinations are accepted; active-content schemes and internal destinations are rejected.

**profile_theme** — per-profile visual customization. User styling cannot introduce executable content or affect other profiles.

System settings may contain SMTP credentials and other secrets. These values are private to Server Admins and are never exposed to Regular Users or the public.

**analytics** — view and click activity includes device type, referrer, and optional GeoIP country code. Raw visitor IP addresses are not retained, and retention is configurable.

**shortlinks** — short codes that redirect to a target URL. Target URL is validated the same as link URLs. Optional expiry.

**compliance_breaches** — Server Admin incident records with severity, timestamps, affected data categories and count, compliance standards, deadline, lifecycle status, and internal investigation notes. **compliance_breach_events** is append-only. Admin pages and APIs expose aggregate impact only and never expose affected-user identities.

**breach_notifications** — internal delivery bookkeeping linking a breach to queued, sent, or failed user notices. The notification worker alone reads recipient identities; account deletion removes that user's rows and account exports omit this incident-delivery bookkeeping.

**security_pgp_key_metadata** — the active public-key fingerprint, creation/expiry/rotation times, keyserver publication hosts and timestamps, and revocation state. Private key material is encrypted on disk and never stored in this metadata table.

**Project-owned table placement:** user-owned records live in `users.db` in
SQLite and use the `usr_` prefix in a remote database. Server-owned records
live in `server.db` and use the `srv_` prefix remotely. The schema names below
are the SQLite names; cluster registry tables exist only in shared remote
databases and use their `srv_` names.

| SQLite database | Tables | Ownership |
|-----------------|--------|-----------|
| `users.db` | `admins`, `users`, `profiles`, `links`, `profile_themes`, `qr_code_settings`, `footer_items`, `profile_tags`, `profile_maintenance`, `profile_verification`, `featured_profiles`, `import_jobs`, `data_exports`, `user_consent`, `api_keys`, `api_webhooks`, `analytics`, `analytics_sessions`, `analytics_hourly`, `profile_views`, `link_clicks`, `shortlinks`, `user_preferences`, `tokens`, `two_factor_backup_codes`, `email_verifications` (canonical), `email_verification_tokens` (legacy migration compatibility), `password_resets` (canonical), `password_reset_tokens` (legacy migration compatibility), `password_history`, `user_activity`, `user_login_failures`, `user_account_locks`, `user_api_daily_counts`, `user_notifications`, `user_sessions`, `breach_notifications`, `custom_domains`, `custom_domain_audit`, `server_admin_backup_codes`, `admin_preferences`, `admin_notifications`, `totp_secrets`, `passkeys`, `trusted_devices` | Regular User or Server Admin records, including per-user incident-delivery bookkeeping |
| `server.db` | `services`, `themes`, `settings`, `audit_log`, `learned_origins`, `health_statistics`, `health_request_hours`, `update_check_state`, `app_secrets`, `captcha_challenges`, `security_reports`, `security_thanks`, `security_allowlist`, `blocked_patterns`, `reported_content`, `admin_sessions`, `rate_limits`, `scheduler_tasks`, `scheduler_history`, `backups`, `srv_config`, `srv_config_meta`, `app_secret_revocations`, `compliance_breaches`, `compliance_breach_events`, `security_pgp_key_metadata` | Shared catalogs, server configuration, security, operational state, and system history |

The legacy SQLite schema uses `server_admins` and a mixed `sessions` table.
Startup migration preserves all existing account and session data while
moving accounts to `admins` and separating admin sessions from `user_sessions`.

**Classification:**

| Sensitivity | Fields |
|-------------|--------|
| Secret | `password_hash`, `two_factor_secret`, legacy `password_reset_token`, `smtp_password`, `bypass_token` |
| Private | `email`, `last_login`, `two_factor_enabled` |
| Internal | `role`, `status`, `created_at`, settings keys, profile and link owner IDs, link and profile IDs, service IDs, profile visibility/domain-verification settings, and view/click counters |
| Public | `username`, `slug`, `display_name`, `bio`, `avatar_url`, `header_image_url`, `show_usernames`, and public link-card title, destination, displayed username, icon, colors, and order |

### UI components

Project-specific feature components extend the shared UI catalog. They use the
listed block and element classes, shared tokens, and the dark/light/auto site
themes. The `/debug/components` gallery renders each component and its states.

| Component | Block and elements | Variants | States |
|-----------|-------------------|----------|--------|
| Public profile card | `.profile-card`, `.profile-header-image`, `.profile-avatar`, `.profile-avatar-placeholder`, `.profile-display-name`, `.profile-bio`, `.profile-links` | Per-profile visual settings are applied through validated component properties | `:focus-visible` on links |
| Profile link card | `.profile-link`, `.profile-link-icon`, `.profile-link-content`, `.profile-link-title`, `.profile-link-username` | `.profile-link--custom` for validated per-link colors; `.profile-link--lift` when the configured button style enables lift | `:hover`, `:focus-visible` |
| Public user profile | `.public-user-profile`, `.public-user-avatar` | None | None |
| Profile QR display | `.qr-container`, `.qr-code` | `.qr-style-square`, `.qr-style-dots`, `.qr-style-rounded` | None |
| Notification center | `.notification-center`, `.notification-history`, `.notification-history-item` | None | `.notification-unread` |
| Debug component gallery frame | `.component-gallery-frame`, `.component-matrix`, `.component-matrix-fieldset`, `.component-matrix-legend`, `.tag-link` | Theme and text direction are rendered in isolated same-origin frames | Responsive width, scrollable component matrix |
| Site header and footer | `.header-content`, `.header-actions`, `.brand-link`, `.logo`, `.mobile-menu-toggle`, `.header-link`, `.footer-content`, `.footer-links`, `.footer-text` | None | Responsive navigation |
| Health status footer | `.health-footer`, `.health-footer__last-checked` | None | Refresh link remains available without JavaScript |
| Authentication card | `.card`, `.card-header`, `.card-body`, `.card-footer`, `.card-title` | `.card-login`, `.card-register`, `.card-setup` | Responsive width |
| Form controls | `.form-input`, `.form-help`, `.form-error`, `.form-row`, `.form-section`, `.form-group--error` | `.input-sm`, `.input-lg` | `:disabled`, `[aria-invalid="true"]` |
| Button group | `.button-group` | `.btn-rounded`, `.btn-sm`, `.btn-lg`, `.btn-xl`, `.btn--block` | `:disabled`, `[aria-busy="true"]`, `[aria-pressed="true"]` |
| Alert | `.alert-close` | `.alert-danger` | Dismissible |
| User menu | `.profile-button`, `.profile-dropdown`, `.profile-dropdown-form` | None | `[open]` |
| Navigation drawer overflow state | `data-nav-collapsed` attribute on `<html>` | None | Set when inline navigation does not fit |
| Toggle and tile sizes | Existing `.toggle` and `.tile` blocks | `.toggle-sm`, `.toggle-lg`, `.tile-sm`, `.tile-lg`, `.tile-xl` | Native checked and disabled states |
| Badge and empty-state sizes | Existing `.badge` and `.empty-state` blocks | `.badge-sm`, `.badge-lg`, `.empty-state-lg`, `.empty-state-xl` | None |
| Code block | `.code-block-pre`, `.code-block-code` | None | Copy action |
| Data table | Existing `.data-table` block | `.data-table-sm` | `[aria-sort]` |
| Administration shell | `.admin-container`, `.admin-sidebar`, `.admin-nav`, `.admin-nav-section`, `.admin-nav-heading`, `.admin-nav-list`, `.admin-nav-link`, `.admin-nav-icon`, `.admin-main`, `.admin-page-header`, `.admin-section-header`, `.admin-actions`, `.admin-stats-grid` | None | `[aria-current="page"]` |
| Moderation metadata | `.moderation-definition-list`, `.moderation-definition-list__term`, `.moderation-definition-list__value` | None | Long values wrap |
| Administration footer | `.admin-footer-content`, `.admin-footer-separator`, `.admin-footer-status`, `.admin-footer-version`, `.admin-footer-docs` | None | Long content wraps |
| Notification menu | `.notification-dropdown`, `.notification-dropdown-list`, `.notification-dropdown-footer`, `.bell-button`, `.notification-badge` | None | Open and unread states |
| Contact and status details | `.status-indicator`, `.contact-review`, `.contact-honeypot` | None | Honeypot remains off-screen and out of keyboard navigation |
| Responsive table wrapper | `.table-responsive` | None | Horizontal scrolling |

### API routes

These are Cassocial-specific profile, link, service-catalog, analytics, and
short-link operations. The route families supplied by AI.md (authentication,
current-user accounts, custom-domain management, and Server Admin) are defined
there and are not duplicated here. `{api_version}` is the configured API
version. Public profile routes return only fields marked public; private
profiles and their links return `404` to callers other than the owner.

| Method | Route | Authentication | GraphQL field | Request and response |
|--------|-------|----------------|---------------|----------------------|
| `GET` | `/api/{api_version}/users/profiles` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; returns the caller's profiles. |
| `GET` | `/api/{api_version}/users/profiles/new` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | Returns the create-profile form descriptor, POST action, and field constraints. |
| `POST` | `/api/{api_version}/users/profiles` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON profile fields: `slug`, `display_name`, optional `bio`, `avatar_url`, `header_image_url`, `show_usernames`, `visibility` (`public` or `private`), `meta_title`, and `meta_description`; the legacy `is_public` alias remains accepted, and both fields must agree when supplied; returns the created profile. |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; returns the caller-owned profile. |
| `PATCH` | `/api/{api_version}/users/profiles/{profile_id}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON object containing fields to update; returns the updated profile. |
| `DELETE` | `/api/{api_version}/users/profiles/{profile_id}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; deletes the caller-owned profile and returns `204`. |
| `GET` | `/api/{api_version}/profiles/{slug}` | None | `publicProfile` | No body; returns the public profile representation or `404`. |
| `GET` | `/api/{api_version}/profiles/{slug}/links` | None | `publicProfileLinks` | No body; returns active public links in display order or `404`. |
| `GET` | `/api/{api_version}/users/{username}` | None | `-` (public user profile) | Returns the public profile and active public links for the user's primary public profile, or `404`. |
| `GET` | `/api/{api_version}/users/{username}.txt` | None | `-` (public user profile text) | Returns the same public user profile and active links as plain-text data. |
| `GET` | `/api/{api_version}/profiles/{slug}/qr` | None for a public profile; owner token for a private profile | `-` (Binary) | Optional `format` (`png` or `svg`) and `size` query values; returns the generated QR image. |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/links` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; returns the caller-owned profile's ordered links. |
| `POST` | `/api/{api_version}/users/profiles/{profile_id}/links` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON link fields: `title`, `url`, optional `service_id`, `username`, `icon_url`, `background_color`, and `text_color`; returns the created link. |
| `PUT` | `/api/{api_version}/users/links/{link_id}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON object containing link fields to update; returns the updated link. |
| `DELETE` | `/api/{api_version}/users/links/{link_id}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; deletes the caller-owned link and returns `204`. |
| `POST` | `/api/{api_version}/users/profiles/{profile_id}/links/order` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON `{ "link_ids": ["..."] }`; returns the updated link order. |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | Optional `period` query value (`day`, `week`, `month`, `year`, or `all`); returns view, click, geography, device, and referrer aggregates. |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics/links` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; returns click counts by link. |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics/export` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | Returns the profile analytics export in the requested supported format. |
| `GET` | `/api/{api_version}/services` | None | `services` | Optional `category`, `limit`, and `offset`; returns active services. |
| `GET` | `/api/{api_version}/services/search` | None | `searchServices` | Search query and optional category/pagination values; returns matching active services. |
| `GET` | `/api/{api_version}/services/categories` | None | `serviceCategories` | No body; returns service categories. |
| `GET` | `/api/{api_version}/services/popular` | None | `popularServices` | No body; returns popular active services. |
| `GET` | `/api/{api_version}/services/{service_id}` | None | `service` | No body; returns one active service or `404`. |
| `GET` | `/api/{api_version}/users/shortlinks` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; returns the caller's short links. |
| `POST` | `/api/{api_version}/users/shortlinks` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | JSON `{ "profile_id": "...", "url": "https://...", "custom_code": "...", "expires_in": 0 }`; returns the created short link and its public short URL. |
| `DELETE` | `/api/{api_version}/users/shortlinks/{code}` | Regular User bearer token (`usr_`) | `-` (Regular User auth) | No body; deletes the caller-owned short link and returns `204`. |
| `GET` | `/api/{api_version}/shortlinks/{code}` | None | `shortlink` | No body; returns public short-link metadata or `404`. |
| `GET` | `/api/{api_version}/links/{link_id}/click` | None | `-` (Internal) | No body; records an allowed click and redirects to the validated link destination. |

Import and export use JSON payloads and are owned by the authenticated user:

| Method | Route | Authentication | Request and response |
|--------|-------|----------------|----------------------|
| `POST` | `/api/{api_version}/users/profiles/import` | Regular User bearer token (`usr_`) | JSON `{ "source": "json", "data": { ... } }`; returns an import job identifier and result. |
| `GET` | `/api/{api_version}/users/profiles/import/{job_id}` | Regular User bearer token (`usr_`) | No body; returns the caller-owned import result. |
| `GET` | `/api/{api_version}/users/profiles/export/{profile_id}` | Regular User bearer token (`usr_`) | Returns the caller-owned profile and links as JSON. |

### Page routes

These are Cassocial-specific profile, link-tracking, QR, and short-link pages
and actions. Account, authentication, preference, and Server Admin pages
defined by AI.md are inventoried there.

| Method | Path | Page or action | Authentication | Purpose | Form fields | Paired API route |
|--------|------|----------------|----------------|---------|-------------|------------------|
| `GET` | `/{slug}` | Public profile page | Public; the owner's session is required to view a private profile | Render the profile and its active links, or return `404` when the viewer cannot access a private profile. | N/A | `GET /api/{api_version}/profiles/{slug}` |
| `GET` | `/{slug}/qr` | Profile QR image | Public; the owner's session is required for a private profile | Return a QR image for a public profile or the authenticated owner's private profile. | N/A | `GET /api/{api_version}/profiles/{slug}/qr` |
| `GET` | `/qr` | Custom-domain profile QR image | Public; available when the custom domain targets a public profile | Return the selected profile's QR image on its custom domain. | N/A | N/A |
| `GET` | `/links/{id}/click` | Link click redirect action | Public; optional user session for attribution | Record an allowed profile-link click and redirect to its validated destination. | N/A | `GET /api/{api_version}/links/{link_id}/click` |
| `GET` | `/s/{code}` | Short-link redirect action | Public | Resolve a public short link and redirect to its validated destination. | N/A | `GET /api/{api_version}/shortlinks/{code}` |
| `GET` | `/users/{username}` | Public user profile page | Public; optional user session | Render the user's public profile. | N/A | `GET /api/{api_version}/users/{username}` |
| `GET` | `/users/{username}.txt` | Public user profile text | Public; optional user session | Return the user's public profile as text. | N/A | `GET /api/{api_version}/users/{username}` |
| `GET` | `/users/profiles/new` | Create-profile page | Signed-in Regular User session | Render the profile creation form. | N/A | `GET /api/{api_version}/users/profiles/new` |
| `POST` | `/users/profiles/new` | Create profile action | Signed-in Regular User session | Create a profile owned by the signed-in user. | `csrf_token`, `slug`, `display_name`, `bio`, `avatar_url`, `header_image_url`, `meta_title`, `meta_description`, `is_public`, `show_usernames` | `POST /api/{api_version}/users/profiles` |
| `GET` | `/users/profiles/{id}` | Edit-profile page | Signed-in profile owner | Render the profile edit form. | N/A | `GET /api/{api_version}/users/profiles/{profile_id}` |
| `POST` | `/users/profiles/{id}` | Update profile action | Signed-in profile owner | Update the owned profile. | `csrf_token`, `slug`, `display_name`, `bio`, `avatar_url`, `header_image_url`, `meta_title`, `meta_description`, `is_public`, `show_usernames` | `PATCH /api/{api_version}/users/profiles/{profile_id}` |
| `POST` | `/users/profiles/{id}/delete` | Delete profile action | Signed-in profile owner | Delete the owned profile. | `csrf_token` | `DELETE /api/{api_version}/users/profiles/{profile_id}` |
| `GET` | `/users/profiles/{id}/links` | Profile link-management page | Signed-in profile owner | Render the owned profile's link-management page. | N/A | `GET /api/{api_version}/users/profiles/{profile_id}/links` |
| `POST` | `/users/profiles/{id}/links` | Add profile link action | Signed-in profile owner | Add a link to the owned profile. | `csrf_token`, `title`, `url`, `username`, `icon_url` | `POST /api/{api_version}/users/profiles/{profile_id}/links` |
| `POST` | `/users/links/{id}` | Update profile link action | Signed-in profile owner | Update a link belonging to the signed-in user's profile. | `csrf_token`, `title`, `url`, `username` | `PUT /api/{api_version}/users/links/{link_id}` |
| `POST` | `/users/links/{id}/delete` | Delete profile link action | Signed-in profile owner | Delete a link belonging to the signed-in user's profile. | `csrf_token` | `DELETE /api/{api_version}/users/links/{link_id}` |
| `GET` | `/users/domains` | Custom-domain list | Signed-in Regular User session | List the user's custom domains, verification state, and certificate state. | N/A | N/A |
| `GET` | `/users/domains/add` | Add-domain page | Signed-in Regular User session | Render the custom-domain form and optional public-profile target. | N/A | N/A |
| `POST` | `/users/domains/add` | Add custom-domain action | Signed-in Regular User session | Add an owned domain, automatically covered by an eligible verified parent. | `csrf_token`, `domain`, `target` | `POST /api/{api_version}/users/domains` |
| `GET` | `/users/domains/{domain}` | Custom-domain management page | Signed-in domain owner | Show domain state and target, web, and covered-subdomain controls. | N/A | N/A |
| `POST` | `/users/domains/{domain}/target` | Update custom-domain target action | Signed-in domain owner | Set the domain to the main account page or an owned public profile. | `csrf_token`, `target` | `POST /api/{api_version}/users/domains/{domain}/target` |
| `POST` | `/users/domains/{domain}/subdomains` | Update subdomain coverage action | Signed-in domain owner | Switch covered-subdomain use and restore only names suspended by this setting. | `csrf_token`, `cover_subdomains` | `POST /api/{api_version}/users/domains/{domain}/subdomains` |
| `POST` | `/users/domains/{domain}/web` | Update custom-domain web-use action | Signed-in domain owner | Switch web use for this domain. | `csrf_token`, `web_enabled` | `POST /api/{api_version}/users/domains/{domain}/web` |
| `GET` | `/users/domains/{domain}/dns` | Domain DNS instructions | Signed-in domain owner | Show ownership and routing DNS instructions. | N/A | N/A |
| `GET` | `/users/domains/{domain}/ssl` | Domain SSL page | Signed-in domain owner | Show certificate state and configuration form. | N/A | N/A |
| `POST` | `/users/domains/{domain}/ssl` | Configure domain SSL action | Signed-in domain owner | Configure and request a certificate. | `csrf_token`, `challenge`, `provider`, `credentials` | `POST /api/{api_version}/users/domains/{domain}/ssl` |
| `POST` | `/users/domains/{domain}/ssl/renew` | Renew domain SSL action | Signed-in domain owner | Force certificate renewal. | `csrf_token` | `POST /api/{api_version}/users/domains/{domain}/ssl/renew` |
| `POST` | `/users/domains/{domain}/verify` | Verify domain ownership action | Signed-in domain owner | Check the domain's ownership TXT record. | `csrf_token` | `POST /api/{api_version}/users/domains/{domain}/verify` |
| `GET` | `/users/domains/{domain}/delete` | Delete-domain confirmation | Signed-in domain owner | Confirm deletion by entering the exact domain name. | N/A | N/A |
| `POST` | `/users/domains/{domain}/delete` | Delete custom-domain action | Signed-in domain owner | Delete the domain after exact-name confirmation. | `csrf_token`, `confirm` | `DELETE /api/{api_version}/users/domains/{domain}` |
| `GET` | `/server/{admin_path}/email/templates` | Email template editor | Server Admin session | Edit the embedded maintenance email text templates. | N/A | N/A |
| `POST` | `/server/{admin_path}/email/templates/{name}` | Save email template action | Server Admin session with CSRF | Save a validated maintenance email text override. | `csrf_token`, `content` | N/A |
| `POST` | `/server/{admin_path}/email/templates/{name}/reset` | Reset email template action | Server Admin session with CSRF | Remove one named custom template and use its embedded default. | `csrf_token` | N/A |

### Trust boundaries & external services

**SMTP (outbound only):** Purpose: deliver email verification, password reset, breach notices to affected users, and Server Admin notifications. Data sent: recipient address, sender address, and message content; visitor IP addresses are not included. Policy URL: the operator supplies the selected relay's privacy-policy URL with its configuration. Failure mode: delivery failure is reported clearly without exposing credentials, and failed emails are not automatically retried; unrelated service behavior continues.

**GeoIP data downloads:** Purpose: provide IP risk signals and profile analytics. Data sent: the server's egress address and requested database asset name to GitHub Releases; visitor addresses are never sent to the dataset host. Policy URL: [GitHub General Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Failure mode: retain the previous valid database or run with GeoIP unavailable, report only that database as degraded, and retry on schedule. The server downloads ASN, country, IPv4 city, and IPv6 city MMDB datasets from sapics/ip-location-db on first run and refreshes each weekly. It validates each MMDB's format, database type, metadata, and known-address lookup before installation. GeoIP processing is always active, with country allow/deny lists empty by default. Country filtering is a fail-open risk signal that never replaces authentication or authorization; private/internal and Tor client addresses are not looked up.

**FireHOL Level 1 IP blocklist:** Purpose: protect public requests against known abusive IP addresses using the built-in network blocklist. Data sent: the server's egress address and the requested feed URL to GitHub; visitor addresses are checked locally and are not sent to GitHub. Policy URL: [GitHub General Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Failure mode: retain the last-good list, keep blocklist enforcement fail-open and report the source as degraded, then retry on schedule. The built-in FireHOL Level 1 source is enabled by default; an enabled operator-configured source needs its own service declaration and visitor disclosure.

**National Vulnerability Database (NVD) feeds:** Purpose: provide CVE data for security checks. Data sent: the server's egress IP address and requested feed names; no user or visitor data. Policy URL: [NIST Privacy Office](https://www.nist.gov/privacy). Failure mode: retain the last-good CVE database, report only CVE health as degraded or error, and continue serving the application. The server consumes the public NVD JSON 2.0 feeds and does not use the API or an API key.

**Aqua Trivy vulnerability database (optional):** Purpose: enrich security checks with container vulnerability data when `data.trivy.enabled` is true. Data sent: the server's egress address and requested OCI registry manifest and layer; no user or visitor data. Policy URL: [GitHub General Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Failure mode: retain the last-good database, report only Trivy health as degraded or error, and continue serving the application. The source defaults to the public `ghcr.io/aquasecurity/trivy-db:2` OCI artifact and is disabled by default.

**GitHub Releases API:** Purpose: check for Cassocial server releases and notify Server Admins about eligible updates. Data sent: the server's egress address and running Cassocial version in the request User-Agent; no user or visitor data. Policy URL: [GitHub General Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Failure mode: retain the last successful update-check result, report failure in the scheduler/task status, and continue serving the application. The daily update check is enabled by default.

**QR code generation:** Profile QR codes are generated by Cassocial without sending profile data to third parties.

**Let's Encrypt / ACME (optional TLS):** Purpose: issue and renew certificates for domains the operator controls. Data sent: requested domain names, ACME account contact email, challenge proofs, and the server's network address as required by validation. Policy URL: [Let's Encrypt Privacy Policy](https://letsencrypt.org/privacy/). Failure mode: retain an existing valid certificate and keep the configured service available; report issuance failure without exposing secrets.

**DNS provider (optional DNS-01 challenge):** Purpose: publish temporary ACME challenge records for operator-controlled domains. Data sent: the domain name and challenge record to the operator-selected DNS provider; the server does not disclose provider credentials in logs, pages, or privacy descriptions. Policy URL: the operator supplies the selected provider's privacy-policy URL. Failure mode: preserve the current certificate and retry through the scheduler; other service features remain available.

**External identity providers (operator-configured OIDC, SAML, or LDAP):** Purpose: authenticate users through an identity provider selected by the operator. Data sent: the authentication request and the identity attributes required to complete sign-in; each configured provider supplies its own privacy-policy URL. Failure mode: reject that sign-in attempt with a safe error while preserving other enabled sign-in methods.

**Custom domains (user-supplied):** A profile owner must prove control of a domain before it serves their profile. Domains resolving to private or local destinations cannot be claimed.

### Threat model & abuse cases

**Primary assets being protected:**
- User credentials (passwords, 2FA secrets, reset tokens)
- Private profile data (private profiles and analytics)
- Server integrity (preventing privilege escalation, SSRF, malicious link injection)
- Availability (rate limits protect against brute force and scraping)

**Trusted inputs:**
- Authenticated admin session (role = "admin", active status, valid session cookie)
- Operator-supplied configuration file and environment variables
- Signed ACME challenges from Let's Encrypt

**Untrusted inputs:**
- All HTTP request bodies, query parameters, and headers
- User-supplied URLs (links, custom domains, shortlink targets)
- User-supplied profile content (display name, bio, custom CSS)
- GeoIP country codes derived from public client IP addresses (no raw IP retention)

**Abuse cases and required defenses:**

| Threat | Defense |
|--------|---------|
| Credential stuffing on `/auth/login` | Rate limit: max 5 attempts per IP per 15-minute window; exponential backoff; account lockout after 10 failures; identical error message for wrong password vs unknown user |
| Spam account registration | Optional email verification (`email_verification_required = true`); optional admin approval (`registration_requires_approval = true`); registration rate limit per IP |
| Link scraping | Public profiles are intentionally public; click-tracking URLs go through a server redirect so the target URL is not in the raw HTML; robots.txt disallows `/api` and `/admin` |
| Privilege escalation | Only Server Admins can access administrative controls; Regular Users cannot grant themselves higher privileges |
| SSRF via custom domains | Domain ownership is verified before use; private and local destinations cannot be claimed |
| SSRF via link URLs | Only safe web destinations are accepted; active-content schemes and internal destinations are rejected |
| Malicious link URLs (phishing) | Links are presented as-is; the platform does not warrant link safety. Moderation tools allow admins to review and remove flagged links |
| Stored XSS via custom CSS | User styling cannot execute scripts, escape its profile, or expose visitors to stored cross-site scripting |
| Session hijacking | Sessions are protected from script access and cross-site request abuse, their lifetime is configurable, and sessions used from a different network address are invalidated and reported |
| Unrequested backup or export access | Backup downloads require Server Admin authentication; export downloads require a ready request owned by the authenticated account. Denied requests raise a critical breach for Server Admin review |
| Path traversal in static file serving | User-controlled paths cannot expose private files or application data |
| Denial of service on analytics writes | Analytics collection is best-effort and may drop events under overload without interrupting profile access |

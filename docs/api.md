# API Reference

Cassocial's default API version is `v1`; the server can change it with
`server.api_version`. The default Server Admin path is `administration`, set by
`server.admin_path`.

Use your server address in requests. The example uses the default API version
(`v1`); substitute the configured `server.api_version` when it differs:

```sh
curl -q -LSsf https://YOUR_SERVER/api/{api_version}/server/healthz
```

## API documentation

The OpenAPI UI is available at `/server/docs/swagger`. The machine-readable
OpenAPI document is served at `/api/{api_version}/server/swagger`; the direct
alias `/api/swagger` serves the configured version. Both OpenAPI routes mount
the same handler; the served document uses the request's public origin and
the configured API-version path. Swagger UI and GraphiQL assets are pinned,
vendored, and served from this application.

The GraphiQL page is `/server/docs/graphql`. The public, read-only GraphQL
endpoint is `/api/{api_version}/server/graphql` and accepts POST JSON or GET
queries; `/api/graphql` is its direct alias. GraphQL exposes anonymous public
reads only and does not forward cookies or bearer credentials. A GET without a
`query` parameter returns a short usage message. Binary reads remain available
through their documented REST URL and are excluded from GraphQL fields.

Public profile and public profile-link responses have selectable GraphQL
fields. For example:

```graphql
query PublicProfile($slug: String!) {
  publicProfile(slug: $slug) {
    slug
    displayName
    bio
  }
}
```

```graphql
query PublicLinks($slug: String!) {
  publicProfileLinks(slug: $slug) {
    title
    url
    username
  }
}
```

Each anonymous public GET has one field derived from its unique OpenAPI
`operationId`: a leading `get`, `list`, `read`, or `fetch` is removed unless
that would collide with another field. Path and query parameters become typed
arguments, and the response `data` object is exposed without the REST envelope.
Owner, operator, and other authenticated reads remain REST-only. REST failures
return GraphQL errors whose extensions include the REST error code and HTTP
status. The health field converts dynamic checks and statistics into lists of
`{ name, status, message }` and `{ name, value }` entries.

## Health

| Method | Path | Authentication | Description |
|--------|------|----------------|-------------|
| `GET` | `/server/healthz` | None | Frontend health page; negotiates HTML, JSON, or human-readable text |
| `GET` | `/healthz` | None | Optional direct alias for `/server/healthz`; disabled by default |
| `GET` | `/api/{api_version}/server/healthz` | None | API health JSON; accepts text with `Accept: text/plain` |
| `GET` | `/api/{api_version}/server/healthz.txt` | None | Dotted key/value API health text |
| `GET` | `/api/healthz` | None | Unversioned JSON health alias |
| `GET` | `/api/healthz.txt` | None | Unversioned dotted key/value API health text |

Health responses include public project and build information, runtime mode,
overlay feature state, the current validated public IP snapshot when available,
component checks, and aggregate request statistics. Public IP discovery runs at
startup and every 12 hours; IPv4 uses the ordered external lookup services,
while local interfaces provide only the IPv6 fallback. A
`healthy`, `degraded`, or `restart_required` response uses HTTP 200;
`unhealthy`, `maintenance`, and `shutting_down` use HTTP 503. Overlay feature
statuses are limited to `disabled`, `starting`, `healthy`, or `unavailable`.
Health output never includes credentials, private addresses, filesystem paths,
or provider error details. The optional root alias is enabled with
`server.healthz.root.enabled: true`.

During maintenance, the health response includes the reason, operator-facing
message, start time, and self-healing state. The server-rendered health page
shows those values and the last and next recovery attempt times when present.

When health is `degraded` for a reason that is not represented by a component
check, JSON includes a `degraded_reasons` array. Plain text prints the codes on
a `degraded_reasons:` line immediately after `status`; the HTML page renders
localized descriptions. An invalid `server.token` is reported as
`server_token_invalid` and is refused by operator authentication.

The JSON feature flags `features.multi_user` and `features.organizations` are
booleans. Multi-User reflects `server.users.enabled`; Organizations remains
false unless the optional Organizations feature is configured. Machine-readable
dotted text prints `true` or `false`, matching JSON. Human-readable health text
and the HTML page use translated `enabled` or `disabled` labels.

The JSON `features.cache.fallback` flag is present and `false` in the current
build. External cache configuration and fallback behavior are not implemented
yet.

## Autodiscovery and CLI downloads

| Method | Path | Authentication | Description |
|--------|------|----------------|-------------|
| `GET` | `/api/autodiscover` | None | Returns the current API version, public origins, exposed overlay addresses, CLI release versions, and configured minimum client versions in the standard `ok`/`data` envelope. |
| `GET` | `/cli/binaries/{filename}` | None by default; optional bearer token | Streams a platform CLI binary only when its SHA-256 matches the operator-provisioned release manifest. |

CLI files are read from `{data_dir}/cli` by default. See
[Configuration](configuration.md) for the maintenance settings and their
effective configuration source.

## Authentication

Browser sign-in and account forms are under `/server/auth/`. API sign-in is
under `/api/{api_version}/server/auth/`.

Email verification links open `/server/auth/verify/{token}` as a confirmation
page; a CSRF protected form consumes the one time token. API clients send the
token in the JSON body of the `POST` endpoint below.

| Method | API path | Purpose |
|--------|----------|---------|
| `POST` | `/api/{api_version}/server/auth/login` | Sign in a Server Admin or Regular User |
| `POST` | `/api/{api_version}/server/auth/login/2fa` | Complete a second-factor challenge |
| `POST` | `/api/{api_version}/server/auth/register` | Register a Regular User when multi-user mode is enabled and registration mode is `open`; unavailable in `private` mode |
| `GET` | `/api/{api_version}/server/auth/invite/user/{token}` | Validate a user invitation and return its fixed username; invalid or unavailable codes return the generic `404` response |
| `POST` | `/api/{api_version}/server/auth/invite/user/{token}` | Accept a user invitation with `{ "email", "password" }`; creates the invited username atomically and returns a masked email and account status |
| `GET` | `/api/{api_version}/server/auth/invite/server/{token}` | Validate a Server Admin invitation; invalid or unavailable codes return the generic `404` response |
| `POST` | `/api/{api_version}/server/auth/invite/server/{token}` | Accept a Server Admin invitation with `{ "username", "email", "password" }` |
| `POST` | `/api/{api_version}/server/auth/forgot-password` | Request password recovery |
| `POST` | `/api/{api_version}/server/auth/reset-password` | Set a password using a recovery token |
| `POST` | `/api/{api_version}/server/auth/verify` | Verify an email address with `{ "token": "…" }` |
| `POST` | `/api/{api_version}/server/auth/logout` | Revoke the authenticated API session |
| `POST` | `/api/{api_version}/server/auth/refresh` | Refresh the authenticated API session |
| `POST` | `/api/{api_version}/server/auth/2fa/enable` | Enable TOTP for the authenticated account |
| `POST` | `/api/{api_version}/server/auth/2fa/verify` | Verify a TOTP code |
| `POST` | `/api/{api_version}/server/auth/2fa/disable` | Disable TOTP for the authenticated account |
| `POST` | `/api/{api_version}/server/auth/passkey/challenge` | Start a passwordless Regular User passkey sign-in |
| `POST` | `/api/{api_version}/server/auth/passkey/verify` | Verify the passkey sign-in response |

Registration depends on `server.users.enabled` and
`server.users.registration.mode`. Email verification and password recovery
depend on their settings and working SMTP delivery. Browser forms use the
server-rendered pages and session cookies; API routes use bearer tokens.
Requests using a revoked opaque API token return HTTP `401` with
`{"error":"TOKEN_REVOKED", ...}`; expired tokens return `TOKEN_EXPIRED`.
Clients should discard the cached credential and require an explicit sign-in.

## Profiles, links, and short links

Regular User profile and link operations require a `usr_` bearer token.
Server Admin API operations require an `adm_` bearer token. A browser session
cookie does not authorize API requests.

| Method | Path | Authentication | Purpose |
|--------|------|----------------|---------|
| `GET` | `/api/{api_version}/users` | Regular User | Read the caller's account summary |
| `GET`, `POST` | `/api/{api_version}/users/profiles` | Regular User | List or create profiles owned by the caller |
| `GET`, `PATCH`, `DELETE` | `/api/{api_version}/users/profiles/{profile_id}` | Regular User | Read or update an owned profile; DELETE returns `204` |
| `POST` | `/api/{api_version}/users/profiles/{id}/duplicate` | Regular User | Duplicate an owned profile |
| `GET` | `/api/{api_version}/users/profiles/{id}/qr` | Regular User | Generate a QR image for an owned profile; uses its verified custom domain or the validated request origin, returns `503` when neither resolves, and accepts the documented `format` and `size` options |
| `POST` | `/api/{api_version}/users/profiles/{id}/verify-domain` | Regular User | Verify ownership of a custom domain for an owned profile |
| `GET`, `POST` | `/api/{api_version}/users/profiles/{profile_id}/links` | Regular User | List or add links to an owned profile |
| `POST` | `/api/{api_version}/users/profiles/{profile_id}/links/order` | Regular User | Reorder links for an owned profile |
| `POST` | `/api/{api_version}/users/profiles/import` | Regular User | Start an import for the caller |
| `GET` | `/api/{api_version}/users/profiles/import/{job_id}` | Regular User | Read import job status |
| `GET` | `/api/{api_version}/users/profiles/export/{profile_id}` | Regular User | Export an owned profile |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics` | Regular User | Read view and click totals, optional country breakdown, device type, and referrer aggregates |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics/links` | Regular User | Read click counts by link |
| `GET` | `/api/{api_version}/users/profiles/{profile_id}/analytics/export` | Regular User | Export analytics |
| `PUT`, `DELETE` | `/api/{api_version}/users/links/{link_id}` | Regular User | Update an owned link; DELETE returns `204` |
| `POST` | `/api/{api_version}/users/links/{id}/toggle` | Regular User | Toggle an owned link's enabled state |
| `GET`, `PATCH` | `/api/{api_version}/users/settings` | Regular User | Read or update the flat account fields (`display_name`, `bio`, `location`, `website`, `timezone`) |
| `GET`, `PATCH` | `/api/{api_version}/users/settings/privacy` | Regular User | Read or update profile visibility and privacy preferences |
| `GET`, `PATCH` | `/api/{api_version}/users/settings/appearance` | Regular User | Read or update theme, font size, date/time formats, and reduced motion |
| `GET`, `PATCH` | `/api/{api_version}/users/notifications/preferences` | Regular User | Read or update per-event notification channel preferences |
| `GET` | `/api/{api_version}/users/consents` | Regular User | Read latest consent choices and append-only history |
| `PATCH` | `/api/{api_version}/users/consents` | Regular User | Append account consent choices (`preferences` and/or `analytics`) |
| `POST` | `/api/{api_version}/users/consents/import` | Regular User | Import the caller's percent-encoded current cookie consent snapshot |
| `GET` | `/api/{api_version}/users/notifications` | Regular User | List stored notifications; add `?unread=true` to filter unread entries |
| `POST` | `/api/{api_version}/users/notifications/{id}/read` | Regular User | Mark an owned notification as read |
| `POST` | `/api/{api_version}/users/notifications/read-all` | Regular User | Mark all of the caller's notifications as read |
| `GET`, `POST` | `/api/{api_version}/users/tokens` | Regular User | List or create API tokens |
| `GET`, `DELETE` | `/api/{api_version}/users/tokens/{token_id}` | Regular User | Read or revoke an owned token |
| `POST` | `/api/{api_version}/users/tokens/{token_id}/rotate` | Regular User | Rotate an owned token |
| `GET` | `/api/{api_version}/users/security/passkeys` | Regular User | List the caller's passkeys |
| `DELETE` | `/api/{api_version}/users/security/passkeys/{passkey_id}` | Regular User | Revoke an owned passkey |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/start` | Regular User | Begin WebAuthn registration; reauthentication is required |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/complete` | Regular User | Complete registration and receive the one-time recovery keys and acknowledgement ID |
| `POST` | `/api/{api_version}/users/security/recovery-keys/ack` | Regular User | Acknowledge saved recovery keys and activate the pending passkey |
| `POST` | `/api/{api_version}/users/reauthenticate` | Regular User | Verify the current account password and any required second factor |
| `POST` | `/api/{api_version}/users/reauthenticate/passkey/challenge` | Regular User | Start passkey reauthentication |
| `POST` | `/api/{api_version}/users/data/export` | Regular User | Queue an export request using fresh reauthentication bound to the current session or token |
| `GET`, `HEAD` | `/api/{api_version}/users/data/export/{export_id}` | Regular User | Download an owned ready export; HEAD returns headers only |
| `GET` | `/api/{api_version}/users/data/requests/{request_id}` | Regular User | Read an owned export or deletion request; other users receive 404 |
| `POST` | `/api/{api_version}/users/data/delete` | Regular User | Queue account deletion with `confirm: true` and fresh reauthentication bound to the current session or token; returns a one-time status capability |
| `POST` | `/api/{api_version}/users/data/delete/{request_id}/cancel` | Regular User | Cancel a queued deletion with fresh reauthentication bound to the current session or token |
| `GET` | `/api/{api_version}/users/{username}` | Optional | Read a public account profile; private accounts return 404 to other callers |
| `GET` | `/api/{api_version}/users/{username}.txt` | Optional | Read the same public account profile as plain text |
| `GET` | `/api/{api_version}/profiles/{slug}` | Optional | Read public display fields (`slug`, `display_name`, `bio`, `avatar_url`, `header_image_url`, and `show_usernames`); private profiles return 404 to other users |
| `GET` | `/api/{api_version}/profiles/{slug}/links` | Optional | Read active public card fields (`title`, `username`, `url`, icon/colors, and display order); owner IDs, service IDs, and analytics counters are omitted |
| `GET` | `/api/{api_version}/profiles/{slug}/qr` | Optional | Generate a profile QR image; uses its verified custom domain or the validated request origin, returns `503` when neither resolves, and accepts `format=png` (default) or `format=svg`, and `size=128`, `256` (default), `512`, or `1024` |
| `GET` | `/api/{api_version}/services` | None | List the service catalog |
| `GET` | `/api/{api_version}/services/search` | None | Search the service catalog |
| `GET` | `/api/{api_version}/services/categories` | None | List service categories |
| `GET` | `/api/{api_version}/services/popular` | None | List popular services |
| `GET` | `/api/{api_version}/services/{service_id}` | None | Read a service entry |
| `GET`, `POST` | `/api/{api_version}/users/shortlinks` | Regular User | List or create the caller's short links |
| `DELETE` | `/api/{api_version}/users/shortlinks/{code}` | Regular User | Delete an owned short link; returns `204` |
| `GET` | `/api/{api_version}/shortlinks/{code}` | None | Read public short-link information |

Public account profiles omit email unless the user explicitly enables
`show_email` in privacy settings. Private account profiles return `404` to
other visitors. The browser renders `/users/{username}` as HTML and responds
to `/users/{username}.txt` or `Accept: text/plain` with the same profile in
plain text. `Accept: application/json` on the frontend profile route returns
the same JSON envelope as `/api/{api_version}/users/{username}`. On the API
route, JSON is the default; `.txt`, an exact `Accept: text/plain`, or a
recognized HTTP tool without an explicit format selects plain text. Exact
`Accept` matching ignores media parameters, rejects `q=0`, and does not treat
wildcards or lookalike media types as explicit choices.

Consent updates use the server's `server.privacy.consent.policy.version`; clients
cannot choose a policy version or account ID. Each accepted category is stored
as an append-only history row. The import endpoint records the authenticated
user's assertion about the current browser cookie and does not authenticate the
cookie itself. The server-rendered `/users/consents` page provides the same
controls without JavaScript.

Privacy requests consume the fresh, server-side reauthentication proof bound to
the current authenticated session or token; the proof handle is never returned
to clients. `POST /api/{api_version}/users/reauthenticate` returns only
`verified` and `expires_at`. Export and deletion requests return `202` with a
`request_id` and `status_url`; deletion additionally requires `confirm: true`
and returns a one-time `status_capability`. Cancellation also requires fresh
reauthentication. Request state is visible only to its owner;
another account receives the same `404` as an unknown request.

The signed-in `/users/data/export` page provides server-rendered export and
deletion forms. A terminal deletion result is checked at
`/users/data/requests/{request_id}/status`; its form submits the one-time
capability in the request body and never places it in the URL.

Ready export files are downloaded from `/users/data/export/{id}` or
`/api/{api_version}/users/data/export/{export_id}`. Both routes are
owner-scoped, return only ready unexpired exports, and send private no-store
headers.

The public short-link redirect is `GET /s/{code}`. The click redirect is
`GET /links/{id}/click`.

## Public server content API

These endpoints expose the operator-configured public content also shown on
server-rendered information pages:

| Method | Path | Purpose |
|--------|------|---------|
| `GET`, `POST` | `/api/{api_version}/server/contact` | Read contact details or submit a contact report |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/pages/contact` | Read or update contact form availability, recipient email, CAPTCHA provider, and success message |
| `GET` | `/api/{api_version}/server/about` | Read localized About source content and its format |
| `GET` | `/api/{api_version}/server/help` | Read localized Help Markdown and registered help-page links |
| `GET` | `/api/{api_version}/server/privacy` | Read privacy information |
| `GET` | `/api/{api_version}/server/terms` | Read localized Terms source content and its format |
| `GET` | `/api/{api_version}/server/security` | Read security information |
| `GET` | `/api/{api_version}/server/security/policy` | Read the security reporting policy |
| `GET` | `/api/{api_version}/server/security/thanks` | Read the security report receipt page |

Unauthenticated browser telemetry is accepted only by
`POST /api/{api_version}/server/reports/{name}` for `csp`, `nel`, `deprecation`,
`intervention`, `crash`, `error`, and `default`. Requests are rate-limited per
source IP, validated by content type, allow-listed and sanitized before being
written to the operational logs; no report data is stored in the application
database. Supported media types receive an empty `204`, including malformed
JSON. Unsupported media types receive `415`; unknown report names receive
`404`; rate-limited requests receive `429`.

The account and profile endpoints are described in the [Regular User guide](users.md).

## MCP server

Cassocial exposes an always-on remote Streamable HTTP endpoint over JSON-RPC 2.0.
Every request requires the same API Bearer token used by REST; there is no
anonymous MCP access, separate MCP credential, or session. The token scope
filters the tools available to the caller. The server builds tools from its
OpenAPI operations and dispatches tool calls through the existing API router.

| Method | Path | Authentication | Purpose |
|--------|------|----------------|---------|
| `POST` | `/api/{api_version}/server/mcp` | Bearer token | Canonical MCP endpoint |
| `POST` | `/api/mcp` | Bearer token | Direct alias for the configured API version |
| `POST` | `/mcp` | Bearer token | Root alias for the configured API version |
| `GET` | `/server/help/mcp` | None | Server-rendered connection guide and live tool list |
| `GET` | `/api/{api_version}/server/help/mcp` | None | JSON connection guide and tool list |

The MCP endpoint accepts `POST` only. It has no initialize handshake or
session state. Requests carry `MCP-Protocol-Version: 2026-07-28` and a
`Mcp-Method` matching the JSON-RPC method; tool calls also carry `Mcp-Name`.
Each alias returns the same JSON responses and never redirects. Use the
[MCP connection guide](mcp.md) for a copyable client configuration and request.

## Guest preferences

Guest preference endpoints configure cookies for the requesting browser; they
do not require an account or bearer token. API responses use the standard
`ok`/`data` envelope. Preference writes are gated by the browser's accepted
Preferences cookie category. The API mirror does not use CSRF tokens because
it accepts only UI preference cookies and has no ambient authentication.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/{api_version}/server/preferences` | Read effective theme, language, and documented guest preferences |
| `POST` | `/api/{api_version}/server/preferences` | Apply a partial preference update from JSON or form data |
| `GET` | `/api/{api_version}/server/preferences/sync` | Read effective preferences and their shareable URL and short code |
| `GET` | `/api/{api_version}/server/preferences/sync/import` | Import valid preferences from query values or a shared code |

Import accepts a shared URL, query string, or padded or unpadded base64url
code. It is additive: omitted settings keep their existing cookies. Invalid
values are ignored, and preference-cookie writes still require local consent.
The import endpoint is intentionally a `GET` so shared links can be opened
directly; it can change only these guest-scoped UI cookies.

## Server Admin API

Server Admin endpoints use
`/api/{api_version}/server/{admin_path}/...` and require an `adm_` bearer
token. The currently mounted API includes:

- `GET /users` lists Regular Users. `POST /users` creates an account from `{ "username", "email", "role" }`; role defaults to `user` and accepts `admin`, `moderator`, or `user`. The response masks the email and reports `pending_activation` with `delivery` set to `sent` or `unavailable`.
- `GET /roles`, `POST /roles`, `GET /roles/{id}`, `PATCH /roles/{id}`, and `DELETE /roles/{id}` manage Regular User roles. Custom role deletion requires `{ "replacement_role_id": <id> }` and reassigns users in one transaction. Built-in roles are immutable; invalid permissions or IDs return `422`, duplicate names return `409`, and attempts to change built-ins return `403`.
- Account creation requires a configured public activation origin before it writes anything. When SMTP is unavailable or delivery fails, the response includes a one-use activation URL that expires after 24 hours. With successful delivery, `activation_url` is `null`. Password setup happens at `/server/auth/activate/{token}`; a GET displays the form without consuming the token, and a POST sets the password and activates the account atomically.
- `GET /users/invites`, `POST /users/invites`, `GET /users/invites/{id}`, and `DELETE /users/invites/{id}` manage Regular User invitations. Creation binds the selected username, defaults to one use and the configured invite lifetime, and returns the raw code once.
- `POST /admins/invite` creates an anonymous Server Admin invitation. `GET /admins/invites` and `DELETE /admins/invites/{id}` are scoped to invitations created by the caller. Creation returns the one-time invite URL; `max_uses: 0` allows unlimited uses.
- `GET /stats`
- `GET /settings` and `PUT /settings`
- `POST /restart` with `{ "confirm": "RESTART" }` requests a supervised restart and returns `202`; without a supported supervisor it returns `409 NO_SUPERVISOR`.
- `GET /backup`, `POST /backup`, `GET /backup/{id}`, `DELETE /backup/{id}`, and `GET /backup/{id}/download`
- `POST /backup/test` accepts optional `backup_file` and `password` fields. Without a filename it verifies the newest dated full backup and any present daily/hourly incrementals; with a filename it verifies that archive only, including its base when incremental. Encrypted selections require one password for the run. The response reports each archive check and each content file's SHA-256 result without modifying live data.
- `POST /backup/restore` accepts `backup_file` and `confirm` (`RESTORE`). Encrypted archives require `password` to decrypt the archive and a separate `scheduled_backup_password` to configure future scheduled backups; a missing scheduled password returns `400 SCHEDULED_BACKUP_PASSWORD_REQUIRED`. Both values are validated before the live restore is queued, and the new scheduled password is stored encrypted at rest. The server returns `202 Accepted`, enters maintenance mode, drains requests, restores the backup, and exits with the restart-required status so its supervisor can start it again.
- `POST /services/import` and `POST /cache/clear`
- `GET /email/config`, `PUT /email/config`, and `POST /email/test`
- `GET /ssl` returns editable settings and sanitized certificate status; it never returns private keys or certificate PEM.
- `PATCH /ssl` accepts only writable SSL settings, validates the merged configuration, and reports whether a TLS listener restart is required.
- `POST /security/auth/saml/providers/{provider}/certificate` accepts JSON `{ "mode": "generate" }` or multipart `mode=upload` with PEM `certificate` and `private_key` file parts. Uploaded keys must match a currently valid certificate.
- `GET /announcements` returns `{ "web": { "announcements": { "enabled", "messages" } } }`; `PATCH /announcements` replaces that configuration and returns `422` for invalid IDs, types, or time windows.
- `GET /privacy` returns the editable `server.privacy.*` configuration. `PATCH /privacy` validates and saves those settings without a restart; invalid values return `400 VALIDATION_FAILED` naming the setting. Audit events list changed keys only, never text values.
- `GET /url` returns `server.public_origin`, its configuration-file owner, the effective link scheme, domain-learning settings, detected hosts, and the inferred wildcard. `PATCH /url` accepts `public_origin`, `learning`, `min_samples`, `sample_window`, `log_changes`, and `live_reload`; an empty `public_origin` restores the DOMAIN fallback. Invalid values return `422` naming the setting. Origin and detection configuration changes take effect immediately; `live_reload` controls when newly learned hosts and samples enter URL and CORS resolution. Audit events list changed keys only.
- `POST /ssl/renew` renews an app-managed certificate synchronously; system-managed and user-managed certificates return `409`.
- `GET /ssl/dns-credentials` reports the configured DNS-01 provider, known credential variable names and `set` status, and the server-written validation timestamp. It never returns credential values.
- `PATCH /ssl/dns-credentials` requires `{ "current_password": "…" }` and accepts `{ "credentials": { "VARIABLE": "value", "OTHER": null }, "clear": false }`. Values are encrypted in `secrets.yml`; `null` removes one variable and `clear: true` removes all. The response contains variable names and provider validation warnings only.
- `GET /{admin_username}/notifications` to list history (`?unread=true` filters unread items)
- `POST /{admin_username}/notifications/{id}/read` and `POST /{admin_username}/notifications/read-all` to mark entries read
- `GET` and `PATCH /{admin_username}/preferences` for the authenticated admin's appearance settings
- `GET` and `PATCH /{admin_username}/notifications/preferences` for the authenticated admin's notification settings
- `GET /security/allowlist`, `POST /security/allowlist`, `DELETE /security/allowlist/{id}`, and `GET /security/allowlist/check/{ip}`
- `GET /security/ratelimit` and `PATCH /security/ratelimit`
- `GET /security/tokens`, `DELETE /security/tokens/{id}`, and `POST /security/tokens/{id}/rotate`
- `GET /network/blocklists`, `PATCH /network/blocklists`, and `GET /network/blocklists/stats`
- `POST /network/blocklists/sources`, `PATCH /network/blocklists/sources/{name}`, and `DELETE /network/blocklists/sources/{name}`
- `POST /network/blocklists/update`, `POST /network/blocklists/update/{name}`, and `GET /network/blocklists/check/{ip}`
- `GET /footer` returns the stored HTML and sanitized preview; `PATCH /footer` accepts `{ "html": "..." }`, with an empty string resetting to the built-in footer.
- `GET /pages` returns About, Privacy, Terms, and Help content settings. `GET /pages/{about|privacy|terms|help}` reads one editor entry; `PATCH` accepts `content` as a string or language map and `format` as `md`, `html`, or `txt` for About, Privacy, and Terms. Help accepts a single Markdown string. `DELETE` removes an entry and restores built-in content. `POST /pages/{about|privacy|terms|help}/preview` accepts content and format and returns sanitized rendered HTML without saving.
- `GET` and `PATCH /network/i2p`, plus `POST /network/i2p/validate`, `/network/i2p/restart`, and `/network/i2p/regenerate`

The setup API is under `/api/{api_version}/server/{admin_path}/setup/`. On
first run, the one-time setup token is shown once on an interactive operator
TTY via stdout and is never logged or written to a file for web access;
`POST /setup/verify`
validates it and issues a short-lived setup session cookie. That cookie
authorizes the remaining setup steps until completion. The server-rendered
forms post to same-origin CSRF-protected routes which call the same step
handlers.

| Method | Path suffix | Step |
|--------|-------------|------|
| `GET` | `/setup` | Read setup status |
| `POST` | `/setup/verify` | Verify the one-time setup token |
| `POST` | `/setup/account` | Create the primary Server Admin |
| `POST` | `/setup/token` | Create an admin-bound API token; raw value returned once |
| `POST` | `/setup/config` | Save app branding, domain, mode, and timezone |
| `POST` | `/setup/security` | Save optional backup encryption and admin TOTP settings |
| `POST` | `/setup/services` | Save HTTPS and Regular User registration settings |
| `POST` | `/setup/complete` | Invalidate setup token and create the admin browser session |

Setup pages and the operations available after setup are described in
[Administration](admin.md).

## Privacy and validation

Public profile endpoints return public profiles only. Private profiles return
404 to visitors; the owner may access their own profile. Profiles do not use
password protection. The server validates input and authorization before
changing data. Do not put credentials in query parameters or request logs.

For exact request fields and response schemas, use the OpenAPI document served
by the running version.

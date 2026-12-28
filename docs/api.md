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

## Response caching

API responses default to `Cache-Control: private, no-store`. The server keeps
`public, max-age=30` only when a handler explicitly sets that policy and the
request is a successful `GET` or `HEAD` without an `Authorization` header or
cookies, and the response sets no cookies. Other cache directives, methods,
and status codes receive the private no-store policy.

## Health

| Method | Path | Authentication | Description |
|--------|------|----------------|-------------|
| `GET` | `/server/healthz` | None | Frontend health page; negotiates HTML, JSON, or human-readable text |
| `GET` | `/healthz` | None | Optional direct alias for `/server/healthz`; disabled by default |
| `GET` | `/api/{api_version}/server/healthz` | None | API health JSON; accepts text with `Accept: text/plain` |
| `GET` | `/api/{api_version}/server/healthz.txt` | None | Dotted key/value API health text |
| `GET` | `/api/healthz` | None | Unversioned JSON health alias |
| `GET` | `/api/healthz.txt` | None | Unversioned dotted key/value API health text |

Frontend routes prefer `application/json`, then `text/html`, then
`text/plain`. JSON requests use the matching registered GET API route; pages
without a JSON pair return `406 NOT_ACCEPTABLE`. Text requests and recognized
non-interactive HTTP tools receive a plain-text conversion of the server-rendered
page. Admin pages remain HTML, and declared binary routes keep their original
bytes and media type. API routes prefer `application/json`, then `text/plain`,
then the non-interactive client default. Media types are matched exactly, so
lookalikes such as `application/jsonp` do not match, and a media range with
`q=0` is ignored. `.txt` API paths always return text.

The public short-link page `/s/{code}` uses `/api/{api_version}/shortlinks/{code}`
for its JSON representation; the API returns the same public short-link record
that the redirect page resolves before redirecting.

The database, cache, disk, scheduler, and registered dataset health checks are
refreshed by the built-in `health_probe` task every 30 seconds; health requests
read their cached results.

Health responses include public project and build information, runtime mode,
overlay feature state, the current validated public IP snapshot when available,
component checks, and aggregate request statistics. Public IP discovery runs at
startup and every 12 hours; IPv4 uses the ordered external lookup services,
while local interfaces provide only the IPv6 fallback. A
`healthy`, `degraded`, or `restart_required` response uses HTTP 200;
`unhealthy`, `maintenance`, and `shutting_down` use HTTP 503. Overlay feature
statuses are limited to `disabled`, `starting`, `healthy`, or `unavailable`.
When a live configuration change needs a restart, JSON and text include
`pending_restart` and `restart_reason`; the health page lists the affected
settings under the restart status.
In cluster mode, health reports the node's connection status, the public
primary URL, the public node URLs, node count, and this node's primary/member
role. The HTML health page lists the same public URLs with copy controls.
Health output never includes credentials, private addresses, filesystem paths,
or provider error details. The optional root alias is enabled with
`server.healthz.root.enabled: true`.

During maintenance, the health response includes the reason, operator-facing
message, start time, and self-healing state. The server-rendered health page
shows those values and the last and next recovery attempt times when present.
The page always includes a same-URL Refresh link. With JavaScript, it adds a
30-second refresh countdown with Pause and Resume controls; reduced-motion
visitors start paused. The link remains available when JavaScript is disabled.

When health is `degraded` for a reason that is not represented by a component
check, JSON includes a `degraded_reasons` array. Plain text prints the codes on
a `degraded_reasons:` line immediately after `status`; the HTML page renders
localized descriptions under `health.degraded_reasons_title`, using the
`health.degraded_reasons.{reason}` locale keys. An invalid `server.token` is reported as
`server_token_invalid` and is refused by operator authentication.

The JSON feature flags `features.multi_user` and `features.organizations` are
booleans. Multi-User reflects `server.users.enabled`; Organizations remains
false unless the optional Organizations feature is configured. Machine-readable
dotted text prints `true` or `false`, matching JSON. Human-readable health text
and the HTML page use translated `enabled` or `disabled` labels.

The JSON `features.cache.fallback` flag is `true` while a configured external
cache is unavailable and the in-process counters are serving requests; it is
`false` otherwise. `checks.cache` reports the backend health separately. A
fallback preserves rate-limit behavior locally while the remote backend is
unavailable; it does not indicate that external-cache configuration is absent.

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
| `POST` | `/api/{api_version}/server/auth/2fa` | Complete a second-factor challenge with `partial_token` and `code` |
| `POST` | `/api/{api_version}/server/auth/recovery/use` | Complete a second-factor challenge with `partial_token` and `recovery_key` |
| `POST` | `/api/{api_version}/server/auth/register` | Register a Regular User when multi-user mode is enabled and registration mode is `open`; unavailable in `private` mode. `confirm_password` is optional for API clients; when supplied, a mismatch returns `422`. |
| `GET` | `/api/{api_version}/server/auth/invite/user/{token}` | Validate a user invitation and return its fixed username; invalid or unavailable codes return the generic `404` response |
| `POST` | `/api/{api_version}/server/auth/invite/user/{token}` | Accept a user invitation with `{ "email", "password" }`; optional `confirm_password` must match when supplied. Creates the invited username atomically and returns a masked email and account status |
| `GET` | `/api/{api_version}/server/auth/invite/server/{token}` | Validate a Server Admin invitation; invalid or unavailable codes return the generic `404` response |
| `POST` | `/api/{api_version}/server/auth/invite/server/{token}` | Accept a Server Admin invitation with `{ "username", "email", "password" }`; optional `confirm_password` must match when supplied |
| `POST` | `/api/{api_version}/server/auth/password/forgot` | Request password recovery |
| `POST` | `/api/{api_version}/server/auth/username/forgot` | Request a username reminder for a verified email address; the generic `202` response does not disclose whether the address is registered |
| `POST` | `/api/{api_version}/server/auth/password/reset` | Set a password using a recovery token in the JSON body; optional `confirm_password` must match when supplied. The token is never placed in the API URL |
| `POST` | `/api/{api_version}/server/auth/verify` | Verify an email address with `{ "token": "…" }`; returns `{ "verified": true }` on success |
| `POST` | `/api/{api_version}/server/auth/logout` | End API sign-in; revokes a presented opaque API token and clears a bound OIDC logout session |
| `POST` | `/api/{api_version}/server/auth/refresh` | Refresh exactly one browser session supplied by its `admin_session` or `user_session` cookie; rotates the session ID, invalidates the old ID, and returns `expires_at`. Bearer tokens cannot be refreshed and receive `400`. |
| `POST` | `/api/{api_version}/server/auth/2fa/enable` | Enable TOTP for the authenticated account |
| `POST` | `/api/{api_version}/server/auth/2fa/verify` | Verify a TOTP code |
| `POST` | `/api/{api_version}/server/auth/2fa/disable` | Disable TOTP for the authenticated account |
| `POST` | `/api/{api_version}/server/auth/passkey/challenge` | Start a passwordless Server Admin or Regular User passkey sign-in |
| `POST` | `/api/{api_version}/server/auth/passkey/verify` | Verify the JSON passkey assertion and return an API Bearer token without setting a cookie |
| `GET` | `/api/{api_version}/server/auth/ldap` | List enabled LDAP providers |
| `POST` | `/api/{api_version}/server/auth/ldap/{provider}` | Sign in with LDAP; first-time accounts receive a browser username-confirmation handoff |
| `POST` | `/api/{api_version}/server/auth/ldap/{provider}/exchange` | Exchange the completed browser handoff for the API session |
| `GET` | `/api/{api_version}/server/auth/oidc/{provider}` | Start OIDC sign-in in the system browser and return a request ID |
| `POST` | `/api/{api_version}/server/auth/oidc/{provider}/callback` | Poll and exchange the completed browser sign-in for the API session |
| `GET` | `/api/{api_version}/server/auth/saml` | List enabled SAML providers |
| `GET` | `/api/{api_version}/server/auth/saml/{provider}` | Start SAML sign-in in the system browser and return a request ID |
| `POST` | `/api/{api_version}/server/auth/saml/{provider}/exchange` | Exchange the completed browser sign-in for the API session |

Browser passkey sign-in uses the same challenge and verification services at
`/server/auth/passkey/challenge` and `/server/auth/passkey/verify`. Both fetches
send the page's CSRF token in `X-CSRF-Token`. Verification sets the account's
`admin_session` or `user_session` cookie and returns `{ "redirect": "…" }`;
the browser API route returns a Bearer token and sets no cookie.

Password-based API login, including completion of a second-factor challenge,
sets no cookie and returns a one-time opaque Bearer token: `adm_` for a Server
Admin or `usr_` for a Regular User. It is stored by hash as a
`login-{8 lowercase hex}` token, expires after 24 hours, and can be revoked
through API logout or token management.
JSON registration returns only `{"status":"active"}` or
`{"status":"pending_verification"}` and never returns an API token. When
email verification is required, Cassocial must resolve an absolute origin
before creating the account; otherwise registration returns `503`. Duplicate
usernames or email addresses return the same pending status while verification
is required, and a generic `422` otherwise.
When the password is correct but a second factor is required, login returns
`requires_2fa: true` and a single-use `partial_token`; submit it with `code` to
`POST /api/{api_version}/server/auth/2fa`, or use one recovery key at
`POST /api/{api_version}/server/auth/recovery/use`.

When OIDC, LDAP, or SAML creates a new local account, the user must choose or
confirm the username in the browser at `/server/auth/external/username`. This
step is a CSRF-protected browser form and has no API mirror. Native clients
continue polling their protocol-specific exchange endpoint; the server returns
the API session only after browser confirmation succeeds. LDAP API login
returns `202` with `status: username_required`, `request_id`, and a
`redirect_url`. Opening that URL binds the short-lived handoff to the browser
and removes the request ID from the address bar before rendering the form.

Registration depends on `server.users.enabled` and
`server.users.registration.mode`. Email verification and password recovery
depend on their settings and working SMTP delivery. Browser forms use the
server-rendered pages and session cookies. Authenticated API resource routes
use bearer tokens; public authentication endpoints do not. `POST
/api/{api_version}/server/auth/refresh` requires exactly one `admin_session` or
`user_session` cookie and rejects bearer tokens.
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
| `GET`, `POST` | `/api/{api_version}/users/domains` | Regular User | List owned custom domains or add one with an optional main-namespace/profile target; the response includes web and subdomain-use states, and a covered name is active without a TXT token |
| `GET`, `DELETE` | `/api/{api_version}/users/domains/{domain}` | Regular User | Read or remove an owned custom domain; reads include the current public verification token |
| `POST` | `/api/{api_version}/users/domains/{domain}/target` | Regular User | Set the domain target to the owner's main namespace (`{"target":null}`) or one of their public profiles (`{"target":{"type":"profile","id":"…"}}`) |
| `POST` | `/api/{api_version}/users/domains/{domain}/subdomains` | Regular User | Switch subdomain coverage with `{"cover_subdomains":true}` or `{"cover_subdomains":false}` |
| `POST` | `/api/{api_version}/users/domains/{domain}/web` | Regular User | Set web serving on or off with `{"web_enabled":true}` or `{"web_enabled":false}` |
| `POST` | `/api/{api_version}/users/domains/{domain}/verify` | Regular User | Check the `_verify.{domain}` TXT record and activate the verified domain |
| `GET` | `/api/{api_version}/users/domains/{domain}/dns` | Regular User | Read ownership and routing DNS instructions |
| `GET`, `POST` | `/api/{api_version}/users/domains/{domain}/ssl` | Regular User | Read SSL status or configure and issue a certificate with HTTP-01, TLS-ALPN-01, or DNS-01 |
| `POST` | `/api/{api_version}/users/domains/{domain}/ssl/renew` | Regular User | Force renewal of an owned custom-domain certificate |
| `GET`, `POST` | `/api/{api_version}/users/profiles` | Regular User | List or create profiles owned by the caller |
| `GET` | `/api/{api_version}/users/profiles/new` | Regular User | Describe the profile creation form, POST action, and field constraints |
| `GET`, `PATCH`, `DELETE` | `/api/{api_version}/users/profiles/{profile_id}` | Regular User | Read or update an owned profile; DELETE returns `204` |
| `POST` | `/api/{api_version}/users/profiles/{id}/duplicate` | Regular User | Duplicate an owned profile |
| `GET` | `/api/{api_version}/users/profiles/{id}/qr` | Regular User | Generate a QR image for an owned profile; uses the earliest verified active web domain targeting that profile or the validated request origin, returns `503` when neither resolves, and accepts the documented `format` and `size` options |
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

Profile create and update requests use `visibility` with the value `public` or
`private`. Existing clients may continue sending the boolean `is_public` alias;
when both fields are supplied, they must agree.

Each owned custom domain serves the account's public profile by default. Send
`POST /api/{api_version}/users/domains/{domain}/target` with
`{"target":{"type":"profile","id":"<profile-id>"}}` to serve one of
the owner's public profiles at `/`, or `{"target":null}` to return to the
account profile. The profile ID is the opaque string ID returned by the profile
API. A target owned by another account or a private profile returns `404`.
Changes apply immediately and are recorded in the domain audit history. If the
selected profile is deleted, its domains return to the account profile.
On a custom domain targeting a public profile, `GET /` renders that profile and
`GET /qr` returns its QR image. The standard `/{slug}` and `/{slug}/qr` routes
remain available on the primary host.
The create request accepts the same optional `target`; omitting it or sending
`null` selects the main account page. A target that is not owned and public
returns `404`, and the failed create leaves no domain record behind.
Web serving and subdomain coverage are on by default. A name added under the
same owner's verified covering domain becomes active without another TXT
record and does not count against the domain limit. Turn coverage off from the
parent domain details page or with the subdomains route; covered children are
suspended with their targets kept. Turning it back on restores only children
suspended for that reason. A suspended child can request its own TXT challenge
through the verification action, which clears its parent relationship. Turn web
serving off from the domain details page or with the web route above; the domain
then returns `404`, is excluded from certificate renewal and canonical URL
selection, while other domain uses remain unchanged. `GET /dns` returns the
verification token and routing instructions for the owner.
| `PATCH` | `/api/{api_version}/users` | Regular User | Update the same five account fields as `PATCH /users/settings`; returns the full account settings object, rejects unknown fields with `400`, and rejects `email` with `422` |
| `GET`, `PATCH` | `/api/{api_version}/users/settings` | Regular User | Read or update the flat account fields (`display_name`, `bio`, `location`, `website`, `timezone`) |
| `GET`, `PATCH` | `/api/{api_version}/users/settings/privacy` | Regular User | Read or update profile visibility and privacy preferences, including nullable `use_tor_network` when the server allows overrides |
| `GET`, `PATCH` | `/api/{api_version}/users/settings/appearance` | Regular User | Read or update theme, font size, date/time formats, and reduced motion |
| `GET`, `PATCH` | `/api/{api_version}/users/notifications/preferences` | Regular User | Read or update per-event notification channel preferences |
| `GET` | `/api/{api_version}/users/consents` | Regular User | Read latest consent choices and append-only history |
| `PATCH` | `/api/{api_version}/users/consents` | Regular User | Append account consent choices (`preferences` and/or `analytics`) |
| `POST` | `/api/{api_version}/users/consents/import` | Regular User | Import the caller's percent-encoded current cookie consent snapshot |
| `GET` | `/api/{api_version}/users/notifications` | Regular User | List stored notifications; add `?unread=true` to filter unread entries |
| `POST` | `/api/{api_version}/users/notifications/{id}/read` | Regular User | Mark an owned notification as read |
| `POST` | `/api/{api_version}/users/notifications/read-all` | Regular User | Mark all of the caller's notifications as read |
| `GET`, `POST` | `/api/{api_version}/users/tokens` | Regular User | List or create API tokens; create returns the token value once, and reserves the names `login` and the `login-` prefix for temporary login tokens |
| `GET`, `DELETE` | `/api/{api_version}/users/tokens/{token_id}` | Regular User | Read or revoke an owned token |
| `POST` | `/api/{api_version}/users/tokens/{token_id}/rotate` | Regular User | Rotate an owned token and return the replacement value once |
| `GET` | `/api/{api_version}/users/security/2fa` | Regular User | Read authenticator and recovery-key status |
| `POST` | `/api/{api_version}/users/security/password` | Regular User | Accept `current_password` and `new_password`; apply the full password policy and history atomically, revoke every browser session, keep the independent `usr_` API token valid, and return `204` on success |
| `POST` | `/api/{api_version}/users/security/2fa/start` | Regular User | Start a 15-minute TOTP enrollment after current-password verification; returns the secret and `otpauth` QR payload |
| `POST` | `/api/{api_version}/users/security/2fa/verify` | Regular User | Verify the pending TOTP and return one-time recovery keys plus an acknowledgement ID; activation waits for acknowledgement |
| `POST` | `/api/{api_version}/users/security/recovery-keys/ack` | Regular User | Acknowledge saving recovery keys and activate the bound TOTP credential or passkey |
| `POST` | `/api/{api_version}/users/security/2fa/disable` | Regular User | Disable TOTP with the current password and exactly one TOTP code or unused recovery key |
| `GET` | `/api/{api_version}/users/security/recovery` | Regular User | Read whether recovery keys are configured and how many remain |
| `POST` | `/api/{api_version}/users/security/recovery/regenerate` | Regular User | Replace recovery keys after password and required second-factor verification; returns the new keys once |
| `GET` | `/api/{api_version}/users/security/sessions` | Regular User | List the caller's active browser sessions with the standard `page`/`limit` pagination envelope. Session IDs are opaque row IDs; `last_seen_at` reflects the last activity timestamp, `source` identifies local or external sign-in, and `current` marks the requesting browser session. |
| `DELETE` | `/api/{api_version}/users/security/sessions/{session_id}` | Regular User | Revoke one of the caller's sessions by its opaque row ID; revoking the current browser session also clears its cookie. |
| `GET` | `/api/{api_version}/users/security/passkeys` | Regular User | List the caller's passkeys |
| `DELETE` | `/api/{api_version}/users/security/passkeys/{passkey_id}` | Regular User | Revoke an owned passkey |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/start` | Regular User | Begin WebAuthn registration; reauthentication is required |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/complete` | Regular User | Complete registration and receive the one-time recovery keys and acknowledgement ID |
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
| `GET` | `/api/{api_version}/profiles/{slug}/qr` | Optional | Generate a profile QR image; uses the earliest verified active web domain targeting that profile or the validated request origin, returns `503` when neither resolves, and accepts `format=png` (default) or `format=svg`, and `size=128`, `256` (default), `512`, or `1024` |
| `GET` | `/api/{api_version}/services` | None | List the service catalog |
| `GET` | `/api/{api_version}/services/search` | None | Search the service catalog |
| `GET` | `/api/{api_version}/services/categories` | None | List service categories |
| `GET` | `/api/{api_version}/services/popular` | None | List popular services |
| `GET` | `/api/{api_version}/services/{service_id}` | None | Read a service entry |
| `GET`, `POST` | `/api/{api_version}/users/shortlinks` | Regular User | List or create the caller's short links |
| `DELETE` | `/api/{api_version}/users/shortlinks/{code}` | Regular User | Delete an owned short link; returns `204` |
| `GET` | `/api/{api_version}/shortlinks/{code}` | None | Read public short-link information |

Token list and detail responses include only owner-scoped metadata. The first
eight characters and last four characters are stored separately from the
SHA-256 digest and rendered with a masked middle; the raw token is returned
only once at creation or rotation.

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
headers. The JSON export includes the account's daily API request totals with
its other owned resource data.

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
| `GET` | `/api/{api_version}/server/{admin_path}/security/policy` | Read the effective disclosure policy Markdown source and default-state flag; placeholders are filled in |
| `PUT` | `/api/{api_version}/server/{admin_path}/security/policy` | Set `{ "policy": "..." }` (UTF-8, at most 65,536 bytes); requires an admin bearer token and returns the updated source |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/policy` | Clear the custom policy and restore the built-in default; requires an admin bearer token |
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

## Metrics API

Metrics are internal operational endpoints and are separate from the Server
Admin API. `GET /server/metrics` and `/server/metrics/prometheus` return the
Prometheus exposition; `/server/metrics/grafana` returns an importable Grafana
12+ classic dashboard JSON document (`schemaVersion: 42`); and
`/server/metrics/loki` returns only local outbound Loki delivery status.

The same service handlers are available at
`/api/{api_version}/server/metrics[/{service}]` and
`/api/metrics[/{service}]`. Root aliases `/metrics[/{service}]` are mounted
when `metrics.root.enabled` is true. The bare path means `prometheus`; service
aliases do not redirect. Metrics endpoints are mounted while `metrics.enabled`
is true.

Each service has its own `Authorization: Bearer <token>` credential:
`metrics.prometheus.token`, `metrics.grafana.token`, or
`metrics.loki.token.pull`. Tokens are stored in `secrets.yml`, are compared in
constant time, and must not be passed in query parameters. An empty token is
generated at startup. The explicit `metrics.allow_unauthenticated` exception
disables token checks for all services and is intended only behind a firewall.

The Loki response is JSON with exactly these fields: `enabled` (boolean),
`state` (`disabled`, `idle`, `sending`, or `error`), `queue_depth` (integer),
`last_success_at` (UTC RFC 3339 timestamp or `null`), and
`last_failure_code` (stable non-secret code or `null`). It makes no network
probe and never contains log lines, target URL, tenant, credentials, or raw
error text.

Server Admins can read or patch metrics settings at
`/api/{api_version}/server/{admin_path}/metrics`. The response is nested under
`settings.metrics`; secrets are returned as `xxxxx` when configured and as an
empty string otherwise. PATCH accepts partial `metrics` settings, validates
them, and generates a replacement token when a service token is explicitly
set to an empty string. See [configuration](configuration.md#metrics) for the
setting inventory.

## Robots API

Server Admins read and update crawler rules at
`/api/{api_version}/server/{admin_path}/web/robots`. GET returns the current
`robots.allow` and `robots.deny` path lists. PATCH accepts either list or both
in a JSON object and rejects unknown fields, non-absolute paths, traversal, and
rules that name the administrator route. The generated preview is available as
plain text at
`/api/{api_version}/server/{admin_path}/web/robots/preview`; `/robots.txt`
serves the same saved rules. Public sitemap entries excluded by a Disallow rule
are omitted from `/sitemap.xml`.

## Web settings and security API

Server Admins manage the web settings overview at
`/api/{api_version}/server/{admin_path}/web`. GET returns CORS, the optional
root health alias, all four Clear-Site-Data settings, and read-only well-known
entry metadata. PATCH accepts those settings as optional fields; CORS accepts
`*`, an empty string, or a comma-separated list of HTTP or HTTPS origins.
The account-deletion and consent-withdrawal switches affect only their matching
responses; the logout switch also covers password changes and session
revocations. `executionContexts` applies only to web token revoke and rotate
forms, so bearer-token revocations do not receive Clear-Site-Data.

`/api/{api_version}/server/{admin_path}/web/security` reads and updates the
security.txt inputs. PATCH accepts optional `contact`, `expires`, and
`keyservers` fields. Contact URLs map to `web.security.report_url`; a `mailto:`
entry maps to `contact.security.email`. The generated instance report-form
URL is read-only and must match the current URL if supplied. An empty
`mailto:` clears the email. Duplicate and unknown entries are rejected. The
report URL must be absolute HTTPS without credentials or a fragment. The
security.txt preview is plain text at
`/api/{api_version}/server/{admin_path}/web/security/preview`.

The read-only well-known inventory is available at
`/api/{api_version}/server/{admin_path}/web/well-known`; rendered previews use
`/api/{api_version}/server/{admin_path}/web/well-known/preview/{name}`. An
unavailable conditional entry returns `404` from its preview route.

## Server Admin API

Server Admin endpoints use
`/api/{api_version}/server/{admin_path}/...` and require an `adm_` bearer
token. The currently mounted API includes:

- `GET` and `PATCH /{admin_username}/profile` read and update only the authenticated admin's profile. Address changes require `current_password`; account-email changes also require `totp_code` when 2FA is enabled. Email verification is pending only when configured and SMTP is working. `POST /{admin_username}/profile/password` requires `current_password` and `new_password`; optional `confirm_password` must match when supplied. It enforces policy and password history, revokes other browser sessions, and returns `204 No Content` on success. The browser profile form requires the confirmation field. `GET /{admin_username}/profile/token` returns the dedicated profile token metadata or `404`; `POST` creates it (`201`) or regenerates it in place (`200`) after current-password and conditional `totp_code` verification, and returns the new secret once. The browser page can adopt an existing active token owned by that admin; this web-only action preserves scopes and expiry and never echoes the pasted credential.
- `GET /{admin_username}/profile/security` returns TOTP state, passkeys, and recovery-key status. `POST /{admin_username}/profile/security/totp/setup` requires `current_password`; `/totp/verify` verifies the 6-digit `code` and returns recovery keys once with an acknowledgement ID. `/totp/disable` requires the current password and exactly one valid TOTP or recovery key; it returns `409 MFA_REQUIRED` when it would remove the last allowed factor and records `admin.mfa_disabled` when successful. `/totp/recovery-keys` replaces recovery keys after current-password plus TOTP verification, or current-password plus a passkey assertion for passkey-only accounts; the old keys stop working. `/passkey/reauth/challenge` creates the short-lived bound challenge for that assertion. Passkey setup and registration use the server-bound WebAuthn challenge and also return recovery keys once; acknowledgement records `admin.mfa_enabled`. `POST /{admin_username}/profile/security/recovery-keys/ack` activates only the credential bound to the acknowledged ID. `PATCH /{admin_username}/profile/security/passkey/{id}` renames an owned passkey; `DELETE` requires the current password and revokes one, returning `409 MFA_REQUIRED` if it would remove the last allowed factor.

- `GET /users` lists Regular Users. `POST /users` creates an account from `{ "username", "email", "role" }`; role defaults to `user` and accepts `admin`, `moderator`, or `user`. The response masks the email and reports `pending_activation` with `delivery` set to `sent` or `unavailable`.
- User moderation is separate from account creation: `GET /moderation/users` lists users with username-prefix search and status filters; `GET /moderation/users/{id}` returns read-only profile details with a masked email, login history, daily API usage, and organization ownership. `POST /moderation/users/{id}/disable` disables login and revokes sessions; `POST /moderation/users/{id}/enable` restores active or pending-verification status; `POST /moderation/users/{id}/sessions/revoke` returns the number of ended sessions. These three POST routes accept no body. `PUT /moderation/users/{id}/role` assigns an existing role.
- `POST /moderation/users/{id}/password-reset` requires a 10–500 character audit reason and sends a one-use reset email only to a verified address; the token is SHA-256 hashed at rest and expires according to `user.password_reset_ttl` (one hour by default). It returns `202 { "sent": true }` and never returns a password or link. `DELETE /moderation/users/{id}` requires `{ "confirm": true, "username": "…", "reason": "…" }`, disables login and revokes sessions, then returns `202` with a purge date 30 days later. It returns `409 ORG_OWNERSHIP_TRANSFER_REQUIRED` with owned organization slugs until ownership is resolved.
- `GET /roles`, `POST /roles`, `GET /roles/{id}`, `PATCH /roles/{id}`, and `DELETE /roles/{id}` manage Regular User roles. Role IDs are JSON integers in responses and request bodies; path IDs use decimal text. Custom role deletion requires `{ "replacement_role_id": 7 }` and reassigns users in one transaction. A string, unknown ID, or the deleted role's own ID returns `422`. Built-in roles are immutable; invalid permissions return `422`, duplicate names return `409`, and attempts to change built-ins return `403`.
- Account creation requires a configured public activation origin before it writes anything. When SMTP is unavailable or delivery fails, the response includes a one-use activation URL that expires after 24 hours. With successful delivery, `activation_url` is `null`. Password setup happens at `/server/auth/activate/{token}`; a GET displays the form without consuming the token, and a POST sets the password and activates the account atomically.
- `GET /users/invites`, `POST /users/invites`, `GET /users/invites/{id}`, and `DELETE /users/invites/{id}` manage Regular User invitations. Creation accepts a normalized username under the regular-user validation rules, optional `role` (an existing Regular User role, default `user`), and optional `expires_at`; it binds the username and role, defaults to one use and the configured invite lifetime, and returns the raw code once. Invalid role slugs return `422`.
- `POST /admins/invite` creates an anonymous Server Admin invitation. The browser page at `GET /admins` lists invitations created by the caller; its POST action returns a no-store result page with the one-time URL and does not redirect. API creation returns `201` with the one-time URL. `GET /admins/invites` and `DELETE /admins/invites/{id}` are scoped to invitations created by the caller; `max_uses: 0` allows unlimited uses.
- `GET /stats`
- `GET /settings` and `PUT /settings`
- `POST /restart` with `{ "confirm": "RESTART" }` requests a supervised restart and returns `202`; without a supported supervisor it returns `409 NO_SUPERVISOR`.
- `GET /backup`, `POST /backup`, `GET /backup/{id}`, `DELETE /backup/{id}`, and `GET /backup/{id}/download`. `POST /backup` accepts an optional one-use `password` to encrypt that archive; it is not saved as the scheduled-backup password.
- `GET /backup/settings` returns the scheduler and retention settings; `PATCH /backup/settings` accepts partial nested `backup` settings and returns the full settings object. Unknown keys return `400`; invalid schedules, sizes, and counts return `422`. The derived `backup.encryption.enabled` key is readable but cannot be patched. The settings API never accepts or returns the scheduled-backup password.
- `POST /backup/test` accepts optional `backup_file` and `password` fields. Without a filename it verifies the newest dated full backup and any present daily/hourly incrementals; with a filename it verifies that archive only, including its base when incremental. Encrypted selections require one password for the run. The response reports each archive check and each content file's SHA-256 result without modifying live data.
- `POST /backup/restore` accepts `backup_file` and `confirm` (`RESTORE`). Encrypted archives require `password` to decrypt the archive and a separate `scheduled_backup_password` to configure future scheduled backups; a missing scheduled password returns `400 SCHEDULED_BACKUP_PASSWORD_REQUIRED`. Both values are validated before the live restore is queued, and the new scheduled password is stored encrypted at rest. The server returns `202 Accepted`, enters maintenance mode, drains requests, restores the backup, and exits with the restart-required status so its supervisor can start it again.
- `POST /services/import` and `POST /cache/clear`
- `GET /email/config`, `PUT /email/config`, and `POST /email/test`
- `GET /ssl` returns editable settings and sanitized certificate status; it never returns private keys or certificate PEM.
- `PATCH /ssl` accepts only writable SSL settings and rejects `cert`, `key`, and `min_version`, which are editable on the server-rendered admin page only. It validates the merged configuration and reports whether a TLS listener restart is required.
- `POST /security/auth/saml/providers/{provider}/certificate` accepts JSON `{ "mode": "generate" }` or multipart `mode=upload` with PEM `certificate` and `private_key` file parts. Uploaded keys must match a currently valid certificate.
- `GET /security/auth` includes administrator MFA requirement and allowed methods. `PATCH /security/auth` accepts `{ "enabled": true, "methods": ["totp", "passkey"] }`; an empty or unsupported method list returns `422`, and enabling a requirement without an allowed active factor on the requesting admin returns `409 OWN_2FA_REQUIRED`.
- `GET /security/auth/mfa` and `PATCH /security/auth/mfa` read or update the administrator MFA policy directly; success uses `{ "ok": true, "data": { "enabled", "methods" } }`.
- `GET /security/auth/user-mfa` and `PATCH /security/auth/user-mfa` read or update Regular User `allow_2fa` and `require_2fa`; requiring MFA while enrollment is disabled returns `422`.
- `GET /announcements` returns `{ "web": { "announcements": { "enabled", "messages" } } }`; `PATCH /announcements` replaces that configuration and returns `422 VALIDATION_FAILED` for missing, malformed, or duplicate IDs, invalid types, or invalid time windows without changing the saved configuration. IDs contain 1 to 64 lowercase letters, digits, or hyphens.
- `GET /privacy` returns the editable `server.privacy.*` configuration. `PATCH /privacy` validates and saves those settings without a restart; invalid values return `400 VALIDATION_FAILED` naming the setting. Audit events list changed keys only, never text values.
- `GET /compliance` returns the deterministic status snapshot. `GET /compliance/standards` returns all supported standard IDs and their enabled states; `PATCH /compliance/standards` accepts exactly `{ "standard": "gdpr", "enabled": true }`, saves the owning configuration file, and emits one enable/disable audit event only when the state changes. `POST /compliance/report` accepts an optional standard and returns `202` with `report_id`, `409 CONFLICT` when another report is queued or running, or `422` for an unknown standard or malformed request; `GET /compliance/report/{report_id}` returns `202` while queued/running, `200` with the immutable snapshot when ready, `500 REPORT_FAILED` on failure, or `404` when unknown or expired. Reports are available as seven-day admin-session JSON attachments at `/server/{admin_path}/compliance/report/{report_id}`.
- `GET /url/settings` returns URL settings in `data.settings`, including `public_origin`, nested `url_detection` controls, `detected_domains`, and `inferred_wildcard`. `PATCH /url/settings` accepts a partial `{ "settings": { ... } }` body; unknown and read-only keys return `400`, invalid values return `422` naming the setting, and successful responses return updated settings. An empty `public_origin` restores the DOMAIN fallback. Changes take effect immediately and audit events list changed keys only.
- `POST /ssl/renew` renews an app-managed certificate synchronously; system-managed and user-managed certificates return `409`.
- `GET /ssl/dns-credentials` reports the configured DNS-01 provider, known credential variable names and `set` status, and the server-written validation timestamp. It never returns credential values.
- `GET /domains?limit=100&offset=0` lists custom domains with owner and lifecycle metadata; `GET /domains/{domain}` reads one domain. `POST /domains/{domain}/suspend` requires a JSON `reason` (1–500 characters); `POST /domains/{domain}/unsuspend` restores it; `DELETE /domains/{domain}` force-removes it. `POST /domains/{domain}/ssl/renew` forces renewal using the stored challenge configuration. Domain routes never return encrypted credentials or certificate material.
- `PATCH /ssl/dns-credentials` requires `{ "current_password": "…" }` and accepts `{ "credentials": { "VARIABLE": "value", "OTHER": null }, "clear": false }`. Values are encrypted in `secrets.yml`; `null` removes one variable and `clear: true` removes all. The response contains variable names and provider validation warnings only.
- `GET /{admin_username}/notifications` to list history (`?unread=true` filters unread items)
- `POST /{admin_username}/notifications/{id}/read` and `POST /{admin_username}/notifications/read-all` to mark entries read
- `GET` and `PATCH /{admin_username}/preferences` for the authenticated admin's appearance settings
- `GET` and `PATCH /{admin_username}/notifications/preferences` for the authenticated admin's notification settings
- `GET /security/allowlist`, `POST /security/allowlist`, `DELETE /security/allowlist/{id}`, and `GET /security/allowlist/check/{ip}`
- `GET /security/ratelimit` and `PATCH /security/ratelimit`
- `GET /security/tokens`, `DELETE /security/tokens/{id}`, and `POST /security/tokens/{id}/rotate` are scoped to the authenticated admin's own token records. Listing returns metadata only; revocation returns `204`; rotation preserves name, scopes, and expiry, and returns the replacement secret once. The browser's create and rotate actions render their value in the no-store POST response without redirecting. Missing and foreign IDs both return `404`.
- `GET /network/blocklists`, `PATCH /network/blocklists`, and `GET /network/blocklists/stats`
- `POST /network/blocklists/sources`, `PATCH /network/blocklists/sources/{name}`, and `DELETE /network/blocklists/sources/{name}`
- `POST /network/blocklists/update`, `POST /network/blocklists/update/{name}`, and `GET /network/blocklists/check/{ip}`
- `GET /footer` returns the stored HTML and sanitized preview; `PATCH /footer` accepts `{ "html": "..." }`, with an empty string resetting to the built-in footer.
- `GET /pages` returns About, Privacy, Terms, and Help content settings. `GET /pages/{about|privacy|terms|help}` reads one editor entry; `PATCH` accepts `content` as a string or language map and `format` as `md`, `html`, or `txt` for About, Privacy, and Terms. Help accepts a single Markdown string. `DELETE` removes an entry and restores built-in content. `POST /pages/{about|privacy|terms|help}/preview` accepts content and format and returns sanitized rendered HTML without saving.
- `GET` and `PATCH /network/i2p`, plus `POST /network/i2p/validate`, `/network/i2p/restart`, and `/network/i2p/regenerate`
- `GET` and `PATCH /network/tor`, plus `POST /network/tor/validate`, `/network/tor/restart`, and `/network/tor/regenerate` (body `{ "confirm": "REGENERATE" }`); vanity search uses `GET`, `POST`, and `DELETE /network/tor/vanity`, activation uses `POST /network/tor/vanity/apply`, and key import uses `POST /network/tor/import`

Cluster node monitoring requires a shared remote database. `GET /nodes` lists
registered nodes without private IP addresses. `GET /nodes/{node}` returns the
selected node and `system`, `database`, and `tor` summaries from its latest
heartbeat only; it never probes a remote node. Stale or incomplete sections
have status `degraded`, and unavailable measurements are `null`. The system
section contains `cpu_percent`, `memory_used_bytes`, `memory_total_bytes`,
`disk_used_bytes`, and `disk_total_bytes`. Database status is `healthy`,
`degraded`, or `unavailable`, with nullable `latency_ms`; Tor status is
`enabled`, `disabled`, `unavailable`, or `degraded`, with a nullable public
`onion_address`.
A standalone database returns `409 CLUSTER_NOT_READY`; an unknown node returns
`404`.

Node identity settings are node-local. `GET /nodes/settings` returns the current
`id`, `display_name`, and `public_url`. `PATCH /nodes/settings` accepts those
fields; `display_name` must contain 1–80 characters, and `id` can change only
before the first successful cluster join. A non-empty `public_url` must be an
HTTPS origin on a public DNS name whose every address is globally reachable;
the server pins a validated address and requires a healthy `/server/healthz`
response over verified TLS without following redirects. Invalid values return
`400`; a duplicate or immutable ID returns `409`; persistence failures return
`500`. Node settings are also editable on the server-rendered
`/server/{admin_path}/nodes/settings` page.

The setup API is under `/api/{api_version}/server/{admin_path}/setup/`. On
first run, the one-time setup token is shown once on an interactive operator
TTY via stdout; only its SHA-256 hash is stored in
`{config_dir}/setup_token.txt`. API callers send it in
`Authorization: Bearer <setup-token>` on every setup request. The token is
never accepted in a JSON body, cookie, query parameter, or server-side session.
The HTML entry form posts it once as `setup_token`; later server-rendered forms
carry it in a hidden field and include CSRF protection. Setup has no session
cookie, and completed step status is persisted so setup resumes after a restart.
`GET /setup` returns the `{ok,data}` envelope with a `steps` object containing
exactly `account`, `token`, `config`, `security`, and `services`; each value is
`done` or `pending`. The `complete` step is not included.

| Method | Path suffix | Step |
|--------|-------------|------|
| `GET` | `/setup` | Read persisted step status (Bearer setup token required) |
| `POST` | `/setup/verify` | Verify the one-time setup token from the Bearer header |
| `POST` | `/setup/recovery` | Recover the primary admin password and `profile` token while a `credentials` recovery marker is pending; body `{ "password": "…" }`, returns the new token once |
| `POST` | `/setup/account` | Create the primary Server Admin; requires the first-run step. `confirm_password` is optional for API clients and must match when supplied |
| `POST` | `/setup/token` | Create an admin-bound API token; raw value returned once |
| `POST` | `/setup/config` | Save app branding, domain, and mode; timezone is displayed read-only from process `TZ` and is never persisted. The web form must acknowledge saving its token |
| `POST` | `/setup/security` | Save backup encryption and security settings. When `backup_password` is supplied, optional `confirm_password` must match |
| `POST` | `/setup/services` | Save HTTPS and Regular User registration settings |
| `POST` | `/setup/complete` | Require all earlier steps, mark setup complete, invalidate the setup token, and redirect the browser to login without creating a session |

Calling a step before its prerequisites returns `409 SETUP_STEP_ORDER` with the
remaining step names. Setup token rotation is available only through
`cassocial --maintenance setup-token` as root on an interactive TTY.

After installation, `cassocial --maintenance setup` can start root-confirmed
primary-admin recovery in either the `credentials` or separate `mfa` scope.
The `credentials` token is submitted through the setup form or Bearer API;
while its marker exists, the primary admin cannot sign in and all of that
account's sessions are refused. Recovery updates the password and replaces
the `profile` token in one users database transaction, revokes browser
sessions, records the recovery audit event, then removes the marker. The
browser shows the new token once; the API returns it in the response. MFA
recovery clears only the primary admin's MFA factors and does not use a token.
Restore verification uses the same setup-token form and keeps all credentials
unchanged.
In cluster mode the token hash and recovery scope are held in the global
`srv_cluster_state` `recovery.marker` row. Each modifying recovery request
first claims the global `recovery.claim` row; one request wins, and a claim
older than 60 seconds can be taken over after a node crash.

Setup pages and the operations available after setup are described in
[Administration](admin.md).

## Privacy and validation

Public profile endpoints return public profiles only. Private profiles return
404 to visitors; the owner may access their own profile. Profiles do not use
password protection. The server validates input and authorization before
changing data. Do not put credentials in query parameters or request logs.

For exact request fields and response schemas, use the OpenAPI document served
by the running version.

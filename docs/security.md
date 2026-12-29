# Security

Cassocial validates requests on the server and treats profile content,
destination URLs, headers, and configuration input as untrusted. Server Admin
and Regular User accounts have separate records and authorization boundaries.

## Accounts and passwords

Passwords are stored as Argon2id hashes. Passwords, reset credentials, setup
tokens, and stored API token values never appear in ordinary API responses or
logs. The authorized first-run setup flow displays a newly generated API token
and optional TOTP recovery codes exactly once so the operator can save them.
A Regular User role does not grant access to Server Admin routes.

The configured password policy applies to registration, password resets,
invites, and profile changes. When password history is enabled, the server
keeps only the configured number of previous Argon2id hashes per account kind
and account ID, and rejects reuse with `Password was used recently`. Expired
passwords require a forced change before the account can use other protected
features. Server Admin profile password changes also revoke the admin's other
browser sessions.

Password-reset links are single-use, expire after one hour by default, and are
stored as SHA-256 hashes. Operators can change the lifetime with
`user.password_reset_ttl`. Admin-initiated resets use a separate email
template; the admin never receives the link or the user's new password.
The CSRF signing secret rotates after 180 days and after a Server Admin password
change; the previous secret remains valid for one hour so existing forms can
finish safely.

## Tokens and sessions

API tokens are sent in the `Authorization: Bearer` header. Server Admin tokens
use the `adm_` prefix; Regular User tokens use `usr_`. Keep tokens in
permission-restricted files and revoke them when they are no longer needed.

Browser sessions use separate admin and user cookies. Those cookies authorize
browser pages only; API routes require their documented bearer token. Session
cookies are `HttpOnly`, use `SameSite=Strict`, and are marked `Secure` for
HTTPS requests.

A valid `usr_` token sent to a Server Admin API endpoint is denied, revoked,
recorded as a critical automated privilege-escalation breach, and reported to
Server Admins. Invalid or unknown tokens do not create breach records.

API requests over their configured rate limit receive `429` responses. When a
single API rate-limit bucket reaches ten times its configured request limit
within that bucket's window, Cassocial records one medium automated API-abuse
breach and queues an alert for Server Admins. Requests continue to be throttled
while the limit is exceeded.

## CSRF protection

Frontend forms receive a double-submit CSRF token in the `csrf_token` cookie
and hidden form field. State-changing frontend forms, including public forms
such as login, registration, and contact, require a valid token when the
request is cross-site or its origin is unknown. Same-origin mutations with a
Strict session cookie can rely on the browser's cookie posture. API routes and
Bearer-authenticated requests are outside frontend CSRF validation.

Do not disable `web.csrf.enabled` on deployments that serve browser forms.
Use `web.csrf.exempt_paths` only for a required frontend exception; API routes
are already outside the CSRF scope.

Registered browser form POSTs use an in-memory in-flight guard keyed by
the browser session (or owner cookie, or anonymous client address), method,
path, and body hash. A duplicate waits for the first request and receives its
same response without running the action twice. The response is retained for
five seconds, then removed; nothing is written to the database or survives a
restart. Form bodies and cached responses are bounded. CSRF validation runs
before the guard. JavaScript prevents repeat submissions and shows the busy
state for GET and POST forms; without JavaScript, normal forms still work and
the browser shows its own loading state. Dialog-only forms are exempt.

An invalid or expired ID never runs the form action. The server redirects back
to the same page and preserves its query parameters; the page shows “This form
expired. Please submit it again.” and renders a new ID.

## Private profiles and links

Private Regular User profiles return 404 to other visitors. The owner can view
their own profile after signing in; Server Admin access is through the
authenticated administration interface. Profiles do not have password
protection. Private profiles and links must not be exposed through public API
responses, search, QR codes, or click redirects.

Profile link and short-link destinations are validated by the server. Avoid
active-content schemes and internal or local destinations. Custom domains
must be verified before they route to a profile.

## Data and operations

Analytics avoid retaining raw visitor IP addresses. GeoIP uses locally stored,
MMDB-validated datasets from the `origin-asn.mmdb`, `user-country.mmdb`,
`dbip-city-ipv4.mmdb`, and `dbip-city-ipv6.mmdb` release assets of
[sapics/ip-location-db](https://github.com/sapics/ip-location-db). ASN and
country data are PDDL; city data is DB-IP under CC BY 4.0. Each file is
validated against its exact database type and metadata and must answer a
known public-address lookup before atomic installation. Every database has
its own `.last_updated` marker; a failed refresh leaves its prior file and
marker intact, and only that database's health check degrades after 21 days.
Country filtering is a fail-open risk signal; authentication and
authorization remain required. The IP allowlist bypasses country filtering,
and private/internal or loopback addresses are never looked up. Tor requests
skip GeoIP because the server sees only its local Tor connection, not the
visitor's address. Configure countries and operator-owned presets at
`/server/{admin_path}/network/geoip`. The public `/server/about` page and the
repository's LICENSE.md include the required DB-IP attribution.
Trusted IP addresses and CIDRs can also be managed at
`/server/{admin_path}/security/allowlist`. Allowlisted requests bypass IP
blocklists, rate limits, and GeoIP country filtering, but still require normal
authentication and authorization. YAML entries are operator-managed; entries
added in the administration page are persisted in the server database. The
admin API exposes list, add, delete, and address-check operations under
`/api/{api_version}/server/{admin_path}/security/allowlist`.
The built-in `firehol_level1` IP blocklist and any enabled HTTPS IP or domain
sources are checked before rate limiting and request handlers. Source health
checks appear in the server health endpoint; failed refreshes keep the last
valid source data active. Administrators can manage sources and view aggregate
rule statistics at `/server/{admin_path}/network/blocklists`.

Remote dataset and release checks keep their last successful copy or result
when an upstream returns `404` or `410`. Health reports an `error` under the
source ID, and the structured logger emits at most one warning per source per
UTC day. Public-IP lookup failures also retain the last validated address list;
health reports each unavailable lookup endpoint by source ID. Other network
failures remain transient and follow their normal retry schedule.

I2P eepsite traffic reaches a dedicated loopback-only listener separate from
the clearnet port. Untrusted `X-I2P-*` headers are stripped, and I2P visitors
share a global rate-limit bucket because the SAM forwarder connects from the
same loopback address. The I2P destination key is kept in a `0600` file under
`{data_dir}/i2p/site`.
SMTP passwords are stored in `{config_dir}/secrets.yml`; do not commit that
file or copy credentials into issue reports. Protect configuration, data, and
backup directories with operating-system permissions appropriate to the
deployment.

The public health endpoints include `GET /server/healthz`,
`GET /api/{api_version}/server/healthz`, and the versionless `GET /api/healthz`.
The root `GET /healthz` alias is disabled unless `server.healthz.root.enabled`
is true. Health reports public service state, aggregate counters, and validated
public IP addresses when available; it never returns credentials, private
addresses, filesystem paths, or provider error details. Public IP discovery
uses only the configured lookup endpoints and falls back to local IPv6, never
local IPv4. Do not include administration, authentication, or account pages in
public sitemaps.

An invalid `server.token` is preserved and causes operator authentication to
fail closed. Health reports `degraded` with the `server_token_invalid` reason;
remove only `server.token` from `secrets.yml` and restart to generate a valid
token.

An unparseable `secrets.yml` is preserved exactly as found. The server starts
with all secrets from that file unavailable, refuses operator authentication,
and reports `degraded` with `secrets_unreadable` in JSON, plain-text, and HTML
health output. A single error log names the file and parser line without
including any secret value. Startup never writes defaults over the unreadable
file. The runtime configuration watcher rejects an unreadable secrets file and
keeps the active configuration. Restart after repairing the file to load its
secrets.

## Well-Known Namespace

Cassocial serves `GET` and `HEAD` for `/.well-known/security.txt` and the
generated AI discovery document at `/.well-known/llms.txt` and `/llms.txt`.
When the security PGP key exists, `GET` and `HEAD` at
`/.well-known/pgp-key.asc` serve its public key. Web Key Directory lookup is
available for `GET` and `HEAD` at `/.well-known/openpgpkey/hu/{hash}` and the
empty policy endpoint at `/.well-known/openpgpkey/policy` only when the
configured security contact domain matches the validated request host. The
lookup hash is z-base-32 of
SHA-1 over the UTF-8 local part with ASCII letters lowercased; the optional
`l` query parameter is ignored. Other unsupported `/.well-known/*` paths
return `404`. WebFinger, OpenID Provider Metadata, app association, and
MTA-STS endpoints are not enabled.
The security.txt document links to
`/server/security/policy`.

Logout, password-change, and session-revocation responses send
`Clear-Site-Data: "cache", "storage"` when enabled. Account deletion and
consent withdrawal use their own switches. The `"executionContexts"` directive
is limited to web token revoke and rotate forms, and no Clear-Site-Data
response clears cookies.

## Report a vulnerability

Use `/server/security` to review the coordinated disclosure policy and submit
a report through `/server/contact`. Researchers can use the one-time status
link in the acknowledgment email to check triage updates at
`GET /server/security/report/{tracking_id}`; the URL includes a one-time token
that must be kept private. Administrators review
reports at `/server/{admin_path}/security/reports`; closed reports are retained
for the configured `security.reports.retention_days` period (365 days
by default).

Use [GitHub private vulnerability reporting](https://github.com/webappsgo/cassocial/security/advisories/new).
Do not post exploitable details in a public issue.

## Browser reports

Browser CSP, network error, deprecation, intervention, crash, and frontend
error reports are accepted at the versioned
`/api/{api_version}/server/reports/{name}` routes. They are unauthenticated,
rate-limited, filtered through per-type allow-lists, sanitized, and written
only to `security.log` or `server.log`. They are anonymous operational
telemetry and are not associated with a signed-in account or stored in the
application database. The logs retain the full client IP address for
investigation and abuse blocking; access is restricted to administrators.

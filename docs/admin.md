# Server Administration

Server Admin accounts manage the Cassocial installation. They are separate
from Regular User accounts and use a separate browser session. The browser
route is `/server/{admin_path}`; `server.admin_path` defaults to
`administration`, making `/server/administration` the default URL.

## First Server Admin

On first start, Cassocial shows the one-time setup token once on an interactive
operator TTY via stdout and stores only its SHA-256 hash in
`{config_dir}/setup_token.txt`. Open `/server/{admin_path}` and submit the token
in the initial form. The server then guides you through creating the primary
Server Admin, generating an admin-bound API token, setting the app
name/domain/mode, viewing the process timezone read-only, configuring backup
security, choosing HTTPS and Regular User registration, and completing setup.
Regular User accounts are disabled by default; when enabled,
`server.users.registration.mode` controls whether
public registration is `open` or `private`. In either mode, Server Admins can
manage existing Regular User accounts. The user invitation workflow is
available from the administration panel; it issues username-bound,
single-use invitations. See the [Regular User guide](users.md) and
[configuration reference](configuration.md#regular-user-registration). Setup
forms are server-rendered and include CSRF protection after the initial token
form; JavaScript only enhances token copying. There is no setup session cookie.
API calls use `Authorization: Bearer <setup-token>`, and completed step state is
stored so setup can resume after a restart. The API token is shown once; an
unacknowledged web token is replaced if generated again. Admin sign-in remains
disabled until setup completes. Completion invalidates the setup token and
redirects to sign-in without creating a session. The primary account cannot
be deleted.

## Primary Admin Recovery

`cassocial --maintenance setup` initializes only missing setup state on a
first run. On an installed server, root must choose and type-confirm either
`credentials` or `mfa`. Credential recovery displays a one-time setup token;
the primary admin submits it at `/server/{admin_path}/setup` or through
`POST /api/{api_version}/server/{admin_path}/setup/verify` with a Bearer
token. The browser then asks for a replacement password. The server updates
that password and replaces only the primary admin's `profile` token in one
users database transaction, revokes the account's browser sessions, records
the audit event, and removes the recovery marker. The new API token is shown
once, and no session is created. Until recovery finishes, the primary admin's
login and existing sessions are refused; other admins and Regular Users can
continue signing in.

The separate `mfa` scope clears only the primary admin's TOTP secret,
passkeys, and recovery keys. It does not change the password or API tokens.
Each scope has its own audit event. `cassocial --maintenance setup-token`
rotates a pending setup or recovery token and prints it only to an interactive
TTY.

In cluster mode the recovery marker and token hash live in the shared
`srv_cluster_state` table, so every node fences the primary admin. A request
must hold the global `recovery.claim` row before changing credentials or
removing the marker. One request wins at a time; a claim older than 60 seconds
can be taken over after its node crashes.

Admin usernames cannot match an admin section name. On startup after a version
adds a section, a conflicting existing username receives the next available
numeric suffix; active admin sessions are updated with the new username.

## Available pages

The current browser administration interface includes these pages:

| Path | Purpose |
|------|---------|
| `/server/{admin_path}` | Server dashboard and overview (canonical path; a trailing slash redirects here) |
| `/server/{admin_path}/{admin_username}/profile` | Update the authenticated admin's username, account email, and optional notification email; create or regenerate the dedicated profile API token or adopt an existing owned non-agent token after current-password and, when enabled, 2FA verification |
| `/server/{admin_path}/{admin_username}/profile/password` | Change the authenticated admin's password and revoke other browser sessions |
| `/server/{admin_path}/{admin_username}/profile/security` | View MFA status, enroll or disable TOTP, enroll passkeys, acknowledge recovery keys, and rename or revoke passkeys |
| `/server/{admin_path}/security/auth` | Configure administrator MFA requirement and allowed methods, and manage external identity providers |
| `/server/{admin_path}/{admin_username}/preferences` | Update the authenticated admin's theme, font size, motion, date, and time preferences |
| `/server/{admin_path}/{admin_username}/notifications` | Review the authenticated admin's stored notification history and mark entries read |
| `/server/{admin_path}/{admin_username}/notifications/preferences` | Update the authenticated admin's WebUI and email notification preferences |
| `/server/{admin_path}/settings` | Update exposed server settings, including WebUI toast placement and durations, enabling Regular User accounts, selecting `open` or `private` registration, and requesting a supervised restart |
| `/server/{admin_path}/status` | Return whether the server is running and list configuration changes that require a restart; the admin panel shows the same pending settings in a banner |
| `/server/{admin_path}/url` | Set the fixed public origin used by activation links, configure trusted-proxy domain learning, and view detected hosts and the inferred wildcard |
| `/server/{admin_path}/nodes` | Review registered cluster nodes and status from their latest heartbeat; each hostname opens its node detail page, and standalone mode explains that a shared remote database is required |
| `/server/{admin_path}/nodes/add` | Create a one-time cluster join token, delivered once on the redirected page |
| `/server/{admin_path}/nodes/{node}` | View one node's identity, heartbeat status, system metrics, database health, and Tor status |
| `/server/{admin_path}/nodes/settings` | Configure this node's identity and validated public HTTPS URL; the node ID becomes immutable after joining |
| `/server/{admin_path}/pages` | Open the public-page content editors |
| `/server/{admin_path}/pages/{about|privacy|contact|terms}` | Edit About, Privacy, or Terms content, or configure the Contact form and send a test message; Privacy and Terms can be reset to their built-in defaults |
| `/server/{admin_path}/pages/help` | Edit the public Help page content |
| `/server/{admin_path}/pages/help/mcp` | Edit and persist the project-specific MCP connection guide |
| `/server/{admin_path}/info` | View build version, runtime environment, database driver, and optional dependency status |
| `/server/{admin_path}/metrics` | Configure Prometheus and Grafana service tokens, root aliases, optional system and runtime metrics, and outbound Loki delivery |
| `/server/{admin_path}/web` | Configure CORS, the optional root health alias, and Clear-Site-Data behavior |
| `/server/{admin_path}/web/robots` | Configure crawler Allow and Disallow paths and review the rendered `robots.txt` |
| `/server/{admin_path}/web/security` | Configure security.txt contacts, expiration, keyservers, and review the rendered file |
| `/server/{admin_path}/web/well-known` | Review supported well-known entries, their source and status, and open previews |
| `/server/{admin_path}/scheduler` | View built-in task schedules and current-process run counts, update schedules, enable or disable tasks, and queue a task to run now |
| `/server/{admin_path}/logs` | View bounded recent tails of access, error, audit, security, and server logs |
| `/server/{admin_path}/email` | Configure and test SMTP |
| `/server/{admin_path}/email/templates` | Customize embedded email templates, including verified-account username reminders and low-disk alerts |
| `/server/{admin_path}/ssl` | Configure the TLS listener, manual certificate and key paths, minimum TLS version, certificate domains, ACME challenge and provider; listener changes show a restart notice, and DNS credentials are write-only and encrypted in `secrets.yml` |
| `/server/{admin_path}/domains` | Review custom domains, verification and certificate state; suspend or restore a domain, force certificate renewal, or delete it after typed-name confirmation |
| `/server/{admin_path}/tracking` | Configure consent-gated analytics providers and test configured endpoints |
| `/server/{admin_path}/privacy` | Configure consent text, data handling disclosures, cookie categories, retention, and third-party services; preview both sold and not-sold variants |
| `/server/{admin_path}/compliance` | Review enabled standards, assessed scores and issues, active data requests, breach history, scheduled compliance/certificate tasks, and generate or download immutable reports |
| `/server/{admin_path}/compliance/breaches` | Record, investigate, notify, and resolve data breaches |
| `/server/{admin_path}/announcements` | Schedule site-wide messages, edit active windows, and allow visitor dismissal |
| `/server/{admin_path}/footer` | Edit the localized custom footer HTML, preview raw and sanitized markup, and reset to the built-in footer |
| `/server/{admin_path}/backup` | Configure daily and hourly backups, encryption, and retention; create and test backups, review the inventory, restore an archive, and download archives |
| `/server/{admin_path}/network/i2p` | Configure the I2P eepsite, inspect provider status, restart, or regenerate its address |
| `/server/{admin_path}/network/tor` | Configure the Tor hidden service and outbound network preference, inspect its status, or restart it |
| `/server/{admin_path}/network/geoip` | Configure country filtering and GeoIP dataset presets |
| `/server/{admin_path}/network/blocklists` | Manage built-in and operator-defined IP/domain blocklists |
| `/server/{admin_path}/security/allowlist` | Manage trusted IP/CIDR entries and check an address |
| `/server/{admin_path}/security/ratelimit` | Configure always-on read, write, health, strict-action, failed bearer-authentication, login, password reset, and registration limits |
| `/server/{admin_path}/security/tokens` | Inventory API-token metadata, create admin tokens, rotate credentials, and revoke tokens |
| `/server/{admin_path}/security/auth` | Configure and test OIDC, LDAP, and SAML identity providers, including SAML service-provider certificate generation and upload |
| `/server/{admin_path}/moderation/users` | Search Regular Users, review masked profile/security activity, assign roles, manage account access and schedule confirmed deletion |
| `/server/{admin_path}/users/roles` | View built-in and custom Regular User roles, edit custom permissions, and reassign users before deleting a custom role |
| `/server/{admin_path}/users/invites` | Create username- and role-bound, single-use Regular User invitations, list and revoke them; newly issued codes are shown once |
| `/server/{admin_path}/admins` | List the current Server Admin's invitations and create form; invitation creation returns a no-store one-use result page directly from its POST action |
| `/server/{admin_path}/security/reports` | Review encrypted vulnerability reports and update triage status |
| `/server/{admin_path}/security/policy` | Edit the public coordinated disclosure policy in Markdown; save validates UTF-8 and the 65,536-byte limit, while Reset restores the built-in policy |
| `POST /server/{admin_path}/{admin_username}/logout` | Revoke the authenticated Server Admin's browser session |

The shared pages `/server/about`, `/server/privacy`, `/server/contact`,
`/server/help`, `/server/terms`, and `/server/security` show installation-level
information. Terms and contact details are controlled by the server operator.
The Pages section edits About, Privacy, Contact, Help, and Terms. Contact
settings include form availability, recipient address, CAPTCHA provider,
success message, and a test message sent to the configured contact recipient.
The public disclosure policy at `/server/security/policy` uses the built-in
safe-harbor text when the effective policy is empty. Its editor is under
Security; the public renderer drops raw HTML and renders external links as
text.

Account settings (`server.users`, `server.admin`, and `server.admin_path`) are
stored in `server.yml` unless an operator drop-in supplies the effective value.
The Settings page writes each setting to its current owner. If a drop-in
overrides a value, the page identifies that file and makes the control
read-only; edit the overriding file to change it.

## Metrics

The Metrics page is available at `/server/{admin_path}/metrics`. It controls
the metrics endpoint set, `/metrics` root aliases, system and Go runtime
families, and the explicit internal-network unauthenticated exception. The
page displays the Prometheus scrape URL. Prometheus, Grafana, and Loki status
use separate bearer tokens; credentials are never displayed and appear as
`xxxxx`. Saving an empty service-token field generates and stores a replacement
token. To disable metrics endpoints, turn off metrics globally.

The Loki controls configure the outbound push URL, tenant, environment,
optional basic-auth credentials, push token, and debug-log inclusion. The
read-only delivery status endpoint reports queue and delivery state without
exposing log content, target URLs, tenant values, credentials, or raw errors.
See the [metrics API](api.md#metrics-api) and
[metrics configuration](configuration.md#metrics) references.

## Crawler rules

The Web Settings robots page is available at `/server/{admin_path}/web/robots`.
Enter one absolute path per line in the Allow and Disallow fields. The server
rejects rules that name the administrator route. The preview is generated from
the saved settings, and the same rules are served at `/robots.txt`; the sitemap
omits public pages matched by a Disallow rule. See the
[robots API](api.md#robots-api) and [configuration reference](configuration.md#setting-reference)
references.

## Web settings and well-known entries

The Web Settings overview at `/server/{admin_path}/web` updates CORS, the
optional `/healthz` alias, and the four Clear-Site-Data settings. CORS accepts
`*`, a comma-separated list of HTTP or HTTPS origins, or an empty value to
disable CORS. The well-known page is read-only; it reports which supported
entries are currently available and links to their rendered previews.
The logout switch also covers password changes and session revocations; the
account-deletion and consent-withdrawal switches apply only to their matching
responses. The optional `executionContexts` directive applies only to web
token revoke and rotate forms.

The security.txt editor at `/server/{admin_path}/web/security` updates the
primary reporting URL, the optional `mailto:` contact, the expiration, and the
OpenPGP keyserver host list. Its preview is generated by the same handler as
`/.well-known/security.txt`. A `{1year}` expiration is rendered as a date one
year from each request; an explicit expiry must be RFC 3339.

## Update notifications

The scheduled `update_check` task records the last successful check and sends
one notification per available release to each Server Admin. The dismissible
banner appears only in the Server Admin interface; reading it suppresses that
release's banner, while a later release creates a new notification. The
`update_available` email event is off by default and can be enabled in the
authenticated admin notification preferences. Failed checks keep the last
successful result, which `--status` reports as unknown after 48 hours.

## Backup verification

Run `cassocial --maintenance backup` to create a full backup in the configured
backup directory, or pass a `.tar.gz` filename to select an explicit
destination. Add `--password <value>` to create an encrypted `.tar.gz.enc`
archive. Optional SSL files and other data-directory files can be included with
`--include-ssl` and `--include-data`.

The primary directory comes from `--backup`, `BACKUP_DIR`, `backup.dir`, or the
platform default, in that order. If it is unavailable, verified archives go to
`{data_dir}/backup/` and the run logs one warning naming both paths. Cassocial
tries to sync fallback archives back at startup and before backup runs. It
copies full backups before incrementals, verifies each copied file's SHA-256,
and removes the fallback copy only after verification. Listings, backup tests,
and restores search both directories.

Use the settings form on `/server/{admin_path}/backup` to configure the daily
and hourly scheduler switches, daily schedule, and retention limits. The form
posts the exact Backup setting keys to `/server/{admin_path}/backup/settings`.
Set or change the scheduled-backup encryption password in its separate form;
it asks for the current Server Admin password and stores the new password
encrypted. Removing it also asks for the current password and is refused while
compliance mode requires encryption.

Use the **Test a backup** form on `/server/{admin_path}/backup` to verify the
default restore set or choose one archive. The default set is the newest full
backup by its UTC date in the filename plus the present daily and hourly
incrementals; a named archive tests only that archive and its base, when it is
incremental. Enter one password when any selected archive is encrypted. The
report shows decryption, manifest, extraction, database, PGP keypair, and
per-file SHA-256 results without installing backup contents into live data.
The form posts to `/server/{admin_path}/backup/test`.

From the CLI, run `cassocial --maintenance backup test` to verify the default
restore set, or name one full or incremental archive with
`cassocial --maintenance backup test <file>`. Encrypted archives use
`CASSOCIAL_BACKUP_PASSWORD` when it is set and otherwise prompt interactively;
the command has no password flag. The CLI reports archive checks and each
content file's result.

To restore while the server is running, use the **Restore backup** form on
`/server/{admin_path}/backup`. Select an archive, enter its password when it is
encrypted, provide a separate scheduled-backup password for future encrypted
backups, and type `RESTORE` exactly. The server verifies the archive first,
returns `202 Accepted`, enters read-only maintenance mode, drains requests,
installs the backup, and restarts through the service supervisor. For offline
recovery, stop the server and run `cassocial --maintenance restore <file>`;
encrypted archives use the interactive password prompt or
`CASSOCIAL_BACKUP_PASSWORD`.

## API access

The administration API is under
`/api/{api_version}/server/{admin_path}/...` and requires a Server Admin bearer
token beginning with `adm_`. Admin self-preference routes are scoped to the
authenticated username at `/api/{api_version}/server/{admin_path}/{admin_username}/preferences`.
The self-profile API at `/api/{api_version}/server/{admin_path}/{admin_username}/profile` is similarly scoped to the authenticated admin; `GET` returns the current and pending email state, while `PATCH` updates the username and email addresses. `POST /profile/password` requires `current_password` and `new_password`; optional `confirm_password` must match when supplied. It enforces configured password policy and history, revokes the admin's other browser sessions, and returns `204 No Content` on success. The browser profile form requires the confirmation field. Its `/token` endpoint reads the dedicated `profile` token metadata and creates or regenerates that token after current-password and conditional 2FA verification; the replacement secret is returned once. The browser profile page can also adopt an existing active token owned by that admin, preserving its scope and expiry without displaying the secret.
The currently mounted endpoints cover Regular
User management, settings, statistics, backup creation and inventory, service import, cache
clearing, SMTP, DNS-01 credential status and updates, privacy settings, public-page content, notification preferences, rate limits, API-token inventory and
rotation, I2P, blocklists, and allowlists. GeoIP is currently managed through its
browser page; no GeoIP admin API is mounted. See the
[API reference](api.md#server-admin-api) for the route list.

The backup restore API accepts `backup_file`, `confirm: "RESTORE"`, and, for
encrypted archives, both `password` and `scheduled_backup_password`. The first
decrypts the archive; the second is stored encrypted for future scheduled
backups. A missing scheduled password returns
`400 SCHEDULED_BACKUP_PASSWORD_REQUIRED`. It verifies before queueing the restore and
returns `202 Accepted`; the server then enters read-only maintenance mode,
restores the archive after draining requests, and restarts through its
supervisor.

The I2P API supports `GET` and `PATCH` on
`/api/{api_version}/server/{admin_path}/network/i2p`, plus `POST` operations at
`/validate`, `/restart`, and `/regenerate`. Regeneration creates a new I2P
destination and changes the public address.

The Tor API supports `GET` and `PATCH` on
`/api/{api_version}/server/{admin_path}/network/tor`, plus `POST` operations at
`/validate`, `/restart`, and `/regenerate`. Regeneration requires an explicit
confirmation and is recorded in the audit log. The authenticated vanity endpoints expose search
status (`GET`), start (`POST` with a 1–6 character lowercase base32 prefix and
optional worker count), cancellation (`DELETE`), and candidate activation
(`POST .../vanity/apply` with an address). External keys can be uploaded through
`POST .../import` as a Tor secret key or ZIP archive. Applying or importing keys
stages a candidate; applying a candidate replaces the active hidden service
keypair and restarts Tor. The page edits
`enabled`, `use_network`, and `allow_user_preference`; the Tor binary path and
public exposure settings remain configuration-file managed.

Browser session cookies do not authorize API requests. Regular User accounts
and Server Admin accounts are stored and authorized separately; a Regular User
role never grants Server Admin access.

## Regular User management

When multi-user support is active, Server Admins can review user accounts,
change account status, and delete accounts from the Users page. Server Admins
can also create a Regular User account through
`POST /api/{api_version}/server/{admin_path}/users`; the account stays pending
until its one-use activation link is completed. Server Admins can also issue
username-bound invitations. The user management API is
available under `/api/{api_version}/server/{admin_path}/users`. Users manage their own profiles
under `/users/`; private profiles return 404 to other visitors, including
through public API routes.

## Regular User browser pages

Regular Users sign in through `/server/auth/login`. The server-rendered account
area provides:

| Path | Purpose |
|------|---------|
| `/users/` | Dashboard and owned profiles |
| `/users/profiles/new` | Create a profile |
| `/users/profiles/{id}` | Edit profile details |
| `/users/profiles/{id}/links` | Add, edit, remove, and order profile links |
| `/users/settings` | Account settings |
| `/users/settings/privacy` | Public profile and privacy preferences |
| `/users/consents` | Update consent choices and view append-only account consent history |
| `/users/data/export` | Request account data export or deletion and review requests |
| `/users/data/requests/{request_id}/status` | Submit the one-time deletion status capability |
| `/users/settings/notifications` | Notification preferences |
| `/users/notifications` | Review stored notification history and mark entries read |
| `/users/settings/appearance` | Theme and appearance preferences |
| `/users/tokens` | Create, rotate, and revoke API tokens |
| `/users/security` | Enroll or disable TOTP, regenerate recovery keys, and register, name, or revoke passkeys |
| `/users/security/passkeys` | Passkey-management alias for `/users/security` |
| `/users/security/recovery` | Review recovery-key status and regenerate keys |
| `/users/security/sessions` | Review and revoke browser sessions |
| `/users/{username}` | Public account profile, when visible |

Forms work without JavaScript and use session authentication and CSRF
protection. API tokens are shown only once when created; store them securely.
The names `login` and names beginning with `login-` are reserved for temporary
API login tokens.
Saved token metadata displays the first eight characters, a masked middle, and
the last four characters. It never contains the complete credential.

## Configuration safety

SMTP passwords and other credentials are not returned by settings APIs or
forms. Do not include setup tokens, passwords, or API tokens in support
requests, screenshots, or logs. See [Security](security.md) for account and
token handling.

# Server Administration

Server Admin accounts manage the Cassocial installation. They are separate
from Regular User accounts and use a separate browser session. The browser
route is `/server/{admin_path}`; `server.admin_path` defaults to
`administration`, making `/server/administration` the default URL.

## First Server Admin

On first start, Cassocial shows the one-time setup token once on an interactive
operator TTY via stdout. It is never logged or written to a file for web
access. Open `/server/{admin_path}` and submit the token. The server then guides you
through creating the primary Server Admin, generating an admin-bound API
token, setting the app name/domain/mode/timezone, optionally configuring
encrypted scheduled backups and admin TOTP, choosing HTTPS and Regular User
registration, and completing setup. Regular User accounts are disabled by
default; when enabled, `server.users.registration.mode` controls whether
public registration is `open` or `private`. In either mode, Server Admins can
manage existing Regular User accounts; invitation and direct-create onboarding
are not yet exposed. See the [Regular User guide](users.md) and
[configuration reference](configuration.md#regular-user-registration). Setup forms are server-rendered and include
CSRF protection; JavaScript only enhances token copying. The API token and TOTP
recovery codes are displayed once. Completion invalidates the setup token and
signs the new primary admin into the browser. The primary account cannot be
deleted.

Admin usernames cannot match an admin section name. On startup after a version
adds a section, a conflicting existing username receives the next available
numeric suffix; active admin sessions are updated with the new username.

## Available pages

The current browser administration interface includes these pages:

| Path | Purpose |
|------|---------|
| `/server/{admin_path}` | Server dashboard and overview (canonical path; a trailing slash redirects here) |
| `/server/{admin_path}/{admin_username}/preferences` | Update the authenticated admin's theme, font size, motion, date, and time preferences |
| `/server/{admin_path}/{admin_username}/notifications` | Review the authenticated admin's stored notification history and mark entries read |
| `/server/{admin_path}/{admin_username}/notifications/preferences` | Update the authenticated admin's WebUI and email notification preferences |
| `/server/{admin_path}/settings` | Update exposed server settings, including WebUI toast placement and durations, enabling Regular User accounts, selecting `open` or `private` registration, and requesting a supervised restart |
| `/server/{admin_path}/url` | Set the fixed public origin used by activation links, configure trusted-proxy domain learning, and view detected hosts and the inferred wildcard |
| `/server/{admin_path}/pages` | Open the public-page content editors |
| `/server/{admin_path}/pages/{about|privacy|contact|terms}` | Edit About, Privacy, or Terms content, or configure the Contact form and send a test message; Privacy and Terms can be reset to their built-in defaults |
| `/server/{admin_path}/pages/help` | Edit the public Help page content |
| `/server/{admin_path}/pages/help/mcp` | Edit and persist the project-specific MCP connection guide |
| `/server/{admin_path}/info` | View build version, runtime environment, database driver, and optional dependency status |
| `/server/{admin_path}/scheduler` | View built-in task schedules and current-process run counts, update schedules, enable or disable tasks, and queue a task to run now |
| `/server/{admin_path}/logs` | View bounded recent tails of access, error, audit, security, and server logs |
| `/server/{admin_path}/email` | Configure and test SMTP |
| `/server/{admin_path}/ssl` | Configure the TLS listener, certificate domains, ACME challenge and provider; DNS credentials are write-only and encrypted in `secrets.yml` |
| `/server/{admin_path}/tracking` | Configure consent-gated analytics providers and test configured endpoints |
| `/server/{admin_path}/privacy` | Configure consent text, data handling disclosures, cookie categories, retention, and third-party services; preview both sold and not-sold variants |
| `/server/{admin_path}/announcements` | Schedule site-wide messages, edit active windows, and allow visitor dismissal |
| `/server/{admin_path}/footer` | Edit the localized custom footer HTML, preview raw and sanitized markup, and reset to the built-in footer |
| `/server/{admin_path}/backup` | Configure daily full and differential backups, optional hourly differentials, encryption, retention, and restore limits; create and test backups, review the inventory, and download archives |
| `/server/{admin_path}/network/i2p` | Configure the I2P eepsite, inspect provider status, restart, or regenerate its address |
| `/server/{admin_path}/network/geoip` | Configure country filtering and GeoIP dataset presets |
| `/server/{admin_path}/network/blocklists` | Manage built-in and operator-defined IP/domain blocklists |
| `/server/{admin_path}/security/allowlist` | Manage trusted IP/CIDR entries and check an address |
| `/server/{admin_path}/security/ratelimit` | Configure always-on read, write, health, strict-action, failed bearer-authentication, login, password reset, and registration limits |
| `/server/{admin_path}/security/tokens` | Inventory API-token metadata, create admin tokens, rotate credentials, and revoke tokens |
| `/server/{admin_path}/security/auth` | Configure and test OIDC, LDAP, and SAML identity providers, including SAML service-provider certificate generation and upload |
| `/server/{admin_path}/users` | Manage Regular User status and delete Regular User accounts |
| `/server/{admin_path}/users/roles` | View built-in and custom Regular User roles, edit custom permissions, and reassign users before deleting a custom role |
| `/server/{admin_path}/users/invites` | Create, list, and revoke username-bound, single-use Regular User invitations; newly issued codes are shown once |
| `/server/{admin_path}/admins/invite` | Create and list the current Server Admin's invitations, reveal a new URL once, and revoke owned invitations |
| `/server/{admin_path}/security/reports` | Review encrypted vulnerability reports and update triage status |
| `POST /server/{admin_path}/{admin_username}/logout` | Revoke the authenticated Server Admin's browser session |

The shared pages `/server/about`, `/server/privacy`, `/server/contact`,
`/server/help`, `/server/terms`, and `/server/security` show installation-level
information. Terms and contact details are controlled by the server operator.
The Pages section edits About, Privacy, Contact, Help, and Terms. Contact
settings include form availability, recipient address, CAPTCHA provider,
success message, and a test message sent to the configured contact recipient.

Account settings (`server.users`, `server.admin`, and `server.admin_path`) are
stored in `server.yml` unless an operator drop-in supplies the effective value.
The Settings page writes each setting to its current owner. If a drop-in
overrides a value, the page identifies that file and makes the control
read-only; edit the overriding file to change it.

## Backup verification

Run `cassocial --maintenance backup` to create a full backup in the configured
backup directory, or pass a `.tar.gz` filename to select an explicit
destination. Add `--password <value>` to create an encrypted `.tar.gz.enc`
archive. Optional SSL files and other data-directory files can be included with
`--include-ssl` and `--include-data`.

Use the **Test a backup** form on `/server/{admin_path}/backup` to verify the
default restore set or choose one archive. The default set is the newest full
backup by its UTC date in the filename plus the present daily and hourly
incrementals; a named archive tests only that archive and its base, when it is
incremental. Enter one password when any selected archive is encrypted. The
report shows decryption, manifest, extraction, database, PGP keypair, and
per-file SHA-256 results without installing backup contents into live data.
The same form posts to `/server/{admin_path}/backup/test`.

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
| `/users/security` | Register, name, and revoke passkeys; acknowledge one-time recovery keys |
| `/users/security/passkeys` | Passkey-management alias for `/users/security` |
| `/users/security/sessions` | Review and revoke browser sessions |
| `/users/{username}` | Public account profile, when visible |

Forms work without JavaScript and use session authentication and CSRF
protection. API tokens are shown only once when created; store them securely.

## Configuration safety

SMTP passwords and other credentials are not returned by settings APIs or
forms. Do not include setup tokens, passwords, or API tokens in support
requests, screenshots, or logs. See [Security](security.md) for account and
token handling.

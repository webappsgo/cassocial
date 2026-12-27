# Command-line reference

Cassocial provides the `cassocial` server and the required `cassocial-cli`
companion client.

## Server

```text
cassocial [flags]
```

The server supports `--help`, `--version`, `--color`, `--lang`, `--shell`,
`--config`, `--data`, `--cache`, `--log`, `--backup`, `--pid`, `--address`,
`--port`, `--baseurl`, `--mode`,
`--debug`, `--status`, `--daemon`, `--service`, `--maintenance`, and `--update`.
Run `cassocial --help` for the current descriptions and accepted values.

Configuration is read from `server.yml`; command-line flags take precedence
over environment variables and file values. Service and maintenance commands
depend on the target operating system and installation. Do not place passwords
or tokens in command-line arguments.

The directory flags accept filesystem paths. They create the selected
directories when needed. Relative paths are resolved from the current working
directory; paths containing `..` segments or control characters are rejected.
`--backup` overrides the platform backup location, while `--cache` selects the
cache directory. Equivalent `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`,
and `BACKUP_DIR` environment variables are supported.
With no flag or environment override, `backup.dir` in the merged configuration
sets the primary backup location. If that directory is unavailable, backups
use `{data_dir}/backup/` until verified sync-back succeeds; backup listing,
testing, and restore search both paths.
`--port` accepts one port or an `HTTP,HTTPS` pair such as `8090,8443`; the pair
requires SSL to be enabled and starts both listeners, with HTTP redirecting to
HTTPS. `PORT` and `server.port` use the same pair syntax.
`--baseurl` sets the installation URL prefix. Trusted reverse-proxy prefix
headers take precedence when a request arrives through a trusted proxy.

On Unix, root-run `--status`, `--maintenance`, and `--update` commands prepare
the service account and drop to it before loading configuration or accessing
application state. The invoking root command retains its documented
authorization for that invocation; files it creates belong to the service
account.

### Server updates

```text
cassocial --update check
cassocial --update branch {stable|beta|devel}
cassocial --update yes
```

`--update` without a subcommand is equivalent to `yes`; use `--update check`
to check without installing. A check uses the configured channel, stores the
latest successful result in the server database, and reports whether a newer
release is available. `branch` changes
the shared `server.update.branch` setting in the server configuration.
`--status` reads this stored result without contacting the release service. It
reports `unknown` when the successful check is older than 48 hours or belongs
to a different running version, and notes when the scheduled check failed.
`yes` selects the configured channel's release for this operating system and
architecture, verifies the downloaded binary against the release's SHA-256
manifest, and stages it for the platform's update handoff. A service-managed
system install applies the candidate during its supervised restart and checks
readiness before finalizing it; on platforms without a supervisor, restart the
service to apply the staged update. A user-owned install is updated only when
the current user owns both the executable and its writable install directory;
the updater never escalates privileges. On Windows, a service install requires
an elevated prompt and is handed off through the Service Control Manager; a
per-user install has no Windows service and uses the same-user readiness and
rollback flow. Windows update flows wait up to 90 seconds for readiness.
Manual checks and updates are not blocked by the scheduled `defer_days` window.

### Offline backup restore

```text
cassocial --maintenance restore [backup-file]
```

With no filename, the server selects the newest dated full backup. Restore
requires typing `RESTORE` at an interactive terminal. Encrypted archives
prompt without echo for the archive password and a separate scheduled-backup
password, which must be entered twice. Set `CASSOCIAL_BACKUP_PASSWORD` and
`CASSOCIAL_BACKUP_PASSWORD_NEW` for non-interactive restore.
Authorization is granted to root, on a first-run database with no Server
Admins, or to the service account after valid Server Admin credentials (and
2FA when enabled). The server must be stopped before an offline restore.

### Primary admin recovery

```text
cassocial --maintenance setup
```

On a first run this initializes only missing setup-token state. On an
installed server, run as root from an interactive terminal and choose
`credentials` or `mfa`, then type the matching confirmation phrase. Credential
recovery prints a one-time setup token for the primary admin's browser or
Bearer API flow. MFA recovery directly clears only the primary admin's
authenticator, passkeys, and recovery keys; it does not issue a setup token or
change the password or API tokens. To replace a pending setup or recovery
token, use `cassocial --maintenance setup-token` as root from an interactive
terminal.

## Companion client

```text
cassocial-cli [options] COMMAND [arguments]
```

With no command, `display.mode: auto` opens the Bubble Tea interface when
stdin and stdout are interactive terminals. Use the filter input to search
available actions, `↑`/`↓` to move, `Enter` to select, `?` for help, and `q` or
`Ctrl+C` to quit. If no valid server is configured, the client first opens a
setup screen to enter a server URL, verify its project identity through
`/api/autodiscover`, and save it to `cli.yml`. Required action values are
prompted after the menu closes.
Set `display.mode: tui` to require the TUI, or `display.mode: gui` to receive a
`gui_unavailable` error because native GUI support is not built in. Set
`tui.enabled: false` in `cli.yml` to keep command-only behavior. The TUI
defaults to the dark palette, mouse support, and Unicode symbols. Configure
`tui.theme` as `dark`, `light`, or `system`; system mode uses `COLORFGBG` and
falls back to dark. Configure `tui.mouse` and `tui.unicode` to change the other
preferences. A command is required when no interactive terminal is available.
Version and help are flags (`--version`/`-v`, `--help`/`-h`), not commands.
The version output uses the running binary name and includes the version,
short commit, build date, Go version, and OS/architecture.
The client never prints a startup banner. The TUI opens directly into its
interface and shows the actual executable name, version, and connected server
in its title area. The `--user` profile target is not treated as the signed-in
account. One-shot commands print only their command result.

The client accepts `--help`, `--version`, `--color`, `--format`,
`--lang`, `--debug`, `--shell`, `--server`, `--token`, `--token-file`,
`--config`, `--user`, and `--update`.
`--user` supplies the default profile target when `profile` has no slug;
`@name` is accepted for that user target. An organization prefix is rejected
while PART 35 remains inactive in this project.
Server URL resolution tries `--server`, `CASSOCIAL_SERVER_PRIMARY`, `DOMAIN`
with optional `PORT`, `server.primary` in `cli.yml`, configured cluster nodes,
then the compiled `OfficialSite`. Each candidate must return this project's
discovery document from `/api/autodiscover`; a repository page or another
service is skipped. A rejected explicit flag or environment value is an error.
When no candidate passes, interactive use opens the setup wizard and
noninteractive use fails with the addresses it tried. Help shows the embedded
`OfficialSite` as a default when it is set; it is still checked before use.
Token resolution uses
`--token`, `--token-file`,
`CASSOCIAL_TOKEN`, `auth.token`, `auth.token_file`, and the default token file,
in that order. A relative `auth.token_file` path is resolved beside `cli.yml`.
The HTTP timeout comes from `CASSOCIAL_SERVER_TIMEOUT`, then
`server.timeout` in `cli.yml`, then `30s`; the environment value accepts
seconds or a Go duration such as `45s`. Retry behavior comes from
`server.retry` and `server.retry_delay` in `cli.yml`; defaults are three retry
attempts after the first request and a one-second exponential backoff, capped
at 30 seconds with a random wait between half and the full computed delay.
Only `GET`, `HEAD`, `PUT`, `DELETE`, and `POST` requests carrying an
`Idempotency-Key` are retried. The retryable HTTP statuses are `408`, `429`,
`502`, `503`, and `504`; network failures, timeouts, and TLS failures are also
retryable. Other HTTP statuses, including `500`, are final. A valid
`Retry-After` value replaces the computed delay, and a wait that would pass the
request deadline ends retries with the last error. When retryable failures
remain after the configured attempts, the client tries each configured cluster
URL once with a fresh request; authentication and other final responses do not
trigger failover.
`--output` works before the command or after its arguments.
Response format precedence is `--output`,
`CASSOCIAL_OUTPUT_FORMAT`, `output.format` in `cli.yml`, then `table`.
Supported formats are `table`, `json`, and `plain`.
`output.pager` accepts `auto`, `always`, or `never` and defaults to `auto`.
Automatic paging applies only to long table or plain output when stdin and
stdout are terminals and `TERM` is not `dumb`; JSON output stays unpaged.
`always` pages command output sent to a terminal, and `never` prints directly.
The pager command comes from `PAGER` (split on spaces, without a shell), then
`less`, then `more`. Missing or unstartable pagers fall back to direct output.
Prompts, TUI screens, and streamed output are never paged.
Color and emoji output require a TTY. A non-empty `NO_COLOR` always disables
both, including when `--color=on` is passed. On `TERM=dumb`, configured color
and all emoji output remain disabled; an explicit `--color=on` can restore ANSI
color only. Otherwise color precedence is `--color`,
`CASSOCIAL_OUTPUT_COLOR`, `output.color` in `cli.yml`, then terminal detection.
Emoji precedence is `CASSOCIAL_OUTPUT_EMOJI`, `output.emoji` in `cli.yml`, then
terminal detection. Both flags accept `auto` or Boolean values (`on`/`off`,
`yes`/`no`, `1`/`0`, and `true`/`false`).
`CASSOCIAL_DEBUG` overrides `debug` in `cli.yml`, and `--debug` takes
precedence over both. The client reads no other `CASSOCIAL_*` variables.

By default, configuration is read from
`~/.config/casapps/cassocial/cli.yml` on Unix-like systems and the matching
`%APPDATA%` directory on Windows. A relative `--config` path is resolved under
that configuration directory. Unix configuration and token files must have
mode `0600`; the client refuses files with broader permissions. Windows ACL
validation requires the credential file to be owned by the running user and
to grant access only to that user's SID. Login removes inherited file ACLs and
sets the current user's ACE before validating the result.

When `--server` supplies a valid server and `server.primary` is empty or
invalid, the client saves it as the primary server. When `--token` is supplied
and `auth.token` is empty, the client saves the token to `cli.yml`; a configured
token is never overwritten by the flag. Both writes preserve other config
values and keep Unix permissions at `0600`.
If a creation made without a token returns an `owner_token`, the client saves it
to `auth.token` in the active `cli.yml`, uses it for later requests, and reports
the save path once on stderr. It removes the token from the displayed response
and never replaces a configured token or a token supplied for that run.

| Command | Purpose |
|---------|---------|
| `login` | Prompt for username and hidden password, complete optional 2FA, and save the token with restrictive permissions |
| `health` | Read the connected server's health response |
| `profile SLUG` | Read a public profile |
| `links PROFILE_ID` | Read links for a profile the token can access |
| `shortlink create --profile PROFILE_ID --url URL [--code CODE]` | Create a short link |
| `shortlink list` | List the authenticated user's short links |
| `shortlink delete --code CODE` | Delete one of the user's short links |

`sl` is an alias for `shortlink`. Responses default to table output; choose a
machine-readable format with `--format json`. Login stores
the bearer token in the platform's default token file. When a token from a
cached source is revoked or expired, that source is cleared and the command
exits with status `77` and directs the user to sign in again.
At startup the client reads `/api/autodiscover`, saves the server's current API
version to `server.api_version`, and checks the release for its OS and
architecture. An interactive terminal prompts before installing an available
update. A non-interactive invocation installs automatically only when
`update.auto: true`; `cassocial-cli --update check` reports availability and
`cassocial-cli --update yes` installs it explicitly. Downloads require HTTPS
and a matching SHA-256 checksum. The server publishes a release only when the
operator has provisioned the binary and matching `version.txt` and
`sha256.txt` files in its CLI distribution directory.

Configure automatic non-interactive installation in the protected client
`cli.yml`:

```yaml
update:
  auto: false
```

The CLI checks for updates on each invocation and follows the release channel
published by its connected server; there is no `check_interval` or client-side
channel setting.

When `server.cluster` contains URLs, the client retries connection failures
and server errors against those nodes, including replayable mutations. It does
not fail over on authentication or other client errors. The current server
health response does not publish cluster URLs, so the client cannot discover
them automatically yet. Native GUI is unavailable in the default static
client build.

Authentication and permission errors exit with status `77`, connection errors
with `69`, missing resources with `66`, invalid server input with `65`, and
client configuration errors with `78`. Usage errors use `2`; other failures
use `1`.

## Examples

```sh
cassocial --help
cassocial --lang it --status
cassocial-cli --server "$CASSOCIAL_SERVER_PRIMARY" profile YOUR_PROFILE
cassocial-cli --server "$CASSOCIAL_SERVER_PRIMARY" health
cassocial-cli --update check
cassocial-cli --update yes
cassocial-cli --server "$CASSOCIAL_SERVER_PRIMARY" --token-file "$HOME/.config/casapps/cassocial/token" links PROFILE_ID
cassocial-cli --server "$CASSOCIAL_SERVER_PRIMARY" --token-file "$HOME/.config/casapps/cassocial/token" shortlink create --profile PROFILE_ID --url https://your-site.invalid
```

The client API version defaults to `v1`, is discovered from the server on each
invocation, and is saved as `server.api_version` in `cli.yml`.

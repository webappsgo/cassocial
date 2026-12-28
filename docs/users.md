# Regular User guide

Cassocial keeps Regular User accounts separate from Server Admin accounts.
Regular Users manage their own profiles and API tokens; they do not receive
Server Admin access. Multi-user mode is disabled by default. When enabled,
public self-registration defaults to `open`; the operator can set the mode to
`private` to disable the public registration form. Email verification applies
only when `server.users.registration.require_email_verification` is `true` and
SMTP is working. If verification is disabled or SMTP is unavailable, email
addresses are auto-verified. There is no admin-approval step in the
registration flow. Account settings live in `server.yml` by default; an
operator may override them in a `server.d/` drop-in.

## Sign in and dashboard

Use `/server/auth/register` to create an account when `server.users.enabled` is
true and `server.users.registration.mode` is `open`, or use
`/server/auth/login` to sign in. In `private` mode, existing users can still
sign in, while public registration is disabled. Server Admin invitations are
available from the administrator panel; administrator direct-create onboarding
is not available. The dashboard at `/users/` lists profiles owned by the
signed-in account. Browser pages are server-rendered and their core forms work
without JavaScript.

Use `/server/auth/username/forgot` to request a username reminder. The page
and form work without JavaScript. `POST /api/{api_version}/server/auth/username/forgot`
accepts an email address and always returns the same generic `202` response;
the reminder is sent only when the address belongs to a verified account and
SMTP is available. Server Admins can customize the email body at
`/server/{admin_path}/email/templates`.

## Profiles and links

Create a profile at `/users/profiles/new`, edit it at
`/users/profiles/{id}`, and manage its links at
`/users/profiles/{id}/links`. A profile can be public or private according to
its visibility setting. Private profiles return 404 to other visitors. Public
profiles are available at `/{slug}`; the account profile page is
`/users/{username}`. Public account pages also provide `/users/{username}.txt`.
Profile and link analytics include view and click totals, device and referrer
aggregates, and optional country attribution when a GeoIP database is
available. Raw visitor addresses are not retained.

The profile form controls its title, slug, description, visibility, and theme
where available. Link forms accept a destination URL and display information,
and support reordering and removal. The server validates ownership and all
submitted values before saving changes.

## Custom domains

Manage domains at `/users/domains`. When adding one, choose the account page or
one of your public profiles as its target; the account page is selected by
default. You must publish the displayed TXT ownership record before the domain
can serve pages. A verified domain targeting a profile serves it at `/` and its
QR image at `/qr`. You can change the target later from the domain details page.
The API accepts the same optional target when creating a domain and provides a
separate target update route. A domain name added below one of your verified
domains is verified automatically and does not count against your domain
limit. The parent domain details page can pause or resume coverage; pausing
suspends covered names and resuming restores only names paused by that setting.
Web serving is enabled when the domain is added. You can turn it off on the
domain details page; disabled domains return `404`, stop certificate renewal,
and are not used as canonical URLs. This does not change other uses of the name.

## Account settings and security

| Path | Purpose |
|------|---------|
| `/users/settings` | Account settings |
| `/users/settings/privacy` | Profile visibility and privacy choices, including the optional Tor outbound preference |
| `/users/settings/email` | Manage the verified account email and optional notification email |
| `/users/settings/email/account` | Submit an account email change with the current password and required second factor |
| `/users/settings/email/notification` | Submit a notification email change with the current password |
| `/users/settings/email/notification/remove` | Remove the optional notification email |
| `/users/settings/email/use-account` | Use the account email for notifications |
| `/server/auth/verify/{token}` | Confirm an email change after reviewing the address and submitting the CSRF-protected form |
| `/users/settings/notifications` | Notification preferences |
| `/users/settings/appearance` | Appearance preferences |
| `/users/consents` | Update account consent choices and read append-only consent history |
| `/users/data/export` | Request an export or account deletion and review request status |
| `/users/data/export/{id}` | Download the authenticated user's ready export |
| `/users/data/requests/{request_id}/status` | Submit the one-time capability to view a terminal deletion result |
| `/users/notifications` | Notification history and read actions |
| `/users/tokens` | Create, rotate, and revoke API tokens |
| `/users/security` | Enroll or disable TOTP, regenerate recovery keys, and register, name, or revoke passkeys |
| `/users/security/password` | Change the password after verifying the current password; the full password policy and history apply. The update is atomic, keeps this browser session, and revokes the user's other browser sessions. |
| `/users/security/passkeys` | Passkey-management alias for `/users/security` |
| `/users/security/recovery` | Review recovery-key status and regenerate keys |
| `/users/security/sessions` | Review and revoke active browser sessions |

Notification preferences are set per event and channel. Optional events have
separate WebUI and email choices; required security events stay enabled and
are not stored as user overrides. Email preferences apply only to events that
have an email template, and delivery still depends on working SMTP. Session
expiry, API token creation/revocation, and recovery-key use are WebUI events.
Account email changes require the current password and, when two-factor
authentication is enabled, a current authenticator code. Notification email
changes require the current password. When email verification is enabled and
SMTP is available, the new address remains pending until its one-time link is
confirmed. Opening the link only displays a confirmation form; the CSRF-
protected submission applies the change. Without active email verification,
the address change is applied immediately. Removing the optional notification
email makes notifications use the account email. The email settings page and
verification flow work without JavaScript.

When the server allows user overrides, privacy settings can route app initiated
outbound requests through Tor, keep the server default, or force direct
connections. The inherited choice is stored as `null` and follows the current
server setting.

Data export and account deletion require the current password and, when
multi-factor authentication is enabled, one fresh authenticator code or
recovery key. Deletion has a 24-hour cooling-off period and can be cancelled
while queued. The deletion request displays its status capability once; save
it privately and submit it on the status page. The capability is never placed
in a URL.

Notification history is retained for 30 days and capped at 100 entries per
account. The header bell and `/users/notifications` page show the stored
history; read actions work through ordinary POST forms without JavaScript.

The server stores passwords using Argon2id. The browser shows a new or rotated
API token once in the no-store POST response; a later page load shows metadata
only. API responses return the raw value once in the response body. Keep the
raw token private and revoke it if it is exposed. Saved token metadata displays
the first eight characters, a masked middle, and the last four characters.
Browser sessions and API bearer tokens are separate authentication mechanisms.
The names `login` and names beginning with `login-` are reserved for temporary
API login tokens.
Passkeys use WebAuthn for passwordless sign-in or an additional factor. Each
passkey registration returns a fresh recovery-key set once; save the keys and
acknowledge the prompt before the passkey becomes active. TOTP enrollment also
keeps the credential pending until its recovery keys are acknowledged. The
server stores only hashes of recovery keys, and each key works once. Recovery
key replacement requires the current password and, when enabled, a TOTP code
or passkey assertion. Revoke a lost passkey from `/users/security`. The
browser passkey ceremony requires JavaScript and the browser's WebAuthn API;
TOTP setup and recovery work through server-rendered forms.
Date and time formats are part of `/users/settings/appearance` alongside the
theme, font size, and reduced-motion preference.

## Guest preferences

Use `/server/preferences` to set the browser's theme and language, manage
cookie-consent choices, and opt out of sale or sharing where applicable. These
preferences are stored in cookies on this device and are independent of a
Regular User account. Preference cookies are written only after the browser
accepts the Preferences cookie category.

The public consent banner can be managed from `/server/privacy`. Signed-in
Regular Users can record their current browser choice in their account at
`/users/consents`; this page shows the account's consent history and does not
change the browser cookie.

The page at `/server/preferences/sync` shows a shareable URL and short code
for transferring theme, language, and documented application preferences to
another device. Open the shared link or paste its URL, query string, or code
into the import form. Import applies valid values additively and respects the
destination device's consent choice. Reset removes this site's noncredential
browser storage while leaving authentication cookies alone.
The sync page returns HTML by default, JSON for an exact
`Accept: application/json`, and plain text for an exact `Accept: text/plain` or
a recognized HTTP tool without an explicit format request.

# Security and configuration

This release starts with a fresh data directory. Stores use a single versioned JSON format; previous stores and API payloads are not migrated or accepted. The initial account is admin/admin and must change its password before using protected features.

## Configuration and publishing

The published app includes appsettings.json and a wwwroot directory containing compiled panel assets and self-hosted Vazirmatn fonts. React source files and node_modules are excluded from the package. An optional custom.json beside the executable overrides it; environment variables override both. No custom.json, SMS credentials or email credentials are required to start. For example, Security__JwtSecret sets the signing secret and Notifications__Kavenegar__ApiKey sets the SMS API key. Configuration changes require a restart.

An absent/empty JWT secret uses the public placeholder in appsettings.json. Issuance remains enabled and startup logs a warning, as requested. A configured nonempty secret must contain at least 32 UTF-8 bytes. Changing the signing secret invalidates existing JWTs. Keep a private secret in deployment configuration for production.

Startup warnings identify an unconfigured SMS/email channel, incomplete enabled providers, the default JWT key and missing trusted proxy configuration. Audit logs include authentication success/failure, token issue/revocation, mutations with actor/IP/status, OTP delivery/verification events, provider failover, bans and tunnel lifecycle. Passwords, JWT strings, CSRF values, OTPs, MFA seeds and provider response bodies are not logged.

The JSON stores, MFA protection keys and rate-limit state are designed for one server process. Do not share a writable data directory across multiple instances. Store files and the protection-keys directory belong to the service account. Back up the entire data directory, including protection-keys: losing those keys makes existing TOTP seeds unreadable. On systems without an OS key encryptor, ASP.NET Data Protection logs a warning; protect its key files through filesystem permissions and disk encryption.

## Sessions and user policies

Defaults are ten failed logins in thirty minutes followed by a thirty-minute lockout; a maximum of five active tokens; a 24-hour JWT lifetime; and thirty minutes of inactivity. Login attempts are counted for both username+IP and IP across usernames. A successful login resets the username+IP counter. Already-blocked requests do not extend their ban or verify credentials.

The user security form/API sets allowed IP addresses/CIDR ranges, maximum active tokens, JWT lifetime and idle timeout. Empty allowed IPs permit all addresses. IPv4, IPv6 and IPv4-mapped IPv6 are supported. Lifetimes are minutes; null means unlimited. Global defaults apply to newly created users; edit existing users to change their policy.

Every dashboard and CLI publication is associated with a tracked token. GET /api/tokens lists the caller's tokens, source IP, label, creation, last activity and expiration. DELETE /api/tokens/{id} revokes an owned token. POST /api/logout-all revokes all devices and closes their tunnels. Administrators inspect/revoke another user's sessions through GET/DELETE /api/users/{name}/sessions.

POST /api/tokens accepts label, lifetimeMinutes and unlimited. An explicit lifetime can shorten the user's maximum; unlimited requires that the administrator has set the user's maximum JWT lifetime to null. A JWT without an expiration claim still obeys idle expiry, user disablement and revocation. Returning with a JWT reuses its session and expiry instead of minting another token.

Background panel polling sends X-Background: true and does not refresh the idle deadline. Interactive API calls and actual tunnel data do. WebSocket pings and simply keeping a control socket open do not. Idle/absolute expiry closes associated tunnels within the one-second maintenance interval. Password-based CLI connection tokens are revoked when their control connection ends.

User disablement, password change/reset/recovery, MFA changes and policy changes invalidate previous sessions. The bootstrap administrator cannot be disabled or deleted; its quota-only changes retain the current session.

## MFA and recovery

TOTP is optional for every user. Setup requires the current password, expires after five minutes, and must be confirmed using an Authenticator code before activation. Codes use RFC 6238, SHA-1, six digits and a 30-second step, accepting one neighboring step in either direction. A previously used step cannot be replayed. TOTP seeds are encrypted with ASP.NET Data Protection.

Activation returns ten random recovery codes once. Only hashes persist; each code works once. Activation/deactivation revoke all sessions. Deactivation requires the password and an unused TOTP or recovery code. A password-only provider/CLI connection cannot bypass enabled MFA: use a JWT created after MFA login instead.

Email/mobile registration first sends a code to the proposed contact. Only successful confirmation saves it as a recovery/notification destination. Iranian 09 mobile numbers normalize to +98. OTP challenges bind user, purpose, channel, destination and authentication stamp; their hashes are keyed in memory. Defaults are five minutes, five guesses and a sixty-second resend cooldown per user/purpose/channel and destination. Codes are single-use and do not survive restart.

Anonymous recovery responses do not disclose whether an enabled account or verified contact exists. Recovery accepts only a previously verified contact. An account with MFA still needs an unused TOTP/recovery code to finish resetting its password. A reset invalidates existing sessions without disabling MFA.

## Notification providers

ISmsProvider and IEmailProvider are independent extension points. Register additional implementations in DI. Enabled, complete providers run in ascending Priority order until one accepts the request. Failure/rejection tries the next provider. A timeout may happen after a provider has accepted delivery, so failover can produce duplicate deliveries of the same OTP.

SendSmsAsync(mobile, template, args, ct) accepts a logical template name. Each provider has its own Templates map. For example:

```json
{
  "Notifications": {
    "Melipayamak": {
      "Enabled": true, "Priority": 1,
      "Username": "YOUR_USERNAME", "Password": "YOUR_PASSWORD",
      "Templates": { "otp": "1234" }
    },
    "Kavenegar": {
      "Enabled": true, "Priority": 2, "ApiKey": "YOUR_API_KEY",
      "Templates": { "otp": "5678" }
    }
  }
}
```

Calling template otp with args ["123456"] uses the active provider's approved template; no free-form advertising text is submitted. Melipayamak uses a positive numeric bodyId and semicolon-delimited arguments. Kavenegar uses its approved template identifier and token, token2, token3, token10, token20 in argument order (up to five arguments). A template must be approved in that provider's panel.

SendEmailAsync(email, subject, text, html, ct) has separate email inputs. SMTP uses Host, Port, EnableSsl, Username, Password and From; a relay without authentication can omit credentials. SendGrid uses ApiKey and From with the v3 Mail Send API. Both support Priority/Enabled and provider failover. Provider requests have bounded timeouts. Automated tests use controlled responses; real delivery requires credentials and approved senders/templates.

## Access expiration and API

ServiceAccess contains entries { service, expires }, with an ISO 8601 timestamp or null. Current services are tunnels.publish and the panel permission names. An expired permission entry also denies that permission when a role grants it. A missing direct permission grant leaves role-based permissions in effect. Publishing requires an active tunnels.publish grant.

Role assignment accepts roles plus access entries naming those roles with their independent expiry. Expired roles no longer contribute permissions. Permission checks run on every request; service expiry also disconnects running publications. The bootstrap administrator retains administrative permissions.

| Method and route | Purpose |
| --- | --- |
| POST /api/users | Create a user with a generated password |
| PUT /api/users/{name} | Edit quota and enabled status, preserving the password |
| PUT /api/users/{name}/security | Set { policy, access } for IPs, tokens and service grants |
| POST /api/users/{name}/roles | Set { roles, access } including role expirations |
| GET /api/security/profile | Current user's verified contacts, MFA state and policy |
| POST /api/security/mfa/setup | Start setup with { password } |
| POST /api/security/mfa/enable | Confirm setup with { code }; returns recoveryCodes once |
| POST /api/security/mfa/disable | Disable with { password, code } |
| POST /api/security/contact/request | Send to { channel: email/mobile, value } |
| POST /api/security/contact/confirm | Verify { challengeId, code } |
| POST /api/recovery/request | Request { user, channel } |
| POST /api/recovery/confirm | Reset with { challengeId, code, newPassword, mfaCode } |
| GET /api/security/bans | List login and AntiDos bans (users.manage) |
| POST /api/security/unban | Release login and AntiDos bans with { ip } |

Unknown JSON fields are rejected. POST /api/users/create and password fields on user-edit/create are not supported. Use the password-change or reset endpoints.

## CSRF, XSS and request limits

Panel cookies are HttpOnly, SameSite=Strict, scoped to /api, and Secure over HTTPS. Cookie-authenticated mutations require X-CSRF and compatible Origin; cross-site Fetch Metadata is rejected. Explicit bearer clients do not need a CSRF header. No permissive CORS policy is enabled.

React renders user-supplied values as text. The panel sets CSP, nosniff, no-referrer, frame blocking and no-store for API responses. Forwarded tunnel responses append a CSP sandbox without allow-same-origin so published JavaScript cannot access panel cookies, APIs or storage. This preserves scripts/forms but intentionally restricts browser cookies/storage and other origin-dependent features inside published apps. Applications needing full browser origin privileges should be hosted on a separate domain with a separate security boundary.

AntiDos implements both IAsyncActionFilter and IEndpointFilter. The current Minimal APIs attach its endpoint filter to the entire /api group and provider registration. Its key combines source IP, canonical URL route, controllerName, actionName and HttpMethod. Route IDs, query strings and URL casing cannot create fresh buckets. Defaults are 120 reads or 20 sensitive/mutating requests per route per minute; exceeding a limit blocks that IP on that route/method for five minutes. HTTP 429 includes Retry-After. Login bans and AntiDos bans are independent and both are visible/releasable in the panel. Counters/bans are in memory and reset on process restart.

Behind nginx, specify its actual IP with --trusted-proxy. Only configured proxies can supply X-Forwarded-For/X-Forwarded-Proto. Keep Host and scheme forwarding as shown in deploy/nginx.conf. Do not trust arbitrary forwarded headers or expose an untrusted proxy as trusted.

Provider references: [Melipayamak's REST client](https://github.com/Melipayamak/melipayamak-Asp.net-MVC/blob/master/RestClientAsync.cs), [Kavenegar API](https://kavenegar.com/rest.html), [SendGrid Mail Send](https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send). Security reference: [OWASP MFA guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).

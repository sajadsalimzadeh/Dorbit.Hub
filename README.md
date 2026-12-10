# Dorbit.Hub

A general-purpose TCP and HTTP/WebSocket tunnel server with a CLI and administration panel. This project builds and publishes independently of ShareUSB and has no USB-specific behavior.

## Development, testing, and publishing

Run commands from the Dorbit.Hub directory. Requirements: .NET SDK 10, Node.js 22.12+ (or 24 LTS), npm and PowerShell 7.

Backend projects live under `src/backend`; the React + TypeScript frontend lives under `src/frontend`. The .NET build installs frontend dependencies when needed, builds the frontend when its sources change, and copies its production assets into the output's wwwroot directory. Node.js is needed only for development/build. This release requires a fresh data directory and uses one versioned store format. Previous data and API payloads are not migrated.

```powershell
dotnet build Dorbit.Hub.slnx
pwsh -File scripts/Test.ps1
pwsh -File scripts/Publish.ps1
pwsh -File scripts/Pack.ps1
```

Standard output goes to `artifacts/publish/<rid>`; compact output goes to `artifacts/compact/<rid>`. Pack generates `SHA256SUMS.txt`. Relative `OutputDirectory` paths are resolved against this project. Select publishing targets with `-Runtimes win-arm64,linux-x64`.

On Windows, `publish-linux.cmd` and `publish-win.cmd` produce `linux-x64` and `win-x64` builds respectively. On success, the output directory opens in Explorer. On failure, the window pauses to keep the error visible. Build settings, the solution, tests, and scripts are independent of the parent directory.

## Running the Hub

Configure the server through `--urls`, `--data`, `--public-url`, and `--trusted-proxy`. The data directory defaults to `../data`; relative data paths are resolved against the executable directory.

```powershell
Dorbit.Hub.exe server start --urls http://127.0.0.1:5080 --data ./data
```

Open `http://127.0.0.1:5080`. The initial account is **admin / admin**. You must change its password to one with at least 10 characters before managing users. Create a user and set `Maximum published tunnels`. A quota of 2 permits two published tunnels; individual TCP streams within them do not count toward this quota. Zero prevents publishing tunnels.

Updating, disabling, or changing the password of a user disconnects existing tunnels so the new settings take effect. Editing quota or enabled status preserves the password. The initial `admin` quota is zero; edit its row and set a quota to publish tunnels with this account. The user form cannot disable the administrator or change its password; use Change password for that. `users.json` stores PBKDF2 hashes with individual salts. The panel uses signed JWT access tokens in HttpOnly/SameSite cookies and CSRF protection. API clients can instead use `Authorization: Bearer <JWT>`.

### Security, MFA, sessions and access expiration

See [docs/SECURITY.md](docs/SECURITY.md) for all settings, API contracts, provider mappings and deployment behavior.

The security panel supports optional TOTP MFA, one-time backup codes, verified recovery email/mobile, password recovery, token creation/revocation and logout from all devices. Administrators manage each user's IP/CIDR allowlist, enabled state, token count/lifetimes, role/service expiration and active sessions. They can inspect and release login/AntiDos IP bans.

Defaults are ten failed logins followed by a thirty-minute lockout, five active tokens, a 24-hour JWT lifetime and thirty minutes of inactivity. Token/idle lifetimes are configurable per user, including unlimited. Background polling and WebSocket pings do not extend idle time. Expired service access and revoked/expired sessions terminate dependent tunnels. MFA-enabled CLI users authenticate using a JWT rather than a password-only connection.

Configuration loads appsettings.json, optional custom.json beside the executable, then environment overrides. Missing SMS/email credentials do not prevent startup. Melipayamak/Kavenegar use independent approved-template mappings; SMTP and SendGrid have a separate email API. Enabled providers run by priority and fail over on rejection. Startup logs warn about missing providers or the public default JWT signing key; token issuance with that placeholder remains enabled. Set a private Security__JwtSecret before production.

The panel uses HttpOnly/SameSite cookies, CSRF/Origin validation and a restrictive CSP. Published HTML receives an origin-isolating CSP sandbox: its scripts cannot access panel sessions or storage. This restricts browser cookies/storage inside published applications; applications needing full origin privileges require a separate domain. Tunnel responses cannot overwrite the panel's authentication cookie.

User creation is POST /api/users with a generated password; editing is PUT /api/users/{name}. Obsolete aliases and unknown JSON payload fields are rejected.

### Usage dashboard and persistence

The dashboard records lifetime and daily traffic by user, **publisher's public IP**, local destination port and tunnel ID. It counts bytes in both directions, successful data connections and last activity across raw TCP, HTTP and WebSocket forwarding. Upload means data from the publisher; download means data sent to the publisher. Counts include bytes carried by the provider data socket (including forwarded HTTP/WS framing), excluding TLS/WebSocket transport overhead, control messages and FIN markers. They are operational statistics, not billing measurements.

Counters stay in memory, use atomic increments, and are persisted to `usage.json` with an atomic file replacement every minute and on graceful shutdown. A crash can lose up to about one minute of usage. Lifetime totals have no expiry; daily statistics retain the latest ninety UTC calendar days. There is no per-visitor IP log. Users see only their own usage; `statistics.view` permits viewing all users' usage.

For frontend development, run the server on port 5080, then `npm run dev --prefix src/frontend`. Vite proxies `/api` to the backend. Production and single-file builds serve the panel from the wwwroot directory beside the executable. That directory contains compiled HTML/CSS/JavaScript and self-hosted Vazirmatn fonts; React source files and node_modules are not published. After a Debug build, run `npm run test:e2e --prefix src/frontend` for browser checks (installed Chrome by default; configure `playwright.config.mjs` for another browser).

Adding a user generates a random 20-character password with lowercase letters, uppercase letters, and digits. Use Copy password to copy it. The key button (Reset password) generates a new password and disconnects the user's active tunnels. Editing user details preserves the password. Generated passwords are visible only until the password display is closed or the page is reloaded; only hashes are stored. To change the administrator password, use Change password at the top of the page.

Place a public server behind HTTPS. Caddy and systemd examples are available in `deploy`:

```text
Dorbit.Hub server start --urls http://127.0.0.1:5080 --data /var/lib/dorbit --public-url https://hub.example.com --trusted-proxy 127.0.0.1
```

### Multiple public URLs and trusted proxies

Both options can be repeated:

```text
Dorbit.Hub server start --public-url https://hub.example.com --public-url https://hub-alt.example.com --trusted-proxy 127.0.0.1 --trusted-proxy 10.0.0.10
```

Alternatively, use quoted semicolon-separated lists, including IPv6 proxy addresses:

```powershell
Dorbit.Hub.exe server start --public-url "https://hub.example.com;https://hub-alt.example.com" --trusted-proxy "127.0.0.1;10.0.0.10;::1"
```

The two forms can be combined. Public URLs are checked in configuration order. The server selects the first URL whose host and port match the provider's request, ignoring case. If none matches, it uses the first configured URL. Without `--public-url`, the published URL is derived from the request scheme and host. Each registration returns one tunnel address and one `BASE_URL`; other domains routed to the same Hub can also reach the tunnel. URL schemes may be `http`, `https`, `ws`, or `wss`.

Every `--trusted-proxy` value must be an individual proxy IP address, not a URL or subnet. All configured addresses are added to the trusted proxy list. Invalid URLs, invalid proxy IPs, and empty list entries fail at startup. Other CLI options still reject duplicates. These addresses identify alternative trusted proxies; they do not increase the default forwarded-header hop limit for a chain of proxies.

Without `--trusted-proxy`, `X-Forwarded-For` is ignored. The proxy must forward the original client IP for correct public IPs and tunnel identities; the Caddy example does this. TLS can also be enabled directly through standard Kestrel settings and certificate environment variables. HTTPS bytes inside a raw TCP tunnel pass through unchanged; WSS transport TLS is independent of the destination protocol's TLS.

### nginx and login errors (403)

See [deploy/nginx.conf](deploy/nginx.conf). Replace the domain and certificate paths. If nginx and Hub run on the same server, use `proxy_pass http://127.0.0.1:5080` and start Hub with `--trusted-proxy 127.0.0.1`. Otherwise, specify the remote proxy's IP address.

Set these headers inside `location /`:

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

Login compares the browser Origin against the request host and scheme. If HTTPS terminates at nginx but Hub sees HTTP, or nginx replaces Host with the upstream address, `/api/login` returns 403. Setting `--public-url` alone does not resolve this: both the headers above and trust in the proxy IP are required. Keep Origin validation enabled.

Restart Hub after changing its service command. After editing a systemd service file, run `sudo systemctl daemon-reload` and `sudo systemctl restart dorbit-hub`. Validate nginx with `sudo nginx -t`, then apply a successful configuration with `sudo systemctl reload nginx`.

On Linux, make the published `Dorbit.Hub` binary executable, create a `dorbit` service user, place files in `/opt/dorbit`, replace the domain in the Caddyfile and service file, and start the service. The Dockerfile uses this project directory as its build context. The `/data` volume must be writable by the container's non-root user. The panel and tunnels share the same domain.

## Publishing a local port

```powershell
Dorbit.Hub.exe client --server https://hub.example.com --user ali --port 3240
```

The terminal prompts for a hidden password. `--pass` and the `DORBIT_PASSWORD` environment variable are also supported. The local destination is always `127.0.0.1:<port>`. Output includes:

```text
wss://hub.example.com/tunnels/64-character-sha256
BASE_URL: https://hub.example.com/tunnels/64-character-sha256/
```

The ID is the SHA-256 hash of `publicIP + newline + localPort + newline + lowercaseUsername`. The password is not part of the ID. With the same public IP, port, and username, reconnecting, restarting, or changing the password produces the same path. The path is available only while the provider is online. Behind CGNAT, machines sharing the same public IP, local port, and username produce the same ID; choose a different port or username.

Quotas are enforced atomically. Concurrent registration of the same path is rejected. Keepalives detect disconnections, and the CLI reconnects with increasing delays and jitter. An active TCP stream cannot resume after a network interruption; the consuming application must open a new stream.

### Running before Windows sign-in

Use the compact build from an Administrator terminal:

```powershell
Dorbit.Hub.exe client --server https://hub.example.com --user ali --port 5000 --startup
```

The password is entered through a hidden prompt. The automatic `Dorbit.Hub.Client-5000` service is installed and started; each port has an independent service. The executable is copied to `%ProgramData%/Dorbit/Hub/Clients/5000/bin`. Configuration is stored outside `bin`, alongside it, with the password protected by DPAPI. The password does not appear in the service ImagePath. The public address and connection status are written to `status.json` next to the configuration; logs are available in Windows Event Log. Stop or start the service through Windows Services. Remove only the specified port's service while preserving saved configuration with:

```powershell
Dorbit.Hub.exe client --remove-startup --port 5000
```

`--startup` is Windows-specific; the Hub server supports Windows and Linux.

## Using BASE_URL for HTTP and WebSocket

For a local HTTP service at `127.0.0.1:5000`:

```powershell
Dorbit.Hub.exe client --server http://127.0.0.1:5080 --user ali --port 5000
```

Use the printed `BASE_URL` in your application:

```text
BASE_URL=http://127.0.0.1:5080/tunnels/HASH/
POST http://127.0.0.1:5080/tunnels/HASH/api/items?category=usb
     -> POST http://127.0.0.1:5000/api/items?category=usb
```

The path after HASH and query retain their original escaping. GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD, TRACE, and custom methods are forwarded with binary/JSON bodies, multipart content, Authorization, Cookie, Host, and application headers. Response status, body, and headers, including multiple Set-Cookie values and Content-Encoding, are returned. The proxy handles connection-specific headers such as Connection and Transfer-Encoding according to the protocol; HTTP forwarding reconstructs framing rather than copying wire bytes unchanged.

Ordinary WebSockets work at `ws://127.0.0.1:5080/tunnels/HASH/chat`. The `/chat` path, handshake headers, subprotocol, and text/binary messages are forwarded to the local service. The local service must speak HTTP/WS; public HTTPS/WSS terminates at Hub or its front-end proxy. Use TCP mode below for raw local HTTPS traffic.

Large bodies and streaming responses such as SSE are forwarded without buffering the entire content. The 32 KiB request-body limit applies to the administration API, not tunnel uploads. The local application controls CORS and authentication. With HttpClient and libraries that resolve relative URLs, preserve the trailing `/` in `BASE_URL` and use paths such as `api/items`. A leading slash, as in `/api/items`, resolves from the domain root.

Location headers, URLs embedded in HTML, and cookie Path/Domain attributes are not rewritten automatically. If your service generates absolute paths from the root, configure its public base path to match the tunnel. Publishing is path-based; public HTTPS requires a certificate and domain configuration.

**Transport protocol:** Clients must follow the server's wire protocol version. TCP/USB consumers send the internal `X-Dorbit-Transport: tcp-v1` header to distinguish raw TCP connections from application WebSockets. The CLI explains quota and duplicate-tunnel errors reported as HTTP 409.

## Consuming tunnels from TCP applications

```powershell
Dorbit.Hub.exe client connect --address wss://hub.example.com/tunnels/ID --port 5000
```

The consuming application connects to `127.0.0.1:5000`. Each connection creates an independent bidirectional stream over WebSocket. Binary HTTP, HTTPS, USB/IP, and other TCP protocols pass through. This mode provides raw TCP access alongside the HTTP reverse proxy above. UDP is not supported in this version.

Both user machines make outbound connections to Hub; no local port forwarding, separate subdomain, or inbound port is required. Only Hub must be reachable from the internet. The tunnel address is public, so the destination protocol must enforce its own authentication. Hub always requires an account and password to **publish** a tunnel and delegates consumer authentication to the provider application.

## Docker deployment

Run from this directory:

```text
docker build -f deploy/Dockerfile -t dorbit-hub .
```

The wire protocol is documented in [docs/PROTOCOL.md](docs/PROTOCOL.md). Tests use real TCP, Kestrel, and WebSocket connections over loopback. Linux deployment, actual Windows Service registration, and reboot behavior must be verified in the target environment.

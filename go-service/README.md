# Go monitor service

Run commands from this directory. The SQLite driver is pure Go (CGO disabled
is supported); WebSocket support uses Gorilla WebSocket. The responsive web
dashboard is embedded in the binary with `go:embed`. Metrics match
`../contracts/metrics.schema.json` and include per-process disk read/write
rates, system disk usage, and an optional `cpu_temperature_c` value that is
`null` when no compatible thermal sensor is available; valid temperatures are
exponentially smoothed by the agent (25% new reading, 75% previous). The module also
contains the native launcher and `sentinel-cli`, a hybrid terminal client that
attaches to a running monitor over HTTPS/WebSocket or starts an API-only
standalone runtime on loopback.

```powershell
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "replace-with-a-long-random-password"
# Generate a random shared token and save it for the launcher and elevated agent.
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$token = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
[Environment]::SetEnvironmentVariable("SENTINEL_AGENT_TOKEN", $token, "User")
$env:SENTINEL_AGENT_TOKEN = $token
go test ./...
go build ./cmd/monitor
```

Build the terminal client, native one-click launcher, optional setup
executable, and reference plugin:

```powershell
go build -o ..\sentinel-cli.exe ./cmd/sentinel-cli
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
go build -o ..\plugins\sample-plugin.exe ./cmd/sample-plugin
```

From the repository root, run `.\SentinelLauncher.exe` (or `.\SentinelSetup.exe`
for the optional Program Files install prompt). It requires neither PowerShell
nor Python: on first run it asks for credentials, generates a 64-character
hexadecimal agent token, creates/trusts the local CA and server certificate,
and stores credentials encrypted with Windows DPAPI under
`%LOCALAPPDATA%\SentinelEDR\config.dat`. It starts both processes with the
Windows `HIGH` priority class (agent elevated through UAC), waits for
`https://localhost:8080/healthz`, and opens the dashboard. Certificates, the
SQLite database, and `monitor.log` are kept under `%LOCALAPPDATA%\SentinelEDR`.
Pass `--configure` to replace the saved credentials and token. Before starting
the services, the native launcher attempts to terminate existing processes
named `monitor.exe` and `cpp-agent.exe`; it still refuses to start if ports 8080
or 9090 are occupied by other processes.

After the health check passes, the launcher scans the top-level `plugins/`
folder next to itself (or next to the installed `monitor.exe`) for `.exe` files.
Each plugin is hashed with SHA-256, added to the SQLite execution whitelist, and
started hidden with `SENTINEL_CORE_URL=http://127.0.0.1:8081`,
`SENTINEL_AGENT_TOKEN`, and `SENTINEL_PLUGIN_PORT` (the first free loopback port
at or above 9101). Plugin stdout/stderr is appended to
`%LOCALAPPDATA%\SentinelEDR\plugin-<name>.log`. The launcher stays in the
foreground as a supervisor; when the monitor exits or `Ctrl+C` is pressed, all
plugin processes are terminated. The installed copy also copies the source
`plugins/` folder during installation. If `sentinel-cli.exe` is present next to
the launcher, installation copies it to Program Files and adds that directory
to the current user's `PATH`; a warning is printed when the binary is missing.

## Terminal Client and Standalone Runtime

`sentinel-cli` reads the DPAPI-protected launcher configuration at
`%LOCALAPPDATA%\SentinelEDR\config.dat` for username/password hints and the
agent token. It prompts for the username and masked password in the terminal,
verifies them against the saved values with constant-time comparison (three
attempts), and never rewrites `config.dat`. It loads
`%LOCALAPPDATA%\KasaLocalCA\root.cer` when present as the trusted root for
HTTPS requests.

```powershell
sentinel-cli [tui] [--base-url URL] [--limit N]
sentinel-cli status [--base-url URL] [--limit N]
sentinel-cli alerts [--base-url URL] [--limit N]
sentinel-cli --help
```

Before selecting a mode, the client requests `GET <base-url>/healthz` with a
1.5-second timeout (default base URL `https://localhost:8080`; `--url` is an
alias for `--base-url`). HTTP 200 selects remote mode: the client logs in with
`POST /api/login`, keeps the session cookie in an HTTP cookie jar, and uses the
HTTPS REST endpoints and `/ws` stream. Any probe failure selects standalone
mode. Invalid URLs are rejected instead of silently falling back.

Standalone mode starts an in-process Go runtime with the same store,
aggregator, analyzer defaults (85% CPU, 5 MiB upload, 60-second cooldown),
threat intelligence, plugin registry, and token-protected control flow as the
normal service. It listens only on `127.0.0.1:8081` using `RuntimeHandler()`
(API, WebSocket, health check, and plugin routes; `/` returns HTTP 404), uses
the shared `%LOCALAPPDATA%\SentinelEDR\monitor.db`, creates an HTTP session
manager with an 8-hour lifetime and `SecureCookie` disabled for the loopback
HTTP listener, and retains history for 90 days. The local API client logs in
with the saved credentials, and live TUI updates come from an in-memory hub
subscription (`Server.Subscribe(512)`) instead of `/ws`.

With process supervision enabled (the CLI default), standalone mode starts
`cpp-agent.exe` hidden: directly when already elevated, otherwise through
`ShellExecuteExW` with the `runas` verb (UAC). If `127.0.0.1:9090` is already
occupied, the existing agent is reused and not owned or stopped by the CLI.
Plugins directly under `plugins/` next to `sentinel-cli.exe` are SHA-256
whitelisted in the same database, assigned free ports from `9101`, and started
hidden with `SENTINEL_CORE_URL=http://127.0.0.1:8081`,
`SENTINEL_AGENT_TOKEN`, and `SENTINEL_PLUGIN_PORT`; agent and plugin output go
to `%LOCALAPPDATA%\SentinelEDR\cpp-agent.log` and `plugin-<name>.log`. On quit
or `Ctrl+C`, the runtime stops plugins and any agent it started, cancels
background tasks, shuts the HTTP server down, unsubscribes, and closes SQLite.
Standalone startup fails if `127.0.0.1:8081` is already in use.

For manual development, `.\starter.ps1` is still available. It loads the token
from the Windows user environment and uses `sertificate` for HTTPS setup.
`starter.ps1` refuses to start when ports 8080/9090 are already owned; close
any previously running service and agent first. The native launcher performs
the stale-process cleanup described above before its port check.

`MONITOR_USERNAME` and `MONITOR_PASSWORD` are required; the password must be at
least 12 characters. The service listens on `0.0.0.0:8080` by default so other
devices on the LAN can reach the dashboard/API. The service uses HTTPS on
`0.0.0.0:8080` by default. `starter.ps1` searches its directory tree for the
service, agent, and certificate setup tool. It prefers
`../sertificate/dist/setup_local_https.exe` and falls back to
`../sertificate/setup_local_https.py` (Python 3 and `cryptography` required).
The setup creates a local CA under
`%LOCALAPPDATA%\KasaLocalCA`, trusts it in the current Windows user's root store,
and creates `../sertificate/certs/localhost.crt` and
`../sertificate/certs/localhost-key.pem`. The server certificate covers
`localhost`, the computer name, and current local IP addresses. Other devices
must separately trust `%LOCALAPPDATA%\KasaLocalCA\root.cer`. Set both
`MONITOR_TLS_CERT_FILE` and `MONITOR_TLS_KEY_FILE` before using `starter.ps1` to
skip Python setup and use a custom certificate pair. The native launcher manages
its own certificates automatically. The login cookie is marked `Secure` on the
HTTPS service and by `starter.ps1`; only the loopback HTTP runtime used by
`sentinel-cli` standalone mode disables the `Secure` flag for that local-only
listener.

The dashboard is available in English and Turkish (toggle with the EN/TR button).
After signing in, use **Phone QR** to select a private LAN address and display a
locally generated QR code for the HTTPS dashboard; the QR endpoints require an
authenticated session; no third-party QR service receives the LAN address. A
phone must be on the same network and trust `%LOCALAPPDATA%\KasaLocalCA\root.cer`
to avoid a certificate warning.

The C++ agent sends metrics over HTTP to a loopback-only API listener at
`127.0.0.1:8081`, hosted either by `monitor.exe` or by the `sentinel-cli`
standalone runtime; it is not exposed on the LAN and is not affected by
dashboard TLS configuration.

The login cookie is HttpOnly and SameSite=Strict. The generated CA is trusted
only by the current Windows user; install its public certificate on other client
devices. Restrict access with Windows Firewall, and never expose or port-forward
port 8080 to the public internet.

## Endpoints

- `GET /healthz` returns `{"status":"ok"}` without authentication; the launcher
  and `sentinel-cli` mode probe use it for readiness checks.
- `POST /api/login` with `{"username":"...","password":"..."}` sets the session
  cookie.
- `POST /api/logout` invalidates the current session.
- `POST /api/metrics` accepts one object matching
  `../contracts/metrics.schema.json`.
- `GET /ws` requires a session cookie and streams live metric objects.
- `GET /api/capabilities` reports protected process-control capabilities.
- `POST /api/processes/terminate` requires a session and a current PID/app-name
  pair from the live process list, for example
  `{"pid":1234,"app_name":"example.exe"}`. The live dashboard's **Close
  application** button asks for confirmation and sends one request per
  currently listed PID grouped under that app name. The agent rechecks each
  executable identity, refuses its own process and Windows-directory
  processes, and requires the shared agent token before terminating.
- `POST /api/processes/control` requires a session and forwards a control
  command to the local agent. Supported actions are `terminate`, `suspend`,
  `resume`, `quarantine`, `allow_execution`, `deny_execution`, and `whitelist`.
  The body accepts `action`, `pid`, `app_name`, and `approval_id`; `whitelist`
  requires the `approval_id` of a pending zero-trust execution approval. For
  allow/deny actions, if the pending process no longer exists (or the agent
  reports it as not found), the service resolves the approval as
  `DENIED`/terminated, persists a `ZERO_TRUST_DECISION` event, broadcasts the
  resolution, and returns `{"status":"resolved",...}` instead of leaving a
  stale approval.
- `POST /api/security-events` is a loopback-only endpoint for agent security
  events (`BLOCKED_NETWORK`, `RANSOMWARE_SUSPENDED`,
  `ZERO_TRUST_SUSPICIOUS_EXECUTION`, and `ZERO_TRUST_DECISION`). It validates
  and stores events, broadcasts `security_event` over WebSocket, and
  auto-approves whitelisted execution hashes.
- `GET /api/security-events` requires a session and returns `{"events":[...]}`.
  Optional filters: `event_type`, `approval_id`, and `limit` (1-1000, default
  100). `/api/events` is an alias for `/api/security-events` on both the
  authenticated handler and the loopback agent listener.
- `GET /api/whitelist` requires a session and returns `{"entries":[...]}`.
  `DELETE /api/whitelist?sha256=<64-hex>` removes an execution whitelist entry.
- `GET /ws` also delivers typed `security_event`, `process_control`,
  `whitelist_updated`, `whitelist_removed`, and `command_result` messages in
  addition to live metrics. Clients may send `{"type":"command","action":...}`
  control messages and receive a `command_result` response.
- `GET /api/history` requires a session cookie and returns `summaries` and
  `alerts`. Optional filters: `pid`, `app_name`, RFC3339 `from`/`to`, and
  `limit` (1-1000).
- `POST /api/plugins/register` is a loopback-only plugin endpoint (available on
  the agent listener at `127.0.0.1:8081`, the dashboard listener, and the
  standalone runtime listener). It
  requires `X-Sentinel-Token` (or `X-Agent-Token`) matching
  `SENTINEL_AGENT_TOKEN` and a body matching `../contracts/plugin.schema.json`
  (plugin `id`, `name`, `version`, loopback `control_url`, and declarative
  `ui` with `tab_title`, optional `icon`, `cards`, searchable/filterable
  `table`, and `actions`). It returns the current plugin state with HTTP 201.
- `POST /api/plugins/heartbeat` (`{"plugin_id":"..."}`) refreshes plugin
  liveness and marks it `online`. Plugins without a heartbeat for 30 seconds
  become `offline` and a `plugin_update` WebSocket message is broadcast.
- `POST /api/plugins/data` accepts `{"plugin_id","timestamp","cards","rows"}`.
  `timestamp` is RFC3339; card IDs and row column keys must be declared in the
  registration UI. Latest data is included in plugin state with HTTP 202.
- `POST /api/plugins/alert` accepts `{"plugin_id","severity","title",
  "description","target","metadata"}`. The alert is persisted (`Rule` is
  `PLUGIN:<id>`), queued for the agent at `127.0.0.1:9090/alert`, and broadcast
  as `plugin_alert` over WebSocket with HTTP 202.
- `GET /api/ui/plugins` requires a session and returns `{"plugins":[PluginState]}`
  with UI schema, status, last-seen time, latest cards, and rows.
- `POST /api/ui/plugins/{plugin_id}/action/{action_id}` requires a session,
  verifies the action is declared in the plugin UI, and proxies the action to
  `{control_url}/action/{action_id}` with `X-Sentinel-Token` and a 10-second
  timeout. The response is `{"status":"ok","plugin_id","action_id","result"}`.
  Non-2xx plugin responses yield HTTP 502; undeclared actions yield HTTP 400.
- `GET /ws` additionally sends each registered plugin's state as
  `plugin_update` on connect and broadcasts `plugin_update` and `plugin_alert`
  messages as plugin state or alerts change.
- Plugin endpoints reject non-loopback requests with HTTP 403, missing/invalid
  tokens with HTTP 401, and report HTTP 503 when `SENTINEL_AGENT_TOKEN` is not
  configured. `control_url` must use `http` on `127.0.0.1`, `localhost`, or
  `::1` with an explicit port and no path, query, fragment, or credentials.
- `Handler()` mounts the embedded dashboard plus all API and plugin routes.
  `RuntimeHandler()` mounts the same API, WebSocket, plugin, and health routes
  without a dashboard; unmatched paths such as `/` return HTTP 404. The
  standalone CLI runtime serves `RuntimeHandler()` on `127.0.0.1:8081`.

The usage-history and security-alert screens can hide displayed entries in the
current browser; these controls do not delete database rows. History rows are
rendered as application-level groups per minute, combining PIDs with the same
executable name and summing or averaging their resource/network values. The
visible filtered set can be exported directly as JSON or CSV.

The live IP column keeps a fixed compact row height. The first addresses are
shown as provider-aware chips; additional addresses open through a `+N more`
popover. Known DNS and Azure addresses include provider labels. Address ownership
links point to RDAP and are activated only by an explicit click.

Persisted summaries and alerts are automatically pruned together according to the retention period.
Maintenance runs at startup and once per day. When rows are removed, the service
vacuums SQLite and truncates its WAL to reclaim disk space; maintenance errors
are logged.

Summaries are written once per minute. Alerts are stored immediately and sent
to `http://127.0.0.1:9090/alert`. Default rules flag CPU above 85%, upload above
5 MiB per one-second sample, configured blocked IPs/ports/domains, data
exfiltration patterns, and threat-intelligence destinations. Ordinary public
IP connections are logged in live/history data but do not trigger alerts.
Repeated alerts for one application are suppressed for 60 seconds.

The **Active Defense** dashboard view loads security events and the execution
whitelist, lists blocked connections, ransomware suspensions, pending
zero-trust approvals, recent decisions, and whitelist entries, and sends
allow/deny/whitelist/resume/terminate actions through the Go control API. The
agent's `security_events`, `whitelist`, and `blacklist_sync` capabilities are
reported by `GET /api/capabilities`.

## Configuration

- `MONITOR_ADDR` (default `0.0.0.0:8080`)
- `MONITOR_TLS_CERT_FILE` and `MONITOR_TLS_KEY_FILE` (optional custom paths; set both)
- `MONITOR_DB_PATH` (default `monitor.db`)
- `MONITOR_RETENTION_DAYS` (default `90`; accepted range `1`-`36500`)
- `MONITOR_USERNAME`, `MONITOR_PASSWORD` (required for `monitor.exe` and
  `starter.ps1`; `sentinel-cli` standalone mode uses the saved launcher
  credentials and agent token from the DPAPI configuration instead)
- `SENTINEL_AGENT_TOKEN` (optional 64-character hexadecimal token; set the
  same value for Go and C++ to enable process termination)
- `sentinel-cli` standalone runtime overrides: fixed loopback listener
  `127.0.0.1:8081`, no TLS/dashboard, analyzer defaults 85% CPU,
  5 MiB upload, 60-second cooldown, 90-day retention, and 8-hour sessions; it
  does not read `MONITOR_*` environment variables
- Local C++ metrics listener (fixed at `127.0.0.1:8081`)
- Launcher-provided plugin variables: `SENTINEL_CORE_URL` (default
  `http://127.0.0.1:8081` for the sample plugin), `SENTINEL_AGENT_TOKEN`
  (required by the sample plugin), `SENTINEL_PLUGIN_PORT` (default `9101` in
  the sample plugin)
- `MONITOR_CPU_THRESHOLD` (default `85`)
- `MONITOR_UPLOAD_THRESHOLD_BYTES` (default `5242880`, bytes per sample)
- `MONITOR_ALERT_COOLDOWN` (default `60s`)
- `MONITOR_BLOCKED_IPS` (optional comma-separated exact IPv4/IPv6 addresses)
- `MONITOR_BLOCKED_PORTS` (optional comma-separated ports from 1 to 65535)
- `MONITOR_BLOCKED_DOMAINS` (optional comma-separated blocked domain names)

The Go service and C++ agent must both use the same
`SENTINEL_AGENT_TOKEN`; restart both after changing it. The C++ agent resolves
its token from `SENTINEL_AGENT_TOKEN` first and falls back to decrypting the
`agent_token` stored in `%LOCALAPPDATA%\SentinelEDR\config.dat` when the
environment variable is absent. Dashboard requests are
forwarded by Go, so a successful direct request to the agent does not confirm
that Go has the same token. A token mismatch is reported as HTTP 502 by the Go
API and HTTP 401 by the agent; HTTP 403 from the agent means it refused a
protected process.

The legacy `starter.ps1` reads the token from the Windows user-level environment
and passes it to both services. The token in an already-open PowerShell process
can differ from that user-level value. Check whether they match without revealing
the secret:

```powershell
$userToken = [Environment]::GetEnvironmentVariable("SENTINEL_AGENT_TOKEN", "User")
[pscustomobject]@{
    UserTokenValid = $userToken -match '^[0-9a-fA-F]{64}$'
    ProcessMatchesUser = $env:SENTINEL_AGENT_TOKEN -ceq $userToken
}
```

After changing the token, close old service/agent processes and start them again.
The native launcher reuses its DPAPI-protected token; run
`.\SentinelLauncher.exe --configure` to generate a new one, then approve the UAC
prompt. Running processes do not receive environment-variable changes.

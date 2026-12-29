# Go monitor service

Run commands from this directory. The SQLite driver is pure Go (CGO disabled
is supported); WebSocket support uses Gorilla WebSocket. The responsive web
dashboard is embedded in the binary with `go:embed`. Metrics match
`../contracts/metrics.schema.json` and include per-process disk read/write
rates, system disk usage, and an optional `cpu_temperature_c` value that is
`null` when no compatible ACPI thermal sensor is available.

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

Build the native one-click launcher and optional setup executable:

```powershell
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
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
Pass `--configure` to replace the saved credentials and token.

For manual development, `.\starter.ps1` is still available. It loads the token
from the Windows user environment and uses `sertificate` for HTTPS setup. Both
launchers refuse to start when ports 8080/9090 are already owned; close any
previously running service and agent first.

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
its own certificates automatically. The login cookie is always marked `Secure`.

The dashboard is available in English. After signing in, use **Phone QR** to
select a private LAN address and display a locally generated QR code for the
HTTPS dashboard. The QR endpoints require an authenticated session; no
third-party QR service receives the LAN address. A phone must be on the same
network and trust `%LOCALAPPDATA%\KasaLocalCA\root.cer` to avoid a certificate
warning.

The C++ agent sends metrics over HTTP to a separate loopback-only listener at
`127.0.0.1:8081`; it is not exposed on the LAN and is not affected by dashboard
TLS configuration.

The login cookie is HttpOnly and SameSite=Strict. The generated CA is trusted
only by the current Windows user; install its public certificate on other client
devices. Restrict access with Windows Firewall, and never expose or port-forward
port 8080 to the public internet.

## Endpoints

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
  requires the `approval_id` of a pending zero-trust execution approval.
- `POST /api/security-events` is a loopback-only endpoint for agent security
  events (`BLOCKED_NETWORK`, `RANSOMWARE_SUSPENDED`,
  `ZERO_TRUST_SUSPICIOUS_EXECUTION`, and `ZERO_TRUST_DECISION`). It validates
  and stores events, broadcasts `security_event` over WebSocket, and
  auto-approves whitelisted execution hashes.
- `GET /api/security-events` requires a session and returns `{"events":[...]}`.
  Optional filters: `event_type`, `approval_id`, and `limit` (1-1000, default
  100).
- `GET /api/whitelist` requires a session and returns `{"entries":[...]}`.
  `DELETE /api/whitelist?sha256=<64-hex>` removes an execution whitelist entry.
- `GET /ws` also delivers typed `security_event`, `process_control`,
  `whitelist_updated`, `whitelist_removed`, and `command_result` messages in
  addition to live metrics. Clients may send `{"type":"command","action":...}`
  control messages and receive a `command_result` response.
- `GET /api/history` requires a session cookie and returns `summaries` and
  `alerts`. Optional filters: `pid`, `app_name`, RFC3339 `from`/`to`, and
  `limit` (1-1000).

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
- `MONITOR_USERNAME`, `MONITOR_PASSWORD` (required)
- `SENTINEL_AGENT_TOKEN` (optional 64-character hexadecimal token; set the
  same value for Go and C++ to enable process termination)
- Local C++ metrics listener (fixed at `127.0.0.1:8081`)
- `MONITOR_CPU_THRESHOLD` (default `85`)
- `MONITOR_UPLOAD_THRESHOLD_BYTES` (default `5242880`, bytes per sample)
- `MONITOR_ALERT_COOLDOWN` (default `60s`)
- `MONITOR_BLOCKED_IPS` (optional comma-separated exact IPv4/IPv6 addresses)
- `MONITOR_BLOCKED_PORTS` (optional comma-separated ports from 1 to 65535)
- `MONITOR_BLOCKED_DOMAINS` (optional comma-separated blocked domain names)

The Go service and C++ agent must both be started with the same
`SENTINEL_AGENT_TOKEN`; restart both after changing it. Dashboard requests are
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

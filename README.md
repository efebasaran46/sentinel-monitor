# Sentinel Monitor
[Turkish Documentation](README.tr.md)

## Screenshots

### Live System & Network Dashboard
![Live Dashboard](docs/en/dashboard-en.png)

### Security Alerts & Rule Triggers
![Security Alerts](docs/en/alerts-en.png)

### Historical Usage (SQLite)
![Historical Usage](docs/en/history-en.png)

### LAN
![LAN](docs/en/phone-en.png)


A hybrid system that monitors application-level CPU, RAM, and network activity on a Windows computer, records alerts, and displays live data in a browser.

The Go service and C++ agent run separately; the JSON format exchanged between them is defined by `contracts/metrics.schema.json`. In addition to `remote_ips`, the contract also includes a list of IP/port pairs named `remote_endpoints` for blocked-destination checks.

## Requirements

- Windows 10/11 and Windows SDK
- CMake 3.20+
- Go 1.22+
- Python 3 and `cryptography` only when using the `.py` certificate-setup fallback (`py -3 -m pip install cryptography`)
- Visual Studio C++ Build Tools or MinGW-w64 to compile the C++ agent

## Running the Application

### 1. Start the Go service

In a PowerShell window:

```powershell
Set-Location .\go-service
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "A-STRONG-PASSWORD-OF-AT-LEAST-12-CHARACTERS"
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$token = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
[Environment]::SetEnvironmentVariable("SENTINEL_AGENT_TOKEN", $token, "User")
$env:SENTINEL_AGENT_TOKEN = $token
go test ./...
go build ./cmd/monitor
```

`starter.ps1` searches its own folder and subfolders for `monitor.exe`, `cpp-agent.exe`, and the certificate setup tool. It prefers `sertificate\dist\setup_local_https.exe`; if that is absent, it runs `setup_local_https.py` and requires Python 3 with `cryptography`. The setup creates a local CA under `%LOCALAPPDATA%\KasaLocalCA`, adds it to the current Windows user's trusted root store, and creates the server certificate and key under `sertificate\certs`. The certificate covers `localhost`, the computer name, and current local IP addresses. Open `https://localhost:8080` locally or `https://<computer-IP-address>:8080` from another device.

On first visit, choose Türkçe or English. The dashboard remembers the choice in that browser; use the language control in the top bar to change it later. After signing in, select **Phone QR**, choose the computer's LAN address, and scan the QR code with a phone on the same network. The code is generated locally by the Go service and opens the HTTPS dashboard directly.

The host Windows user trusts this CA automatically after setup. To avoid certificate warnings on a phone or another computer, import `%LOCALAPPDATA%\KasaLocalCA\root.cer` into that device's trusted root store. Never share `root-key.pem`; it is the CA's private signing key. The generated server files are ignored by Git.

To use your own trusted certificate, set both paths before starting the launcher; this skips Python certificate setup:

```powershell
$env:MONITOR_TLS_CERT_FILE = "C:\certs\monitor.crt"
$env:MONITOR_TLS_KEY_FILE = "C:\certs\monitor.key"
```

The two variables must both be set, and the certificate must be valid for the hostname/IP. The C++ agent sends metrics over HTTP to a separate listener bound only to `127.0.0.1:8081`.

**Security warning:** The generated CA is trusted only by the current Windows user; other clients need its public `root.cer` installed separately. Restrict port 8080 with Windows Firewall, and never expose it to the public internet or forward the port from a router.

### 2. Build the C++ agent and start both services

From the project root in the same PowerShell window:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
.\starter.ps1
```

The launcher loads the user-level `SENTINEL_AGENT_TOKEN` into its process environment before starting the Go service and elevated agent; approve the UAC prompt. Both processes are started with the Windows `HIGH` priority class. Close any old Go service and agent before running it. The agent sends metrics to the local Go service every second. Alert rules forward alerts to `127.0.0.1:9090/alert`. When the same 64-character hexadecimal `SENTINEL_AGENT_TOKEN` is configured in both services, authenticated dashboard users can use the **Close application** button in the live-process table. It asks for confirmation, then requests termination of all currently listed processes grouped under that application name. The agent rechecks each PID and executable name and refuses to terminate itself or Windows-directory processes. Review the confirmation carefully because unsaved work may be lost. Generate a random shared token rather than using the documentation placeholder.

**Troubleshooting a token mismatch:** The Windows user-level (`User`) token and an already-open PowerShell process-level (`Process`) token can differ. Compare them without printing either value:

```powershell
$userToken = [Environment]::GetEnvironmentVariable("SENTINEL_AGENT_TOKEN", "User")
[pscustomobject]@{
    UserTokenValid = $userToken -match '^[0-9a-fA-F]{64}$'
    ProcessMatchesUser = $env:SENTINEL_AGENT_TOKEN -ceq $userToken
}
```

`starter.ps1` uses the user-level value. After changing the token in Windows settings, close old service/agent processes and launch both again with `.\starter.ps1`; running processes do not receive environment changes. Agent HTTP 401 means the Go service and agent tokens differ; HTTP 403 means the agent refused a protected process. Do not print or share the token in logs or screenshots.

Dashboard termination requests pass through the Go service before reaching the C++ agent, so a successful direct request to `127.0.0.1:9090/terminate` does not verify the Go service's token. Start both processes with the same `SENTINEL_AGENT_TOKEN` and restart both after changing it. The agent returns 401 when the tokens do not match and 403 when it refuses to terminate a protected process.

### 3. Connect from a phone or another LAN device

Connect the phone to the same Wi-Fi/LAN, sign in to the dashboard, and scan the QR code from **Phone QR**. Import `%LOCALAPPDATA%\KasaLocalCA\root.cer` into the phone's trusted certificate store first if it does not trust the HTTPS connection. If Windows Firewall blocks incoming TCP connections on port 8080, add an allow rule in an elevated PowerShell window restricted to trusted private networks:

```powershell
New-NetFirewallRule -DisplayName "Suspicious Activity Monitor" `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8080 -Profile Private
```

## Services and Features

- **C++ agent (`cpp-agent`)**: Checks for administrator privileges; collects per-process CPU/RAM usage and active remote IP/port information; counts network bytes by PID using Kernel-Network ETW; sends metrics to the Go service using WinHTTP; displays desktop alerts; and handles token-protected, identity-checked process termination requests on loopback.
- **Go service (`go-service`)**: Serves the authenticated dashboard over HTTPS; accepts local agent metrics over HTTP on `127.0.0.1:8081`; distributes live updates over WebSocket; applies threshold and anomaly rules; stores per-minute SQLite summaries and real-time alert records; and provides process-control and history APIs.
- **Embedded web dashboard**: HTML, CSS, and JavaScript are embedded in the Go binary using `go:embed`; Node.js or an external web server is not required. The dashboard provides live CPU/RAM/network views, process search and sorting, historical usage, and alert panels.

The live process table keeps each application on one compact row and combines its PIDs and resource totals. Remote IP addresses are shown in compact chips without increasing the row height. When more than two addresses are present, a **+N more** button opens the complete list. Known public DNS and Microsoft Azure addresses show a provider label. Selecting an address opens the corresponding RDAP lookup in a new tab only after the user chooses the link; the dashboard does not send IP addresses to RDAP automatically.

The usage-history screen groups samples from the same application in the same minute, so processes with the same executable name, such as multiple `steam.exe` processes, are displayed as one application resource row with a process count instead of separate noisy entries. The filtered visible history can be downloaded as JSON or CSV with one button in each format.

The dashboard and APIs are served over HTTPS. The separate HTTP metrics listener is bound only to loopback. `/api/history`, `/api/capabilities`, process-control APIs, and `/ws` require authentication. Summaries are written to SQLite every minute, while live metrics are not saved to disk.

The live-process table's **Close application** button requests termination of
all currently listed PIDs grouped under the selected application name, after
user confirmation. The API also supports one current PID at a time through
`POST /api/processes/terminate` with `{"pid":1234,"app_name":"example.exe"}`.
It requires an authenticated session and the same configured agent token in
both services.

## Configuration

Go service environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `MONITOR_ADDR` | `0.0.0.0:8080` | Dashboard listen address |
| `MONITOR_TLS_CERT_FILE` | `../sertificate/certs/localhost.crt` | Optional certificate path override |
| `MONITOR_TLS_KEY_FILE` | `../sertificate/certs/localhost-key.pem` | Optional private key path override |
| `MONITOR_DB_PATH` | `monitor.db` | SQLite database file |
| `MONITOR_USERNAME` | Required | Login username |
| `MONITOR_PASSWORD` | Required | Password of at least 12 characters |
| `SENTINEL_AGENT_TOKEN` | Empty | Optional 64-character hex secret; same value in both services enables process termination |
| `MONITOR_CPU_THRESHOLD` | `85` | CPU alert threshold (%) |
| `MONITOR_UPLOAD_THRESHOLD_BYTES` | `5242880` | Per-second upload alert threshold (5 MiB) |
| `MONITOR_ALERT_COOLDOWN` | `60s` | Alert cooldown period for the same application |
| `MONITOR_BLOCKED_IPS` | Empty | Comma-separated blocked IPv4/IPv6 addresses |
| `MONITOR_BLOCKED_PORTS` | Empty | Comma-separated blocked ports (1-65535) |

See [`go-service/README.md`](go-service/README.md) for all service API endpoints and additional settings.

## Development Checks

Go tests and build:

```powershell
Set-Location .\go-service
go test ./...
go build ./cmd/monitor
```

C++ build:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
```
## Known Limitations & Measurement Variance

- **Sampling Window Variance:** Real-time CPU and RAM readings may show minor variance compared to Windows Task Manager due to 1-second sampling interval alignment and OS-level access restrictions on protected system processes.
- **Short-Lived Processes:** Processes that spawn and terminate within a single 1-second polling window—or trailing ETW network packets from recently closed applications—may appear slightly delayed or be omitted from the current snapshot.
- **Privilege Requirement:** Per-process network byte tracking relies on an active Windows Kernel ETW (`NT Kernel Logger`) session and therefore requires Administrator privileges.
#Running Code
Use to **starter.ps1** for running
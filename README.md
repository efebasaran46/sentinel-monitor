# Sentinel Monitor
[Turkish Documentation](README.tr.md)
A hybrid system that monitors application-level CPU, RAM, and network activity on a Windows computer, records alerts, and displays live data in a browser.

The Go service and C++ agent run separately; the JSON format exchanged between them is defined by `contracts/metrics.schema.json`. In addition to `remote_ips`, the contract also includes a list of IP/port pairs named `remote_endpoints` for blocked-destination checks.

## Requirements

- Windows 10/11 and Windows SDK
- CMake 3.20+
- Go 1.22+
- Visual Studio C++ Build Tools or MinGW-w64 to compile the C++ agent

## Running the Application

### 1. Start the Go service

In a PowerShell window:

```powershell
Set-Location .\\go-service
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "A-STRONG-PASSWORD-OF-AT-LEAST-12-CHARACTERS"
go test ./...
go build ./cmd/monitor
.\\monitor.exe
```

By default, the service listens on `0.0.0.0:8080` and stores its SQLite database in `monitor.db` in the working directory. Open `http://localhost:8080` in your browser and sign in with the username and password you configured. Other devices can also connect using the LAN IP address of the computer running the service: `http://<computer-IP-address>:8080`.

Using HTTP over a LAN does not encrypt the password or session cookie. On untrusted networks, configure the `MONITOR_TLS_CERT` and `MONITOR_TLS_KEY` environment variables with the paths to your certificate files to enable HTTPS. Also restrict firewall access to the required private network profile only.

### 2. Build and run the C++ agent as an administrator

In a second PowerShell window, from the project root directory:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
$agent = Get-ChildItem .\cpp-agent\\build -Filter cpp-agent.exe -Recurse |
    Select-Object -First 1
if (-not $agent) { throw "cpp-agent.exe was not found" }
Start-Process -FilePath $agent.FullName -Verb RunAs
```

Approve the UAC administrator prompt. The agent sends metrics to the local Go service every second. Alert rules on the Go side forward alerts to the agent's `127.0.0.1:9090/alert` endpoint. The default values for this address and the service ports are configured in `cpp-agent`.

### 3. Connect from a phone or another LAN device

Find your computer's private network IP address (`ipconfig`) and open `http://<computer-IP-address>:8080` in a browser. If Windows Firewall blocks incoming TCP connections on port 8080, you can add an allow rule in an elevated PowerShell window, restricted to trusted private networks:

```powershell
New-NetFirewallRule -DisplayName "Suspicious Activity Monitor" `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8080 -Profile Private
```

## Services and Features

- **C++ agent (`cpp-agent`)**: Checks for administrator privileges; collects per-process CPU/RAM usage and active remote IP/port information; counts network bytes by PID using Kernel-Network ETW; sends metrics to the Go service using WinHTTP; and displays desktop alerts through a local HTTP endpoint.
- **Go service (`go-service`)**: Validates the metrics contract; distributes live updates over WebSocket; applies threshold and anomaly rules; stores per-minute SQLite summaries and real-time alert records; and provides login and history-query APIs.
- **Embedded web dashboard**: HTML, CSS, and JavaScript are embedded in the Go binary using `go:embed`; Node.js or an external web server is not required. The dashboard provides live CPU/RAM/network views, process search and sorting, historical usage, and alert panels.

The web dashboard and API are served by the same Go server. `POST /api/metrics` accepts connections only from loopback addresses; `/api/history` and `/ws` require authentication. Summaries are written to SQLite every minute, while live metrics are not saved to disk.

## Configuration

Go service environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `MONITOR_ADDR` | `0.0.0.0:8080` | HTTP/HTTPS listen address |
| `MONITOR_DB_PATH` | `monitor.db` | SQLite database file |
| `MONITOR_USERNAME` | Required | Login username |
| `MONITOR_PASSWORD` | Required | Password of at least 12 characters |
| `MONITOR_TLS_CERT` / `MONITOR_TLS_KEY` | Empty | HTTPS certificate/key files; must be set together |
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
cmake -S .\cpp-agent -B .\cpp-agent\\build
cmake --build .\cpp-agent\build --config Release
```
## Known Limitations & Measurement Variance

- **Sampling Window Variance:** Real-time CPU and RAM readings may show minor variance compared to Windows Task Manager due to 1-second sampling interval alignment and OS-level access restrictions on protected system processes.
- **Short-Lived Processes:** Processes that spawn and terminate within a single 1-second polling window—or trailing ETW network packets from recently closed applications—may appear slightly delayed or be omitted from the current snapshot.
- **Privilege Requirement:** Per-process network byte tracking relies on an active Windows Kernel ETW (`NT Kernel Logger`) session and therefore requires Administrator privileges.

**Language:** English | [Türkçe](README.tr.md)

# Sentinel Monitor

Sentinel Monitor is a local-first Windows endpoint security and telemetry platform. It combines a C++17 endpoint agent with a Go HTTPS service to deliver live process visibility, historical system telemetry, real-time network and DNS enforcement, ransomware behavior containment, and Zero-Trust execution control.

## Dashboard Preview

### Live System and Network Telemetry
![Live Dashboard](docs/en/dashboard-en.png)

### Security Alerts
![Security Alerts](docs/en/alerts-en.png)

### Historical Telemetry
![Historical Usage](docs/en/history-en.png)
### Defence Menu
![Defence Menu](docs/en/defence-en.png)

### LAN Access
![LAN](docs/en/phone-en.png)

## Architecture

Sentinel Monitor runs as two cooperating processes:

```text
+---------------------------+        HTTP metrics + security events        +---------------------------+
|  C++ Endpoint Agent       | -------------------------------------------> |  Go HTTPS Service         |
|  127.0.0.1:9090           | <------------------------------------------- |  127.0.0.1:8081 (agent)   |
|  ETW / WFP / WMI / WinAPI |   token-protected control + blacklist sync    |  0.0.0.0:8080 (HTTPS/WSS) |
+---------------------------+                                                +-------------+-------------+
                                                                                           |
                                                                                  HTTPS + WebSocket
                                                                                           |
                                                                                 +---------v---------+
                                                                                 | Web Dashboard     |
                                                                                 | SQLite + Analyzer |
                                                                                 +-------------------+
```

- **C++ endpoint agent (`cpp-agent`)**: collects per-process and system telemetry, enforces Active Defense policies, and reports structured security events to the Go service.
- **Go service (`go-service`)**: exposes the authenticated HTTPS dashboard and WebSocket stream, validates the 15-field metrics contract, runs alert and threat-intelligence analysis, persists history in SQLite, and relays token-protected control commands to the agent.
- **Embedded web dashboard**: self-contained HTML, CSS, and JavaScript assets compiled into the Go binary; no Node.js runtime or external web server is required.

The metrics contract is defined in `contracts/metrics.schema.json`, including per-process disk I/O, system disk usage, and the nullable CPU temperature field.

## Quick Start: Setup and Launch

### One-Click Installation with `SentinelSetup.exe`

`SentinelSetup.exe` provides the recommended installation path for Windows 10/11.

1. Keep `SentinelSetup.exe` alongside `monitor.exe` and `cpp-agent.exe` (or within the same project tree).
2. Run `SentinelSetup.exe` and approve the Windows Administrator (UAC) prompt.
3. Confirm installation to `C:\Program Files\SentinelEDR`. The installer copies the launcher, Go service, and C++ agent, creates a **Sentinel Monitor** Desktop shortcut, and starts the installed `SentinelLauncher.exe`.
4. Complete the first-run credential prompt. The launcher provisions security material, starts both services, and opens `https://localhost:8080` when the HTTPS health check passes.

No PowerShell, Python, or external runtime is required.

### Portable Launch with `SentinelLauncher.exe`

`SentinelLauncher.exe` provides the same secure launch workflow without installing to Program Files.

1. Run `SentinelLauncher.exe` from the directory containing `monitor.exe` and `cpp-agent.exe`, or from the repository root where both binaries are discovered automatically.
2. On first run, enter a username and a password of at least 12 characters.
3. Approve the UAC prompt when the elevated C++ agent starts.
4. Sign in to the dashboard at `https://localhost:8080`.

Subsequent launches reuse the encrypted configuration. Run `SentinelLauncher.exe --configure` to replace the saved username, password, and agent token.

### First-Run Provisioning and Security Flow

The native launcher performs all provisioning automatically:

- **Credential protection**: the username, password, and generated 64-character hexadecimal `SENTINEL_AGENT_TOKEN` are encrypted with Windows DPAPI in `%LOCALAPPDATA%\SentinelEDR\config.dat`.
- **Certificate lifecycle**: a local certificate authority is created or reused under `%LOCALAPPDATA%\KasaLocalCA`, and a server certificate covering `localhost`, the computer name, loopback addresses, and current local IP addresses is generated under `%LOCALAPPDATA%\SentinelEDR\certs`.
- **Trust establishment**: the CA is added to the current user's Windows trusted root store with `certutil`; no PowerShell is invoked.
- **Controlled startup**: the Go service starts hidden at `HIGH` priority, the C++ agent starts elevated through UAC at `HIGH` priority, and both receive the same agent token through the inherited environment.
- **Readiness verification**: the launcher waits for `https://localhost:8080/healthz` over TLS using the local CA before opening the browser.

### Runtime Locations

| Path | Purpose |
|---|---|
| `C:\Program Files\SentinelEDR\` | Installed launcher, monitor, and agent binaries |
| `%LOCALAPPDATA%\SentinelEDR\config.dat` | DPAPI-encrypted credentials and agent token |
| `%LOCALAPPDATA%\SentinelEDR\certs\` | Server certificate and private key |
| `%LOCALAPPDATA%\SentinelEDR\monitor.db` | SQLite telemetry, alerts, security events, and whitelist |
| `%LOCALAPPDATA%\SentinelEDR\monitor.log` | Go service runtime log |
| `%LOCALAPPDATA%\KasaLocalCA\` | Local CA certificate and private signing key |

## Telemetry and Metrics

The agent sends one structured metrics object per process every second to the Go service on `127.0.0.1:8081/api/metrics`. The service validates every field against the strict 17-field contract before live distribution, alert evaluation, and per-minute aggregation.

### Live Process Telemetry

- Per-process CPU utilization and working-set memory.
- Per-process upload and download rates from Kernel ETW network accounting.
- Remote IP addresses and IP/port endpoints, with provider labels for known public DNS and Microsoft Azure ranges.
- **Per-process Disk I/O**: `disk_read_bytes_per_sec` and `disk_write_bytes_per_sec`, calculated from process I/O counter deltas.

### System Health Metrics

- **System CPU and memory**: aggregate CPU percentage and total physical memory in MiB.
- **System disk usage**: `system_disk_percent` reports used capacity percentage on the Windows system drive.
- **System disk I/O**: `system_disk_read_bytes_per_sec` and `system_disk_write_bytes_per_sec` report total physical disk throughput from Windows PDH counters `\PhysicalDisk(_Total)\Disk Read Bytes/sec` and `\PhysicalDisk(_Total)\Disk Write Bytes/sec`.
- **CPU temperature**: `cpu_temperature_c` prioritizes LibreHardwareMonitor/OpenHardwareMonitor WMI CPU sensors, then Windows thermal-zone performance counters (selecting the hottest active zone), and finally falls back to `MSAcpi_ThermalZoneTemperature`. Systems without a compatible sensor report `null` in JSON and `N/A` in the dashboard; this does not affect other telemetry.

### Persistence, History, and Export

- Live metrics stream to the dashboard over WebSocket and are not written to disk.
- Per-minute summaries are persisted to SQLite with disk read/write averages, system disk percentage, and nullable average CPU temperature.
- The History view groups samples by application and minute, supports PID/application/time filters, and exports visible filtered records as JSON or CSV.
- Retention defaults to 90 days (`MONITOR_RETENTION_DAYS`), with scheduled pruning, SQLite vacuum, and WAL truncation.

## Active Defense Modules

### WFP Real-Time Network & DNS Shield

The agent enforces network policy at the Windows Filtering Platform (WFP) ALE Connect layers for IPv4 and IPv6.

- **Blacklist enforcement**: configured blocked IP addresses, blocked ports, and synchronized domain indicators are converted into WFP block filters.
- **DNS monitoring and containment**: an ETW `Microsoft-Windows-DNS-Client` session observes DNS queries (event ID 3008), matches blocked domains and subdomains, resolves the destination, installs IPv4/IPv6 block filters, and emits a `BLOCKED_NETWORK` security event.
- **Threat-intelligence synchronization**: the Go service periodically pushes a versioned `BlacklistSync` snapshot containing domains, IPs, blocked ports, and whitelisted hashes to the agent.
- **Automatic process network isolation**: detected ransomware processes are blocked at the application-ID layer for both IPv4 and IPv6.
- **Event correlation**: WFP classify-drop events generated by Sentinel filters are matched back to the responsible process and displayed in the Active Defense view and desktop notifications.

### Anti-Ransomware Honeypot, Canary & Entropy Shield

The agent deploys canary documents in the user's Desktop, Documents, and Pictures folders to detect destructive file activity early.

- **Canary files**: randomized `.sentinel_canary_<hex>.docx` and `.pdf` files are created and monitored with directory change notifications plus periodic integrity checks.
- **Trigger conditions**: `CANARY_MODIFIED` for any change to a canary, `ENTROPY_SPIKE` when Shannon entropy reaches or exceeds 7.2 and rises sharply from baseline, and `MASS_MODIFICATION` when at least eight distinct files are modified within a five-second window.
- **Containment**: the agent identifies the most recently started suspicious process, suspends it, applies WFP network isolation, emits a `RANSOMWARE_SUSPENDED` event, and raises a desktop notification.
- **Operator response**: the suspended process can be terminated or resumed from the Active Defense dashboard.

### Zero-Trust Execution & Authenticode Guard

The agent continuously evaluates new process creation and executable image loads using ETW process and image-load events.

- **Authenticode verification**: executable and module signatures are validated with WinVerifyTrust and classified as `VALID`, `UNSIGNED`, `INVALID`, `UNTRUSTED`, or `VERIFICATION_ERROR`.
- **Risk inspection**: SHA-256 hashing, PE header anomaly checks, high-risk user-writable path detection, parent-process risk, and unsigned module loading in high-risk locations contribute to the decision.
- **Default-deny execution**: suspicious unsigned, invalidly signed, anomalous, or high-risk-path processes are suspended before they can operate and reported as `ZERO_TRUST_SUSPICIOUS_EXECUTION` with a unique approval ID.
- **Decision workflow**: an operator can **Allow** (resume the process) or **Deny** (terminate the process). Decisions are recorded as `ZERO_TRUST_DECISION` events.
- **Whitelist reputation**: SHA-256 hashes stored in the persistent execution whitelist are synchronized to the agent. Future executions matching a whitelisted hash are approved automatically.
- **Process control safety**: suspend, resume, and terminate operations revalidate PID-to-executable identity, reject PID 4 and below, refuse protected Windows paths, and require the shared `SENTINEL_AGENT_TOKEN`.

### Quarantine and Execution Whitelist

- **Quarantine** isolates a suspicious process by installing WFP application block filters for its executable across IPv4 and IPv6, then suspends it. Because enforcement is tied to executable identity, the process cannot communicate with local or remote networks while contained.
- **Execution whitelist** persists SHA-256 hashes, process names, paths, and timestamps in SQLite. Whitelisted binaries are synchronized to the agent, bypass future Zero-Trust suspension, and are automatically approved when previously suspended. Entries can be reviewed and removed from the Active Defense view.

### Alerting and Threat Correlation

- Threshold, anomaly, data-exfiltration, blocked-destination, and threat-intelligence rules run in the Go analyzer.
- Alerts are stored immediately, pushed to the agent over `127.0.0.1:9090/alert` for desktop notification, and broadcast over WebSocket.
- Repeated alerts for the same application are suppressed for a configurable cooldown period.
- Structured security events are persisted in SQLite and correlated with the live process snapshot and Active Defense panels.

## Embedded Security Dashboard

The dashboard is fully embedded in the Go service and includes:

- **Live Monitoring**: system metric cards for CPU, RAM, download/upload speed, system disk usage, and CPU temperature; a grouped process table with CPU, RAM, network, disk read/write, remote IPs, and sorting/search.
- **Usage History**: per-minute application summaries with disk read/write averages and temperature, plus JSON/CSV export.
- **Security Alerts**: active alerts with application, PID, severity, rule, and remote destinations.
- **Active Defense**: pending Zero-Trust approvals, ransomware suspensions, blocked network connections, recent execution decisions, and whitelist management.
- **Phone QR**: generates a local QR code for an authenticated session using a selected private LAN address; no third-party service receives the address.

## Network Ports and Security Model

| Port | Binding | Protocol | Purpose |
|---|---|---|---|
| `8080` | `0.0.0.0` | HTTPS + WSS | Authenticated dashboard, APIs, and live WebSocket stream |
| `8081` | `127.0.0.1` | HTTP | Loopback-only agent metrics and security-event ingestion |
| `9090` | `127.0.0.1` | HTTP | Loopback-only token-protected agent control and blacklist sync |

- Dashboard sessions use HttpOnly, SameSite=Strict, Secure cookies.
- Control commands are relayed through the Go service and require the same 64-character `SENTINEL_AGENT_TOKEN` in both processes.
- A token mismatch returns HTTP 502 from the Go API and HTTP 401 from the agent; protected-process refusal returns HTTP 403.
- The metrics and security-event endpoints reject non-loopback requests.
- The generated CA is trusted only for the current Windows user. Other devices must import `%LOCALAPPDATA%\KasaLocalCA\root.cer`. Restrict port 8080 with Windows Firewall and never expose it to the public internet.

## Requirements

- Windows 10 or Windows 11 (x64).
- Administrator privileges for full Active Defense: Kernel ETW session, WFP filters, and process control.
- No PowerShell, Python, Node.js, or external runtime is required to install or run the launcher.
- For source builds: Go 1.22+, CMake 3.20+, and Visual Studio C++ Build Tools or MinGW-w64 with the Windows SDK.

## Developer Guide: Build from Source

All build commands are intended for developers. End users should use `SentinelSetup.exe` or `SentinelLauncher.exe`.

### Build the Go Service and Native Launcher

Run from `go-service/`:

```powershell
go test ./...
go vet ./...
go build ./cmd/monitor
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
```

After editing embedded dashboard assets under `go-service/internal/httpapi/web/`, rebuild `monitor.exe` so the `go:embed` bundle is updated.

### Build the C++ Agent

Run from the repository root:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build -DCMAKE_BUILD_TYPE=Release
cmake --build .\cpp-agent\build --config Release
```

With Visual Studio multi-config generators, configure without `-DCMAKE_BUILD_TYPE=Release` and pass `--config Release` to the build command. With Ninja, configure with `-DCMAKE_BUILD_TYPE=Release` and omit `--config`. If an existing CMake cache references a different absolute path, use a fresh build directory.

### Build Outputs

- `go-service/monitor.exe`: Go HTTPS service with embedded dashboard.
- `cpp-agent/build/bin/cpp-agent.exe` or `cpp-agent/build/cpp-agent.exe` depending on generator: C++ endpoint agent.
- `SentinelLauncher.exe`: portable launcher and provisioner.
- `SentinelSetup.exe`: setup-branded copy of the launcher with the optional Program Files installation prompt.

### Repository Layout

| Path | Description |
|---|---|
| `go-service/` | Go service, embedded dashboard, launcher, and tests |
| `cpp-agent/` | C++17 agent, Active Defense modules, and CMake configuration |
| `contracts/metrics.schema.json` | Source-of-truth JSON contract for metrics, events, control commands, and blacklist sync |
| `sertificate/` | Legacy certificate tooling kept for compatibility; not used by the native launcher |

Detailed service configuration, API endpoints, and WebSocket message contracts are documented in [`go-service/README.md`](go-service/README.md).

## Operational Notes and Limitations

- **Measurement variance**: CPU/RAM readings can differ slightly from Task Manager due to one-second sampling alignment and protected-process access restrictions.
- **Short-lived processes**: processes that start and exit between polling intervals may be absent from snapshots.
- **Temperature availability**: virtual machines and desktops without a compatible ACPI thermal zone report `null`/`N/A`.
- **Administrator requirement**: Kernel ETW network accounting, WFP enforcement, and process suspension/termination require an elevated agent.
- **Port conflicts**: the launcher refuses to start if ports 8080 or 9090 are already in use; stop existing service or agent processes first.
- **Certificate changes**: if local CA files are removed or regenerated, re-import `root.cer` on any LAN client devices.

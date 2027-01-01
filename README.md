**Language:** English | [Türkçe](README.tr.md)

# Sentinel Monitor

Sentinel Monitor is a local-first Windows endpoint security and telemetry platform. It combines a C++17 endpoint agent with a Go HTTPS service to deliver live process visibility, historical system telemetry, real-time network and DNS enforcement, ransomware behavior containment, and Zero-Trust execution control. A hybrid terminal client (`sentinel-cli`) provides an interactive TUI and one-shot commands, and can either attach to the running monitor service or start a lightweight standalone runtime without the web dashboard.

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

In its standard mode, Sentinel Monitor runs as two cooperating processes:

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
- **Go service (`go-service`)**: exposes the authenticated HTTPS dashboard and WebSocket stream, validates the 17-field metrics contract, runs alert and threat-intelligence analysis, persists history in SQLite, relays token-protected control commands to the agent, and hosts the plugin registry and declarative plugin UI API.
- **Terminal client (`sentinel-cli`)**: hybrid Windows CLI. It reads credential hints from the launcher's DPAPI configuration, prompts for and verifies credentials in the terminal, and probes `GET /healthz` on the configured monitor URL. If the monitor service is reachable it connects remotely over HTTPS and WebSocket; otherwise it starts a standalone local runtime at `127.0.0.1:8081` (API, WebSocket and plugin endpoints only, no web dashboard) with the same analyzer, SQLite database and agent/plugin supervision. In standalone mode it also starts `cpp-agent.exe` and the plugins next to the executable, and stops the processes it owns on exit.
- **Embedded web dashboard**: self-contained HTML, CSS, and JavaScript assets compiled into the Go binary; no Node.js runtime or external web server is required. Dashboard sessions are served on port 8080; standalone CLI mode does not open or serve the dashboard.
- **External plugins**: independent executables placed in the `plugins/` folder next to the launcher/installed monitor; they register over loopback with the shared agent token and declare their dashboard tab, cards, table, and actions as JSON.

The metrics contract is defined in `contracts/metrics.schema.json`, including per-process disk I/O, system disk usage, and the nullable CPU temperature field. The plugin contract is defined in `contracts/plugin.schema.json`.

## Quick Start: Setup and Launch

### One-Click Installation with `SentinelSetup.exe`

`SentinelSetup.exe` provides the recommended installation path for Windows 10/11.

1. Keep `SentinelSetup.exe` alongside `monitor.exe` and `cpp-agent.exe` (or within the same project tree).
2. Run `SentinelSetup.exe` and approve the Windows Administrator (UAC) prompt.
3. Confirm installation to `C:\Program Files\SentinelEDR`. The installer copies the launcher, Go service, C++ agent, `sentinel-cli.exe` when present, and any executables in the `plugins/` folder; adds the install directory to the current user's `PATH`; creates a **Sentinel Monitor** Desktop shortcut; and starts the installed `SentinelLauncher.exe`.
4. Complete the first-run credential prompt. The launcher provisions security material, starts both services, loads plugins from `plugins/`, and opens `https://localhost:8080` when the HTTPS health check passes.

No PowerShell, Python, or external runtime is required.

### Portable Launch with `SentinelLauncher.exe`

`SentinelLauncher.exe` provides the same secure launch workflow without installing to Program Files.

1. Run `SentinelLauncher.exe` from the directory containing `monitor.exe` and `cpp-agent.exe`, or from the repository root where both binaries are discovered automatically.
2. On first run, enter a username and a password of at least 12 characters.
3. Approve the UAC prompt when the elevated C++ agent starts.
4. Sign in to the dashboard at `https://localhost:8080`.

Subsequent launches reuse the encrypted configuration. Run `SentinelLauncher.exe --configure` to replace the saved username, password, and agent token. The launcher stays in the foreground as a supervisor: press `Ctrl+C` or close the monitor process to stop the Go service and all plugin processes together. Any `.exe` files in the `plugins/` folder next to the launcher (or next to the installed `monitor.exe`) are started automatically.

Portable mode does not add `sentinel-cli.exe` to `PATH`; run it from its directory or use the installed setup. If `sentinel-cli.exe` is missing during installation, the installer prints a warning and continues without the terminal client.

### Terminal Client and Standalone Mode (`sentinel-cli.exe`)

`sentinel-cli.exe` shares the saved launcher configuration and provides both interactive and one-shot access to Sentinel Monitor:

```powershell
sentinel-cli [tui] [--base-url URL] [--limit N]   # interactive TUI (default)
sentinel-cli status [--base-url URL] [--limit N]  # one-shot summary
sentinel-cli alerts [--base-url URL] [--limit N]  # one-shot alert list
sentinel-cli --help
```

- **Credential verification**: the CLI loads `%LOCALAPPDATA%\SentinelEDR\config.dat` for username/password hints, displays `Username [<saved user>]:` (press Enter to accept the saved name), and reads the password with masked console input. Up to three attempts are allowed; entered values are compared with the saved configuration using constant-time comparison. The CLI never rewrites `config.dat`; use `SentinelLauncher.exe --configure` to change credentials or the agent token.
- **Automatic mode selection**: the default base URL is `https://localhost:8080`, using the local CA at `%LOCALAPPDATA%\KasaLocalCA\root.cer` when present. Before starting, the CLI sends `GET <base-url>/healthz` with a 1.5-second timeout. HTTP 200 selects **REMOTE** mode; any failure selects **STANDALONE** mode. Invalid base URLs fail immediately instead of falling back; override the URL with `--base-url` or `--url`.
- **Remote mode**: logs in to the existing monitor service with the saved credentials, uses the HTTPS REST API and WebSocket stream, and requires no browser dashboard to be open. It does not start or stop the service, agent, or plugins.
- **Standalone mode**: starts an in-process Go runtime on `127.0.0.1:8081` that serves authentication, APIs, WebSocket, health checks, and plugin endpoints, but no dashboard (`/` returns HTTP 404). It uses the shared `%LOCALAPPDATA%\SentinelEDR\monitor.db` and the same analyzer, retention, plugin registry, and token-protected control flow. If `127.0.0.1:9090` is free, it starts `cpp-agent.exe` hidden, requesting UAC elevation when needed; if a local agent is already listening on 9090, the CLI reuses it and leaves it running. Plugins directly under `plugins/` next to `sentinel-cli.exe` are SHA-256 whitelisted, assigned free loopback ports from `9101`, and started hidden with the same environment variables and logs. On `q`, `Ctrl+C`, or normal command completion, the CLI stops plugins and the agent it owns, shuts down the runtime, and closes SQLite. `127.0.0.1:8081` must be free for standalone mode.
- **Mode visibility**: `sentinel-cli status` prints `Mode: REMOTE` or `Mode: STANDALONE`, and the TUI header shows a `REMOTE` or `STANDALONE` badge.
- **Commands and options**: `tui` is the default and opens four tabs (Processes, Alerts, Active Defense, Plugins) with `1`-`4`/`Tab` switching, arrow/page navigation, `/` filtering, `r` refresh, `?` help, and `q` quit. Process actions are `K` terminate, `S` suspend, `U` resume, `X` quarantine; Defense actions are `A` allow, `D` deny, `W` whitelist, `K` terminate; plugin actions are selected with arrows or `[`/`]` and run with Enter. `status` prints user, mode, service URL, capabilities, pending approvals, whitelist and plugin state; `alerts` combines persisted alert history with live security events. `--limit` controls history/event query size (default 300, maximum 1000). The TUI requires an interactive Windows terminal.

### First-Run Provisioning and Security Flow

The native launcher performs all provisioning automatically:

- **Credential protection**: the username, password, and generated 64-character hexadecimal `SENTINEL_AGENT_TOKEN` are encrypted with Windows DPAPI in `%LOCALAPPDATA%\SentinelEDR\config.dat`. The agent resolves its token from `SENTINEL_AGENT_TOKEN` when present and otherwise decrypts the saved `agent_token` from the same DPAPI configuration.
- **Certificate lifecycle**: a local certificate authority is created or reused under `%LOCALAPPDATA%\KasaLocalCA`, and a server certificate covering `localhost`, the computer name, loopback addresses, and current local IP addresses is generated under `%LOCALAPPDATA%\SentinelEDR\certs`.
- **Trust establishment**: the CA is added to the current user's Windows trusted root store with `certutil`; no PowerShell is invoked.
- **Controlled startup**: the Go service starts hidden at `HIGH` priority, the C++ agent starts elevated through UAC at `HIGH` priority, and both receive the same agent token through the inherited environment.
- **Readiness verification**: the launcher waits for `https://localhost:8080/healthz` over TLS using the local CA before opening the browser.
- **Plugin supervision**: after the health check passes, every `.exe` directly under `plugins/` is hashed (SHA-256), added to the SQLite execution whitelist, assigned a free loopback port starting at `127.0.0.1:9101`, and started hidden with `SENTINEL_CORE_URL`, `SENTINEL_AGENT_TOKEN`, and `SENTINEL_PLUGIN_PORT` in its environment. Plugin output is appended to `plugin-<name>.log`, and every plugin process is terminated when the monitor exits or the launcher receives `Ctrl+C`.

### Runtime Locations

| Path | Purpose |
|---|---|
| `C:\Program Files\SentinelEDR\` | Installed launcher, monitor, agent, and optional `sentinel-cli.exe` binaries |
| `C:\Program Files\SentinelEDR\plugins\` | Installed external plugin executables (`*.exe`) |
| `plugins\` (portable) | External plugin executables discovered by the launcher or standalone CLI |
| `%LOCALAPPDATA%\SentinelEDR\config.dat` | DPAPI-encrypted credentials and agent token, shared by the launcher and CLI |
| `%LOCALAPPDATA%\SentinelEDR\certs\` | Server certificate and private key |
| `%LOCALAPPDATA%\SentinelEDR\monitor.db` | SQLite telemetry, alerts, security events, and whitelist, shared by the service and standalone CLI |
| `%LOCALAPPDATA%\SentinelEDR\monitor.log` | Go service runtime log |
| `%LOCALAPPDATA%\SentinelEDR\cpp-agent.log` | Output log of an agent started by `sentinel-cli` standalone mode |
| `%LOCALAPPDATA%\SentinelEDR\plugin-<name>.log` | Standard output and error log for each started plugin |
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
- **CPU temperature**: `cpu_temperature_c` prioritizes LibreHardwareMonitor/OpenHardwareMonitor WMI CPU sensors, then Windows thermal-zone performance counters (selecting the hottest active zone), and finally falls back to `MSAcpi_ThermalZoneTemperature`. Valid readings are exponentially smoothed across samples (25% new reading, 75% previous) to reduce jitter. Systems without a compatible sensor report `null` in JSON and `N/A` in the dashboard; this does not affect other telemetry.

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
- **Decision workflow**: an operator can **Allow** (resume the process) or **Deny** (terminate the process). Decisions are recorded as `ZERO_TRUST_DECISION` events. If the suspended process has already exited, allowing or denying its approval resolves it as a `DENIED`/terminated decision instead of leaving a stale pending entry.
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

## Plugin Extensions

Sentinel Monitor supports external plugins as standalone executables that integrate without recompiling the agent or monitor.

- **Discovery and trust**: the launcher or the standalone `sentinel-cli` runtime scans the top-level `plugins/` folder for `.exe` files, records each SHA-256 hash in the SQLite execution whitelist, injects `SENTINEL_CORE_URL=http://127.0.0.1:8081`, the shared `SENTINEL_AGENT_TOKEN`, and `SENTINEL_PLUGIN_PORT` (from `9101`), and starts each plugin hidden. Plugin processes are killed when the supervising launcher/standalone runtime stops or receives `Ctrl+C`.
- **Loopback-only plugin API**: plugins call `POST /api/plugins/register`, `/api/plugins/heartbeat`, `/api/plugins/data`, and `/api/plugins/alert` on `127.0.0.1:8081` with `X-Sentinel-Token` (or `X-Agent-Token`) set to the shared agent token. Non-loopback requests are rejected with HTTP 403 and missing/invalid tokens with HTTP 401.
- **Declarative dashboard schema**: registration declares the tab title, icon, metric cards, optional searchable/filterable table, and action buttons with English (`en`) and Turkish (`tr`) labels or plain strings. The contract is documented in `contracts/plugin.schema.json`; data values for undeclared cards or columns are rejected.
- **Live state and alerts**: the Go service tracks plugin heartbeats (30-second TTL, then `offline`), stores the latest cards/rows, and broadcasts `plugin_update` and `plugin_alert` WebSocket messages. Plugin alerts are persisted in the alert history, relayed to the C++ agent for desktop notification, and shown in the Security Alerts view.
- **Secure action proxy**: dashboard actions call `POST /api/ui/plugins/{plugin_id}/action/{action_id}` with an authenticated session; the Go service forwards them to the plugin's loopback `control_url` at `/action/{action_id}` with the shared token, a 10-second timeout, and no redirects.
- **Sample plugin**: `go-service/cmd/sample-plugin` reports logical drive capacity, free space, usage percentage, and per-volume status, and exposes **Refresh** and confirmable **Run scan** actions. Build it to `plugins/sample-plugin.exe` to see a complete plugin tab in the dashboard.

## Embedded Security Dashboard

The dashboard is fully embedded in the Go service and includes:

- **Live Monitoring**: system metric cards for CPU, RAM, download/upload speed, system disk usage, and CPU temperature; a grouped process table with CPU, RAM, network, disk read/write, remote IPs, and sorting/search.
- **Usage History**: per-minute application summaries with disk read/write averages and temperature, plus JSON/CSV export.
- **Security Alerts**: active alerts with application, PID, severity, rule, and remote destinations.
- **Active Defense**: pending Zero-Trust approvals, ransomware suspensions, blocked network connections, recent execution decisions, and whitelist management.
- **Plugins**: a Plugins sidebar section is generated from registered plugins; each tab renders the plugin's localized cards, table (with search and declared filters), online/offline state, and action buttons with confirmation prompts.
- **Phone QR**: generates a local QR code for an authenticated session using a selected private LAN address; no third-party service receives the address.

## Network Ports and Security Model

| Port | Binding | Protocol | Purpose |
|---|---|---|---|
| `8080` | `0.0.0.0` | HTTPS + WSS | Authenticated dashboard, APIs, and live WebSocket stream served by `monitor.exe`; not opened by `sentinel-cli` standalone mode |
| `8081` | `127.0.0.1` | HTTP | Loopback-only API and ingestion listener hosted by `monitor.exe` or the standalone CLI runtime: agent metrics/security events, plugin endpoints, sessions/WebSocket; serves no web dashboard in standalone mode |
| `9090` | `127.0.0.1` | HTTP | Loopback-only token-protected agent control and blacklist sync |
| `9101+` | `127.0.0.1` | HTTP | Loopback-only plugin action endpoints (`control_url`), one port per plugin |

- Dashboard sessions use HttpOnly, SameSite=Strict, Secure cookies. The `sentinel-cli` standalone runtime serves only loopback HTTP, has no dashboard, disables the `Secure` session-cookie flag, and relies on the loopback binding plus terminal credential verification.
- Control commands are relayed through the Go service and require the same 64-character `SENTINEL_AGENT_TOKEN` in both processes; the agent prefers its environment variable and falls back to the DPAPI-saved token.
- A token mismatch returns HTTP 502 from the Go API and HTTP 401 from the agent; protected-process refusal returns HTTP 403.
- The metrics, security-event, and plugin API endpoints reject non-loopback requests; plugin registration, data, heartbeats, alerts, and action proxying also require the shared agent token.
- The generated CA is trusted only for the current Windows user. Other devices must import `%LOCALAPPDATA%\KasaLocalCA\root.cer`. Restrict port 8080 with Windows Firewall and never expose it to the public internet.

## Requirements

- Windows 10 or Windows 11 (x64).
- Administrator privileges for full Active Defense: Kernel ETW session, WFP filters, and process control.
- No PowerShell, Python, Node.js, or external runtime is required to install or run the launcher.
- An interactive terminal is required for the `sentinel-cli` TUI and for masked credential prompts.
- For source builds: Go 1.22+, CMake 3.20+, and Visual Studio C++ Build Tools or MinGW-w64 with the Windows SDK.

## Developer Guide: Build from Source

All build commands are intended for developers. End users should use `SentinelSetup.exe` or `SentinelLauncher.exe`.

### Build the Go Service and Native Launcher

Run from `go-service/`:

```powershell
go test ./...
go vet ./...
go build ./cmd/monitor
go build -o ..\sentinel-cli.exe ./cmd/sentinel-cli
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
go build -o ..\plugins\sample-plugin.exe ./cmd/sample-plugin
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
- `sentinel-cli.exe`: hybrid terminal client with remote and standalone modes.
- `cpp-agent/build/bin/cpp-agent.exe` or `cpp-agent/build/cpp-agent.exe` depending on generator: C++ endpoint agent.
- `SentinelLauncher.exe`: portable launcher and provisioner; installed copies include `sentinel-cli.exe` when it exists next to the launcher.
- `SentinelSetup.exe`: setup-branded copy of the launcher with the optional Program Files installation prompt.
- `plugins/sample-plugin.exe`: optional reference plugin reporting logical drive health (placeholder tabs appear once started by the launcher).

### Repository Layout

| Path | Description |
|---|---|
| `go-service/` | Go service, embedded dashboard, terminal client (`cmd/sentinel-cli`), launcher, sample plugin, and tests |
| `cpp-agent/` | C++17 agent, Active Defense modules, and CMake configuration |
| `contracts/metrics.schema.json` | Source-of-truth JSON contract for metrics, events, control commands, and blacklist sync |
| `contracts/plugin.schema.json` | Source-of-truth JSON contract for plugin registration, data, heartbeats, alerts, and actions |
| `plugins/` | Optional plugin executables (`*.exe`) discovered by the launcher |
| `assets/sentinel.ico` | Shared application icon embedded in all Windows executables |
| `go-service/tools/genicon/` | Generator source for the shared Sentinel icon |
| `sertificate/` | Legacy certificate tooling kept for compatibility; not used by the native launcher |

Detailed service configuration, API endpoints, and WebSocket message contracts are documented in [`go-service/README.md`](go-service/README.md).

## Operational Notes and Limitations

- **Measurement variance**: CPU/RAM readings can differ slightly from Task Manager due to one-second sampling alignment and protected-process access restrictions.
- **Short-lived processes**: processes that start and exit between polling intervals may be absent from snapshots.
- **Temperature availability**: virtual machines and desktops without a compatible ACPI thermal zone report `null`/`N/A`.
- **Administrator requirement**: Kernel ETW network accounting, WFP enforcement, and process suspension/termination require an elevated agent.
- **Port conflicts and stale processes**: before launching, the native launcher attempts to terminate existing processes named `monitor.exe` and `cpp-agent.exe`, then refuses to start if ports 8080 or 9090 are still in use by another process. Plugin ports are allocated dynamically from the first free port at or above 9101. `sentinel-cli` standalone mode requires `127.0.0.1:8081` to be free; it reuses an existing agent on 9090 when present and does not terminate an already-running agent.
- **CLI mode selection**: `sentinel-cli` selects remote mode only when `GET /healthz` returns HTTP 200 within 1.5 seconds. If the service is still starting or unreachable, the CLI attempts standalone mode and fails if port 8081 is occupied rather than attaching to an unready service. Use `--base-url` to point at a non-default monitor URL.
- **Standalone process lifecycle**: `sentinel-cli` stops only the agent and plugins it started itself; an already-running agent on 9090 is reused and left running. If UAC elevation for `cpp-agent.exe` is declined, standalone startup fails. Use `q` or `Ctrl+C` for a clean shutdown.
- **Plugin lifecycle**: plugins are not restarted automatically if they crash while the monitor is running; the launcher reports them `offline` after 30 seconds without a heartbeat and restarts them on the next launch. Closing the launcher console window abruptly may leave plugins running; use `Ctrl+C` or stop the monitor process normally for clean shutdown.
- **Certificate changes**: if local CA files are removed or regenerated, re-import `root.cer` on any LAN client devices.

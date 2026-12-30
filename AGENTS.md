# AGENTS.md

Two-process Windows app (Sentinel Monitor): a Go HTTPS dashboard service and a C++ agent that sends metrics every second. There is no root manifest; each component builds independently.

## Layout

- `go-service/`: Go 1.22 module `supheli-aktivite-araci/go-service`; entrypoints `cmd/monitor`, `cmd/launcher` (native one-click Windows launcher/setup and plugin supervisor; no PowerShell or Python), and `cmd/sample-plugin` (reference external plugin reporting logical drive health). All Go commands must run from this directory (default cert paths `../sertificate/certs/...` are relative to it).
- `cpp-agent/`: C++17 Windows-only CMake project, links `winhttp`, `psapi`, `iphlpapi`, `advapi32`, `wbemuuid`, `ws2_32`. No automated tests exist for it.
- `contracts/metrics.schema.json`: source of truth for the 17-field JSON exchanged between C++ and Go, including `system_disk_percent`, system physical disk read/write rates, nullable `cpu_temperature_c`, and per-process disk read/write rates. Keep `cpp-agent/src/http_client.cpp` and `go-service/internal/contract/metrics.go` in sync with it.
- `contracts/plugin.schema.json`: source of truth for external plugin registration, heartbeat, data, alert, and action payloads; keep `go-service/internal/contract/plugin.go`, `go-service/internal/httpapi/plugins.go`, `cmd/sample-plugin`, and dashboard code in sync with it.
- `plugins/`: optional external plugin executables (`*.exe`, gitignored) discovered by the launcher and installed alongside the app.
- `go-service/internal/httpapi/web/`: dashboard assets embedded via `go:embed`; rebuild `monitor.exe` after editing them (Node is not used).
- `sertificate/`: legacy local HTTPS setup tool (`setup_local_https.exe` preferred, `.py` fallback) for `starter.ps1`; the native launcher generates and trusts its own CA/server certificate under `%LOCALAPPDATA%`. Generated certs/keys are gitignored; never commit `.pem`/`.crt`/`.key`.
- `starter.ps1`: legacy PowerShell launcher from repo root; recursively finds newest `monitor.exe`/`cpp-agent.exe`, refuses to start if ports 8080/9090 are in use, requires 64-hex user-level `SENTINEL_AGENT_TOKEN`, and launches both processes high-priority (agent elevated via UAC).

## Commands

```powershell
# Go (from go-service/)
go test ./...
go test ./internal/analyzer -run TestName   # single test/package
go build ./cmd/monitor
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
go build -o ..\plugins\sample-plugin.exe ./cmd/sample-plugin

# C++ (from repo root, Release via generator; Ninja builds ignore --config)
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release

# Run both (preferred native launcher)
.\SentinelLauncher.exe
# Legacy PowerShell alternative
.\starter.ps1
```

`starter.ps1` launches the existing `go-service/monitor.exe`; rebuild it first after Go changes. `cpp-agent/build/` and `cpp-agent/build-verify/` are ignored build dirs.

## Quirks and gotchas

- Go service env: `MONITOR_USERNAME` and `MONITOR_PASSWORD` (min 12 chars) are required at startup; tests cover config parsing without needing them. `MONITOR_RETENTION_DAYS` lives in `config.go` (default 90) though it is absent from the top-level README table.
- Fixed loopback ports: Go metrics listener `127.0.0.1:8081/api/metrics` (plain HTTP), agent alert/terminate server `127.0.0.1:9090`, dashboard HTTPS default `0.0.0.0:8080`.
- Process termination needs the same `SENTINEL_AGENT_TOKEN` in both processes; a mismatch yields Go HTTP 502 / agent 401, refusal of protected processes yields 403. Changing it requires restarting both.
- C++ per-process network byte accounting uses Kernel ETW (`NT Kernel Logger`) and requires Administrator privileges; launchers handle elevation. CPU temperature uses WMI `MSAcpi_ThermalZoneTemperature`; missing sensors yield JSON `null` and UI `N/A`.
- SQLite uses pure-Go `modernc.org/sqlite` (CGO not needed); DB and WAL files (`*.db*`) are ignored. `initialize` migrates legacy `summaries` tables via `ensureColumn`.
- UI, README, scripts, logs, and notifications are English-only, except the dashboard's EN/TR language toggle and plugin-supplied `{en,tr}` labels; keep both language dictionaries updated for new dashboard strings.
- Native launcher stores DPAPI-encrypted credentials in `%LOCALAPPDATA%\SentinelEDR\config.dat`, certificates/logs/DB under `%LOCALAPPDATA%\SentinelEDR`, and trusts the local CA under `%LOCALAPPDATA%\KasaLocalCA` using `certutil` (no PowerShell). The embedded dashboard embeds metric cards with IDs `totalDisk` and `cpuTemperature`; preserve Active Defense element IDs, plugin dashboard IDs (`pluginNavSection`, `pluginNav`, `pluginPanel`, `pluginActions`, `pluginCards`, `pluginTablePanel`, etc.), and API/WebSocket contracts.
- Plugin flow: launcher scans top-level `plugins/*.exe`, SHA-256 whitelists them in SQLite, assigns free loopback ports from 9101, sets `SENTINEL_CORE_URL=http://127.0.0.1:8081`, `SENTINEL_AGENT_TOKEN`, `SENTINEL_PLUGIN_PORT`, logs to `%LOCALAPPDATA%\SentinelEDR\plugin-<name>.log`, and kills plugins when the monitor exits or `Ctrl+C` is received. Plugin endpoints live on both `AgentHandler()` and `Handler()`, require loopback + shared token, and `control_url` must be `http` loopback with explicit port and no path. Heartbeat TTL is 30s; alerts persist with `Rule = PLUGIN:<id>` and relay to the agent. Tests in `internal/httpapi/plugins_test.go` and `cmd/launcher/launcher_test.go` cover this; use `api.plugins.now` fake clock for TTL tests.

# Go monitor service

Run commands from this directory. The SQLite driver is pure Go (CGO disabled
is supported); WebSocket support uses Gorilla WebSocket. The responsive web
dashboard is embedded in the binary with `go:embed`.

```powershell
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "replace-with-a-long-random-password"
go test ./...
go build ./cmd/monitor
.\monitor.exe
```

`MONITOR_USERNAME` and `MONITOR_PASSWORD` are required; the password must be at
least 12 characters. The service listens on `0.0.0.0:8080` by default so other
devices on the LAN can reach the dashboard/API. Open `http://localhost:8080`
locally, or `http://<computer-LAN-IP>:8080` from another device.
`POST /api/metrics` is restricted to loopback clients for the local C++ agent.

The login cookie is HttpOnly and SameSite=Strict. For LAN use, configure
`MONITOR_TLS_CERT` and `MONITOR_TLS_KEY`; without TLS, credentials and cookies
travel over plain HTTP, and the service logs a warning. Restrict access with a
host firewall even when using TLS.

## Endpoints

- `POST /api/login` with `{"username":"...","password":"..."}` sets the session
  cookie.
- `POST /api/logout` invalidates the current session.
- `POST /api/metrics` accepts one object matching
  `../contracts/metrics.schema.json`.
- `GET /ws` requires a session cookie and streams live metric objects.
- `GET /api/history` requires a session cookie and returns `summaries` and
  `alerts`. Optional filters: `pid`, `app_name`, RFC3339 `from`/`to`, and
  `limit` (1-1000).

Summaries are written once per minute. Alerts are stored immediately and sent
to `http://127.0.0.1:9090/alert`. Default rules flag CPU above 85%, upload above
5 MiB per one-second sample, and configured blocked IPs/ports. Ordinary public
IP connections are logged in live/history data but do not trigger alerts.
Repeated alerts for one application are suppressed for 60 seconds.

## Configuration

- `MONITOR_ADDR` (default `0.0.0.0:8080`)
- `MONITOR_DB_PATH` (default `monitor.db`)
- `MONITOR_USERNAME`, `MONITOR_PASSWORD` (required)
- `MONITOR_TLS_CERT`, `MONITOR_TLS_KEY` (set both to enable HTTPS)
- `MONITOR_CPU_THRESHOLD` (default `85`)
- `MONITOR_UPLOAD_THRESHOLD_BYTES` (default `5242880`, bytes per sample)
- `MONITOR_ALERT_COOLDOWN` (default `60s`)
- `MONITOR_BLOCKED_IPS` (optional comma-separated exact IPv4/IPv6 addresses)
- `MONITOR_BLOCKED_PORTS` (optional comma-separated ports from 1 to 65535)

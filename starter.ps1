
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

$token = [Environment]::GetEnvironmentVariable("SENTINEL_AGENT_TOKEN", "User")
if ([string]::IsNullOrWhiteSpace($token) -or $token -notmatch '^[0-9a-fA-F]{64}$') {
    throw "Kullanici ortamindaki SENTINEL_AGENT_TOKEN tam 64 hex karakter olmali."
}
$env:SENTINEL_AGENT_TOKEN = $token

$portsInUse = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in @(8080, 9090) }
if ($portsInUse) {
    $owners = $portsInUse | ForEach-Object { "port $($_.LocalPort), PID $($_.OwningProcess)" }
    throw "Eski servis/ajan calisiyor: $($owners -join '; '). Once bu surecleri kapatin."
}

$service = Join-Path $root "go-service\monitor.exe"
if (-not (Test-Path -LiteralPath $service)) {
    throw "Go servisi bulunamadi: $service"
}

$agent = Get-ChildItem (Join-Path $root "cpp-agent") -Filter cpp-agent.exe -File -Recurse |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $agent) {
    throw "cpp-agent.exe bulunamadi. Once C++ ajanini derleyin."
}

Start-Process -FilePath $service -WorkingDirectory (Join-Path $root "go-service")
Start-Process -FilePath $agent.FullName -Verb RunAs
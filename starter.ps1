
$ErrorActionPreference = "Stop"
try{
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

$service = Get-ChildItem -Path $root -Filter monitor.exe -File -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $service) {
    throw "monitor.exe, starter.ps1 klasoru veya alt klasorlerinde bulunamadi: $root"
}

$agent = Get-ChildItem -Path $root -Filter cpp-agent.exe -File -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $agent) {
    throw "cpp-agent.exe, starter.ps1 klasoru veya alt klasorlerinde bulunamadi: $root"
}

$hasCustomCert = -not [string]::IsNullOrWhiteSpace($env:MONITOR_TLS_CERT_FILE)
$hasCustomKey = -not [string]::IsNullOrWhiteSpace($env:MONITOR_TLS_KEY_FILE)
if ($hasCustomCert -ne $hasCustomKey) {
    throw "MONITOR_TLS_CERT_FILE ve MONITOR_TLS_KEY_FILE birlikte ayarlanmalidir."
}
if (-not $hasCustomCert) {
    $httpsSetupExe = Get-ChildItem -Path $root -Filter setup_local_https.exe -File -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $httpsSetupScript = Get-ChildItem -Path $root -Filter setup_local_https.py -File -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1

    if ($httpsSetupScript) {
        $httpsBaseDirectory = Split-Path -Parent $httpsSetupScript.FullName
    } elseif ($httpsSetupExe -and (Split-Path -Leaf (Split-Path -Parent $httpsSetupExe.FullName)) -eq "dist") {
        $httpsBaseDirectory = Split-Path -Parent (Split-Path -Parent $httpsSetupExe.FullName)
    } elseif ($httpsSetupExe) {
        $httpsBaseDirectory = Split-Path -Parent $httpsSetupExe.FullName
    } else {
        throw "setup_local_https.exe veya setup_local_https.py, starter.ps1 klasoru veya alt klasorlerinde bulunamadi: $root"
    }

    $env:SENTINEL_HTTPS_BASE_DIR = $httpsBaseDirectory
    if ($httpsSetupExe) {
        & $httpsSetupExe.FullName
    } else {
        $pythonLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($pythonLauncher) {
            $pythonPrefix = @("-3")
        } else {
            $pythonLauncher = Get-Command python -ErrorAction SilentlyContinue
            $pythonPrefix = @()
        }
        if (-not $pythonLauncher) {
            throw "Python 3 bulunamadi; setup_local_https.exe kullanin veya Python 3 kurun."
        }
        & $pythonLauncher.Source @pythonPrefix -c "import cryptography"
        if ($LASTEXITCODE -ne 0) {
            throw "Python cryptography paketi eksik. 'py -3 -m pip install cryptography' komutuyla kurun."
        }
        & $pythonLauncher.Source @pythonPrefix $httpsSetupScript.FullName
    }
    if ($LASTEXITCODE -ne 0) {
        throw "HTTPS sertifikasi hazirlanamadi; servis baslatilmadi."
    }
    Remove-Item Env:SENTINEL_HTTPS_BASE_DIR -ErrorAction SilentlyContinue
    $env:MONITOR_TLS_CERT_FILE = Join-Path $httpsBaseDirectory "certs\localhost.crt"
    $env:MONITOR_TLS_KEY_FILE = Join-Path $httpsBaseDirectory "certs\localhost-key.pem"
}
$serviceCommand = 'start "" /HIGH "{0}"' -f $service.FullName
Start-Process -FilePath $env:ComSpec -ArgumentList @('/c', $serviceCommand) -WorkingDirectory (Split-Path -Parent $service.FullName)
$agentCommand = 'start "" /HIGH "{0}"' -f $agent.FullName
Start-Process -FilePath $env:ComSpec -ArgumentList @('/c', $agentCommand) -WorkingDirectory (Split-Path -Parent $agent.FullName) -Verb RunAs
}
catch{
 Write-Host ""
    Write-Host "========== SENTINEL MONITOR HATASI ==========" -ForegroundColor Red
    Write-Host ""
    Write-Host "Hata: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Detay:" -ForegroundColor Cyan
    Write-Host $_.ScriptStackTrace -ForegroundColor Gray
    Write-Host ""
    Write-Host "=============================================" -ForegroundColor Red

    Read-Host "Cikmak icin Enter tusuna basin"
    exit 1
}

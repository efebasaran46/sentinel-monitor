@echo off
title Sentinel Monitor Baslatici

:: 1. Kullanici adi ve sifre (En az 12 karakter olmali)
set MONITOR_TLS_CERT=cert.pem
set MONITOR_TLS_KEY=key.pem

:: 3. Go Servisini baslat
start "Sentinel Web" /min cmd /c "monitor.exe"

:: 4. C++ Ajanini yonetici olarak baslat
powershell -Command "Start-Process 'cpp-agent.exe' -Verb RunAs"

:: 2. Tek seferlik 64 karakterlik rastgele guvenlik tokeni uret ve Go ile C++ arasinda paylas
powershell -NoProfile -Command "$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); $t = [BitConverter]::ToString($b).Replace('-','').ToLowerInvariant(); $env:MONITOR_USERNAME='%MONITOR_USERNAME%'; $env:MONITOR_PASSWORD='%MONITOR_PASSWORD%'; $env:SENTINEL_AGENT_TOKEN=$t; Start-Process '.\monitor.exe' -WindowStyle Minimized; Start-Process '.\cpp-agent.exe' -Verb RunAs"

:: 3. Tarayiciyi HTTP paneline yonlendir
timeout /t 2 >nul
start http://localhost:8080

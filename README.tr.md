# Sentinel Monitor
[English Documentation](README.md)
Windows bilgisayardaki uygulama bazli CPU, RAM ve ag etkinligini izleyen,
uyarilari kaydeden ve canli verileri tarayicida gosteren hibrit bir sistemdir.
Go servisi ve C++ ajani ayri calisir; aralarindaki JSON formati
`contracts/metrics.schema.json` ile tanimlanir. Sozlesmede `remote_ips` yaninda
yasakli hedef denetimi icin `remote_endpoints` IP/port listesi de bulunur.

## Gereksinimler

- Windows 10/11 ve Windows SDK
- CMake 3.20+
- Go 1.22+
- C++ ajanini derlemek icin Visual Studio C++ Build Tools veya MinGW-w64

## Calistirma

### 1. Go servisini baslatin

PowerShell penceresinde:

```powershell
Set-Location .\go-service
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "BURAYA-EN-AZ-12-KARAKTERLI-GUCLU-BIR-PAROLA"
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$token = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
$env:SENTINEL_AGENT_TOKEN = $token
Write-Output "Yukseltilmis ajan penceresine kopyalanacak token: $token"
go test ./...
go build ./cmd/monitor
.\monitor.exe
```

Servis varsayilan olarak duz HTTP ile `0.0.0.0:8080` adresinde dinler ve SQLite
veritabanini calisma dizinindeki `monitor.db` dosyasinda tutar. Yerel erisim icin
`http://localhost:8080`, baska bir cihazdan erisim icin
`http://<bilgisayar-IP-adresi>:8080` adresini acin. C++ ajan metrikleri
yalnizca loopback uzerinde dinleyen `127.0.0.1:8081` adresine HTTP ile gonderir.

**Guvenlik uyarisi:** HTTP; giris bilgilerini, oturum cerezlerini ve izleme
verilerini sifrelemez. Servisi yalnizca guvenilir ozel agda kullanin, 8080
portunu Windows Guvenlik Duvari ile sinirlayin ve internete acmayin/yonlendirici
uzerinden port yonlendirmesi yapmayin.

### 2. C++ ajanini derleyip yonetici olarak calistirin

Ikinci PowerShell penceresinde, proje kok dizininden:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
$env:SENTINEL_AGENT_TOKEN = "GO_SERVISI_PENCERESINDE_YAZDIRILAN_TOKENI_BURAYA_YAPISTIRIN"
$agent = Get-ChildItem .\cpp-agent\build -Filter cpp-agent.exe -Recurse |
    Select-Object -First 1
if (-not $agent) { throw "cpp-agent.exe bulunamadi" }
Start-Process -FilePath $agent.FullName -Verb RunAs
```

UAC yonetici onayini verin. Ajan her saniye metrikleri yerel Go servisine
gonderir; Go tarafindaki esik kurallari uyarilari ajanin
`127.0.0.1:9090/alert` ucuna iletir. Ajanin bu adres ve servis portlari
varsayilanlari `cpp-agent` konfigurasyonundadir. Ayni 64 karakterlik hex
`SENTINEL_AGENT_TOKEN` iki serviste de ayarlandiginda, giris yapmis kullanici
panelden gorunen bir sureci kapatabilir. Ajan PID ve uygulama adini yeniden
dogrular; kendi surecini ve Windows dizinindeki surecleri kapatmayi reddeder.
Gercek kurulumda guclu rastgele bir ortak anahtar kullanin.

### 3. Telefon veya baska bir LAN cihazindan erisim

Bilgisayarin ozel ag IP adresini bulun (`ipconfig`) ve tarayicida
`http://<bilgisayar-IP-adresi>:8080` adresine gidin. Windows Guvenlik Duvari
gelen TCP 8080 erisimini engelliyorsa, yalnizca guvenilir ozel ag icin yonetici
PowerShell'de izin ekleyebilirsiniz:

```powershell
New-NetFirewallRule -DisplayName "Supheli Aktivite Araci" `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8080 -Profile Private
```

## Servisler ve ozellikler

- **C++ ajan (`cpp-agent`)**: yonetici yetkisi kontrolu; surec CPU/RAM ve aktif
  uzak IP/port toplama; Kernel-Network ETW ile PID bazinda ag byte sayimi; WinHTTP
  ile Go servisine metrik gonderimi; masaustu uyarilari ve loopback'te token
  korumali surec kapatma.
- **Go servisi (`go-service`)**: HTTP paneli; loopback `127.0.0.1:8081` metrik
  alicisi; canli WebSocket
  dagitimi; esik/anomali kurallari; dakikalik SQLite ozetleri ve anlik alarm
  kayitlari; oturum acma ve gecmis sorgulama API'si.
- **Gomulu web paneli**: HTML, CSS ve JavaScript Go binary'sine `go:embed` ile
  gomuludur; Node.js veya harici web sunucusu gerekmez. Canli CPU/RAM/ag
  gorunumu, surec arama-siralama, gecmis kullanim ve alarm panelleri sunar.

Web paneli ve API HTTP uzerinden sunulur. Ayrik metrik alicisi yalnizca
loopback'te dinler; `/api/history`, `/api/capabilities`, surec kontrolu ve `/ws` kimlik
dogrulamasi gerektirir. Ozetler her dakika SQLite'a yazilir, canli metrikler
diske kaydedilmez.

## Yapilandirma

Go servisi ortam degiskenleri:

| Degisken | Varsayilan | Amaci |
|---|---|---|
| `MONITOR_ADDR` | `0.0.0.0:8080` | HTTP dinleme adresi |
| `MONITOR_DB_PATH` | `monitor.db` | SQLite dosyasi |
| `MONITOR_USERNAME` | Zorunlu | Giris kullanici adi |
| `MONITOR_PASSWORD` | Zorunlu | En az 12 karakterli parola |
| `SENTINEL_AGENT_TOKEN` | Bos | Ayni 64 karakterlik hex anahtar surec kapatma icin kullanilir |
| `MONITOR_CPU_THRESHOLD` | `85` | CPU alarm esigi (%) |
| `MONITOR_UPLOAD_THRESHOLD_BYTES` | `5242880` | Saniyelik yukleme alarm esigi (5 MiB) |
| `MONITOR_ALERT_COOLDOWN` | `60s` | Ayni uygulama alarm bekleme suresi |
| `MONITOR_BLOCKED_IPS` | Bos | Virgulle ayrilmis yasakli IPv4/IPv6 adresleri |
| `MONITOR_BLOCKED_PORTS` | Bos | Virgulle ayrilmis yasakli portlar (1-65535) |

Tum servis API uc noktalari ve ek ayarlar icin [`go-service/README.md`](go-service/README.md)
dosyasina bakin.

## Gelistirme kontrolleri

Go testleri ve derleme:

```powershell
Set-Location .\go-service
go test ./...
go build ./cmd/monitor
```

C++ derlemesi:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
```
## Bilinen Sınırlamalar ve Ölçüm Hata Payı

- **Örnekleme Zamanı Farkı:** Anlık CPU ve RAM değerleri, 1 saniyelik örnekleme penceresi hizalaması ve korumalı sistem süreçlerindeki işletim sistemi erişim kısıtlamaları nedeniyle Windows Görev Yöneticisi ile küçük sapmalar (hata payı) gösterebilir.
- **Kısa Ömürlü Süreçler:** 1 saniyeden kısa sürede açılıp kapanan süreçler veya yeni kapatılan uygulamaların son ETW ağ paketleri bir sonraki ölçüm turuna gecikmeli yansıyabilir.
- **Yönetici Yetkisi:** Uygulama bazlı ağ veri miktarı ölçümü Windows Çekirdek ETW (`NT Kernel Logger`) oturumu kullandığından C++ ajanının Yönetici (Administrator) yetkisiyle çalıştırılması gerekir.

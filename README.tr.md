# Sentinel Monitor
[English Documentation](README.md)
## Screenshots

### Live System & Network Dashboard
![Live Dashboard](docs/tr/dashboard-tr.png)

### Security Alerts & Rule Triggers
![Security Alerts](docs/tr/alerts-tr.png)

### Historical Usage (SQLite)
![Historical Usage](docs/tr/history-tr.png)

### LAN
![LAN](docs/tr/phone-tr.png)

Windows bilgisayardaki uygulama bazli CPU, RAM ve ag etkinligini izleyen,
uyarilari kaydeden ve canli verileri tarayicida gosteren hibrit bir sistemdir.
Go servisi ve C++ ajani ayri calisir; aralarindaki JSON formati
`contracts/metrics.schema.json` ile tanimlanir. Sozlesmede `remote_ips` yaninda
yasakli hedef denetimi icin `remote_endpoints` IP/port listesi de bulunur.

## Gereksinimler

- Windows 10/11 ve Windows SDK
- CMake 3.20+
- Go 1.22+
- Yalnizca `.py` sertifika kurulum geri donus yolunda Python 3 ve `cryptography` (`py -3 -m pip install cryptography`)
- C++ ajanini derlemek icin Visual Studio C++ Build Tools veya MinGW-w64

## Calistirma
Releases ile birlikte gelen **starter.ps1** dosyasını çalıştırma için kullanabilirsiniz.

### 1. Go servisini baslatin

PowerShell penceresinde:

```powershell
Set-Location .\go-service
$env:MONITOR_USERNAME = "admin"
$env:MONITOR_PASSWORD = "BURAYA-EN-AZ-12-KARAKTERLI-GUCLU-BIR-PAROLA"
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$token = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
# Tokeni Windows kullanici ortamina kalici olarak kaydet.
[Environment]::SetEnvironmentVariable("SENTINEL_AGENT_TOKEN", $token, "User")
# Bu PowerShell oturumunda da ayni degeri hemen kullan.
$env:SENTINEL_AGENT_TOKEN = $token
go test ./...
go build ./cmd/monitor
```

`starter.ps1`, kendi klasorunde ve alt klasorlerinde `monitor.exe`,
`cpp-agent.exe` ve sertifika kurulum aracini arar. Once
`sertificate\dist\setup_local_https.exe` dosyasini kullanir; yoksa
`setup_local_https.py` betigine doner ve Python 3 ile `cryptography` gerektirir.
Kurulum yerel CA'yi `%LOCALAPPDATA%\KasaLocalCA` altinda olusturup mevcut Windows
kullanicisinin guvenilir kok sertifika deposuna ekler; sunucu sertifikasi ve
anahtari `sertificate\certs` altinda olusturulur. Sertifika `localhost`,
bilgisayar adi ve o anki yerel IP adreslerini kapsar. Yerel erisim icin
`https://localhost:8080`, baska cihazdan erisim icin
`https://<bilgisayar-IP-adresi>:8080` adresini acin.

Ilk ziyarette Turkce veya English dilini secin; secim tarayicida saklanir.
Dili daha sonra ust cubuktaki dil dugmesinden degistirebilirsiniz. Giris
yaptiktan sonra **Telefon QR** dugmesine basin, bilgisayarin LAN adresini secin
ve ayni agridaki telefonla QR kodunu tarayin. QR kod Go servisi tarafindan yerel
uretilir ve HTTPS panelini acar.

Bu Windows kullanicisi CA'ye otomatik guvenir. Telefon veya baska bilgisayarda
sertifika uyarisini kaldirmak icin `%LOCALAPPDATA%\KasaLocalCA\root.cer`
dosyasini o cihazin guvenilir kok deposuna ekleyin. CA'nin ozel anahtari olan
`root-key.pem` dosyasini paylasmayin. Sunucu sertifikasi/anahtari Git tarafindan
yok sayilir.

Kendi guvenilir sertifikanizi kullanmak icin launcher'dan once iki dosya yolunu
da ayarlayin; bu durumda Python sertifika kurulumu atlanir:

```powershell
$env:MONITOR_TLS_CERT_FILE = "C:\certs\monitor.crt"
$env:MONITOR_TLS_KEY_FILE = "C:\certs\monitor.key"
```

Iki degisken de birlikte ayarlanmali; sertifika hostname/IP ile eslesmelidir.
C++ ajan metrikleri yalnizca loopback uzerinde
dinleyen `127.0.0.1:8081` adresine HTTP ile gondermeye devam eder.

**Guvenlik uyarisi:** Olusturulan CA yalnizca mevcut Windows kullanicisinda
guvenilirdir; diger istemcilerde `root.cer` dosyasi ayri eklenmelidir. 8080
portunu Windows Guvenlik Duvari ile sinirlayin ve internete acmayin/yonlendirici
uzerinden port yonlendirmesi yapmayin.

### 2. C++ ajanini derleyip servislerle birlikte baslatin

Proje kok dizininde ayni PowerShell penceresinden:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build
cmake --build .\cpp-agent\build --config Release
.\starter.ps1
```

Betik kullanici ortamindaki `SENTINEL_AGENT_TOKEN` degerini Go servisine ve
yukseltilmis ajana aktarir; UAC yonetici onayini verin. `starter.ps1`, Go servisi ve
ajani Windows `HIGH` oncelik sinifiyla baslatir. Betigi proje kok dizininden
calistirin. Onceki Go servisi veya ajan aciksa betik hata
verir; eski surecleri kapatip yeniden deneyin. Ajan her saniye metrikleri yerel
Go servisine gonderir; Go tarafindaki esik kurallari uyarilari ajanin
`127.0.0.1:9090/alert` ucuna iletir. Ayni 64 karakterlik hex
`SENTINEL_AGENT_TOKEN` iki serviste de ayarlandiginda, giris yapmis kullanici
canli surec tablosundaki **Uygulamayi kapat** dugmesini kullanabilir. Dugme,
uygulama adinin altinda listelenen guncel sureclerin tumunu kapatmak icin onay
ister; onaydan sonra her PID Go API uzerinden ajana gonderilir. Bu nedenle bu
islem yalnizca listede gorunen surecleri hedefler. Ajan PID ve uygulama adini
yeniden dogrular; kendi surecini ve Windows dizinindeki surecleri kapatmayi
reddeder. Acik calismalar kaybolabileceginden onay vermeden once uygulamalari
kontrol edin.
Gercek kurulumda guclu rastgele bir ortak anahtar kullanin.
Paneldeki kapatma istegi once Go servisine, oradan C++ ajanina gider; dogrudan
`9090/terminate` icin kullanilan anahtar Go servisindeki anahtari dogrulamaz.
Iki sureci de ayni `SENTINEL_AGENT_TOKEN` ile baslatin ve anahtari degistirince
ikisini de yeniden baslatin. Ajan `401` donerse anahtarlar eslesmiyordur; `403`
korumali bir surecin kapatilmasinin reddedildigini belirtir.

**Token uyusmazligi giderme:** Windows kullanici ortami (`User`) ile acik
PowerShell'in surec ortami (`Process`) farkli degerler tasiyabilir. Degerleri
gostermeden karsilastirin:

```powershell
$userToken = [Environment]::GetEnvironmentVariable("SENTINEL_AGENT_TOKEN", "User")
[pscustomobject]@{
    UserTokenValid = $userToken -match '^[0-9a-fA-F]{64}$'
    ProcessMatchesUser = $env:SENTINEL_AGENT_TOKEN -ceq $userToken
}
```

`starter.ps1` kullanici ortamini kaynak alir. Degiskeni Windows ayarlarindan
degistirdiyseniz acik eski pencereleri/prosesleri kapatin; Go servisini ve ajani
yeniden `.\starter.ps1` ile baslatin. Calisan servis token degisikliklerini
kendiliginden almaz. Ajan `401` veriyorsa Go ve ajan tokenlari farklidir; `403`
ajanin korumali bir sureci reddettigini gosterir. Token degerini loglara veya
ekran goruntulerine koymayin.

### 3. Telefon veya baska bir LAN cihazindan erisim

Telefonu bilgisayarla ayni Wi-Fi/LAN'a baglayin, panele giris yapin ve
**Telefon QR** dugmesini tarayin. Telefon HTTPS sertifikasina guvenmiyorsa
`%LOCALAPPDATA%\KasaLocalCA\root.cer` dosyasini telefonun guvenilir sertifika
deposuna ekleyin. Windows Guvenlik Duvari gelen TCP 8080 erisimini engelliyorsa,
yalnizca guvenilir ozel ag icin yonetici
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
- **Go servisi (`go-service`)**: HTTPS paneli; HTTP loopback `127.0.0.1:8081` metrik
  alicisi; canli WebSocket
  dagitimi; esik/anomali kurallari; dakikalik SQLite ozetleri ve anlik alarm
  kayitlari; oturum acma ve gecmis sorgulama API'si.
- **Gomulu web paneli**: HTML, CSS ve JavaScript Go binary'sine `go:embed` ile
  gomuludur; Node.js veya harici web sunucusu gerekmez. Canli CPU/RAM/ag
  gorunumu, surec arama-siralama, gecmis kullanim ve alarm panelleri sunar.

Web paneli ve API HTTPS uzerinden sunulur. Ayrik HTTP metrik alicisi yalnizca
loopback'te dinler; `/api/history`, `/api/capabilities`, surec kontrolu ve `/ws` kimlik
dogrulamasi gerektirir. Ozetler her dakika SQLite'a yazilir, canli metrikler
diske kaydedilmez.

Canli surec tablosundaki **Uygulamayi kapat** dugmesi, secilen uygulama adiyla
gosterilen sureclerin tamamini kullanici onayindan sonra kapatma istegi gonderir.
Tek bir PID icin API kullaniminda `POST /api/processes/terminate` ucuna
`{"pid":1234,"app_name":"example.exe"}` gonderilir; giris oturumu, surecin
canli listede bulunmasi ve iki serviste ayni `SENTINEL_AGENT_TOKEN` gerekir.

Canli surec tablosu her uygulamayi tek bir kompakt satirda tutar ve PID'leri ile
kaynak toplamlarini birlestirir. Uzak IP adresleri satir yuksekligini
artirmadan kompakt etiketler (chip) halinde gosterilir. Ikiden fazla adres
oldugunda **+N more** dugmesi tam listeyi acar. Bilinen genel DNS ve Microsoft
Azure adresleri saglayici etiketi gosterir. Bir adrese tiklamak, yalnizca
kullanici baglantiyi sectikten sonra ilgili RDAP sorgusunu yeni sekmede acar;
panel IP adreslerini RDAP'a otomatik olarak gondermez.

Kullanim gecmisi ekrani ayni dakika icindeki ayni uygulamaya ait ornekleri
gruplar; boylece birden fazla `steam.exe` gibi ayni calistirilabilir dosya adina
sahip surecler ayri gurultulu satirlar yerine surec sayisiyla birlikte tek bir
uygulama kaynak satiri olarak gosterilir. Filtrelenmis gorunur gecmis verileri
her format icin tek bir dugmeyle JSON veya CSV olarak indirilebilir.


## Yapilandirma

Go servisi ortam degiskenleri:

| Degisken | Varsayilan | Amaci |
|---|---|---|
| `MONITOR_ADDR` | `0.0.0.0:8080` | Panel dinleme adresi |
| `MONITOR_TLS_CERT_FILE` | `../sertificate/certs/localhost.crt` | Istege bagli sertifika dosyasi yolu degisikligi |
| `MONITOR_TLS_KEY_FILE` | `../sertificate/certs/localhost-key.pem` | Istege bagli ozel anahtar dosyasi yolu degisikligi |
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
#Çalıştırma Komutu
Çalıştırmak için **starter.ps1** dosyasını kulllanabilirsiniz.
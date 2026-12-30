**Dil:** [English](README.md) | Türkçe

# Sentinel Monitor

Sentinel Monitor, yerel öncelikli (local-first) bir Windows uç nokta güvenlik ve telemetri platformudur. Canlı süreç görünürlüğü, geçmiş sistem telemetrisi, gerçek zamanlı ağ ve DNS uygulaması, fidye yazılımı (ransomware) davranış kontrolü ve Sıfır Güven (Zero-Trust) çalıştırma denetimi sunmak için C++17 uç nokta aracısını bir Go HTTPS servisiyle birleştirir.

## Kontrol Paneli Önizlemesi

### Canlı Sistem ve Ağ Telemetrisi
![Canlı Kontrol Paneli](docs/tr/dashboard-tr.png)

### Güvenlik Uyarıları
![Güvenlik Uyarıları](docs/tr/alerts-tr.png)

### Geçmiş Telemetri
![Geçmiş Kullanım](docs/tr/history-tr.png)
### Savunma Menüsü
![Savunma Menüsü](docs/tr/defence-tr.png)

### Yerel Ağ Erişimi (LAN)
![Yerel Ağ](docs/tr/phone-tr.png)

## Mimari

Sentinel Monitor, birlikte çalışan iki süreç olarak çalışır:

```text
+---------------------------+        HTTP metrikleri + güvenlik olayları   +---------------------------+
|  C++ Uç Nokta Aracısı     | -------------------------------------------> |  Go HTTPS Servisi         |
|  127.0.0.1:9090           | <------------------------------------------- |  127.0.0.1:8081 (aracı)   |
|  ETW / WFP / WMI / WinAPI |   token korumalı kontrol + kara liste sync   |  0.0.0.0:8080 (HTTPS/WSS) |
+---------------------------+                                                +-------------+-------------+
                                                                                           |
                                                                                  HTTPS + WebSocket
                                                                                           |
                                                                                 +---------v---------+
                                                                                 | Web Kontrol Paneli|
                                                                                 | SQLite + Analizör |
                                                                                 +-------------------+
```

- **C++ uç nokta aracısı (`cpp-agent`)**: süreç bazlı ve sistem geneli telemetriyi toplar, Aktif Savunma politikalarını uygular ve yapılandırılmış güvenlik olaylarını Go servisine bildirir.
- **Go servisi (`go-service`)**: kimlik doğrulamalı HTTPS kontrol panelini ve WebSocket akışını sunar, 17 alanlı metrik sözleşmesini doğrular, uyarı ve tehdit istihbaratı analizini çalıştırır, geçmişi SQLite'ta saklar, token korumalı kontrol komutlarını aracıya iletir ve eklenti kayıt defteri ile bildirimsel eklenti arayüzü API'sini barındırır.
- **Gömülü web kontrol paneli**: Go ikili dosyasına derlenmiş bağımsız HTML, CSS ve JavaScript varlıklarından oluşur; Node.js çalışma zamanı veya harici bir web sunucusu gerektirmez.
- **Harici eklentiler**: başlatıcının (veya kurulu monitor'ün) yanındaki `plugins/` klasörüne konan bağımsız çalıştırılabilir dosyalar; ortak aracı token'ıyla geri döngü üzerinden kayıt olur ve kontrol paneli sekmesini, kartlarını, tablosunu ve aksiyonlarını JSON olarak bildirir.

Metrik sözleşmesi, süreç bazlı disk G/Ç, sistem disk kullanımı ve boş bırakılabilir (nullable) CPU sıcaklığı alanlarını içerecek şekilde `contracts/metrics.schema.json` dosyasında tanımlanır. Eklenti sözleşmesi `contracts/plugin.schema.json` dosyasında tanımlıdır.

## Hızlı Başlangıç: Kurulum ve Çalıştırma

### `SentinelSetup.exe` ile Tek Tıkla Kurulum

`SentinelSetup.exe`, Windows 10/11 için önerilen kurulum yöntemini sunar.

1. `SentinelSetup.exe` dosyasını `monitor.exe` ve `cpp-agent.exe` ile aynı klasörde (veya aynı proje ağacında) tutun.
2. `SentinelSetup.exe` dosyasını çalıştırın ve Windows Yönetici (UAC) istemini onaylayın.
3. `C:\Program Files\SentinelEDR` konumuna kurulumu onaylayın. Kurulum programı başlatıcıyı, Go servisini, C++ aracısını ve `plugins/` klasöründeki çalıştırılabilir dosyaları kopyalar, masaüstüne **Sentinel Monitor** kısayolunu oluşturur ve kurulu `SentinelLauncher.exe` dosyasını başlatır.
4. İlk çalıştırmadaki kimlik bilgisi istemini tamamlayın. Başlatıcı güvenlik materyallerini hazırlar, her iki servisi başlatır, `plugins/` klasöründeki eklentileri yükler ve HTTPS sağlık kontrolü geçtiğinde `https://localhost:8080` adresini açar.

PowerShell, Python veya harici bir çalışma zamanı gerekmez.

### `SentinelLauncher.exe` ile Taşınabilir Başlatma

`SentinelLauncher.exe`, Program Files'a kurulum yapmadan aynı güvenli başlatma akışını sunar.

1. `SentinelLauncher.exe` dosyasını `monitor.exe` ve `cpp-agent.exe` dosyalarının bulunduğu dizinden veya her iki ikili dosyanın otomatik olarak keşfedildiği depo kök dizininden çalıştırın.
2. İlk çalıştırmada bir kullanıcı adı ve en az 12 karakterli bir şifre girin.
3. Yükseltilmiş ayrıcalıklarla çalışan C++ aracısı başladığında UAC istemini onaylayın.
4. `https://localhost:8080` adresindeki kontrol paneline giriş yapın.

Sonraki başlatmalarda şifrelenmiş yapılandırma yeniden kullanılır. Kayıtlı kullanıcı adını, şifreyi ve aracı token'ını değiştirmek için `SentinelLauncher.exe --configure` komutunu çalıştırın. Başlatıcı ön planda denetleyici olarak kalır: `Ctrl+C` tuşuna basmak veya monitor sürecini kapatmak Go servisini ve tüm eklenti süreçlerini birlikte durdurur. Başlatıcının (veya kurulu `monitor.exe` dosyasının) yanındaki `plugins/` klasöründeki tüm `.exe` dosyaları otomatik olarak başlatılır.

### İlk Çalıştırma Hazırlığı ve Güvenlik Akışı

Yerel başlatıcı tüm hazırlık işlemlerini otomatik olarak gerçekleştirir:

- **Kimlik bilgisi koruması**: kullanıcı adı, şifre ve oluşturulan 64 karakterli onaltılık `SENTINEL_AGENT_TOKEN`, Windows DPAPI ile `%LOCALAPPDATA%\SentinelEDR\config.dat` dosyasında şifrelenir.
- **Sertifika yaşam döngüsü**: `%LOCALAPPDATA%\KasaLocalCA` altında yerel bir sertifika otoritesi (CA) oluşturulur veya yeniden kullanılır ve `localhost`, bilgisayar adı, geri döngü (loopback) adresleri ile mevcut yerel IP adreslerini kapsayan bir sunucu sertifikası `%LOCALAPPDATA%\SentinelEDR\certs` altında üretilir.
- **Güven oluşturma**: CA, `certutil` kullanılarak geçerli kullanıcının Windows güvenilen kök sertifika deposuna eklenir; PowerShell çağrılmaz.
- **Kontrollü başlatma**: Go servisi `HIGH` önceliğinde gizli olarak, C++ aracısı ise UAC üzerinden yükseltilmiş ve `HIGH` önceliğinde başlatılır; her ikisi de aynı aracı token'ını devralınan ortam değişkeni üzerinden alır.
- **Hazırlık doğrulaması**: başlatıcı, tarayıcıyı açmadan önce yerel CA'yı kullanarak TLS üzerinden `https://localhost:8080/healthz` yanıtını bekler.
- **Eklenti denetimi**: sağlık kontrolü geçtikten sonra `plugins/` altındaki her `.exe` dosyası SHA-256 ile özetlenir, SQLite çalıştırma beyaz listesine eklenir, `127.0.0.1:9101`den başlayarak boş bir geri döngü portu atanır ve ortamında `SENTINEL_CORE_URL`, `SENTINEL_AGENT_TOKEN` ve `SENTINEL_PLUGIN_PORT` ile gizli olarak başlatılır. Eklenti çıktıları `plugin-<ad>.log` dosyasına eklenir; monitor çıkışında veya başlatıcı `Ctrl+C` aldığında tüm eklenti süreçleri sonlandırılır.

### Çalışma Zamanı Konumları

| Yol | Amaç |
|---|---|
| `C:\Program Files\SentinelEDR\` | Kurulu başlatıcı, monitor ve aracı ikili dosyaları |
| `C:\Program Files\SentinelEDR\plugins\` | Kurulu harici eklenti çalıştırılabilir dosyaları (`*.exe`) |
| `plugins\` (taşınabilir) | Başlatıcının keşfettiği harici eklenti çalıştırılabilir dosyaları |
| `%LOCALAPPDATA%\SentinelEDR\config.dat` | DPAPI ile şifrelenmiş kimlik bilgileri ve aracı token'ı |
| `%LOCALAPPDATA%\SentinelEDR\certs\` | Sunucu sertifikası ve özel anahtar |
| `%LOCALAPPDATA%\SentinelEDR\monitor.db` | SQLite telemetri, uyarılar, güvenlik olayları ve beyaz liste |
| `%LOCALAPPDATA%\SentinelEDR\monitor.log` | Go servisi çalışma zamanı günlüğü |
| `%LOCALAPPDATA%\SentinelEDR\plugin-<ad>.log` | Başlatılan her eklentinin standart çıktı ve hata günlüğü |
| `%LOCALAPPDATA%\KasaLocalCA\` | Yerel CA sertifikası ve özel imza anahtarı |

## Telemetri ve Metrikler

Aracı, her saniye süreç başına bir yapılandırılmış metrik nesnesini `127.0.0.1:8081/api/metrics` adresindeki Go servisine gönderir. Servis, canlı dağıtım, uyarı değerlendirmesi ve dakikalık toplama öncesinde her alanı katı 17 alanlı sözleşmeye göre doğrular.

### Canlı Süreç Telemetrisi

- Süreç bazlı CPU kullanımı ve çalışma kümesi (working-set) belleği.
- Kernel ETW ağ muhasebesinden elde edilen süreç bazlı indirme ve yükleme hızları.
- Bilinen genel DNS ve Microsoft Azure aralıkları için sağlayıcı etiketleriyle birlikte uzak IP adresleri ve IP/port uç noktaları.
- **Süreç bazlı Disk G/Ç**: süreç G/Ç sayaç farklarından hesaplanan `disk_read_bytes_per_sec` ve `disk_write_bytes_per_sec`.

### Sistem Sağlığı Metrikleri

- **Sistem CPU ve belleği**: toplam CPU yüzdesi ve MiB cinsinden toplam fiziksel bellek.
- **Sistem disk kullanımı**: `system_disk_percent`, Windows sistem sürücüsündeki kullanılan kapasite yüzdesini bildirir.
- **Sistem disk G/Ç**: `system_disk_read_bytes_per_sec` ve `system_disk_write_bytes_per_sec`, Windows PDH sayaçlarından (`\PhysicalDisk(_Total)\Disk Read Bytes/sec` ve `\PhysicalDisk(_Total)\Disk Write Bytes/sec`) toplam fiziksel disk hızını bildirir.
- **CPU sıcaklığı**: `cpu_temperature_c`, önce LibreHardwareMonitor/OpenHardwareMonitor WMI CPU sensörlerini, ardından Windows termal bölge performans sayaçlarını (en sıcak aktif bölgeyi seçerek) kontrol eder ve son olarak `MSAcpi_ThermalZoneTemperature` değerine düşer. Uyumlu sensörü olmayan sistemler JSON'da `null`, kontrol panelinde ise `N/A` gösterir; bu durum diğer telemetriyi etkilemez.

### Kalıcılık, Geçmiş ve Dışa Aktarma

- Canlı metrikler kontrol paneline WebSocket üzerinden aktarılır ve diske yazılmaz.
- Dakikalık özetler; disk okuma/yazma ortalamaları, sistem disk yüzdesi ve boş bırakılabilir ortalama CPU sıcaklığı ile SQLite'a kaydedilir.
- Geçmiş görünümü örnekleri uygulama ve dakikaya göre gruplar, PID/uygulama/zaman filtrelerini destekler ve görünen filtrelenmiş kayıtları JSON veya CSV olarak dışa aktarır.
- Saklama süresi varsayılan olarak 90 gündür (`MONITOR_RETENTION_DAYS`); zamanlanmış temizleme, SQLite vacuum ve WAL kırpma işlemleri uygulanır.

## Aktif Savunma Modülleri

### WFP Gerçek Zamanlı Ağ ve DNS Kalkanı

Aracı, IPv4 ve IPv6 için Windows Filtering Platform (WFP) ALE Connect katmanlarında ağ politikalarını uygular.

- **Kara liste uygulaması**: yapılandırılan engelli IP adresleri, engelli portlar ve senkronize edilen alan adı göstergeleri WFP engelleme filtrelerine dönüştürülür.
- **DNS izleme ve engelleme**: bir ETW `Microsoft-Windows-DNS-Client` oturumu DNS sorgularını (olay kimliği 3008) gözlemler, engellenen alan adlarını ve alt alan adlarını eşleştirir, hedefi çözümler, IPv4/IPv6 engelleme filtrelerini kurar ve bir `BLOCKED_NETWORK` güvenlik olayı üretir.
- **Tehdit istihbaratı senkronizasyonu**: Go servisi, alan adları, IP'ler, engelli portlar ve beyaz listedeki özetleri içeren sürümlü bir `BlacklistSync` anlık görüntüsünü periyodik olarak aracıya gönderir.
- **Otomatik süreç ağ izolasyonu**: tespit edilen fidye yazılımı süreçleri hem IPv4 hem IPv6 için uygulama kimliği katmanında engellenir.
- **Olay korelasyonu**: Sentinel filtreleri tarafından üretilen WFP classify-drop olayları sorumlu süreçle eşleştirilir ve Aktif Savunma görünümünde ile masaüstü bildirimlerinde gösterilir.

### Fidye Yazılımı Karşıtı Honeypot, Canary ve Entropi Kalkanı

Aracı, yıkıcı dosya etkinliklerini erken tespit etmek için kullanıcının Masaüstü, Belgeler ve Resimler klasörlerine tuzak (canary) belgeler yerleştirir.

- **Tuzak (canary) dosyalar**: rastgele adlandırılmış `.sentinel_canary_<hex>.docx` ve `.pdf` dosyaları oluşturulur ve dizin değişiklik bildirimleri ile periyodik bütünlük kontrolleriyle izlenir.
- **Tetikleme koşulları**: bir tuzak dosyadaki herhangi bir değişiklik için `CANARY_MODIFIED`, Shannon entropisi 7.2'ye ulaştığında veya aştığında ve taban değerden keskin biçimde yükseldiğinde `ENTROPY_SPIKE` ve beş saniyelik pencere içinde en az sekiz farklı dosya değiştirildiğinde `MASS_MODIFICATION`.
- **Sınırlandırma**: aracı en son başlatılan şüpheli süreci belirler, askıya alır, WFP ağ izolasyonu uygular, bir `RANSOMWARE_SUSPENDED` olayı üretir ve masaüstü bildirimi oluşturur.
- **Operatör yanıtı**: askıya alınan süreç Aktif Savunma kontrol panelinden sonlandırılabilir veya devam ettirilebilir.

### Sıfır Güven (Zero-Trust) Çalıştırma ve Authenticode Koruması

Aracı, ETW süreç ve görüntü yükleme olaylarını kullanarak yeni süreç oluşturma ve çalıştırılabilir dosya yüklemelerini sürekli değerlendirir.

- **Authenticode doğrulaması**: çalıştırılabilir dosya ve modül imzaları WinVerifyTrust ile doğrulanır ve `VALID`, `UNSIGNED`, `INVALID`, `UNTRUSTED` veya `VERIFICATION_ERROR` olarak sınıflandırılır.
- **Risk incelemesi**: SHA-256 özetleme, PE başlık anormalliği kontrolleri, kullanıcı tarafından yazılabilir yüksek riskli yol tespiti, üst süreç riski ve yüksek riskli konumlarda imzasız modül yüklemesi karara katkıda bulunur.
- **Varsayılan olarak reddet (default-deny) çalıştırma**: şüpheli imzasız, geçersiz imzalı, anormal veya yüksek riskli yollardaki süreçler çalışmadan önce askıya alınır ve benzersiz bir onay kimliğiyle `ZERO_TRUST_SUSPICIOUS_EXECUTION` olarak bildirilir.
- **Karar iş akışı**: operatör **İzin Ver** (süreci devam ettir) veya **Reddet** (süreci sonlandır) seçeneğini kullanabilir. Kararlar `ZERO_TRUST_DECISION` olayı olarak kaydedilir.
- **Beyaz liste itibarı**: kalıcı çalıştırma beyaz listesinde saklanan SHA-256 özetleri aracıyla senkronize edilir. Beyaz listedeki bir özetle eşleşen gelecekteki çalıştırmalar otomatik olarak onaylanır.
- **Süreç kontrol güvenliği**: askıya alma, devam ettirme ve sonlandırma işlemleri PID-çalıştırılabilir dosya kimliğini yeniden doğrular, PID 4 ve altını reddeder, korumalı Windows yollarını reddeder ve ortak `SENTINEL_AGENT_TOKEN` gerektirir.

### Karantina ve Çalıştırma Beyaz Listesi

- **Karantina**, şüpheli bir sürecin çalıştırılabilir dosyası için IPv4 ve IPv6 genelinde WFP uygulama engelleme filtreleri kurarak onu izole eder ve ardından askıya alır. Uygulama kimliğine bağlı olduğu için süreç kontrol altındayken yerel veya uzak ağlarla iletişim kuramaz.
- **Çalıştırma beyaz listesi**, SHA-256 özetlerini, süreç adlarını, yollarını ve zaman damgalarını SQLite'ta kalıcı olarak saklar. Beyaz listedeki ikili dosyalar aracıyla senkronize edilir, gelecekteki Sıfır Güven askıya almalarını atlar ve önceden askıya alındıysa otomatik olarak onaylanır. Kayıtlar Aktif Savunma görünümünden incelenebilir ve kaldırılabilir.

### Uyarılar ve Tehdit Korelasyonu

- Eşik, anormallik, veri sızdırma, engellenen hedef ve tehdit istihbaratı kuralları Go analizöründe çalışır.
- Uyarılar anında kaydedilir, masaüstü bildirimi için `127.0.0.1:9090/alert` üzerinden aracıya gönderilir ve WebSocket üzerinden yayınlanır.
- Aynı uygulama için tekrarlanan uyarılar yapılandırılabilir bir bekleme süresi boyunca bastırılır.
- Yapılandırılmış güvenlik olayları SQLite'ta saklanır ve canlı süreç anlık görüntüsü ile Aktif Savunma panelleriyle ilişkilendirilir.

## Eklenti Uzantıları

Sentinel Monitor, aracıyı veya monitor'ü yeniden derlemeye gerek kalmadan entegre olan bağımsız çalıştırılabilir dosyalar biçiminde harici eklentileri destekler.

- **Keşif ve güven**: başlatıcı üst düzey `plugins/` klasöründeki `.exe` dosyalarını tarar, her birinin SHA-256 özetini SQLite çalıştırma beyaz listesine kaydeder, `SENTINEL_CORE_URL=http://127.0.0.1:8081`, ortak `SENTINEL_AGENT_TOKEN` ve `SENTINEL_PLUGIN_PORT` (`9101`den başlayarak) değişkenlerini enjekte eder ve her eklentiyi gizli olarak başlatır. Başlatıcı monitor'ü durdurduğunda veya `Ctrl+C` aldığında eklenti süreçleri sonlandırılır.
- **Yalnızca geri döngü eklenti API'si**: eklentiler `127.0.0.1:8081` üzerindeki `POST /api/plugins/register`, `/api/plugins/heartbeat`, `/api/plugins/data` ve `/api/plugins/alert` uç noktalarını ortak aracı token'ına eşit `X-Sentinel-Token` (veya `X-Agent-Token`) başlığıyla çağırır. Geri döngü dışı istekler HTTP 403, eksik/geçersiz token'lar HTTP 401 ile reddedilir.
- **Bildirimsel kontrol paneli şeması**: kayıt; sekme başlığı, simge, metrik kartları, isteğe bağlı aranabilir/filtrelenebilir tablo ve İngilizce (`en`) ile Türkçe (`tr`) etiketli ya da düz metinli aksiyon düğmelerini bildirir. Sözleşme `contracts/plugin.schema.json` dosyasında belgelenir; bildirilmemiş kart veya sütunlara ait veri değerleri reddedilir.
- **Canlı durum ve uyarılar**: Go servisi eklenti kalp atışlarını izler (30 saniye sonra `offline`), son kart/satır verilerini saklar ve `plugin_update` ile `plugin_alert` WebSocket mesajlarını yayınlar. Eklenti uyarıları uyarı geçmişine kaydedilir, masaüstü bildirimi için C++ aracısına iletilir ve Güvenlik Uyarıları görünümünde gösterilir.
- **Güvenli aksiyon proxy'si**: kontrol paneli aksiyonları oturum açmış `POST /api/ui/plugins/{plugin_id}/action/{action_id}` isteği gönderir; Go servisi bunu eklentinin geri döngü `control_url` adresindeki `/action/{action_id}` yoluna ortak token, 10 saniyelik zaman aşımı ve yönlendirme olmadan iletir.
- **Örnek eklenti**: `go-service/cmd/sample-plugin` mantıksal sürücü kapasitesini, boş alanı, kullanım yüzdesini ve sürücü başına durumu bildirir; **Yenile** ve onay isteyen **Tarama çalıştır** aksiyonlarını sunar. Kontrol panelinde eksiksiz bir eklenti sekmesi görmek için `plugins/sample-plugin.exe` olarak derleyin.

## Gömülü Güvenlik Kontrol Paneli

Kontrol paneli Go servisine tamamen gömülüdür ve şunları içerir:

- **Canlı İzleme**: CPU, RAM, indirme/yükleme hızı, sistem disk kullanımı, disk G/Ç ve CPU sıcaklığı için sistem metrik kartları; CPU, RAM, ağ, disk okuma/yazma, uzak IP'ler ve sıralama/arama özellikli gruplandırılmış süreç tablosu.
- **Kullanım Geçmişi**: disk okuma/yazma ortalamaları ve sıcaklık içeren dakikalık uygulama özetleri ile JSON/CSV dışa aktarma.
- **Güvenlik Uyarıları**: uygulama, PID, önem derecesi, kural ve uzak hedeflerle etkin uyarılar.
- **Aktif Savunma**: bekleyen Sıfır Güven onayları, fidye yazılımı askıları, engellenen ağ bağlantıları, son çalıştırma kararları ve beyaz liste yönetimi.
- **Eklentiler**: kayıtlı eklentilerden oluşturulan bir Eklentiler kenar çubuğu bölümü; her sekme eklentinin yerelleştirilmiş kartlarını, tablosunu (arama ve bildirilen filtrelerle), çevrimiçi/çevrimdışı durumunu ve onay istemli aksiyon düğmelerini gösterir.
- **Telefon QR**: seçilen bir özel yerel ağ adresi kullanılarak kimlik doğrulamalı bir oturum için yerel bir QR kodu üretir; adres hiçbir üçüncü taraf hizmete gönderilmez.

## Ağ Portları ve Güvenlik Modeli

| Port | Bağlama | Protokol | Amaç |
|---|---|---|---|
| `8080` | `0.0.0.0` | HTTPS + WSS | Kimlik doğrulamalı kontrol paneli, API'ler ve canlı WebSocket akışı |
| `8081` | `127.0.0.1` | HTTP | Yalnızca yerel geri döngü aracı metrikleri ve güvenlik olayı alımı |
| `9090` | `127.0.0.1` | HTTP | Yalnızca yerel geri döngü token korumalı aracı kontrolü ve kara liste senkronizasyonu |
| `9101+` | `127.0.0.1` | HTTP | Yalnızca yerel geri döngü eklenti aksiyon uç noktaları (`control_url`), eklenti başına bir port |

- Kontrol paneli oturumları HttpOnly, SameSite=Strict, Secure çerezleri kullanır.
- Kontrol komutları Go servisi üzerinden iletilir ve her iki süreçte de aynı 64 karakterli `SENTINEL_AGENT_TOKEN` değerini gerektirir.
- Token uyuşmazlığı Go API'sinden HTTP 502 ve aracıdan HTTP 401 döndürür; korumalı süreç reddi HTTP 403 döndürür.
- Metrik, güvenlik olayı ve eklenti API'si uç noktaları geri döngü (loopback) dışı istekleri reddeder; eklenti kaydı, veri, kalp atışı, uyarı ve aksiyon proxy'si ayrıca ortak aracı token'ını gerektirir.
- Oluşturulan CA yalnızca geçerli Windows kullanıcısı için güvenilirdir. Diğer cihazlar `%LOCALAPPDATA%\KasaLocalCA\root.cer` dosyasını içe aktarmalıdır. Port 8080'i Windows Güvenlik Duvarı ile kısıtlayın ve asla genel internete açmayın.

## Gereksinimler

- Windows 10 veya Windows 11 (x64).
- Tam Aktif Savunma için yönetici ayrıcalıkları: Kernel ETW oturumu, WFP filtreleri ve süreç kontrolü.
- Başlatıcıyı kurmak veya çalıştırmak için PowerShell, Python, Node.js veya harici bir çalışma zamanı gerekmez.
- Kaynaktan derleme için: Go 1.22+, CMake 3.20+ ve Windows SDK ile Visual Studio C++ Build Tools veya MinGW-w64.

## Geliştirici Kılavuzu: Kaynaktan Derleme

Tüm derleme komutları geliştiricilere yöneliktir. Son kullanıcılar `SentinelSetup.exe` veya `SentinelLauncher.exe` kullanmalıdır.

### Go Servisini ve Yerel Başlatıcıyı Derleme

`go-service/` dizininden çalıştırın:

```powershell
go test ./...
go vet ./...
go build ./cmd/monitor
go build -o ..\SentinelLauncher.exe ./cmd/launcher
Copy-Item ..\SentinelLauncher.exe ..\SentinelSetup.exe
go build -o ..\plugins\sample-plugin.exe ./cmd/sample-plugin
```

`go-service/internal/httpapi/web/` altındaki gömülü kontrol paneli varlıklarını düzenledikten sonra, `go:embed` paketinin güncellenmesi için `monitor.exe` dosyasını yeniden derleyin.

### C++ Aracısını Derleme

Depo kök dizininden çalıştırın:

```powershell
cmake -S .\cpp-agent -B .\cpp-agent\build -DCMAKE_BUILD_TYPE=Release
cmake --build .\cpp-agent\build --config Release
```

Visual Studio çoklu yapılandırma (multi-config) üreteçlerinde yapılandırmayı `-DCMAKE_BUILD_TYPE=Release` olmadan yapın ve derleme komutuna `--config Release` ekleyin. Ninja ile `-DCMAKE_BUILD_TYPE=Release` ile yapılandırın ve `--config` parametresini kaldırın. Mevcut bir CMake önbelleği farklı bir mutlak yola işaret ediyorsa yeni bir derleme dizini kullanın.

### Derleme Çıktıları

- `go-service/monitor.exe`: gömülü kontrol paneline sahip Go HTTPS servisi.
- Üretece bağlı olarak `cpp-agent/build/bin/cpp-agent.exe` veya `cpp-agent/build/cpp-agent.exe`: C++ uç nokta aracısı.
- `SentinelLauncher.exe`: taşınabilir başlatıcı ve hazırlayıcı.
- `SentinelSetup.exe`: isteğe bağlı Program Files kurulum istemine sahip kurulum markalı başlatıcı kopyası.
- `plugins/sample-plugin.exe`: mantıksal sürücü sağlığını bildiren isteğe bağlı referans eklenti (başlatıcı çalıştırdığında sekme görünür).

### Depo Düzeni

| Yol | Açıklama |
|---|---|
| `go-service/` | Go servisi, gömülü kontrol paneli, başlatıcı, örnek eklenti ve testler |
| `cpp-agent/` | C++17 aracısı, Aktif Savunma modülleri ve CMake yapılandırması |
| `contracts/metrics.schema.json` | Metrikler, olaylar, kontrol komutları ve kara liste senkronizasyonu için temel JSON sözleşmesi |
| `contracts/plugin.schema.json` | Eklenti kaydı, veri, kalp atışı, uyarı ve aksiyonlar için temel JSON sözleşmesi |
| `plugins/` | Başlatıcının keşfettiği isteğe bağlı eklenti çalıştırılabilir dosyaları (`*.exe`) |
| `sertificate/` | Uyumluluk için tutulan eski sertifika araçları; yerel başlatıcı tarafından kullanılmaz |

Ayrıntılı servis yapılandırması, API uç noktaları ve WebSocket mesaj sözleşmeleri [`go-service/README.md`](go-service/README.md) dosyasında belgelenmiştir.

## Operasyonel Notlar ve Sınırlamalar

- **Ölçüm farklılıkları**: CPU/RAM okumaları, bir saniyelik örnekleme hizalaması ve korumalı süreç erişim kısıtlamaları nedeniyle Görev Yöneticisi'nden biraz farklı olabilir.
- **Kısa ömürlü süreçler**: sorgulama aralıkları arasında başlayıp sonlanan süreçler anlık görüntülerde görünmeyebilir.
- **Sıcaklık erişilebilirliği**: uyumlu ACPI termal bölgesi olmayan sanal makineler ve masaüstü sistemler `null`/`N/A` bildirir.
- **Yönetici gereksinimi**: Kernel ETW ağ muhasebesi, WFP uygulaması ve süreç askıya alma/sonlandırma yükseltilmiş bir aracı gerektirir.
- **Port çakışmaları**: 8080 veya 9090 portları zaten kullanımdaysa başlatıcı çalışmayı reddeder; önce mevcut servis veya aracı süreçlerini durdurun. Eklenti portları 9101 ve üzerindeki ilk boş porttan başlayarak dinamik olarak atanır.
- **Eklenti yaşam döngüsü**: monitor çalışırken çöken eklentiler otomatik yeniden başlatılmaz; 30 saniye kalp atışı gelmezse başlatıcı bunları `offline` olarak bildirir ve bir sonraki başlatmada yeniden dener. Başlatıcı konsol penceresini aniden kapatmak eklentileri çalışır bırakabilir; temiz kapanış için `Ctrl+C` kullanın veya monitor sürecini normal şekilde durdurun.
- **Sertifika değişiklikleri**: yerel CA dosyaları kaldırılır veya yeniden oluşturulursa, tüm yerel ağ istemci cihazlarında `root.cer` dosyasını yeniden içe aktarın.

**Dil:** [English](README.md) | Türkçe

# Sentinel Monitor

Sentinel Monitor, yerel öncelikli (local-first) bir Windows uç nokta güvenlik ve telemetri platformudur. Canlı süreç görünürlüğü, geçmiş sistem telemetrisi, gerçek zamanlı ağ ve DNS uygulaması, fidye yazılımı (ransomware) davranış kontrolü ve Sıfır Güven (Zero-Trust) çalıştırma denetimi sunmak için C++17 uç nokta aracısını bir Go HTTPS servisiyle birleştirir. Hibrit terminal istemcisi (`sentinel-cli`) etkileşimli bir TUI ve tek seferlik komutlar sunar; çalışan monitor servisine bağlanabilir veya web kontrol paneli olmadan hafif bir bağımsız (standalone) çalışma zamanı başlatabilir.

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

Sentinel Monitor standart modunda birlikte çalışan iki süreç olarak çalışır:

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
- **Terminal istemcisi (`sentinel-cli`)**: hibrit Windows CLI. Başlatıcının DPAPI yapılandırmasından kimlik bilgisi ipuçlarını okur, kimlik bilgilerini terminalde ister ve doğrular ve yapılandırılmış monitor URL'sinde `GET /healthz` yoklaması yapar. Monitor servisi erişilebilirse HTTPS ve WebSocket üzerinden uzaktan bağlanır; değilse aynı analizör, SQLite veritabanı, aracı/eklenti denetimiyle `127.0.0.1:8081` üzerinde bağımsız bir yerel çalışma zamanı (API, WebSocket ve eklenti uç noktaları; web kontrol paneli yok) başlatır. Bağımsız modda ayrıca çalıştırılabilir dosyanın yanındaki `cpp-agent.exe` ve eklentileri başlatır ve çıkışta sahiplendiği süreçleri durdurur.
- **Gömülü web kontrol paneli**: Go ikili dosyasına derlenmiş bağımsız HTML, CSS ve JavaScript varlıklarından oluşur; Node.js çalışma zamanı veya harici bir web sunucusu gerektirmez. Kontrol paneli oturumları 8080 portunda sunulur; bağımsız CLI modu kontrol panelini açmaz veya sunmaz.
- **Harici eklentiler**: başlatıcının (veya kurulu monitor'ün) yanındaki `plugins/` klasörüne konan bağımsız çalıştırılabilir dosyalar; ortak aracı token'ıyla geri döngü üzerinden kayıt olur ve kontrol paneli sekmesini, kartlarını, tablosunu ve aksiyonlarını JSON olarak bildirir.

Metrik sözleşmesi, süreç bazlı disk G/Ç, sistem disk kullanımı ve boş bırakılabilir (nullable) CPU sıcaklığı alanlarını içerecek şekilde `contracts/metrics.schema.json` dosyasında tanımlanır. Eklenti sözleşmesi `contracts/plugin.schema.json` dosyasında tanımlıdır.

## Hızlı Başlangıç: Kurulum ve Çalıştırma

### `SentinelSetup.exe` ile Tek Tıkla Kurulum

`SentinelSetup.exe`, Windows 10/11 için önerilen kurulum yöntemini sunar.

1. `SentinelSetup.exe` dosyasını `monitor.exe` ve `cpp-agent.exe` ile aynı klasörde (veya aynı proje ağacında) tutun.
2. `SentinelSetup.exe` dosyasını çalıştırın ve Windows Yönetici (UAC) istemini onaylayın.
3. `C:\Program Files\SentinelEDR` konumuna kurulumu onaylayın. Kurulum programı başlatıcıyı, Go servisini, C++ aracısını, varsa `sentinel-cli.exe` dosyasını ve `plugins/` klasöründeki çalıştırılabilir dosyaları kopyalar; kurulum dizinini geçerli kullanıcının `PATH` ortam değişkenine ekler; masaüstüne **Sentinel Monitor** kısayolunu oluşturur ve kurulu `SentinelLauncher.exe` dosyasını başlatır.
4. İlk çalıştırmadaki kimlik bilgisi istemini tamamlayın. Başlatıcı güvenlik materyallerini hazırlar, her iki servisi başlatır, `plugins/` klasöründeki eklentileri yükler ve HTTPS sağlık kontrolü geçtiğinde `https://localhost:8080` adresini açar.

PowerShell, Python veya harici bir çalışma zamanı gerekmez.

### `SentinelLauncher.exe` ile Taşınabilir Başlatma

`SentinelLauncher.exe`, Program Files'a kurulum yapmadan aynı güvenli başlatma akışını sunar.

1. `SentinelLauncher.exe` dosyasını `monitor.exe` ve `cpp-agent.exe` dosyalarının bulunduğu dizinden veya her iki ikili dosyanın otomatik olarak keşfedildiği depo kök dizininden çalıştırın.
2. İlk çalıştırmada bir kullanıcı adı ve en az 12 karakterli bir şifre girin.
3. Yükseltilmiş ayrıcalıklarla çalışan C++ aracısı başladığında UAC istemini onaylayın.
4. `https://localhost:8080` adresindeki kontrol paneline giriş yapın.

Sonraki başlatmalarda şifrelenmiş yapılandırma yeniden kullanılır. Kayıtlı kullanıcı adını, şifreyi ve aracı token'ını değiştirmek için `SentinelLauncher.exe --configure` komutunu çalıştırın. Başlatıcı ön planda denetleyici olarak kalır: `Ctrl+C` tuşuna basmak veya monitor sürecini kapatmak Go servisini ve tüm eklenti süreçlerini birlikte durdurur. Başlatıcının (veya kurulu `monitor.exe` dosyasının) yanındaki `plugins/` klasöründeki tüm `.exe` dosyaları otomatik olarak başlatılır.

Taşınabilir mod `sentinel-cli.exe` dosyasını `PATH` ortam değişkenine eklemez; istemciyi kendi dizininden çalıştırın veya kurulumlu sürümü kullanın. Kurulum sırasında `sentinel-cli.exe` bulunamazsa kurulum programı uyarı yazdırır ve terminal istemcisi olmadan devam eder.

### Terminal İstemcisi ve Bağımsız Mod (`sentinel-cli.exe`)

`sentinel-cli.exe`, kayıtlı başlatıcı yapılandırmasını paylaşır ve hem etkileşimli hem de tek seferlik erişim sunar:

```powershell
sentinel-cli [tui] [--base-url URL] [--limit N]   # etkileşimli TUI (varsayılan)
sentinel-cli status [--base-url URL] [--limit N]  # tek seferlik özet
sentinel-cli alerts [--base-url URL] [--limit N]  # tek seferlik uyarı listesi
sentinel-cli --help
```

- **Kimlik bilgisi doğrulaması**: CLI, kullanıcı adı/şifre ipuçları için `%LOCALAPPDATA%\SentinelEDR\config.dat` dosyasını okur, `Username [<kayıtlı kullanıcı>]:` istemini gösterir (kayıtlı adı kabul etmek için Enter'a basın) ve şifreyi maskeli konsol girişiyle okur. En fazla üç deneme yapılır; girilen değerler kayıtlı yapılandırmayla sabit zamanlı karşılaştırma kullanılarak kontrol edilir. CLI `config.dat` dosyasını asla yeniden yazmaz; kimlik bilgilerini veya aracı token'ını değiştirmek için `SentinelLauncher.exe --configure` kullanın.
- **Otomatik mod seçimi**: Varsayılan taban URL `https://localhost:8080` olup mevcut olduğunda `%LOCALAPPDATA%\KasaLocalCA\root.cer` yerel CA sertifikası kullanılır. CLI, başlamadan önce 1,5 saniyelik zaman aşımıyla `GET <base-url>/healthz` isteği gönderir. HTTP 200 **REMOTE** modunu seçer; diğer tüm durumlar **STANDALONE** modunu seçer. Geçersiz taban URL'leri yedek moda düşmek yerine hemen hata verir; URL'yi `--base-url` veya `--url` ile değiştirin.
- **Uzak mod**: kayıtlı kimlik bilgileriyle mevcut monitor servisine giriş yapar, HTTPS REST API'sini ve WebSocket akışını kullanır ve tarayıcı kontrol panelinin açık olmasını gerektirmez. Servisi, aracıyı veya eklentileri başlatmaz ya da durdurmaz.
- **Bağımsız mod**: süreç içinde `127.0.0.1:8081` üzerinde kimlik doğrulama, API'ler, WebSocket, sağlık kontrolleri ve eklenti uç noktalarını sunan ancak kontrol paneli sunmayan (`/` HTTP 404 döner) bir Go çalışma zamanı başlatır. Paylaşılan `%LOCALAPPDATA%\SentinelEDR\monitor.db` veritabanını ve aynı analizör, saklama süresi, eklenti kayıt defteri ile token korumalı kontrol akışını kullanır. `127.0.0.1:9090` boşsa `cpp-agent.exe` dosyasını gizli olarak başlatır ve gerektiğinde UAC yükseltmesi ister; 9090 üzerinde zaten bir yerel aracı dinliyorsa CLI onu yeniden kullanır ve çalışır bırakır. `sentinel-cli.exe` yanındaki `plugins/` altındaki eklentiler SHA-256 ile beyaz listeye alınır, `9101`den başlayan boş geri döngü portları atanır ve aynı ortam değişkenleri ile günlükler kullanılarak gizli başlatılır. `q`, `Ctrl+C` veya komutun normal tamamlanması durumunda CLI sahiplendiği eklentileri ve aracıyı durdurur, çalışma zamanını kapatır ve SQLite bağlantısını kapatır. Bağımsız mod için `127.0.0.1:8081` portu boş olmalıdır.
- **Mod görünürlüğü**: `sentinel-cli status` çıktısı `Mode: REMOTE` veya `Mode: STANDALONE` yazar; TUI başlığı `REMOTE` veya `STANDALONE` rozetini gösterir.
- **Komutlar ve seçenekler**: `tui` varsayılandır ve dört sekme açar (Processes, Alerts, Active Defense, Plugins); `1`-`4`/`Tab` ile sekme değiştirilir, ok/sayfa tuşlarıyla gezinilir, `/` ile filtre uygulanır, `r` yeniler, `?` yardımı açar ve `q` çıkar. Süreç aksiyonları `K` sonlandır, `S` askıya al, `U` devam ettir, `X` karantina; savunma aksiyonları `A` izin ver, `D` reddet, `W` beyaz listeye ekle, `K` sonlandır; eklenti aksiyonları ok tuşları veya `[`/`]` ile seçilir ve Enter ile çalıştırılır. `status` kullanıcı, mod, servis URL'si, yetenekler, bekleyen onaylar, beyaz liste ve eklenti durumunu yazdırır; `alerts` kalıcı uyarı geçmişini canlı güvenlik olaylarıyla birleştirir. `--limit` geçmiş/olay sorgu boyutunu denetler (varsayılan 300, en fazla 1000). TUI, etkileşimli bir Windows terminali gerektirir.

### İlk Çalıştırma Hazırlığı ve Güvenlik Akışı

Yerel başlatıcı tüm hazırlık işlemlerini otomatik olarak gerçekleştirir:

- **Kimlik bilgisi koruması**: kullanıcı adı, şifre ve oluşturulan 64 karakterli onaltılık `SENTINEL_AGENT_TOKEN`, Windows DPAPI ile `%LOCALAPPDATA%\SentinelEDR\config.dat` dosyasında şifrelenir. Aracı, token'ı varsa `SENTINEL_AGENT_TOKEN` ortam değişkeninden alır; yoksa aynı DPAPI yapılandırmasındaki kayıtlı `agent_token` değerinin şifresini çözer.
- **Sertifika yaşam döngüsü**: `%LOCALAPPDATA%\KasaLocalCA` altında yerel bir sertifika otoritesi (CA) oluşturulur veya yeniden kullanılır ve `localhost`, bilgisayar adı, geri döngü (loopback) adresleri ile mevcut yerel IP adreslerini kapsayan bir sunucu sertifikası `%LOCALAPPDATA%\SentinelEDR\certs` altında üretilir.
- **Güven oluşturma**: CA, `certutil` kullanılarak geçerli kullanıcının Windows güvenilen kök sertifika deposuna eklenir; PowerShell çağrılmaz.
- **Kontrollü başlatma**: Go servisi `HIGH` önceliğinde gizli olarak, C++ aracısı ise UAC üzerinden yükseltilmiş ve `HIGH` önceliğinde başlatılır; her ikisi de aynı aracı token'ını devralınan ortam değişkeni üzerinden alır.
- **Hazırlık doğrulaması**: başlatıcı, tarayıcıyı açmadan önce yerel CA'yı kullanarak TLS üzerinden `https://localhost:8080/healthz` yanıtını bekler.
- **Eklenti denetimi**: sağlık kontrolü geçtikten sonra `plugins/` altındaki her `.exe` dosyası SHA-256 ile özetlenir, SQLite çalıştırma beyaz listesine eklenir, `127.0.0.1:9101`den başlayarak boş bir geri döngü portu atanır ve ortamında `SENTINEL_CORE_URL`, `SENTINEL_AGENT_TOKEN` ve `SENTINEL_PLUGIN_PORT` ile gizli olarak başlatılır. Eklenti çıktıları `plugin-<ad>.log` dosyasına eklenir; monitor çıkışında veya başlatıcı `Ctrl+C` aldığında tüm eklenti süreçleri sonlandırılır.

### Çalışma Zamanı Konumları

| Yol | Amaç |
|---|---|
| `C:\Program Files\SentinelEDR\` | Kurulu başlatıcı, monitor, aracı ve isteğe bağlı `sentinel-cli.exe` ikili dosyaları |
| `C:\Program Files\SentinelEDR\plugins\` | Kurulu harici eklenti çalıştırılabilir dosyaları (`*.exe`) |
| `plugins\` (taşınabilir) | Başlatıcının veya bağımsız CLI'nin keşfettiği harici eklenti çalıştırılabilir dosyaları |
| `%LOCALAPPDATA%\SentinelEDR\config.dat` | Başlatıcı ve CLI tarafından paylaşılan DPAPI şifreli kimlik bilgileri ve aracı token'ı |
| `%LOCALAPPDATA%\SentinelEDR\certs\` | Sunucu sertifikası ve özel anahtar |
| `%LOCALAPPDATA%\SentinelEDR\monitor.db` | Servis ve bağımsız CLI tarafından paylaşılan SQLite telemetri, uyarılar, güvenlik olayları ve beyaz liste |
| `%LOCALAPPDATA%\SentinelEDR\monitor.log` | Go servisi çalışma zamanı günlüğü |
| `%LOCALAPPDATA%\SentinelEDR\cpp-agent.log` | `sentinel-cli` bağımsız modunun başlattığı aracının çıktı günlüğü |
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
- **CPU sıcaklığı**: `cpu_temperature_c`, önce LibreHardwareMonitor/OpenHardwareMonitor WMI CPU sensörlerini, ardından Windows termal bölge performans sayaçlarını (en sıcak aktif bölgeyi seçerek) kontrol eder ve son olarak `MSAcpi_ThermalZoneTemperature` değerine düşer. Geçerli okumalar örnekler arasında üstel olarak yumuşatılır (%25 yeni okuma, %75 önceki değer) ve böylece dalgalanma azaltılır. Uyumlu sensörü olmayan sistemler JSON'da `null`, kontrol panelinde ise `N/A` gösterir; bu durum diğer telemetriyi etkilemez.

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
- **Karar iş akışı**: operatör **İzin Ver** (süreci devam ettir) veya **Reddet** (süreci sonlandır) seçeneğini kullanabilir. Kararlar `ZERO_TRUST_DECISION` olayı olarak kaydedilir. Askıya alınan süreç daha önce sonlanmışsa izin verme veya reddetme isteği onayı eski bir bekleyen kayıt bırakmak yerine `DENIED`/sonlandırıldı kararıyla çözer.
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

- **Keşif ve güven**: başlatıcı veya bağımsız `sentinel-cli` çalışma zamanı üst düzey `plugins/` klasöründeki `.exe` dosyalarını tarar, her birinin SHA-256 özetini SQLite çalıştırma beyaz listesine kaydeder, `SENTINEL_CORE_URL=http://127.0.0.1:8081`, ortak `SENTINEL_AGENT_TOKEN` ve `SENTINEL_PLUGIN_PORT` (`9101`den başlayarak) değişkenlerini enjekte eder ve her eklentiyi gizli olarak başlatır. Denetleyici başlatıcı/bağımsız çalışma zamanı durduğunda veya `Ctrl+C` aldığında eklenti süreçleri sonlandırılır.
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
| `8080` | `0.0.0.0` | HTTPS + WSS | `monitor.exe` tarafından sunulan kimlik doğrulamalı kontrol paneli, API'ler ve canlı WebSocket akışı; `sentinel-cli` bağımsız modu tarafından açılmaz |
| `8081` | `127.0.0.1` | HTTP | `monitor.exe` veya bağımsız CLI çalışma zamanı tarafından barındırılan yalnızca geri döngü API ve alım dinleyicisi: aracı metrikleri/güvenlik olayları, eklenti uç noktaları, oturumlar/WebSocket; bağımsız modda web kontrol paneli sunmaz |
| `9090` | `127.0.0.1` | HTTP | Yalnızca yerel geri döngü token korumalı aracı kontrolü ve kara liste senkronizasyonu |
| `9101+` | `127.0.0.1` | HTTP | Yalnızca yerel geri döngü eklenti aksiyon uç noktaları (`control_url`), eklenti başına bir port |

- Kontrol paneli oturumları HttpOnly, SameSite=Strict, Secure çerezleri kullanır. `sentinel-cli` bağımsız çalışma zamanı yalnızca geri döngü HTTP sunar, kontrol paneli içermez, `Secure` oturum çerezi bayrağını devre dışı bırakır ve geri döngü bağlaması ile terminaldeki kimlik bilgisi doğrulamasına güvenir.
- Kontrol komutları Go servisi üzerinden iletilir ve her iki süreçte de aynı 64 karakterli `SENTINEL_AGENT_TOKEN` değerini gerektirir; aracı önce ortam değişkenini kullanır, yoksa DPAPI'da kayıtlı token'a düşer.
- Token uyuşmazlığı Go API'sinden HTTP 502 ve aracıdan HTTP 401 döndürür; korumalı süreç reddi HTTP 403 döndürür.
- Metrik, güvenlik olayı ve eklenti API'si uç noktaları geri döngü (loopback) dışı istekleri reddeder; eklenti kaydı, veri, kalp atışı, uyarı ve aksiyon proxy'si ayrıca ortak aracı token'ını gerektirir.
- Oluşturulan CA yalnızca geçerli Windows kullanıcısı için güvenilirdir. Diğer cihazlar `%LOCALAPPDATA%\KasaLocalCA\root.cer` dosyasını içe aktarmalıdır. Port 8080'i Windows Güvenlik Duvarı ile kısıtlayın ve asla genel internete açmayın.

## Gereksinimler

- Windows 10 veya Windows 11 (x64).
- Tam Aktif Savunma için yönetici ayrıcalıkları: Kernel ETW oturumu, WFP filtreleri ve süreç kontrolü.
- Başlatıcıyı kurmak veya çalıştırmak için PowerShell, Python, Node.js veya harici bir çalışma zamanı gerekmez.
- `sentinel-cli` TUI'si ve maskeli kimlik bilgisi istemleri için etkileşimli bir terminal gerekir.
- Kaynaktan derleme için: Go 1.22+, CMake 3.20+ ve Windows SDK ile Visual Studio C++ Build Tools veya MinGW-w64.

## Geliştirici Kılavuzu: Kaynaktan Derleme

Tüm derleme komutları geliştiricilere yöneliktir. Son kullanıcılar `SentinelSetup.exe` veya `SentinelLauncher.exe` kullanmalıdır.

### Go Servisini ve Yerel Başlatıcıyı Derleme

`go-service/` dizininden çalıştırın:

```powershell
go test ./...
go vet ./...
go build ./cmd/monitor
go build -o ..\sentinel-cli.exe ./cmd/sentinel-cli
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
- `sentinel-cli.exe`: uzak ve bağımsız modlara sahip hibrit terminal istemcisi.
- Üretece bağlı olarak `cpp-agent/build/bin/cpp-agent.exe` veya `cpp-agent/build/cpp-agent.exe`: C++ uç nokta aracısı.
- `SentinelLauncher.exe`: taşınabilir başlatıcı ve hazırlayıcı; kurulumlu kopyalar başlatıcının yanında bulunan `sentinel-cli.exe` dosyasını da içerir.
- `SentinelSetup.exe`: isteğe bağlı Program Files kurulum istemine sahip kurulum markalı başlatıcı kopyası.
- `plugins/sample-plugin.exe`: mantıksal sürücü sağlığını bildiren isteğe bağlı referans eklenti (başlatıcı çalıştırdığında sekme görünür).

### Depo Düzeni

| Yol | Açıklama |
|---|---|
| `go-service/` | Go servisi, gömülü kontrol paneli, terminal istemcisi (`cmd/sentinel-cli`), başlatıcı, örnek eklenti ve testler |
| `cpp-agent/` | C++17 aracısı, Aktif Savunma modülleri ve CMake yapılandırması |
| `contracts/metrics.schema.json` | Metrikler, olaylar, kontrol komutları ve kara liste senkronizasyonu için temel JSON sözleşmesi |
| `contracts/plugin.schema.json` | Eklenti kaydı, veri, kalp atışı, uyarı ve aksiyonlar için temel JSON sözleşmesi |
| `plugins/` | Başlatıcının keşfettiği isteğe bağlı eklenti çalıştırılabilir dosyaları (`*.exe`) |
| `assets/sentinel.ico` | Tüm Windows çalıştırılabilir dosyalarına gömülen ortak uygulama simgesi |
| `go-service/tools/genicon/` | Ortak Sentinel simgesini üreten kaynak kod |
| `sertificate/` | Uyumluluk için tutulan eski sertifika araçları; yerel başlatıcı tarafından kullanılmaz |

Ayrıntılı servis yapılandırması, API uç noktaları ve WebSocket mesaj sözleşmeleri [`go-service/README.md`](go-service/README.md) dosyasında belgelenmiştir.

## Operasyonel Notlar ve Sınırlamalar

- **Ölçüm farklılıkları**: CPU/RAM okumaları, bir saniyelik örnekleme hizalaması ve korumalı süreç erişim kısıtlamaları nedeniyle Görev Yöneticisi'nden biraz farklı olabilir.
- **Kısa ömürlü süreçler**: sorgulama aralıkları arasında başlayıp sonlanan süreçler anlık görüntülerde görünmeyebilir.
- **Sıcaklık erişilebilirliği**: uyumlu ACPI termal bölgesi olmayan sanal makineler ve masaüstü sistemler `null`/`N/A` bildirir.
- **Yönetici gereksinimi**: Kernel ETW ağ muhasebesi, WFP uygulaması ve süreç askıya alma/sonlandırma yükseltilmiş bir aracı gerektirir.
- **Port çakışmaları ve eski süreçler**: yerel başlatıcı başlamadan önce `monitor.exe` ve `cpp-agent.exe` adlı mevcut süreçleri sonlandırmayı dener, ardından 8080 veya 9090 portları başka bir süreç tarafından hâlâ kullanılıyorsa çalışmayı reddeder. Eklenti portları 9101 ve üzerindeki ilk boş porttan başlayarak dinamik olarak atanır. `sentinel-cli` bağımsız modu `127.0.0.1:8081` portunun boş olmasını gerektirir; 9090 üzerinde mevcut bir aracı varsa onu yeniden kullanır ve çalışan aracı sonlandırmaz.
- **CLI mod seçimi**: `sentinel-cli` yalnızca `GET /healthz` 1,5 saniye içinde HTTP 200 döndürdüğünde uzak modu seçer. Servis hâlâ başlıyorsa veya erişilemez durumdaysa CLI bağımsız modu dener ve hazır olmayan bir servise bağlanmak yerine 8081 portu doluysa hata verir. Varsayılan dışındaki monitor URL'leri için `--base-url` kullanın.
- **Bağımsız süreç yaşam döngüsü**: `sentinel-cli` yalnızca kendi başlattığı aracı ve eklentileri durdurur; 9090 üzerinde zaten çalışan bir aracı yeniden kullanılır ve çalışır bırakılır. `cpp-agent.exe` için UAC yükseltmesi reddedilirse bağımsız başlatma başarısız olur. Temiz kapanış için `q` veya `Ctrl+C` kullanın.
- **Eklenti yaşam döngüsü**: monitor çalışırken çöken eklentiler otomatik yeniden başlatılmaz; 30 saniye kalp atışı gelmezse başlatıcı bunları `offline` olarak bildirir ve bir sonraki başlatmada yeniden dener. Başlatıcı konsol penceresini aniden kapatmak eklentileri çalışır bırakabilir; temiz kapanış için `Ctrl+C` kullanın veya monitor sürecini normal şekilde durdurun.
- **Sertifika değişiklikleri**: yerel CA dosyaları kaldırılır veya yeniden oluşturulursa, tüm yerel ağ istemci cihazlarında `root.cer` dosyasını yeniden içe aktarın.

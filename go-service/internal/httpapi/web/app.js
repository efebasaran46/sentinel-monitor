"use strict";

(() => {
  const $ = (selector) => document.querySelector(selector);
  const liveMetrics = new Map();
  const liveMetricLastSeen = new Map();
  const terminatingApps = new Set();
  const suspendedApps = new Set();
  const controllingApps = new Set();
  const liveMetricTTL = 3000;
  const dismissedAlertStorageKey = "supheli.dismissed-alerts.v1";
  const dismissedHistoryStorageKey = "supheli.dismissed-history.v1";
  const languagePreferenceKey = "supheli.language.v1";
  const knownIpProviders = new Map([
    ["8.8.8.8", "googleDns"], ["8.8.4.4", "googleDns"],
    ["1.1.1.1", "cloudflare"], ["1.0.0.1", "cloudflare"],
    ["9.9.9.9", "quad9"], ["149.112.112.112", "quad9"],
    ["208.67.222.222", "openDns"], ["208.67.220.220", "openDns"],
    ["168.63.129.16", "microsoftAzure"],
  ]);
  const messages = {
    en: {
      securityCenter: "SYSTEM SECURITY CENTER", welcomeBack: "Welcome back",
      loginIntro: "Sign in to access the live system overview.", username: "Username",
      password: "Password", secureLogin: "Sign in securely", changeLanguage: "Language / Dil",
      windowsMonitor: "WINDOWS MONITOR", home: "Sentinel home", securityMonitor: "SECURITY MONITOR", workspace: "WORKSPACE", mainNavigation: "Main navigation",
      liveMonitoring: "Live monitoring", usageHistory: "Usage history", securityAlerts: "Security alerts",
      windowsAgent: "Windows agent", waitingConnection: "Waiting for connection", logout: "Sign out",
      workspaceTitle: "Workspace", phoneQr: "Phone QR", systemOverview: "SYSTEM OVERVIEW",
      liveIntro: "Track application activity and resource use in real time.", totalCpu: "TOTAL CPU",
      applicationTotal: "Application total", totalRam: "TOTAL RAM", systemUsed: "Used across the system",
      downloadSpeed: "DOWNLOAD SPEED", uploadSpeed: "UPLOAD SPEED", perSecond: "/ sec",
      allApplications: "All applications", live: "LIVE", offline: "OFFLINE", cpuUsage: "CPU usage",
      last60Seconds: "Last 60 seconds", cpuChartLabel: "CPU usage over the last 60 seconds",
      networkTraffic: "Network traffic", perSecondTransfer: "Transfer per second",
      downloaded: "Downloaded", uploaded: "Uploaded", networkChartLabel: "Network traffic over the last 60 seconds",
      downloadedHeader: "DOWNLOADED", uploadedHeader: "UPLOADED",
      chartStart: "60 sec ago", chartNow: "now",
      runningApplications: "Running applications", applicationsShown: "applications shown",
      searchAppIp: "Search application or IP…", application: "APPLICATION", downloadedPerSecond: "DOWNLOADED / SEC",
      uploadedPerSecond: "UPLOADED / SEC", diskReadPerSecond: "DISK READ / SEC", diskWritePerSecond: "DISK WRITE / SEC",
      averageDisk: "AVG. DISK R/W", averageTemp: "AVG. TEMP", temperatureUnavailable: "Sensor unavailable",
      systemDisk: "SYSTEM DISK", systemDriveUsage: "System drive usage", diskIo: "DISK I/O", cpuTemperature: "CPU TEMPERATURE", thermalSensor: "WMI thermal sensor",
      remoteIpAddresses: "REMOTE IP ADDRESSES", action: "ACTION",
      moreIps: "+{count} more", ipConnections: "IP connections", rdapLookup: "Review ownership in RDAP",
      googleDns: "Google DNS", cloudflare: "Cloudflare", quad9: "Quad9", openDns: "Cisco OpenDNS",
      microsoftAzure: "Microsoft Azure platform IP",
      noProcessData: "No process data yet", agentConnectHint: "Live metrics appear here when the C++ agent connects.",
      historicalData: "HISTORICAL DATA", historyIntro: "Review minute-by-minute resource and network summaries.",
      applicationName: "Application name", from: "From", to: "To", search: "Search",
      historyRetention: "Limited to the latest 1,000 records · Clearing only hides entries in this browser; records are retained.",
      showHidden: "Show hidden", hideDisplayed: "Hide displayed", timeRange: "TIME RANGE",
      averageCpu: "AVG. CPU", averageRam: "AVG. RAM", connectedIps: "CONNECTED IPs",
      historyProcessId: "PID / PROCESSES", exportJSON: "Export JSON", exportCSV: "Export CSV",
      rdapPrivacy: "The IP address will be sent to rdap.org.",
      noRecords: "No records found", tryOtherFilters: "Try another application or time range.",
      threatView: "THREAT OVERVIEW", alertsIntro: "Rule-triggered alerts and the related applications.",
      refresh: "Refresh", shownSecurityEvents: "Visible security events", alertHistory: "Alert history",
      alertRetention: "Clearing only hides entries in this browser; records are retained.",
      localSecurityView: "Local security overview", lanAccess: "LAN ACCESS", connectPhone: "Connect a phone",
      qrInstructions: "Connect your phone to this network and scan the QR code.", networkAddress: "Network address",
      qrCodeAlt: "LAN connection QR code", qrTrustNote: "Your phone may need to trust the local CA certificate before connecting.",
      close: "Close", connecting: "Connecting", connected: "Live", reconnecting: "Reconnecting",
      agentActive: "Data stream active", agentWaiting: "Waiting for agent", updatedAt: "Updated {time}",
      waitingData: "Waiting for data", appCount: "{count} applications", unknownApp: "Unknown application",
      processCountSuffix: "{count} processes", closeApp: "Close application",
      suspendApp: "Suspend", resumeApp: "Resume",
      suspendAppAria: "Suspend {count} processes for {app}",
      resumeAppAria: "Resume {count} processes for {app}",
      processControlSuccess: "{app}: {action} completed for {count} processes.",
      processControlFailure: "{app}: {action} completed for {ok} processes; {failed} failed. {error}",
      suspendAction: "Suspend",
      closeAppAria: "Close {count} processes for {app}",
      confirmTerminate: "All {count} listed processes for {app} will be closed. Unsaved work may be lost.",
      processCloseFailure: "Closed {closed} processes; could not close {failed}. {error}",
      processCloseGone: "{app}: closed {closed} processes; {gone} were already stopped.",
      processCloseSuccess: "{app}: closed {closed} processes.",
      hiddenHistoryTitle: "No visible records", noHistoryTitle: "No records found",
      hiddenHistoryCopy: "Cleared history is hidden in this browser; database records are retained.",
      tryHistoryAgain: "Try another application or time range.", recordCount: "{count} records",
      defaultAlertTitle: "Security alert", appLabel: "Application", arrivalUnknown: "Arrival time unknown",
      arrivalAt: "Arrived: {time}", warning: "WARNING", hiddenAlertsTitle: "No visible alerts",
      noActiveAlerts: "No active alerts", hiddenAlertsCopy: "Cleared alerts are hidden in this browser; alert history is retained.",
      triggeredAlertsCopy: "Triggered security alerts appear here.", alertCount: "{count} alerts",
      alertsStored: "ALERTS RECORDED", systemMonitored: "SYSTEM MONITORED",
      saveFailure: "Could not clear alerts; browser storage is unavailable.",
      historySaveFailure: "Could not clear history; browser storage is unavailable.",
      invalidCredentials: "Incorrect username or password.", sessionExpired: "Your session expired. Please sign in again.",
      serverUnavailable: "Could not connect to the server. Try again.",
      metricParseFailure: "Could not read a live data packet.",
      hiddenAlertsToast: "Alerts hidden in this browser; records are retained.",
      restoredAlertsToast: "Hidden alerts are visible again.",
      hiddenHistoryToast: "Usage history hidden in this browser; records are retained.",
      restoredHistoryToast: "Hidden usage history is visible again.",
      unavailableStorage: "Browser storage is unavailable.",
      qrUnavailable: "No usable private network address was found on this computer.",
      qrLoadFailure: "Could not load the connection QR code.", qrAddressLabel: "Connect via {ip}",
      languageTitle: "Choose your language", languageDescription: "Select the language for the dashboard.",
      chooseNetwork: "Choose a network interface", languageName: "English",
      defenseTitle: "Active Defense", defenseEyebrow: "ACTIVE DEFENSE", defensePageTitle: "Active Defense & Quarantine",
      defenseIntro: "Review blocked activity, suspended threats, pending execution approvals, and the execution whitelist.",
      blockedConnectionsLabel: "BLOCKED CONNECTIONS", networkShield: "Network shield", statusDropped: "DROPPED",
      ransomwareSuspensionsLabel: "RANSOMWARE SUSPENSIONS", honeypotShield: "Honeypot shield", statusSuspended: "SUSPENDED",
      pendingApprovalsLabel: "PENDING APPROVALS", zeroTrustExecution: "Zero-trust execution", statusActionNeeded: "ACTION NEEDED",
      whitelistedBinariesLabel: "WHITELISTED BINARIES", sha256Allowlist: "SHA-256 allowlist", statusApproved: "APPROVED",
      pendingApprovalsTitle: "Pending execution approvals", pendingApprovalsIntro: "Suspicious processes suspended until an administrator allows, denies, or whitelists them.",
      noPendingApprovals: "No pending approvals", noPendingApprovalsHint: "New zero-trust execution approvals appear here.",
      ransomwareSuspensionsTitle: "Ransomware suspensions", ransomwareSuspensionsIntro: "Processes suspended by the honeypot shield.",
      noRansomware: "No ransomware activity", noRansomwareHint: "Detected ransomware triggers appear here.",
      blockedNetworkTitle: "Blocked network connections", blockedNetworkIntro: "Traffic dropped by the Windows Filtering Platform shield.",
      noBlockedNetwork: "No blocked connections", noBlockedNetworkHint: "Blocked destinations appear here.",
      executionWhitelistTitle: "Execution whitelist", executionWhitelistIntro: "Approved SHA-256 hashes bypass zero-trust execution approval.",
      noWhitelist: "No whitelisted binaries", noWhitelistHint: "Whitelisted applications appear here.",
      recentDecisionsTitle: "Recent zero-trust decisions", recentDecisionsIntro: "Latest administrator allow and deny decisions.",
      noDecisions: "No execution decisions", noDecisionsHint: "Allow and deny decisions appear here.",
      sessionRequired: "Session required", requestFailed: "Request failed ({status})",
      resumeProcess: "Resume Process", terminateProcess: "Terminate Process", addToWhitelist: "Add to Whitelist",
      allowExecution: "Allow Execution", denyExecution: "Deny Execution", removeFromWhitelist: "Remove",
      confirmDefenseTerminate: "Terminate {app} (PID {pid}) permanently? Unsaved work may be lost.",
      confirmDefenseDeny: "Deny execution of {app} and terminate the suspended process?",
      confirmDefenseWhitelist: "Whitelist {app} by its SHA-256 hash and allow this execution?",
      confirmWhitelistRemove: "Remove {app} from the execution whitelist?",
      defenseActionSuccess: "{action} completed for {app}.", whitelistRemoved: "Removed {app} from the execution whitelist.",
      defenseLoadFailure: "Could not load active defense data.", defenseActionFailure: "Action failed: {error}",
      processFallback: "Unknown process", pidLabel: "PID", approvalLabel: "Approval", pathLabel: "Path",
      hashLabel: "SHA-256", signatureLabel: "Signature", anomaliesLabel: "PE anomalies",
      targetLabel: "Target", triggerLabel: "Trigger", entropyLabel: "Entropy", affectedLabel: "Affected paths",
      remoteLabel: "Remote", occurredLabel: "Occurred", approvedLabel: "Approved",
      decisionAllowed: "ALLOWED", decisionDenied: "DENIED", noneLabel: "None",
      resumeAction: "Resume", terminateAction: "Terminate", whitelistAction: "Whitelist",
      allowAction: "Allow", denyAction: "Deny", unknownEvent: "Security event",
      plugins: "PLUGINS", pluginsNavigation: "Plugins", pluginOverview: "MODULAR EXTENSIONS",
      pluginWorkspace: "Plugin", pluginStatusOnline: "Online", pluginStatusOffline: "Offline",
      pluginFilterLabel: "Filter", pluginFilterColumn: "Filter column", pluginFilterValue: "Filter value",
      pluginAllFilter: "All", pluginSearchPlaceholder: "Search plugin records…",
      pluginTableSummary: "{shown} of {total} records", pluginNoTableData: "No data yet",
      pluginNoTableDataHint: "The plugin has not reported table data yet.",
      pluginNoTableMatches: "No matching records", pluginTryFilter: "Try another search or filter.",
      pluginNotFound: "This plugin is no longer available",
      pluginNotFoundHint: "The plugin may have been removed from the plugins folder.",
      pluginActionRunning: "Working…", pluginActionSuccess: "{plugin}: {action} completed.",
      pluginActionFailure: "{plugin}: action failed: {error}", pluginActionResult: "{plugin}: {message}",
      pluginAlertToast: "{plugin}: {title}", pluginUpdatedAt: "Updated {time}",
      pluginNoData: "Waiting for plugin data", pluginBooleanYes: "Yes", pluginBooleanNo: "No",
      pluginLoadFailure: "Could not load plugins.",
    },
    tr: {
      securityCenter: "SİSTEM GÜVENLİK MERKEZİ", welcomeBack: "Tekrar hoş geldiniz",
      loginIntro: "Canlı sistem özetine erişmek için giriş yapın.", username: "Kullanıcı adı",
      password: "Şifre", secureLogin: "Güvenli giriş yap", changeLanguage: "Dil / Language",
      windowsMonitor: "WINDOWS İZLEYİCİ", home: "Sentinel ana sayfa", securityMonitor: "GÜVENLİK İZLEYİCİ", workspace: "ÇALIŞMA ALANI", mainNavigation: "Ana menü",
      liveMonitoring: "Canlı izleme", usageHistory: "Kullanım geçmişi", securityAlerts: "Güvenlik uyarıları",
      windowsAgent: "Windows aracısı", waitingConnection: "Bağlantı bekleniyor", logout: "Çıkış yap",
      workspaceTitle: "Çalışma alanı", phoneQr: "Telefon QR", systemOverview: "SİSTEM ÖZETİ",
      liveIntro: "Uygulama etkinliğini ve kaynak kullanımını gerçek zamanlı takip edin.", totalCpu: "TOPLAM CPU",
      applicationTotal: "Uygulama toplamı", totalRam: "TOPLAM RAM", systemUsed: "Sistem genelinde kullanılan",
      downloadSpeed: "İNDİRME HIZI", uploadSpeed: "YÜKLEME HIZI", perSecond: "/ sn",
      allApplications: "Tüm uygulamalar", live: "CANLI", offline: "ÇEVRİMDIŞI", cpuUsage: "CPU kullanımı",
      last60Seconds: "Son 60 saniye", cpuChartLabel: "Son 60 saniyedeki CPU kullanımı",
      networkTraffic: "Ağ trafiği", perSecondTransfer: "Saniyedeki aktarım",
      downloaded: "İndirilen", uploaded: "Yüklenen", networkChartLabel: "Son 60 saniyedeki ağ trafiği",
      downloadedHeader: "İNDİRİLEN", uploadedHeader: "YÜKLENEN",
      chartStart: "60 sn önce", chartNow: "şimdi",
      runningApplications: "Çalışan uygulamalar", applicationsShown: "uygulama gösteriliyor",
      searchAppIp: "Uygulama veya IP ara…", application: "UYGULAMA", downloadedPerSecond: "İNDİRİLEN / SN",
      uploadedPerSecond: "YÜKLENEN / SN", diskReadPerSecond: "DİSK OKUMA / SN", diskWritePerSecond: "DİSK YAZMA / SN",
      averageDisk: "ORT. DİSK O/Y", averageTemp: "ORT. SICAKLIK", temperatureUnavailable: "Sensör kullanılamıyor",
      systemDisk: "SİSTEM DİSKİ", systemDriveUsage: "Sistem sürücüsü kullanımı", diskIo: "DİSK G/Ç", cpuTemperature: "CPU SICAKLIĞI", thermalSensor: "WMI termal sensör",
      remoteIpAddresses: "UZAK IP ADRESLERİ", action: "İŞLEM",
      moreIps: "+{count} daha", ipConnections: "IP bağlantıları", rdapLookup: "RDAP ile sahipliği incele",
      googleDns: "Google DNS", cloudflare: "Cloudflare", quad9: "Quad9", openDns: "Cisco OpenDNS",
      microsoftAzure: "Microsoft Azure platform IP",
      noProcessData: "Henüz süreç verisi yok", agentConnectHint: "C++ aracısı bağlandığında canlı veriler burada görünür.",
      historicalData: "GEÇMİŞ VERİLER", historyIntro: "Dakika dakika kaynak ve ağ özetlerini inceleyin.",
      applicationName: "Uygulama adı", from: "Başlangıç", to: "Bitiş", search: "Ara",
      historyRetention: "Son 1.000 kayıtla sınırlıdır · Temizleme yalnızca bu tarayıcıda gizler; kayıtlar korunur.",
      showHidden: "Gizlenenleri göster", hideDisplayed: "Görünenleri gizle", timeRange: "ZAMAN ARALIĞI",
      averageCpu: "ORT. CPU", averageRam: "ORT. RAM", connectedIps: "BAĞLI IP'LER",
      historyProcessId: "PID / SÜREÇLER", exportJSON: "JSON dışa aktar", exportCSV: "CSV dışa aktar",
      rdapPrivacy: "IP adresi rdap.org adresine gönderilecektir.",
      noRecords: "Kayıt bulunamadı", tryOtherFilters: "Başka bir uygulama veya zaman aralığı deneyin.",
      threatView: "TEHDİT ÖZETİ", alertsIntro: "Kural tarafından tetiklenen uyarılar ve ilgili uygulamalar.",
      refresh: "Yenile", shownSecurityEvents: "Görünen güvenlik olayları", alertHistory: "Uyarı geçmişi",
      alertRetention: "Temizleme yalnızca bu tarayıcıda gizler; kayıtlar korunur.",
      localSecurityView: "Yerel güvenlik özeti", lanAccess: "YEREL AĞ ERİŞİMİ", connectPhone: "Telefon bağla",
      qrInstructions: "Telefonunuzu bu ağa bağlayın ve QR kodunu tarayın.", networkAddress: "Ağ adresi",
      qrCodeAlt: "Yerel ağ bağlantı QR kodu", qrTrustNote: "Bağlanmadan önce telefonunuzun yerel CA sertifikasına güvenmesi gerekebilir.",
      close: "Kapat", connecting: "Bağlanıyor", connected: "Canlı", reconnecting: "Yeniden bağlanıyor",
      agentActive: "Veri akışı etkin", agentWaiting: "Aracı bekleniyor", updatedAt: "Güncellendi {time}",
      waitingData: "Veri bekleniyor", appCount: "{count} uygulama", unknownApp: "Bilinmeyen uygulama",
      processCountSuffix: "{count} süreç", closeApp: "Uygulamayı kapat",
      suspendApp: "Dondur", resumeApp: "Devam",
      suspendAppAria: "{app} için {count} süreci dondur",
      resumeAppAria: "{app} için {count} süreci devam ettir",
      processControlSuccess: "{app}: {count} süreç için {action} tamamlandı.",
      processControlFailure: "{app}: {ok} süreç için {action} tamamlandı; {failed} başarısız. {error}",
      suspendAction: "Dondurma",
      closeAppAria: "{app} için {count} süreci kapat",
      confirmTerminate: "{app} için listelenen {count} sürecin tamamı kapatılacak. Kaydedilmemiş veriler kaybolabilir.",
      processCloseFailure: "{closed} süreç kapatıldı; {failed} süreç kapatılamadı. {error}",
      processCloseGone: "{app}: {closed} süreç kapatıldı; {gone} süreç zaten kapanmıştı.",
      processCloseSuccess: "{app}: {closed} süreç kapatıldı.",
      hiddenHistoryTitle: "Görünen kayıt yok", noHistoryTitle: "Kayıt bulunamadı",
      hiddenHistoryCopy: "Temizlenen geçmiş bu tarayıcıda gizlenir; veritabanı kayıtları korunur.",
      tryHistoryAgain: "Başka bir uygulama veya zaman aralığı deneyin.", recordCount: "{count} kayıt",
      defaultAlertTitle: "Güvenlik uyarısı", appLabel: "Uygulama", arrivalUnknown: "Geliş zamanı bilinmiyor",
      arrivalAt: "Geliş: {time}", warning: "UYARI", hiddenAlertsTitle: "Görünen uyarı yok",
      noActiveAlerts: "Etkin uyarı yok", hiddenAlertsCopy: "Temizlenen uyarılar bu tarayıcıda gizlenir; uyarı geçmişi korunur.",
      triggeredAlertsCopy: "Tetiklenen güvenlik uyarıları burada görünür.", alertCount: "{count} uyarı",
      alertsStored: "UYARILAR KAYDEDİLDİ", systemMonitored: "SİSTEM İZLENİYOR",
      saveFailure: "Uyarılar temizlenemedi; tarayıcı depolaması kullanılamıyor.",
      historySaveFailure: "Geçmiş temizlenemedi; tarayıcı depolaması kullanılamıyor.",
      invalidCredentials: "Kullanıcı adı veya şifre hatalı.", sessionExpired: "Oturumunuzun süresi doldu. Lütfen tekrar giriş yapın.",
      serverUnavailable: "Sunucuya bağlanılamadı. Tekrar deneyin.",
      metricParseFailure: "Canlı veri paketi okunamadı.",
      hiddenAlertsToast: "Uyarılar bu tarayıcıda gizlendi; kayıtlar korunuyor.",
      restoredAlertsToast: "Gizlenen uyarılar yeniden görünür.",
      hiddenHistoryToast: "Kullanım geçmişi bu tarayıcıda gizlendi; kayıtlar korunuyor.",
      restoredHistoryToast: "Gizlenen kullanım geçmişi yeniden görünür.",
      unavailableStorage: "Tarayıcı depolaması kullanılamıyor.",
      qrUnavailable: "Bu bilgisayarda kullanılabilir bir özel ağ adresi bulunamadı.",
      qrLoadFailure: "Bağlantı QR kodu yüklenemedi.", qrAddressLabel: "{ip} üzerinden bağlan",
      languageTitle: "Dilinizi seçin", languageDescription: "Kontrol paneli için dili seçin.",
      chooseNetwork: "Bir ağ arayüzü seçin", languageName: "Türkçe",
      defenseTitle: "Aktif Savunma", defenseEyebrow: "AKTİF SAVUNMA", defensePageTitle: "Aktif Savunma ve Karantina",
      defenseIntro: "Engellenen etkinlikleri, askıya alınan tehditleri, bekleyen çalıştırma onaylarını ve beyaz listeyi inceleyin.",
      blockedConnectionsLabel: "ENGELLENEN BAĞLANTILAR", networkShield: "Ağ kalkanı", statusDropped: "ENGELLENDİ",
      ransomwareSuspensionsLabel: "FİDYE YAZILIMI ASKILARI", honeypotShield: "Tuzak kalkanı", statusSuspended: "ASKIYA ALINDI",
      pendingApprovalsLabel: "BEKLEYEN ONAYLAR", zeroTrustExecution: "Sıfır güven çalıştırma", statusActionNeeded: "İŞLEM GEREKLİ",
      whitelistedBinariesLabel: "BEYAZ LİSTEDEKİ DOSYALAR", sha256Allowlist: "SHA-256 izin listesi", statusApproved: "ONAYLANDI",
      pendingApprovalsTitle: "Bekleyen çalıştırma onayları", pendingApprovalsIntro: "Yönetici izin verene, reddedene veya beyaz listeye ekleyene kadar askıya alınan şüpheli süreçler.",
      noPendingApprovals: "Bekleyen onay yok", noPendingApprovalsHint: "Yeni sıfır güven çalıştırma onayları burada görünür.",
      ransomwareSuspensionsTitle: "Fidye yazılımı askıları", ransomwareSuspensionsIntro: "Tuzak kalkanı tarafından askıya alınan süreçler.",
      noRansomware: "Fidye yazılımı etkinliği yok", noRansomwareHint: "Tespit edilen fidye yazılımı tetiklemeleri burada görünür.",
      blockedNetworkTitle: "Engellenen ağ bağlantıları", blockedNetworkIntro: "Windows Filtering Platform kalkanı tarafından düşürülen trafik.",
      noBlockedNetwork: "Engellenen bağlantı yok", noBlockedNetworkHint: "Engellenen hedefler burada görünür.",
      executionWhitelistTitle: "Çalıştırma beyaz listesi", executionWhitelistIntro: "Onaylı SHA-256 özetleri sıfır güven çalıştırma onayını atlar.",
      noWhitelist: "Beyaz listede dosya yok", noWhitelistHint: "Beyaz listeye eklenen uygulamalar burada görünür.",
      recentDecisionsTitle: "Son sıfır güven kararları", recentDecisionsIntro: "En son yönetici izin ve red kararları.",
      noDecisions: "Çalıştırma kararı yok", noDecisionsHint: "İzin ve red kararları burada görünür.",
      sessionRequired: "Oturum gerekli", requestFailed: "İstek başarısız ({status})",
      resumeProcess: "Süreci Devam Ettir", terminateProcess: "Süreci Sonlandır", addToWhitelist: "Beyaz Listeye Ekle",
      allowExecution: "Çalıştırmaya İzin Ver", denyExecution: "Çalıştırmayı Reddet", removeFromWhitelist: "Kaldır",
      confirmDefenseTerminate: "{app} (PID {pid}) kalıcı olarak sonlandırılsın mı? Kaydedilmemiş veriler kaybolabilir.",
      confirmDefenseDeny: "{app} çalıştırılması reddedilsin ve askıya alınan süreç sonlandırılsın mı?",
      confirmDefenseWhitelist: "{app} SHA-256 özetiyle beyaz listeye eklensin ve bu çalıştırmaya izin verilsin mi?",
      confirmWhitelistRemove: "{app} çalıştırma beyaz listesinden kaldırılsın mı?",
      defenseActionSuccess: "{app} için {action} tamamlandı.", whitelistRemoved: "{app} çalıştırma beyaz listesinden kaldırıldı.",
      defenseLoadFailure: "Aktif savunma verileri yüklenemedi.", defenseActionFailure: "İşlem başarısız: {error}",
      processFallback: "Bilinmeyen süreç", pidLabel: "PID", approvalLabel: "Onay", pathLabel: "Yol",
      hashLabel: "SHA-256", signatureLabel: "İmza", anomaliesLabel: "PE anormallikleri",
      targetLabel: "Hedef", triggerLabel: "Tetikleyici", entropyLabel: "Entropi", affectedLabel: "Etkilenen yollar",
      remoteLabel: "Uzak", occurredLabel: "Oluşma", approvedLabel: "Onaylandı",
      decisionAllowed: "İZİN VERİLDİ", decisionDenied: "REDDEDİLDİ", noneLabel: "Yok",
      resumeAction: "Devam ettirme", terminateAction: "Sonlandırma", whitelistAction: "Beyaz liste",
      allowAction: "İzin verme", denyAction: "Reddetme", unknownEvent: "Güvenlik olayı",
      plugins: "EKLENTİLER", pluginsNavigation: "Eklentiler", pluginOverview: "MODÜLER EKLENTİLER",
      pluginWorkspace: "Eklenti", pluginStatusOnline: "Çevrimiçi", pluginStatusOffline: "Çevrimdışı",
      pluginFilterLabel: "Filtre", pluginFilterColumn: "Filtre sütunu", pluginFilterValue: "Filtre değeri",
      pluginAllFilter: "Tümü", pluginSearchPlaceholder: "Eklenti kayıtlarında ara…",
      pluginTableSummary: "{total} kayıttan {shown} tanesi", pluginNoTableData: "Henüz veri yok",
      pluginNoTableDataHint: "Eklenti henüz tablo verisi bildirmedi.",
      pluginNoTableMatches: "Eşleşen kayıt yok", pluginTryFilter: "Başka bir arama veya filtre deneyin.",
      pluginNotFound: "Bu eklenti artık kullanılamıyor",
      pluginNotFoundHint: "Eklenti plugins klasöründen kaldırılmış olabilir.",
      pluginActionRunning: "Çalışıyor…", pluginActionSuccess: "{plugin}: {action} tamamlandı.",
      pluginActionFailure: "{plugin}: işlem başarısız: {error}", pluginActionResult: "{plugin}: {message}",
      pluginAlertToast: "{plugin}: {title}", pluginUpdatedAt: "Güncellendi {time}",
      pluginNoData: "Eklenti verisi bekleniyor", pluginBooleanYes: "Evet", pluginBooleanNo: "Hayır",
      pluginLoadFailure: "Eklentiler yüklenemedi.",
    },
  };
  const chartHistory = { cpu: [], down: [], up: [] };
  const maxPoints = 60;
  let socket = null;
  let reconnectTimer = null;
  let reconnectDelay = 1000;
  let toastTimer = null;
  let sortKey = "cpu_percent";
  let sortDirection = -1;
  let currentView = "live";
  let connectionStatusKey = "connecting";
  let agentStatusKey = "waitingConnection";
  let latestAlerts = [];
  let latestSummaries = [];
  let renderedHistorySummaries = [];
  let dismissedAlertKeys = readDismissedAlertKeys();
  let dismissedHistoryKeys = readDismissedHistoryKeys();
  let processTerminationEnabled = false;
  let latestSecurityEvents = [];
  let whitelistEntries = [];
  let resolvedApprovals = new Set();
  const defenseActions = new Set();
  let currentLanguage = readLanguage();
  let expandedIpKey = null;
  let expandedIpSignature = "";
  let defenseLoaded = false;
  let pluginStates = [];
  let currentPluginId = null;
  const pluginViewStates = new Map();
  const pluginActionsInFlight = new Set();

  const loginView = $("#loginView");
  const appView = $("#appView");
  const loginForm = $("#loginForm");
  const loginButton = $("#loginButton");
  const loginError = $("#loginError");
  const ipPopover = $("#ipPopover");

  function readLanguage() {
    try {
      const saved = window.localStorage.getItem(languagePreferenceKey);
      return saved === "tr" ? "tr" : "en";
    } catch (_) {
      return "en";
    }
  }

  function saveLanguage(lang) {
    try {
      window.localStorage.setItem(languagePreferenceKey, lang);
    } catch (_) {
      // Ignore storage errors and keep the in-memory language selection.
    }
  }

  function locale() {
    return currentLanguage === "tr" ? "tr-TR" : "en-US";
  }

  function t(key, values = {}) {
    const dict = messages[currentLanguage] || messages.en;
    let message = dict[key] ?? messages.en[key] ?? key;
    for (const [name, value] of Object.entries(values)) {
      message = message.replaceAll(`{${name}}`, String(value));
    }
    return message;
  }

  function applyLanguage() {
    document.documentElement.lang = currentLanguage;
    document.querySelectorAll("[data-i18n]").forEach((element) => {
      element.textContent = t(element.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
      element.setAttribute("placeholder", t(element.dataset.i18nPlaceholder));
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
      element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
    });
    document.querySelectorAll("[data-i18n-title]").forEach((element) => {
      element.setAttribute("title", t(element.dataset.i18nTitle));
    });
    document.querySelectorAll("[data-i18n-alt]").forEach((element) => {
      element.setAttribute("alt", t(element.dataset.i18nAlt));
    });
    document.querySelectorAll("[data-lang-option]").forEach((element) => {
      element.classList.toggle("active", element.dataset.langOption === currentLanguage);
    });
    renderPageTitle();
    $("#connectionText").textContent = t(connectionStatusKey);
    $("#agentStatusText").textContent = t(agentStatusKey);
    if (ipPopover) ipPopover.setAttribute("aria-label", t("ipConnections"));
    if (expandedIpKey) {
      const title = ipPopover.querySelector(".ip-popover-title");
      if (title) title.textContent = t("ipConnections");
      ipPopover.querySelectorAll(".ip-popover-item a").forEach((link) => {
        link.textContent = t("rdapLookup");
        link.title = t("rdapPrivacy");
      });
    }
    renderPluginNav();
    if (!appView.hidden) {
      renderLive();
      renderHistory(latestSummaries);
      renderAlerts(latestAlerts);
      renderDefense();
      renderPluginView();
    }
  }

  function viewTitleKey(view) {
    if (view === "history") return "usageHistory";
    if (view === "alerts") return "securityAlerts";
    if (view === "defense") return "defenseTitle";
    return "liveMonitoring";
  }

  function renderPageTitle() {
    const pluginId = currentView.startsWith("plugin:") ? currentView.slice("plugin:".length) : "";
    if (pluginId) {
      const plugin = pluginById(pluginId);
      $("#pageTitle").textContent = plugin
        ? localized(plugin.ui && plugin.ui.tab_title) || plugin.name || pluginId
        : t("pluginWorkspace");
      return;
    }
    $("#pageTitle").textContent = t(viewTitleKey(currentView));
  }

  function localized(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    if (typeof value === "object") {
      const primary = currentLanguage === "tr" ? value.tr : value.en;
      const fallback = currentLanguage === "tr" ? value.en : value.tr;
      return String(primary || fallback || "");
    }
    return String(value);
  }

  function pluginById(pluginId) {
    return pluginStates.find((plugin) => plugin && plugin.id === pluginId) || null;
  }

  function pluginViewState(pluginId) {
    let state = pluginViewStates.get(pluginId);
    if (!state) {
      state = { search: "", filterKey: "", filterValue: "" };
      pluginViewStates.set(pluginId, state);
    }
    return state;
  }

  function formatPluginCell(value) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "number") return prettyNumber(value, 2);
    if (typeof value === "boolean") return value ? t("pluginBooleanYes") : t("pluginBooleanNo");
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function formatPluginCard(value, unit) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "number") {
      const formatted = prettyNumber(value, 2);
      return unit ? `${formatted}${unit}` : formatted;
    }
    if (typeof value === "boolean") return value ? t("pluginBooleanYes") : t("pluginBooleanNo");
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function formatPluginTime(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "" : date.toLocaleString(locale());
  }

  function renderPluginNav() {
    const section = $("#pluginNavSection");
    const nav = $("#pluginNav");
    const sorted = [...pluginStates].filter((plugin) => plugin && plugin.id).sort((left, right) =>
      String(localized(left.ui && left.ui.tab_title) || left.name || left.id)
        .localeCompare(String(localized(right.ui && right.ui.tab_title) || right.name || right.id)));
    section.hidden = sorted.length === 0;
    nav.replaceChildren();
    for (const plugin of sorted) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "nav-item";
      button.dataset.view = `plugin:${plugin.id}`;
      button.classList.toggle("active", currentView === `plugin:${plugin.id}`);
      const icon = document.createElement("span");
      icon.className = "nav-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = (plugin.ui && plugin.ui.icon) || "◆";
      const label = document.createElement("span");
      label.textContent = localized(plugin.ui && plugin.ui.tab_title) || plugin.name || plugin.id;
      const dot = document.createElement("span");
      dot.className = `status-dot plugin-nav-dot${plugin.status === "online" ? "" : " status-dot-muted"}`;
      button.append(icon, label, dot);
      nav.append(button);
    }
  }

  async function loadPlugins() {
    const result = await requestJSON("/api/ui/plugins");
    pluginStates = result && Array.isArray(result.plugins) ? result.plugins : [];
    renderPluginNav();
    renderPluginView();
  }

  function upsertPluginState(plugin) {
    if (!plugin || typeof plugin.id !== "string" || !plugin.id) return;
    const index = pluginStates.findIndex((entry) => entry && entry.id === plugin.id);
    if (index === -1) pluginStates = [...pluginStates, plugin];
    else pluginStates = pluginStates.map((entry, position) => position === index ? plugin : entry);
    renderPluginNav();
    if (currentView === `plugin:${plugin.id}`) renderPluginView();
  }

  function renderPluginView() {
    if (!currentView.startsWith("plugin:") || appView.hidden) return;
    const pluginId = currentView.slice("plugin:".length);
    currentPluginId = pluginId;
    const plugin = pluginById(pluginId);
    const emptyState = $("#emptyPlugin");
    if (!plugin) {
      $("#pluginTitle").textContent = t("pluginWorkspace");
      $("#pluginSubtitle").textContent = "";
      $("#pluginActions").replaceChildren();
      $("#pluginCards").replaceChildren();
      $("#pluginCards").hidden = true;
      $("#pluginTablePanel").hidden = true;
      $("#pluginStatusDot").className = "status-dot status-dot-muted";
      $("#pluginStatusText").textContent = t("pluginStatusOffline");
      emptyState.hidden = false;
      return;
    }
    emptyState.hidden = true;
    const ui = plugin.ui || {};
    $("#pluginTitle").textContent = localized(ui.tab_title) || plugin.name || plugin.id;
    $("#pluginSubtitle").textContent = [plugin.name, plugin.version ? `v${plugin.version}` : ""]
      .filter(Boolean).join(" · ");
    const online = plugin.status === "online";
    $("#pluginStatusDot").className = `status-dot${online ? "" : " status-dot-muted"}`;
    const stamp = formatPluginTime(plugin.timestamp || plugin.last_seen);
    $("#pluginStatusText").textContent = online
      ? (stamp ? t("pluginUpdatedAt", { time: stamp }) : t("pluginStatusOnline"))
      : t("pluginStatusOffline");
    renderPluginCards(plugin, ui);
    renderPluginActions(plugin, ui);
    renderPluginTable(plugin, ui);
  }

  function renderPluginCards(plugin, ui) {
    const container = $("#pluginCards");
    container.replaceChildren();
    const cards = Array.isArray(ui.cards) ? ui.cards : [];
    container.hidden = cards.length === 0;
    const values = plugin.cards && typeof plugin.cards === "object" ? plugin.cards : {};
    for (const card of cards) {
      const article = document.createElement("article");
      article.className = "metric-card";
      const top = document.createElement("div");
      top.className = "metric-top";
      const icon = document.createElement("span");
      icon.className = "metric-icon icon-memory";
      icon.textContent = card.icon || "◇";
      const label = document.createElement("span");
      label.className = "metric-label";
      label.textContent = localized(card.label) || card.id;
      top.append(icon, label);
      if (card.unit) {
        const unit = document.createElement("span");
        unit.className = "metric-unit";
        unit.textContent = card.unit;
        top.append(unit);
      }
      const valueRow = document.createElement("div");
      valueRow.className = "metric-value";
      const strong = document.createElement("strong");
      strong.textContent = formatPluginCard(values[card.id], card.unit);
      valueRow.append(strong);
      const foot = document.createElement("div");
      foot.className = "metric-foot";
      const note = document.createElement("span");
      note.className = "metric-note";
      note.textContent = localized(plugin.ui && plugin.ui.tab_title) || plugin.name || "";
      const live = document.createElement("span");
      live.className = "metric-live";
      live.textContent = plugin.status === "online" ? t("live") : t("offline");
      foot.append(note, live);
      article.append(top, valueRow, foot);
      container.append(article);
    }
  }

  function renderPluginActions(plugin, ui) {
    const container = $("#pluginActions");
    container.replaceChildren();
    const actions = Array.isArray(ui.actions) ? ui.actions : [];
    for (const action of actions) {
      const button = document.createElement("button");
      const style = action.style === "primary" ? "button-primary"
        : action.style === "danger" ? "defense-button-danger" : "button-secondary";
      button.type = "button";
      button.className = `button ${style}`;
      button.dataset.pluginAction = action.id;
      const key = `${plugin.id}:${action.id}`;
      const running = pluginActionsInFlight.has(key);
      button.disabled = running || plugin.status !== "online";
      button.textContent = running ? t("pluginActionRunning") : localized(action.label) || action.id;
      container.append(button);
    }
  }

  function renderPluginTable(plugin, ui) {
    const panel = $("#pluginTablePanel");
    const table = ui.table;
    if (!table || !Array.isArray(table.columns) || table.columns.length === 0) {
      panel.hidden = true;
      return;
    }
    panel.hidden = false;
    const state = pluginViewState(plugin.id);
    const rows = Array.isArray(plugin.rows) ? plugin.rows : [];
    $("#pluginTableTitle").textContent = localized(table.title) || localized(ui.tab_title) || plugin.name || "";
    const searchWrap = $("#pluginSearchWrap");
    searchWrap.hidden = !table.searchable;
    const searchInput = $("#pluginSearch");
    if (document.activeElement !== searchInput) searchInput.value = state.search;
    searchInput.placeholder = t("pluginSearchPlaceholder");
    searchInput.setAttribute("aria-label", t("pluginSearchPlaceholder"));

    const filters = (Array.isArray(table.filters) ? table.filters : [])
      .filter((key) => table.columns.some((column) => column.key === key));
    const filterWrap = $("#pluginFilterWrap");
    const columnSelect = $("#pluginFilterColumn");
    const valueSelect = $("#pluginFilter");
    if (filters.length === 0) {
      filterWrap.hidden = true;
      $("#pluginFilterColumn").hidden = true;
    } else {
      filterWrap.hidden = false;
      if (!filters.includes(state.filterKey)) {
        state.filterKey = filters[0];
        state.filterValue = "";
      }
      columnSelect.replaceChildren(...filters.map((key) => {
        const column = table.columns.find((entry) => entry.key === key);
        return new Option(localized(column.label) || key, key);
      }));
      columnSelect.value = state.filterKey;
      columnSelect.hidden = filters.length === 1;
      columnSelect.setAttribute("aria-label", t("pluginFilterColumn"));
      valueSelect.setAttribute("aria-label", t("pluginFilterValue"));
      const values = [];
      const seen = new Set();
      for (const row of rows) {
        const value = formatPluginCell(row && row[state.filterKey]);
        if (!seen.has(value)) {
          seen.add(value);
          values.push(value);
        }
      }
      const signature = `${currentLanguage}::${state.filterKey}::${values.join("\u0001")}`;
      if (valueSelect.dataset.signature !== signature) {
        valueSelect.replaceChildren(new Option(t("pluginAllFilter"), ""),
          ...values.map((value) => new Option(value, value)));
        valueSelect.dataset.signature = signature;
      }
      if (!values.includes(state.filterValue)) state.filterValue = "";
      valueSelect.value = state.filterValue;
    }
    if (filters.length === 0) state.filterKey = "";
    renderPluginTableRows(plugin, table, rows);
  }

  function renderPluginTableRows(plugin, table, rows) {
    const state = pluginViewState(plugin.id);
    const columns = table.columns;
    const head = $("#pluginTableHead");
    head.replaceChildren(...columns.map((column) => {
      const cell = document.createElement("th");
      cell.textContent = localized(column.label) || column.key;
      return cell;
    }));
    const query = state.search.trim().toLowerCase();
    const visible = rows.filter((row) => {
      if (!row || typeof row !== "object") return false;
      if (state.filterKey && state.filterValue &&
          formatPluginCell(row[state.filterKey]) !== state.filterValue) return false;
      if (!query) return true;
      return columns.some((column) =>
        formatPluginCell(row[column.key]).toLowerCase().includes(query));
    });
    const body = $("#pluginTableRows");
    body.replaceChildren(...visible.map((row) => {
      const tr = document.createElement("tr");
      for (const column of columns) {
        const value = row[column.key];
        const cell = document.createElement("td");
        cell.textContent = formatPluginCell(value);
        if (typeof value === "number") cell.classList.add("numeric-cell");
        tr.append(cell);
      }
      return tr;
    }));
    $("#pluginTableSummary").textContent = t("pluginTableSummary", {
      shown: visible.length,
      total: rows.length,
    });
    const empty = $("#emptyPluginTable");
    empty.hidden = visible.length !== 0;
    empty.querySelector("strong").textContent = rows.length === 0
      ? t("pluginNoTableData") : t("pluginNoTableMatches");
    empty.querySelector("span:last-child").textContent = rows.length === 0
      ? t("pluginNoTableDataHint") : t("pluginTryFilter");
  }

  async function performPluginAction(plugin, action) {
    const key = `${plugin.id}:${action.id}`;
    if (pluginActionsInFlight.has(key)) return;
    const confirmText = localized(action.confirm);
    if (confirmText && !window.confirm(confirmText)) return;
    pluginActionsInFlight.add(key);
    renderPluginView();
    try {
      const response = await requestJSON(
        `/api/ui/plugins/${encodeURIComponent(plugin.id)}/action/${encodeURIComponent(action.id)}`,
        { method: "POST" });
      const pluginLabel = localized(plugin.ui && plugin.ui.tab_title) || plugin.name || plugin.id;
      const actionLabel = localized(action.label) || action.id;
      const result = response && response.result && typeof response.result === "object"
        ? response.result : null;
      const message = result && typeof result.message === "string" ? result.message
        : typeof response?.result === "string" ? response.result : "";
      showToast(message
        ? t("pluginActionResult", { plugin: pluginLabel, message })
        : t("pluginActionSuccess", { plugin: pluginLabel, action: actionLabel }));
      if (action.id === "refresh" && currentPluginId === plugin.id) {
        loadPlugins().catch(() => {});
      }
    } catch (error) {
      showToast(t("pluginActionFailure", { error: error.message }));
    } finally {
      pluginActionsInFlight.delete(key);
      renderPluginView();
    }
  }

  async function openConnectDialog() {
    const dialog = $("#connectDialog");
    const addressSelect = $("#connectAddress");
    const error = $("#connectError");
    addressSelect.replaceChildren();
    addressSelect.disabled = true;
    $("#connectQrWrap").hidden = true;
    $("#connectLink").hidden = true;
    error.hidden = true;
    dialog.showModal();

    try {
      const result = await requestJSON("/api/connect-info");
      const addresses = Array.isArray(result.addresses) ? result.addresses : [];
      if (!addresses.length) throw new Error(t("qrUnavailable"));
      for (const address of addresses) {
        const option = document.createElement("option");
        option.value = address.ip;
        option.textContent = t("qrAddressLabel", { ip: address.ip });
        option.dataset.url = address.url;
        addressSelect.append(option);
      }
      addressSelect.disabled = false;
      updateConnectQr();
    } catch (requestError) {
      error.textContent = requestError.message;
      error.hidden = false;
    }
  }

  function updateConnectQr() {
    const addressSelect = $("#connectAddress");
    const selected = addressSelect.selectedOptions[0];
    if (!selected) return;
    const link = $("#connectLink");
    link.href = selected.dataset.url;
    link.textContent = selected.dataset.url;
    link.hidden = false;
    const image = $("#connectQr");
    image.onload = () => {
      $("#connectQrWrap").hidden = false;
      $("#connectError").hidden = true;
    };
    image.onerror = () => {
      $("#connectQrWrap").hidden = true;
      $("#connectError").textContent = t("qrLoadFailure");
      $("#connectError").hidden = false;
    };
    image.src = `/api/connect-qr?ip=${encodeURIComponent(selected.value)}`;
  }

  function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("visible");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("visible"), 4200);
  }

  function readDismissedAlertKeys() {
    try {
      const saved = window.localStorage.getItem(dismissedAlertStorageKey);
      if (!saved) return new Set();
      const parsed = JSON.parse(saved);
      if (!Array.isArray(parsed) || parsed.some((key) => typeof key !== "string")) {
        throw new Error("Stored dismissed alert list is invalid");
      }
      return new Set(parsed);
    } catch (error) {
      console.error("Could not load dismissed alerts from browser storage:", error);
      return new Set();
    }
  }

  function saveDismissedAlertKeys(keys) {
    try {
      window.localStorage.setItem(dismissedAlertStorageKey, JSON.stringify(Array.from(keys)));
      dismissedAlertKeys = keys;
      return true;
    } catch (error) {
      console.error("Could not save dismissed alerts to browser storage:", error);
      showToast(t("saveFailure"));
      return false;
    }
  }

  function readDismissedHistoryKeys() {
    try {
      const saved = window.localStorage.getItem(dismissedHistoryStorageKey);
      if (!saved) return new Set();
      const parsed = JSON.parse(saved);
      if (!Array.isArray(parsed) || parsed.some((key) => typeof key !== "string")) {
        throw new Error("Stored dismissed history list is invalid");
      }
      return new Set(parsed);
    } catch (error) {
      console.error("Could not load dismissed history from browser storage:", error);
      return new Set();
    }
  }

  function saveDismissedHistoryKeys(keys) {
    try {
      window.localStorage.setItem(dismissedHistoryStorageKey, JSON.stringify(Array.from(keys)));
      dismissedHistoryKeys = keys;
      return true;
    } catch (error) {
      console.error("Could not save dismissed history to browser storage:", error);
      showToast(t("historySaveFailure"));
      return false;
    }
  }

  function summaryKey(summary) {
    return JSON.stringify([summary.window_start || "", summary.pid, summary.app_name || ""]);
  }

  function alertKey(alert) {
    return JSON.stringify([alert.created_at || "", alert.pid, alert.rule || ""]);
  }

  function showLogin(message = "") {
    appView.hidden = true;
    loginView.hidden = false;
    loginError.textContent = message;
    loginError.hidden = !message;
    if (socket) {
      socket.close();
      socket = null;
    }
    window.clearTimeout(reconnectTimer);
  }

  function showDashboard() {
    loginView.hidden = true;
    appView.hidden = false;
    openWebSocket();
    renderLive();
    loadCapabilities().catch((error) => showToast(error.message));
    loadHistory().catch((error) => showToast(error.message));
    loadDefense().catch((error) => showToast(error.message));
    loadPlugins().catch(() => showToast(t("pluginLoadFailure")));
  }

  async function requestJSON(url, options = {}) {
    const response = await fetch(url, {
      credentials: "same-origin",
      cache: "no-store",
      ...options,
    });
    if (response.status === 401) {
      showLogin(t("sessionExpired"));
      const error = new Error(t("sessionRequired"));
      error.status = response.status;
      throw error;
    }
    if (!response.ok) {
      let detail = t("requestFailed", { status: response.status });
      try {
        const body = await response.json();
        if (body && body.error) detail = body.error;
      } catch (_) {
        // Keep the generic HTTP message when the response is not JSON.
      }
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    if (response.status === 204) return null;
    return response.json();
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    loginError.hidden = true;
    loginButton.disabled = true;
    const form = new FormData(loginForm);
    try {
      await requestJSON("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: form.get("username"),
          password: form.get("password"),
        }),
      });
      loginForm.reset();
      showDashboard();
    } catch (error) {
      loginError.textContent = error.status === 401
        ? t("invalidCredentials")
        : error.message;
      loginError.hidden = false;
    } finally {
      loginButton.disabled = false;
    }
  });

  async function logout() {
    try {
      await requestJSON("/api/logout", { method: "POST" });
    } catch (_) {
      // The local view is cleared even if the session has already expired.
    }
    liveMetrics.clear();
    liveMetricLastSeen.clear();
    pluginStates = [];
    pluginViewStates.clear();
    pluginActionsInFlight.clear();
    renderPluginNav();
    showLogin();
  }
  $("#logoutButton").addEventListener("click", logout);
  $("#mobileLogoutButton").addEventListener("click", logout);

  async function checkSession() {
    try {
      await requestJSON("/api/history?limit=1");
      showDashboard();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      loginError.textContent = t("serverUnavailable");
      loginError.hidden = false;
      showLogin(loginError.textContent);
    }
  }

  function openWebSocket() {
    window.clearTimeout(reconnectTimer);
    if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
    setConnection(false, "connecting", "waitingConnection");
    const websocketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    socket = new WebSocket(`${websocketProtocol}//${window.location.host}/ws`);
    socket.addEventListener("open", () => {
      reconnectDelay = 1000;
      setConnection(true, "connected", "agentActive");
      $("#agentStatusDot").classList.remove("status-dot-muted", "status-dot-warning");
    });
    socket.addEventListener("message", (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch (_) {
        showToast(t("metricParseFailure"));
        return;
      }
      if (!message || typeof message !== "object") return;
      if (message.type === "plugin_update" && message.plugin) {
        upsertPluginState(message.plugin);
      } else if (message.type === "plugin_alert") {
        handlePluginAlert(message);
      } else if (message.type === "process_removed" && Number.isInteger(message.pid)) {
        liveMetrics.delete(message.pid);
        liveMetricLastSeen.delete(message.pid);
        if (currentView === "live") renderLive();
      } else if (message.type === "security_event") {
        handleSecurityEvent(message);
      } else if (message.type === "whitelist_updated" && message.entry) {
        upsertWhitelistEntry(message.entry);
        renderDefense();
      } else if (message.type === "whitelist_removed" && message.sha256) {
        removeWhitelistEntry(message.sha256);
        renderDefense();
      } else if (message.type === "process_control" && message.approval_id) {
        resolvedApprovals.add(String(message.approval_id));
        renderDefense();
      } else if (message.type === "command_result") {
        return;
      } else if (Number.isInteger(message.pid)) {
        liveMetrics.set(message.pid, message);
        liveMetricLastSeen.set(message.pid, Date.now());
      }
    });
    socket.addEventListener("error", () => socket.close());
    socket.addEventListener("close", () => {
      setConnection(false, "reconnecting", "agentWaiting");
      $("#agentStatusDot").classList.add("status-dot-muted");
      if (!appView.hidden) {
        reconnectTimer = window.setTimeout(openWebSocket, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 2, 30000);
      }
    });
  }

  function handlePluginAlert(message) {
    const plugin = pluginById(message.plugin_id);
    const pluginLabel = message.plugin_name ||
      (plugin && (localized(plugin.ui && plugin.ui.tab_title) || plugin.name)) ||
      message.plugin_id || t("pluginWorkspace");
    showToast(t("pluginAlertToast", {
      plugin: pluginLabel,
      title: message.title || t("defaultAlertTitle"),
    }));
    if (currentView === "alerts" && !appView.hidden) loadHistory().catch(() => {});
  }

  async function loadCapabilities() {
    const capabilities = await requestJSON("/api/capabilities");
    processTerminationEnabled = Boolean(capabilities && capabilities.process_termination);
    $("#terminationHeader").hidden = !processTerminationEnabled;
    renderLive();
  }

  function setConnection(connected, statusKey, agentKey) {
    connectionStatusKey = statusKey;
    agentStatusKey = agentKey;
    $("#connectionText").textContent = t(connectionStatusKey);
    $("#agentStatusText").textContent = t(agentStatusKey);
    $("#connectionDot").classList.toggle("status-dot-muted", !connected);
    $("#agentStatusDot").classList.toggle("status-dot-muted", !connected);
  }

  function prettyBytes(value, perSecond = false) {
    let bytes = Number(value) || 0;
    const units = ["B", "KB", "MB", "GB", "TB"];
    let unit = 0;
    while (bytes >= 1024 && unit < units.length - 1) {
      bytes /= 1024;
      unit++;
    }
    const digits = unit === 0 ? 0 : 1;
    return `${bytes.toFixed(digits)} ${units[unit]}${perSecond ? "/s" : ""}`;
  }

  function prettyNumber(value, digits = 1) {
    const number = Number(value);
    return Number.isFinite(number) ? number.toLocaleString(locale(), { maximumFractionDigits: digits }) : "0";
  }

  function calculateTotals() {
    let cpu = 0;
    let ram = 0;
    let down = 0;
    let up = 0;
    let diskRead = 0;
    let diskWrite = 0;
    let processDiskRead = 0;
    let processDiskWrite = 0;
    let disk = 0;
    let temperature = null;
    let latestSystemMetric = null;
    const now = Date.now();
    for (const pid of liveMetrics.keys()) {
      if (now - (liveMetricLastSeen.get(pid) || 0) > liveMetricTTL) {
        liveMetrics.delete(pid);
        liveMetricLastSeen.delete(pid);
      }
    }
    const metrics = Array.from(liveMetrics.values());
    if (metrics.length) {
      latestSystemMetric = metrics.reduce((latest, metric) =>
        !latest || Date.parse(metric.timestamp) > Date.parse(latest.timestamp) ? metric : latest, null);
      cpu = Number(latestSystemMetric.system_cpu_percent) || 0;
      ram = Number(latestSystemMetric.system_ram_mb) || 0;
      disk = Number(latestSystemMetric.system_disk_percent) || 0;
      const reading = latestSystemMetric.cpu_temperature_c;
      temperature = reading === null || reading === undefined || reading === ""
        ? null
        : (Number.isFinite(Number(reading)) ? Number(reading) : null);
    }
    for (const metric of metrics) {
      down += Number(metric.bytes_recv) || 0;
      up += Number(metric.bytes_sent) || 0;
      processDiskRead += Number(metric.disk_read_bytes_per_sec) || 0;
      processDiskWrite += Number(metric.disk_write_bytes_per_sec) || 0;
    }
    diskRead = processDiskRead;
    diskWrite = processDiskWrite;
    if (latestSystemMetric) {
      const systemRead = Number(latestSystemMetric.system_disk_read_bytes_per_sec);
      const systemWrite = Number(latestSystemMetric.system_disk_write_bytes_per_sec);
      if (Number.isFinite(systemRead)) diskRead = systemRead;
      if (Number.isFinite(systemWrite)) diskWrite = systemWrite;
    }
    return { cpu, ram, down, up, diskRead, diskWrite, disk, temperature, metrics };
  }

  function renderLive() {
    if (appView.hidden) return;
    const totals = calculateTotals();
    $("#totalCpu").textContent = prettyNumber(totals.cpu, 1);
    $("#totalRam").textContent = prettyNumber(totals.ram, 0);
    $("#ramGb").textContent = `${prettyNumber(totals.ram / 1024, 2)} GiB`;
    $("#processCount").textContent = t("appCount", { count: groupProcessMetrics(totals.metrics).length });
    $("#totalDisk").textContent = prettyNumber(totals.disk, 1);
    const tempEl = $("#cpuTemperature");
    if (totals.temperature === null) {
      tempEl.textContent = "N/A";
      tempEl.title = totals.metrics.length ? t("temperatureUnavailable") : t("thermalSensor");
    } else {
      tempEl.textContent = `${prettyNumber(totals.temperature, 1)} °C`;
      tempEl.title = t("thermalSensor");
    }
    const diskIoParts = prettyBytes(totals.diskRead + totals.diskWrite, true).split(" ");
    $("#totalDiskIo").textContent = diskIoParts.slice(0, -1).join(" ");
    $("#diskIoUnit").textContent = diskIoParts.at(-1) || "B/s";
    $("#diskIoBreakdown").textContent = `R: ${prettyBytes(totals.diskRead, true)} · W: ${prettyBytes(totals.diskWrite, true)}`;

    const down = prettyBytes(totals.down, true).split(" ");
    const up = prettyBytes(totals.up, true).split(" ");
    $("#totalDownload").textContent = down.slice(0, -1).join(" ");
    $("#downloadUnit").textContent = down.at(-1) || "B/s";
    $("#totalUpload").textContent = up.slice(0, -1).join(" ");
    $("#uploadUnit").textContent = up.at(-1) || "B/s";

    chartHistory.cpu.push(Math.min(100, totals.cpu));
    chartHistory.down.push(totals.down);
    chartHistory.up.push(totals.up);
    for (const series of Object.values(chartHistory)) {
      if (series.length > maxPoints) series.shift();
    }
    drawChart($("#cpuChart"), [{ values: chartHistory.cpu, color: "#8da2ff", fill: "rgba(109,140,255,.12)" }], "%");
    const networkMax = Math.max(1, ...chartHistory.down, ...chartHistory.up);
    drawChart($("#networkChart"), [
      { values: chartHistory.down, color: "#45d6d1", fill: "rgba(69,214,209,.08)" },
      { values: chartHistory.up, color: "#ffbf69", fill: "rgba(255,191,105,.03)" },
    ], "B/s", networkMax);

    renderProcessTable(totals.metrics);
    $("#lastUpdated").textContent = totals.metrics.length
      ? t("updatedAt", { time: new Date().toLocaleTimeString(locale()) })
      : t("waitingData");
    $("#clock").textContent = new Date().toLocaleTimeString(locale());
  }

  function drawChart(canvas, series, unit, forcedMax) {
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const ratio = window.devicePixelRatio || 1;
    const width = Math.max(240, rect.width);
    const height = Math.max(100, rect.height);
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    const context = canvas.getContext("2d");
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);

    const padding = { top: 8, right: 8, bottom: 20, left: 34 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;
    const values = series.flatMap((item) => item.values);
    const max = forcedMax || Math.max(10, ...values) * 1.12;
    context.font = "9px system-ui, sans-serif";
    context.textAlign = "right";
    context.textBaseline = "middle";

    for (let line = 0; line <= 3; line++) {
      const y = padding.top + chartHeight * (line / 3);
      context.strokeStyle = "rgba(153,174,207,.09)";
      context.lineWidth = 1;
      context.beginPath();
      context.moveTo(padding.left, y);
      context.lineTo(width - padding.right, y);
      context.stroke();
      const label = max <= 100 ? `${Math.round(max * (1 - line / 3))}${unit}` : prettyBytes(max * (1 - line / 3));
      context.fillStyle = "#64738b";
      context.fillText(label, padding.left - 7, y);
    }

    for (const item of series) {
      const points = item.values;
      if (!points.length) continue;
      const xAt = (index) => padding.left +
        chartWidth * (maxPoints - points.length + index) / (maxPoints - 1);
      context.beginPath();
      points.forEach((value, index) => {
        const x = xAt(index);
        const y = padding.top + chartHeight * (1 - Math.min(value, max) / max);
        if (index === 0) context.moveTo(x, y);
        else context.lineTo(x, y);
      });
      const lastIndex = points.length - 1;
      const firstX = xAt(0);
      const lastX = xAt(lastIndex);
      const lastY = padding.top + chartHeight * (1 - Math.min(points[lastIndex], max) / max);
      context.lineTo(lastX, padding.top + chartHeight);
      context.lineTo(firstX, padding.top + chartHeight);
      context.closePath();
      context.fillStyle = item.fill;
      context.fill();
      context.beginPath();
      points.forEach((value, index) => {
        const x = xAt(index);
        const y = padding.top + chartHeight * (1 - Math.min(value, max) / max);
        if (index === 0) context.moveTo(x, y);
        else context.lineTo(x, y);
      });
      context.strokeStyle = item.color;
      context.lineWidth = 1.8;
      context.lineJoin = "round";
      context.stroke();
    }

    context.textAlign = "left";
    context.textBaseline = "bottom";
    context.fillStyle = "#5e6d84";
    context.fillText(t("chartStart"), padding.left, height - 2);
    context.textAlign = "right";
    context.fillText(t("chartNow"), width - padding.right, height - 2);
  }

  function renderProcessTable(metrics) {
    const query = $("#processSearch").value.trim().toLocaleLowerCase(locale());
    const filtered = groupProcessMetrics(metrics).filter((group) => {
      const processIds = group.processes.map((process) => process.pid).join(" ");
      const searchText = `${group.app_name} ${processIds} ${group.remote_ips.join(" ")}`.toLocaleLowerCase(locale());
      return searchText.includes(query);
    });
    filtered.sort((left, right) => compareMetrics(left, right, sortKey) * sortDirection);

    const body = $("#processRows");
    body.replaceChildren();
    for (const group of filtered) {
      const row = document.createElement("tr");
      const appCell = document.createElement("td");
      const app = document.createElement("div");
      app.className = "app-cell";
      const avatar = document.createElement("span");
      avatar.className = "app-avatar";
      avatar.textContent = String(group.app_name || "?").slice(0, 1).toUpperCase();
      const appName = document.createElement("span");
      appName.textContent = group.app_name || t("unknownApp");
      if (group.processes.length > 1) {
        appName.textContent += ` (${t("processCountSuffix", { count: group.processes.length })})`;
      }
      app.append(avatar, appName);
      appCell.append(app);
      row.append(appCell);
      const pidCell = document.createElement("td");
      pidCell.className = "pid-cell";
      const pids = group.processes.map((process) => process.pid);
      pidCell.textContent = pids.length > 3
        ? `${pids.slice(0, 3).join(", ")} +${pids.length - 3}`
        : pids.join(", ");
      pidCell.title = pids.join(", ");
      row.append(pidCell);
      appendCell(row, `${prettyNumber(group.cpu_percent, 1)}%`, "cpu-cell numeric-cell");
      appendCell(row, `${prettyNumber(group.ram_mb, 1)} MiB`, "numeric-cell");
      appendCell(row, prettyBytes(group.bytes_recv, true), "numeric-cell");
      appendCell(row, prettyBytes(group.bytes_sent, true), "numeric-cell");
      appendCell(row, prettyBytes(group.disk_read_bytes_per_sec, true), "numeric-cell");
      appendCell(row, prettyBytes(group.disk_write_bytes_per_sec, true), "numeric-cell");
      const ipCell = document.createElement("td");
      const liveIpKey = `live:${String(group.app_name || "").toLowerCase()}`;
      appendIpCell(ipCell, group.remote_ips, liveIpKey);
      row.append(ipCell);
      if (processTerminationEnabled) {
        const actionCell = document.createElement("td");
        const actions = document.createElement("div");
        actions.className = "process-actions";
        const appKey = group.app_name.toLocaleLowerCase(locale());
        const isSuspended = suspendedApps.has(appKey);
        const isBusy = terminatingApps.has(appKey) || controllingApps.has(appKey);

        const suspendButton = document.createElement("button");
        suspendButton.className = isSuspended ? "suspend-button is-suspended" : "suspend-button";
        suspendButton.type = "button";
        suspendButton.dataset.toggleSuspendApp = group.app_name;
        suspendButton.disabled = isBusy;
        suspendButton.textContent = isSuspended ? t("resumeApp") : t("suspendApp");
        suspendButton.setAttribute(
          "aria-label",
          t(isSuspended ? "resumeAppAria" : "suspendAppAria", { app: group.app_name, count: group.processes.length })
        );

        const terminateButton = document.createElement("button");
        terminateButton.className = "terminate-button";
        terminateButton.type = "button";
        terminateButton.dataset.terminateApp = group.app_name;
        terminateButton.disabled = isBusy;
        terminateButton.textContent = t("closeApp");
        terminateButton.setAttribute("aria-label", t("closeAppAria", { app: group.app_name, count: group.processes.length }));
        actions.append(suspendButton, terminateButton);
        actionCell.append(actions);
        row.append(actionCell);
      }
      body.append(row);
    }
    $("#visibleProcessCount").textContent = String(filtered.length);
    $("#emptyProcesses").hidden = filtered.length !== 0;

    if (expandedIpKey && expandedIpKey.startsWith("live:")) {
      const matched = filtered.find((group) => `live:${String(group.app_name || "").toLowerCase()}` === expandedIpKey);
      const anchor = matched ? body.querySelector(`button.ip-more[data-ip-key="${CSS.escape(expandedIpKey)}"]`) : null;
      if (matched && anchor && matched.remote_ips.length > 2) {
        updateIpPopoverContent(matched.remote_ips);
        positionIpPopover(anchor);
      } else {
        closeIpPopover();
      }
    }
  }

  function closeIpPopover() {
    expandedIpKey = null;
    expandedIpSignature = "";
    if (ipPopover) ipPopover.hidden = true;
    document.querySelectorAll("button.ip-more[aria-expanded='true']").forEach((btn) => {
      btn.setAttribute("aria-expanded", "false");
    });
  }

  function positionIpPopover(anchor) {
    if (!anchor || !ipPopover || ipPopover.hidden) return;
    const bounds = anchor.getBoundingClientRect();
    const width = Math.min(340, window.innerWidth - 24);
    ipPopover.style.left = `${Math.max(12, Math.min(bounds.left, window.innerWidth - width - 12))}px`;
    const height = Math.min(ipPopover.getBoundingClientRect().height || 240, window.innerHeight - 24);
    const spaceBelow = window.innerHeight - bounds.bottom - 12;
    const top = spaceBelow >= height + 6
      ? bounds.bottom + 6
      : Math.max(12, bounds.top - height - 6);
    ipPopover.style.top = `${top}px`;
  }

  function updateIpPopoverContent(ips) {
    const signature = `${currentLanguage}|${ips.join("\0")}`;
    if (signature === expandedIpSignature && ipPopover.childElementCount > 0) return;
    const previousScroll = ipPopover.scrollTop;
    expandedIpSignature = signature;

    const title = document.createElement("strong");
    title.className = "ip-popover-title";
    title.textContent = t("ipConnections");
    const ipList = document.createElement("ul");
    ipList.className = "ip-popover-list";
    for (const ip of ips) {
      const item = document.createElement("li");
      item.className = "ip-popover-item";
      const details = document.createElement("div");
      const address = document.createElement("span");
      address.className = "ip-popover-address";
      address.textContent = ip;
      details.append(address);
      const providerKey = knownIpProviders.get(ip);
      if (providerKey) {
        const provider = document.createElement("small");
        provider.className = "ip-popover-provider";
        provider.textContent = t(providerKey);
        details.append(provider);
      }
      const lookup = document.createElement("a");
      lookup.href = `https://rdap.org/ip/${encodeURIComponent(ip)}`;
      lookup.target = "_blank";
      lookup.rel = "noopener noreferrer";
      lookup.textContent = t("rdapLookup");
      lookup.title = t("rdapPrivacy");
      item.append(details, lookup);
      ipList.append(item);
    }
    ipPopover.replaceChildren(title, ipList);
    ipPopover.scrollTop = previousScroll;
  }

  function openIpPopover(rowKey, ips, anchor) {
    document.querySelectorAll("button.ip-more[aria-expanded='true']").forEach((btn) => {
      if (btn !== anchor) btn.setAttribute("aria-expanded", "false");
    });
    expandedIpKey = rowKey;
    anchor.setAttribute("aria-expanded", "true");
    updateIpPopoverContent(ips);
    ipPopover.hidden = false;
    positionIpPopover(anchor);
  }

  function appendIpCell(cell, values, rowKey = "") {
    const ips = Array.isArray(values) ? values : [];
    const list = document.createElement("div");
    list.className = "ip-list";
    for (const ip of ips.slice(0, 2)) {
      const chip = document.createElement("span");
      chip.className = "ip-chip";
      const address = document.createElement("a");
      address.textContent = ip;
      address.href = `https://rdap.org/ip/${encodeURIComponent(ip)}`;
      address.target = "_blank";
      address.rel = "noopener noreferrer";
      address.title = t("rdapPrivacy");
      chip.append(address);
      const providerKey = knownIpProviders.get(ip);
      if (providerKey) {
        const provider = document.createElement("small");
        provider.className = "ip-chip-provider";
        provider.textContent = t(providerKey);
        chip.append(provider);
      }
      chip.title = providerKey ? `${ip} · ${t(providerKey)}` : ip;
      list.append(chip);
    }
    if (ips.length > 2) {
      const more = document.createElement("button");
      more.className = "ip-more";
      more.type = "button";
      more.dataset.ipKey = rowKey;
      more.textContent = t("moreIps", { count: ips.length - 2 });
      more.setAttribute("aria-expanded", expandedIpKey === rowKey ? "true" : "false");
      more.addEventListener("click", (event) => {
        event.stopPropagation();
        if (expandedIpKey === rowKey && !ipPopover.hidden) {
          closeIpPopover();
          return;
        }
        openIpPopover(rowKey, ips, more);
      });
      list.append(more);
    }
    if (!ips.length) list.textContent = "—";
    cell.append(list);
  }

  function groupProcessMetrics(metrics) {
    const groups = new Map();
    for (const metric of metrics) {
      const appName = String(metric.app_name || t("unknownApp")).trim();
      const key = appName.toLowerCase();
      let group = groups.get(key);
      if (!group) {
        group = {
          app_name: appName,
          pid: metric.pid,
          processes: [],
          cpu_percent: 0,
          ram_mb: 0,
          bytes_recv: 0,
          bytes_sent: 0,
          disk_read_bytes_per_sec: 0,
          disk_write_bytes_per_sec: 0,
          remote_ips: new Set(),
        };
        groups.set(key, group);
      }
      group.processes.push(metric);
      group.pid = Math.min(group.pid, metric.pid);
      group.cpu_percent += Number(metric.cpu_percent) || 0;
      group.ram_mb += Number(metric.ram_mb) || 0;
      group.bytes_recv += Number(metric.bytes_recv) || 0;
      group.bytes_sent += Number(metric.bytes_sent) || 0;
      group.disk_read_bytes_per_sec += Number(metric.disk_read_bytes_per_sec) || 0;
      group.disk_write_bytes_per_sec += Number(metric.disk_write_bytes_per_sec) || 0;
      for (const ip of Array.isArray(metric.remote_ips) ? metric.remote_ips : []) {
        group.remote_ips.add(ip);
      }
    }

    return Array.from(groups.values(), (group) => ({
      ...group,
      processes: group.processes.sort((left, right) => left.pid - right.pid),
      remote_ips: Array.from(group.remote_ips).sort(),
    }));
  }

  function compareMetrics(left, right, key) {
    if (key === "app_name") return String(left.app_name).localeCompare(String(right.app_name), locale());
    const a = Number(left[key]) || 0;
    const b = Number(right[key]) || 0;
    return a - b;
  }

  function appendCell(row, value, className = "") {
    const cell = document.createElement("td");
    cell.className = className;
    cell.textContent = String(value);
    row.append(cell);
  }

  $("#processSearch").addEventListener("input", renderLive);
  $("#processRows").addEventListener("click", async (event) => {
    if (!(event.target instanceof Element)) return;
    const suspendBtn = event.target.closest("button[data-toggle-suspend-app]");
    if (suspendBtn) {
      const appName = suspendBtn.dataset.toggleSuspendApp || t("appLabel");
      const appKey = appName.toLocaleLowerCase(locale());
      const processes = Array.from(liveMetrics.values()).filter((process) =>
        String(process.app_name || t("unknownApp")).trim().toLocaleLowerCase(locale()) === appKey);
      if (!processes.length || !processTerminationEnabled || controllingApps.has(appKey) || terminatingApps.has(appKey)) return;
      const action = suspendedApps.has(appKey) ? "resume" : "suspend";
      controllingApps.add(appKey);
      renderLive();
      try {
        const results = await Promise.all(processes.map(async (process) => {
          try {
            await requestJSON("/api/processes/control", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ action, pid: process.pid, app_name: process.app_name }),
            });
            return { status: "ok" };
          } catch (error) {
            if (error.status === 404 || error.status === 409) {
              return { status: "gone" };
            }
            return { status: "failed", error };
          }
        }));
        const okCount = results.filter((r) => r.status === "ok").length;
        const failures = results.filter((r) => r.status === "failed");
        if (okCount > 0) {
          if (action === "suspend") suspendedApps.add(appKey);
          else suspendedApps.delete(appKey);
        }
        if (failures.length) {
          showToast(t("processControlFailure", {
            app: appName,
            action: defenseActionLabel(action),
            ok: okCount,
            failed: failures.length,
            error: failures[0].error.message,
          }));
        } else {
          showToast(t("processControlSuccess", {
            app: appName,
            action: defenseActionLabel(action),
            count: okCount,
          }));
        }
      } finally {
        controllingApps.delete(appKey);
        renderLive();
      }
      return;
    }
    const button = event.target.closest("button[data-terminate-app]");
    if (!button) return;
    const appName = button.dataset.terminateApp || t("appLabel");
    const appKey = appName.toLocaleLowerCase(locale());
    const processes = Array.from(liveMetrics.values()).filter((process) =>
      String(process.app_name || t("unknownApp")).trim().toLocaleLowerCase(locale()) === appKey);
    if (!processes.length || !processTerminationEnabled || terminatingApps.has(appKey)) return;
    if (!window.confirm(t("confirmTerminate", { app: appName, count: processes.length }))) {
      return;
    }

    terminatingApps.add(appKey);
    renderLive();
    try {
      const results = await Promise.all(processes.map(async (process) => {
        try {
          await requestJSON("/api/processes/terminate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ pid: process.pid, app_name: process.app_name }),
          });
          return { pid: process.pid, status: "closed" };
        } catch (error) {
          if (error.status === 404 || error.status === 409) {
            return { pid: process.pid, status: "gone" };
          }
          return { pid: process.pid, status: "failed", error };
        }
      }));
      let closed = 0;
      let gone = 0;
      const failures = [];
      for (const result of results) {
        if (result.status === "closed" || result.status === "gone") {
          liveMetrics.delete(result.pid);
          liveMetricLastSeen.delete(result.pid);
          if (result.status === "closed") closed++;
          else gone++;
        } else {
          failures.push(result.error);
        }
      }
      renderLive();
      if (failures.length) {
        showToast(t("processCloseFailure", { closed, failed: failures.length, error: failures[0].message }));
      } else if (gone) {
        showToast(t("processCloseGone", { app: appName, closed, gone }));
      } else {
        showToast(t("processCloseSuccess", { app: appName, closed }));
      }
    } finally {
      terminatingApps.delete(appKey);
      renderLive();
    }
  });
  document.querySelectorAll("[data-sort]").forEach((button) => {
    button.addEventListener("click", () => {
      const key = button.dataset.sort;
      if (sortKey === key) sortDirection *= -1;
      else {
        sortKey = key;
        sortDirection = key === "app_name" ? 1 : -1;
      }
      renderLive();
    });
  });

  document.querySelectorAll("[data-view]").forEach((button) => {
    button.addEventListener("click", () => switchView(button.dataset.view));
  });
  $("#qrButton").addEventListener("click", openConnectDialog);
  $("#languageToggle").addEventListener("click", () => {
    currentLanguage = currentLanguage === "en" ? "tr" : "en";
    saveLanguage(currentLanguage);
    applyLanguage();
  });
  document.addEventListener("click", (event) => {
    if (!expandedIpKey || ipPopover.hidden) return;
    if (!(event.target instanceof Element)) return;
    if (event.target.closest("#ipPopover") || event.target.closest("button.ip-more")) return;
    closeIpPopover();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && expandedIpKey) closeIpPopover();
  });
  window.addEventListener("scroll", (event) => {
    if (!expandedIpKey || ipPopover.hidden) return;
    if (event.target === ipPopover) return;
    const anchor = document.querySelector(`button.ip-more[data-ip-key="${CSS.escape(expandedIpKey)}"]`);
    if (anchor) positionIpPopover(anchor);
    else closeIpPopover();
  }, true);
  $("#connectAddress").addEventListener("change", updateConnectQr);
  $("#closeConnectDialog").addEventListener("click", () => $("#connectDialog").close());
  $("#connectDialog").addEventListener("click", (event) => {
    if (event.target === $("#connectDialog")) $("#connectDialog").close();
  });
  $("#defensePanel").addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    const removeButton = event.target.closest("button[data-remove-whitelist]");
    if (removeButton) {
      removeFromWhitelist(removeButton.dataset.removeWhitelist, removeButton.dataset.appName || "");
      return;
    }
    const actionButton = event.target.closest("button[data-defense-action]");
    if (!actionButton) return;
    performDefenseAction(actionButton.dataset.defenseAction, {
      pid: Number(actionButton.dataset.pid),
      appName: actionButton.dataset.appName || "",
      approvalId: actionButton.dataset.approvalId || "",
    });
  });
  $("#refreshDefense").addEventListener("click", () => {
    loadDefense().catch((error) => showToast(error.message));
  });
  $("#pluginNav").addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    const button = event.target.closest("button[data-view]");
    if (button) switchView(button.dataset.view);
  });
  $("#pluginActions").addEventListener("click", (event) => {
    if (!(event.target instanceof Element) || !currentPluginId) return;
    const button = event.target.closest("button[data-plugin-action]");
    if (!button) return;
    const plugin = pluginById(currentPluginId);
    const action = plugin && plugin.ui && Array.isArray(plugin.ui.actions)
      ? plugin.ui.actions.find((entry) => entry.id === button.dataset.pluginAction)
      : null;
    if (plugin && action) performPluginAction(plugin, action);
  });
  $("#pluginSearch").addEventListener("input", (event) => {
    if (!currentPluginId) return;
    pluginViewState(currentPluginId).search = event.target.value;
    const plugin = pluginById(currentPluginId);
    if (plugin && plugin.ui && plugin.ui.table) {
      renderPluginTableRows(plugin, plugin.ui.table, Array.isArray(plugin.rows) ? plugin.rows : []);
    }
  });
  $("#pluginFilter").addEventListener("change", (event) => {
    if (!currentPluginId) return;
    pluginViewState(currentPluginId).filterValue = event.target.value;
    const plugin = pluginById(currentPluginId);
    if (plugin && plugin.ui && plugin.ui.table) {
      renderPluginTableRows(plugin, plugin.ui.table, Array.isArray(plugin.rows) ? plugin.rows : []);
    }
  });
  $("#pluginFilterColumn").addEventListener("change", (event) => {
    if (!currentPluginId) return;
    const state = pluginViewState(currentPluginId);
    state.filterKey = event.target.value;
    state.filterValue = "";
    renderPluginView();
  });

  function switchView(view) {
    closeIpPopover();
    currentView = view;
    document.querySelectorAll("[data-view]").forEach((button) => {
      button.classList.toggle("active", button.dataset.view === view);
    });
    $("#livePanel").hidden = view !== "live";
    $("#historyPanel").hidden = view !== "history";
    $("#alertsPanel").hidden = view !== "alerts";
    $("#defensePanel").hidden = view !== "defense";
    const pluginView = view.startsWith("plugin:");
    $("#pluginPanel").hidden = !pluginView;
    if (pluginView) currentPluginId = view.slice("plugin:".length);
    renderPluginNav();
    renderPageTitle();
    if (view === "history" || view === "alerts") loadHistory().catch((error) => showToast(error.message));
    if (view === "defense") {
      renderDefense();
      loadDefense().catch((error) => showToast(error.message));
    }
    if (pluginView) {
      renderPluginView();
      loadPlugins().catch(() => showToast(t("pluginLoadFailure")));
    }
  }

  function historyURL() {
    const params = new URLSearchParams({ limit: "1000" });
    const app = $("#historyApp").value.trim();
    const from = $("#historyFrom").value;
    const to = $("#historyTo").value;
    if (app) params.set("app_name", app);
    if (from) params.set("from", new Date(from).toISOString());
    if (to) params.set("to", new Date(to).toISOString());
    return `/api/history?${params}`;
  }

  async function loadHistory() {
    const result = await requestJSON(historyURL());
    if (!result) return;
    latestAlerts = Array.isArray(result.alerts) ? result.alerts : [];
    latestSummaries = Array.isArray(result.summaries) ? result.summaries : [];
    renderHistory(latestSummaries);
    renderAlerts(latestAlerts);
  }

  function renderHistory(summaries) {
    const rows = $("#historyRows");
    rows.replaceChildren();
    const visibleRecords = summaries.filter((summary) => !dismissedHistoryKeys.has(summaryKey(summary)));
    const hiddenCount = summaries.length - visibleRecords.length;
    const visibleSummaries = groupHistorySummaries(visibleRecords);
    renderedHistorySummaries = visibleSummaries;
    for (const summary of visibleSummaries) {
      const row = document.createElement("tr");
      const start = new Date(summary.window_start);
      const end = new Date(summary.window_end);
      appendCell(row, `${start.toLocaleString(locale())} – ${end.toLocaleTimeString(locale())}`);
      appendCell(row, summary.app_name || t("unknownApp"));
      appendCell(row, summary.process_count > 1
        ? t("processCountSuffix", { count: summary.process_count })
        : summary.pids[0], "pid-cell");
      appendCell(row, `${prettyNumber(summary.avg_cpu_percent, 1)}%`, "cpu-cell");
      appendCell(row, `${prettyNumber(summary.avg_ram_mb, 1)} MiB`);
      appendCell(row, prettyBytes(summary.bytes_recv));
      appendCell(row, prettyBytes(summary.bytes_sent));
      appendCell(row, `${prettyBytes(summary.avg_disk_read_bytes_per_sec, true)} / ${prettyBytes(summary.avg_disk_write_bytes_per_sec, true)}`, "numeric-cell");
      appendCell(row, summary.avg_cpu_temperature_c === null || summary.avg_cpu_temperature_c === undefined
        ? "N/A"
        : `${prettyNumber(summary.avg_cpu_temperature_c, 1)}°C`, "numeric-cell");
      const ipCell = document.createElement("td");
      const historyIpKey = `history:${summary.window_start || ""}:${String(summary.app_name || "").toLowerCase()}`;
      appendIpCell(ipCell, summary.remote_ips, historyIpKey);
      row.append(ipCell);
      rows.append(row);
    }
    $("#emptyHistory").hidden = visibleSummaries.length !== 0;
    $("#emptyHistory").querySelector("strong").textContent =
      hiddenCount > 0 ? t("hiddenHistoryTitle") : t("noHistoryTitle");
    $("#emptyHistory").querySelector("span:last-child").textContent = hiddenCount > 0
      ? t("hiddenHistoryCopy")
      : t("tryHistoryAgain");
    $("#historyCount").textContent = t("recordCount", { count: visibleSummaries.length });
    $("#clearHistory").disabled = visibleSummaries.length === 0;
    $("#exportHistoryJSON").disabled = visibleSummaries.length === 0;
    $("#exportHistoryCSV").disabled = visibleSummaries.length === 0;
    $("#restoreDismissedHistory").hidden = hiddenCount === 0;
  }

  function groupHistorySummaries(summaries) {
    const groups = new Map();
    for (const summary of summaries) {
      const appName = String(summary.app_name || t("unknownApp")).trim();
      const key = JSON.stringify([summary.window_start || "", appName.toLowerCase()]);
      let group = groups.get(key);
      if (!group) {
        group = {
          window_start: summary.window_start,
          window_end: summary.window_end,
          app_name: appName,
          pids: new Set(),
          process_count: 0,
          avg_cpu_percent: 0,
          avg_ram_mb: 0,
          avg_disk_read_bytes_per_sec: 0,
          avg_disk_write_bytes_per_sec: 0,
          avg_system_disk_percent: 0,
          avg_cpu_temperature_c: null,
          bytes_recv: 0n,
          bytes_sent: 0n,
          remote_ips: new Set(),
          temperature_sum: 0,
          temperature_count: 0,
        };
        groups.set(key, group);
      }
      group.pids.add(Number(summary.pid));
      group.process_count++;
      group.avg_cpu_percent += Number(summary.avg_cpu_percent) || 0;
      group.avg_ram_mb += Number(summary.avg_ram_mb) || 0;
      group.avg_disk_read_bytes_per_sec += Number(summary.avg_disk_read_bytes_per_sec) || 0;
      group.avg_disk_write_bytes_per_sec += Number(summary.avg_disk_write_bytes_per_sec) || 0;
      group.avg_system_disk_percent += Number(summary.avg_system_disk_percent) || 0;
      if (summary.avg_cpu_temperature_c !== null && summary.avg_cpu_temperature_c !== undefined &&
          Number.isFinite(Number(summary.avg_cpu_temperature_c))) {
        group.temperature_sum += Number(summary.avg_cpu_temperature_c);
        group.temperature_count++;
      }
      try { group.bytes_recv += BigInt(summary.bytes_recv || 0); } catch {}
      try { group.bytes_sent += BigInt(summary.bytes_sent || 0); } catch {}
      for (const ip of Array.isArray(summary.remote_ips) ? summary.remote_ips : []) {
        group.remote_ips.add(ip);
      }
    }
    return Array.from(groups.values(), (group) => ({
      ...group,
      avg_cpu_temperature_c: group.temperature_count > 0
        ? group.temperature_sum / group.temperature_count
        : null,
      pids: Array.from(group.pids).sort((left, right) => left - right),
      bytes_recv: group.bytes_recv.toString(),
      bytes_sent: group.bytes_sent.toString(),
      remote_ips: Array.from(group.remote_ips).sort(),
    }));
  }

  function exportHistory(format) {
    if (!renderedHistorySummaries.length) return;
    const filename = `sentinel-usage-${new Date().toISOString().replaceAll(":", "-")}`;
    let content;
    let mimeType;
    let extension;
    if (format === "json") {
      content = JSON.stringify(renderedHistorySummaries, null, 2);
      mimeType = "application/json;charset=utf-8";
      extension = "json";
    } else {
      const headers = ["window_start", "window_end", "app_name", "process_count", "pids", "avg_cpu_percent", "avg_ram_mb", "bytes_recv", "bytes_sent", "avg_disk_read_bytes_per_sec", "avg_disk_write_bytes_per_sec", "avg_system_disk_percent", "avg_cpu_temperature_c", "remote_ips"];
      const records = renderedHistorySummaries.map((summary) => [
        summary.window_start,
        summary.window_end,
        summary.app_name,
        summary.process_count,
        summary.pids.join("; "),
        summary.avg_cpu_percent,
        summary.avg_ram_mb,
        summary.bytes_recv,
        summary.bytes_sent,
        summary.avg_disk_read_bytes_per_sec,
        summary.avg_disk_write_bytes_per_sec,
        summary.avg_system_disk_percent,
        summary.avg_cpu_temperature_c,
        summary.remote_ips.join("; "),
      ]);
      const csvCell = (value) => {
        const text = String(value ?? "");
        const safeText = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text;
        return `"${safeText.replaceAll('"', '""')}"`;
      };
      content = `\uFEFF${[headers, ...records].map((record) => record.map(csvCell).join(",")).join("\r\n")}`;
      mimeType = "text/csv;charset=utf-8";
      extension = "csv";
    }
    const url = URL.createObjectURL(new Blob([content], { type: mimeType }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `${filename}.${extension}`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  function renderAlerts(alerts) {
    const list = $("#alertRows");
    list.replaceChildren();
    const visibleAlerts = alerts.filter((alert) => !dismissedAlertKeys.has(alertKey(alert)));
    const hiddenCount = alerts.length - visibleAlerts.length;
    for (const alert of visibleAlerts) {
      const item = document.createElement("article");
      item.className = "alert-item";
      const symbol = document.createElement("span");
      symbol.className = "alert-symbol";
      symbol.textContent = "!";
      const content = document.createElement("div");
      const title = document.createElement("h3");
      title.textContent = alert.title || t("defaultAlertTitle");
      const message = document.createElement("p");
      message.textContent = alert.message || "";
      const meta = document.createElement("div");
      meta.className = "alert-meta";
      const application = document.createElement("span");
      application.textContent = `${alert.app_name || t("appLabel")} · PID ${alert.pid}`;
      const created = document.createElement("time");
      created.className = "alert-time";
      created.dateTime = alert.created_at;
      const createdAt = new Date(alert.created_at);
      created.textContent = Number.isNaN(createdAt.getTime())
        ? t("arrivalUnknown")
        : t("arrivalAt", { time: createdAt.toLocaleString(locale(), { dateStyle: "short", timeStyle: "medium" }) });
      meta.append(application, created);
      if (alert.remote_ips && alert.remote_ips.length) {
        const addresses = document.createElement("span");
        addresses.textContent = alert.remote_ips.join(", ");
        meta.append(addresses);
      }
      content.append(title, message, meta);
      const rule = document.createElement("span");
      rule.className = "alert-rule";
      rule.textContent = alert.rule || alert.severity || t("warning");
      item.append(symbol, content, rule);
      list.append(item);
    }
    $("#emptyAlerts").hidden = visibleAlerts.length !== 0;
    $("#emptyAlertsTitle").textContent = hiddenCount > 0 ? t("hiddenAlertsTitle") : t("noActiveAlerts");
    $("#emptyAlertsCopy").textContent = hiddenCount > 0
      ? t("hiddenAlertsCopy")
      : t("triggeredAlertsCopy");
    $("#alertTotal").textContent = t("alertCount", { count: visibleAlerts.length });
    $("#alertHealth").textContent = visibleAlerts.length ? t("alertsStored") : t("systemMonitored");
    $("#alertNavCount").textContent = String(visibleAlerts.length);
    $("#alertNavCount").hidden = visibleAlerts.length === 0;
    $("#clearAlerts").disabled = visibleAlerts.length === 0;
    $("#restoreDismissedAlerts").hidden = hiddenCount === 0;
  }

  function normalizeSecurityEvent(record) {
    let payload = {};
    if (record && record.event) {
      if (typeof record.event === "string") {
        try {
          payload = JSON.parse(record.event) || {};
        } catch (_) {
          payload = {};
        }
      } else if (typeof record.event === "object") {
        payload = record.event;
      }
    }
    return { ...payload, ...record };
  }

  function eventApprovalId(event) {
    return String(event.approval_id || "").trim();
  }

  function eventAppName(event) {
    return String(event.process_name || event.app_name || t("processFallback")).trim();
  }

  function eventKey(event) {
    if (event.id !== undefined && event.id !== null) return `id:${event.id}`;
    return `${event.event_type || ""}|${eventApprovalId(event)}|${event.occurred_at || event.timestamp || ""}|${event.pid || 0}`;
  }

  function eventTimestamp(event) {
    const timestamp = Date.parse(event.occurred_at || event.timestamp || "");
    return Number.isNaN(timestamp) ? 0 : timestamp;
  }

  function formatEventTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value || "—";
    return date.toLocaleString(locale(), { dateStyle: "short", timeStyle: "medium" });
  }

  function handleSecurityEvent(record) {
    const event = normalizeSecurityEvent(record);
    const key = eventKey(event);
    const index = latestSecurityEvents.findIndex((item) => eventKey(item) === key);
    if (index >= 0) latestSecurityEvents[index] = event;
    else latestSecurityEvents.unshift(event);
    latestSecurityEvents.sort((left, right) => eventTimestamp(right) - eventTimestamp(left));
    if (latestSecurityEvents.length > 300) latestSecurityEvents.length = 300;
    const approvalId = eventApprovalId(event);
    if (approvalId && event.event_type === "ZERO_TRUST_DECISION") resolvedApprovals.add(approvalId);
    renderDefense();
  }

  function upsertWhitelistEntry(entry) {
    if (!entry || !entry.sha256) return;
    const normalized = String(entry.sha256).toLowerCase();
    whitelistEntries = [entry, ...whitelistEntries.filter((item) => String(item.sha256).toLowerCase() !== normalized)];
    whitelistEntries.sort((left, right) => Date.parse(right.approved_at || "") - Date.parse(left.approved_at || ""));
  }

  function removeWhitelistEntry(sha256) {
    const normalized = String(sha256 || "").toLowerCase();
    whitelistEntries = whitelistEntries.filter((item) => String(item.sha256).toLowerCase() !== normalized);
  }

  async function loadDefense() {
    const [eventsResult, whitelistResult] = await Promise.all([
      requestJSON("/api/security-events?limit=300"),
      requestJSON("/api/whitelist"),
    ]);
    if (eventsResult && Array.isArray(eventsResult.events)) {
      latestSecurityEvents = eventsResult.events.map(normalizeSecurityEvent);
      latestSecurityEvents.sort((left, right) => eventTimestamp(right) - eventTimestamp(left));
    }
    if (whitelistResult && Array.isArray(whitelistResult.entries)) {
      whitelistEntries = whitelistResult.entries.slice();
      whitelistEntries.sort((left, right) => Date.parse(right.approved_at || "") - Date.parse(left.approved_at || ""));
    }
    const decisions = new Set(resolvedApprovals);
    for (const event of latestSecurityEvents) {
      const approvalId = eventApprovalId(event);
      if (approvalId && event.event_type === "ZERO_TRUST_DECISION") decisions.add(approvalId);
    }
    resolvedApprovals = decisions;
    defenseLoaded = true;
    renderDefense();
  }

  function pendingApprovals() {
    const decided = new Set();
    for (const event of latestSecurityEvents) {
      const approvalId = eventApprovalId(event);
      if (approvalId && event.event_type === "ZERO_TRUST_DECISION") decided.add(approvalId);
    }
    const seen = new Set();
    return latestSecurityEvents.filter((event) => {
      if (event.event_type !== "ZERO_TRUST_SUSPICIOUS_EXECUTION") return false;
      const approvalId = eventApprovalId(event);
      if (!approvalId || decided.has(approvalId) || resolvedApprovals.has(approvalId) || seen.has(approvalId)) return false;
      seen.add(approvalId);
      return true;
    });
  }

  function eventsOfType(eventType) {
    return latestSecurityEvents.filter((event) => event.event_type === eventType);
  }

  function actionKey(action, context) {
    return `${action}:${context.approvalId || context.pid || "unknown"}`;
  }

  function defenseActionLabel(action) {
    if (action === "suspend") return t("suspendAction");
    if (action === "resume") return t("resumeAction");
    if (action === "terminate") return t("terminateAction");
    if (action === "whitelist") return t("whitelistAction");
    if (action === "allow_execution") return t("allowAction");
    if (action === "deny_execution") return t("denyAction");
    return action;
  }

  function createDefenseActionButton(label, action, context, className = "button button-secondary") {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.dataset.defenseAction = action;
    button.dataset.pid = String(context.pid || "");
    button.dataset.appName = context.appName || "";
    button.dataset.approvalId = context.approvalId || "";
    button.disabled = defenseActions.has(actionKey(action, context));
    button.textContent = label;
    return button;
  }

  function createDefenseItem(event, tone, extraMetadata, actions = []) {
    const item = document.createElement("article");
    item.className = `defense-item ${tone || "neutral"}`;
    const body = document.createElement("div");
    body.className = "defense-item-body";
    const title = document.createElement("h3");
    title.textContent = event.title || t("unknownEvent");
    const message = document.createElement("p");
    message.textContent = event.message || event.reason || "";
    const meta = document.createElement("div");
    meta.className = "defense-meta";
    if (event.pid) meta.append(defenseMetaItem(t("pidLabel"), String(event.pid)));
    meta.append(defenseMetaItem(t("occurredLabel"), formatEventTime(event.occurred_at || event.timestamp)));
    for (const [label, value] of extraMetadata || []) {
      if (value !== undefined && value !== null && value !== "") meta.append(defenseMetaItem(label, String(value)));
    }
    body.append(title);
    if (message.textContent) body.append(message);
    body.append(meta);
    item.append(body);
    if (actions.length) {
      const actionWrap = document.createElement("div");
      actionWrap.className = "defense-item-actions";
      actionWrap.append(...actions);
      item.append(actionWrap);
    }
    return item;
  }

  function defenseMetaItem(label, value) {
    const span = document.createElement("span");
    span.className = "defense-meta-item";
    span.textContent = `${label}: ${value}`;
    return span;
  }

  function setDefenseList(listSelector, emptySelector, items) {
    const list = $(listSelector);
    const empty = $(emptySelector);
    list.replaceChildren(...items);
    list.hidden = items.length === 0;
    empty.hidden = items.length !== 0;
  }

  function renderDefense() {
    if (!defenseLoaded && !latestSecurityEvents.length && !whitelistEntries.length) return;
    const pending = pendingApprovals();
    $("#blockedCount").textContent = String(eventsOfType("BLOCKED_NETWORK").length);
    $("#ransomwareCount").textContent = String(eventsOfType("RANSOMWARE_SUSPENDED").length);
    $("#pendingCount").textContent = String(pending.length);
    $("#whitelistCount").textContent = String(whitelistEntries.length);
    $("#defenseNavCount").textContent = String(pending.length);
    $("#defenseNavCount").hidden = pending.length === 0;

    const pendingItems = pending.map((event) => {
      const appName = eventAppName(event);
      const approvalId = eventApprovalId(event);
      const context = { pid: Number(event.pid) || 0, appName, approvalId };
      const anomalies = Array.isArray(event.pe_anomalies) ? event.pe_anomalies : [];
      const extra = [
        [t("approvalLabel"), approvalId],
        [t("signatureLabel"), event.signature_status],
        [t("pathLabel"), event.process_path],
        [t("hashLabel"), event.sha256],
        [t("anomaliesLabel"), anomalies.length ? anomalies.join(", ") : ""],
      ];
      const actions = [
        createDefenseActionButton(t("allowExecution"), "allow_execution", context, "button button-primary"),
        createDefenseActionButton(t("denyExecution"), "deny_execution", context, "button defense-button-danger"),
        createDefenseActionButton(t("addToWhitelist"), "whitelist", context),
        createDefenseActionButton(t("terminateProcess"), "terminate", context, "button defense-button-danger"),
      ];
      return createDefenseItem(event, "high", extra, actions);
    });
    setDefenseList("#pendingApprovalList", "#emptyPendingApprovals", pendingItems);

    const ransomwareItems = eventsOfType("RANSOMWARE_SUSPENDED").map((event) => {
      const appName = eventAppName(event);
      const context = { pid: Number(event.pid) || 0, appName, approvalId: "" };
      const extra = [
        [t("triggerLabel"), event.trigger],
        [t("targetLabel"), event.target_path],
        [t("entropyLabel"), event.entropy_score],
        [t("affectedLabel"), Array.isArray(event.affected_paths) ? String(event.affected_paths.length) : ""],
      ];
      const actions = [
        createDefenseActionButton(t("resumeProcess"), "resume", context),
        createDefenseActionButton(t("terminateProcess"), "terminate", context, "button defense-button-danger"),
      ];
      return createDefenseItem(event, "critical", extra, actions);
    });
    setDefenseList("#ransomwareList", "#emptyRansomware", ransomwareItems);

    const blockedItems = eventsOfType("BLOCKED_NETWORK").map((event) => {
      const target = event.target_domain || event.remote_ip || "—";
      const remote = event.remote_ip ? `${event.remote_ip}:${event.remote_port || ""}` : "";
      return createDefenseItem(event, "warning", [
        [t("targetLabel"), target],
        [t("remoteLabel"), remote],
      ]);
    });
    setDefenseList("#blockedNetworkList", "#emptyBlockedNetwork", blockedItems);

    const whitelistItems = whitelistEntries.map((entry) => {
      const appName = entry.process_name || t("processFallback");
      const item = createDefenseItem({
        title: appName,
        message: entry.process_path || "",
        occurred_at: entry.approved_at,
      }, "info", [
        [t("hashLabel"), entry.sha256],
        [t("approvedLabel"), formatEventTime(entry.approved_at)],
      ]);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button defense-button-danger";
      remove.dataset.removeWhitelist = entry.sha256;
      remove.dataset.appName = appName;
      remove.disabled = defenseActions.has(`remove:${entry.sha256}`);
      remove.textContent = t("removeFromWhitelist");
      const actions = document.createElement("div");
      actions.className = "defense-item-actions";
      actions.append(remove);
      item.append(actions);
      return item;
    });
    setDefenseList("#whitelistList", "#emptyWhitelist", whitelistItems);

    const decisionItems = eventsOfType("ZERO_TRUST_DECISION").map((event) => {
      const allowed = String(event.decision || "").toUpperCase() === "ALLOWED";
      return createDefenseItem(event, allowed ? "info" : "critical", [
        [t("approvalLabel"), eventApprovalId(event)],
        [t("signatureLabel"), allowed ? t("decisionAllowed") : t("decisionDenied")],
      ]);
    });
    setDefenseList("#zeroTrustDecisionList", "#emptyZeroTrustDecisions", decisionItems);
  }

  async function performDefenseAction(action, context) {
    const key = actionKey(action, context);
    if (defenseActions.has(key)) return;
    const appName = context.appName || t("processFallback");
    if (action === "terminate" &&
        !window.confirm(t("confirmDefenseTerminate", { app: appName, pid: context.pid || "?" }))) return;
    if (action === "deny_execution" &&
        !window.confirm(t("confirmDefenseDeny", { app: appName }))) return;
    if (action === "whitelist" &&
        !window.confirm(t("confirmDefenseWhitelist", { app: appName }))) return;
    defenseActions.add(key);
    renderDefense();
    try {
      await requestJSON("/api/processes/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action,
          pid: Number(context.pid) || 0,
          app_name: context.appName || "",
          approval_id: context.approvalId || "",
        }),
      });
      if (context.approvalId) resolvedApprovals.add(context.approvalId);
      showToast(t("defenseActionSuccess", { action: defenseActionLabel(action), app: appName }));
      await loadDefense();
    } catch (error) {
      showToast(t("defenseActionFailure", { error: error.message }));
    } finally {
      defenseActions.delete(key);
      renderDefense();
    }
  }

  async function removeFromWhitelist(sha256, appName) {
    const normalized = String(sha256 || "").toLowerCase();
    if (!normalized || defenseActions.has(`remove:${normalized}`)) return;
    if (!window.confirm(t("confirmWhitelistRemove", { app: appName || normalized.slice(0, 12) }))) return;
    defenseActions.add(`remove:${normalized}`);
    renderDefense();
    try {
      await requestJSON(`/api/whitelist?sha256=${encodeURIComponent(normalized)}`, { method: "DELETE" });
      removeWhitelistEntry(normalized);
      showToast(t("whitelistRemoved", { app: appName || normalized.slice(0, 12) }));
      renderDefense();
    } catch (error) {
      showToast(t("defenseActionFailure", { error: error.message }));
    } finally {
      defenseActions.delete(`remove:${normalized}`);
      renderDefense();
    }
  }

  $("#clearAlerts").addEventListener("click", () => {
    const keys = new Set(dismissedAlertKeys);
    for (const alert of latestAlerts) keys.add(alertKey(alert));
    if (saveDismissedAlertKeys(keys)) {
      renderAlerts(latestAlerts);
      showToast(t("hiddenAlertsToast"));
    }
  });
  $("#restoreDismissedAlerts").addEventListener("click", () => {
    if (saveDismissedAlertKeys(new Set())) {
      renderAlerts(latestAlerts);
      showToast(t("restoredAlertsToast"));
    }
  });

  $("#clearHistory").addEventListener("click", () => {
    const keys = new Set(dismissedHistoryKeys);
    for (const summary of latestSummaries) keys.add(summaryKey(summary));
    if (saveDismissedHistoryKeys(keys)) {
      renderHistory(latestSummaries);
      showToast(t("hiddenHistoryToast"));
    }
  });
  $("#restoreDismissedHistory").addEventListener("click", () => {
    if (saveDismissedHistoryKeys(new Set())) {
      renderHistory(latestSummaries);
      showToast(t("restoredHistoryToast"));
    }
  });
  $("#exportHistoryJSON").addEventListener("click", () => exportHistory("json"));
  $("#exportHistoryCSV").addEventListener("click", () => exportHistory("csv"));

  $("#historySearch").addEventListener("click", () => {
    loadHistory().catch((error) => showToast(error.message));
  });
  $("#refreshAlerts").addEventListener("click", () => {
    loadHistory().catch((error) => showToast(error.message));
  });
  $("#historyApp").addEventListener("keydown", (event) => {
    if (event.key === "Enter") loadHistory().catch((error) => showToast(error.message));
  });

  window.addEventListener("resize", () => {
    if (!appView.hidden && currentView === "live") renderLive();
  });
  window.setInterval(renderLive, 1000);
  window.setInterval(() => {
    if (currentView === "alerts" && !appView.hidden) {
      loadHistory().catch(() => {});
    }
  }, 30000);
  window.setInterval(() => {
    if (currentView === "defense" && !appView.hidden) {
      loadDefense().catch(() => {});
    }
  }, 15000);
  window.setInterval(() => {
    if (currentView.startsWith("plugin:") && !appView.hidden) {
      loadPlugins().catch(() => {});
    }
  }, 30000);
  window.setInterval(() => {
    $("#clock").textContent = new Date().toLocaleTimeString(locale());
  }, 1000);

  applyLanguage();
  loginView.hidden = false;
  appView.hidden = true;
  checkSession();
})();

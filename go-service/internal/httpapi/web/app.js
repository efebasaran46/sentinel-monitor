"use strict";

(() => {
  const $ = (selector) => document.querySelector(selector);
  const liveMetrics = new Map();
  const liveMetricLastSeen = new Map();
  const terminatingApps = new Set();
  const liveMetricTTL = 3000;
  const dismissedAlertStorageKey = "supheli.dismissed-alerts.v1";
  const dismissedHistoryStorageKey = "supheli.dismissed-history.v1";
  const languageStorageKey = "sentinel.language.v1";
  const knownIpProviders = new Map([
    ["8.8.8.8", "googleDns"], ["8.8.4.4", "googleDns"],
    ["1.1.1.1", "cloudflare"], ["1.0.0.1", "cloudflare"],
    ["9.9.9.9", "quad9"], ["149.112.112.112", "quad9"],
    ["208.67.222.222", "openDns"], ["208.67.220.220", "openDns"],
    ["168.63.129.16", "microsoftAzure"],
  ]);
  const messages = {
    tr: {
      securityCenter: "SİSTEM GÜVENLİK MERKEZİ", welcomeBack: "Tekrar hoş geldiniz",
      loginIntro: "Canlı sistem görünümüne erişmek için oturum açın.", username: "Kullanıcı adı",
      password: "Parola", secureLogin: "Güvenli giriş", changeLanguage: "Dil / Language",
      windowsMonitor: "WINDOWS MONITOR", home: "Sentinel ana sayfa", workspace: "ÇALIŞMA ALANI", mainNavigation: "Ana gezinme",
      liveMonitoring: "Canlı izleme", usageHistory: "Geçmiş kullanım", securityAlerts: "Güvenlik alarmları",
      windowsAgent: "Windows ajanı", waitingConnection: "Bağlantı bekleniyor", logout: "Oturumu kapat",
      workspaceTitle: "Çalışma alanı", phoneQr: "Telefon QR", systemOverview: "SİSTEM GENEL BAKIŞI",
      liveIntro: "Uygulama etkinliği ve kaynak kullanımını gerçek zamanlı takip edin.", totalCpu: "TOPLAM CPU",
      applicationTotal: "Uygulama toplamı", totalRam: "TOPLAM RAM", systemUsed: "Sistem genelinde kullanılan",
      downloadSpeed: "İNDİRME HIZI", uploadSpeed: "YÜKLEME HIZI", perSecond: "/ sn",
      allApplications: "Tüm uygulamalar", live: "CANLI", cpuUsage: "CPU kullanımı",
      last60Seconds: "Son 60 saniye", cpuChartLabel: "Son 60 saniyedeki CPU kullanımı",
      networkTraffic: "Ağ trafiği", perSecondTransfer: "Saniyelik aktarım",
      downloaded: "İndirilen", uploaded: "Yüklenen", networkChartLabel: "Son 60 saniyedeki ağ trafiği",
      runningApplications: "Çalışan uygulamalar", applicationsShown: "uygulama gösteriliyor",
      searchAppIp: "Uygulama veya IP ara…", application: "UYGULAMA", downloadedPerSecond: "İNDİRİLEN / SN",
      uploadedPerSecond: "YÜKLENEN / SN", remoteIpAddresses: "UZAK IP ADRESLERİ", action: "İŞLEM",
      moreIps: "+{count} daha", ipConnections: "IP bağlantıları", rdapLookup: "Sahipliğini RDAP'te incele",
      googleDns: "Google DNS", cloudflare: "Cloudflare", quad9: "Quad9", openDns: "Cisco OpenDNS",
      microsoftAzure: "Microsoft Azure platform IP'si",
      noProcessData: "Henüz süreç verisi yok", agentConnectHint: "C++ ajanı bağlandığında canlı ölçümler burada görünür.",
      historicalData: "GEÇMİŞ VERİLER", historyIntro: "Dakikalık kaynak ve ağ kullanım özetlerini inceleyin.",
      applicationName: "Uygulama adı", from: "Başlangıç", to: "Bitiş", search: "Sorgula",
      historyRetention: "Son 1000 kayıtla sınırlıdır · Temizleme yalnızca bu tarayıcıdaki görünümü etkiler; kayıtlar korunur.",
      showHidden: "Gizlenenleri göster", hideDisplayed: "Görüntülenenleri temizle", timeRange: "ZAMAN ARALIĞI",
      averageCpu: "ORT. CPU", averageRam: "ORT. RAM", connectedIps: "BAĞLANILAN IP'LER",
      historyProcessId: "PID / SÜREÇ", exportJSON: "JSON aktar", exportCSV: "CSV aktar",
      rdapPrivacy: "IP adresi rdap.org'a gönderilir.",
      noRecords: "Kayıt bulunamadı", tryOtherFilters: "Farklı bir uygulama veya zaman aralığı deneyin.",
      threatView: "TEHDİT GÖRÜNÜMÜ", alertsIntro: "Kural motorunun tetiklediği uyarılar ve ilgili uygulamalar.",
      refresh: "Yenile", shownSecurityEvents: "Gösterilen güvenlik olayı", alertHistory: "Alarm geçmişi",
      alertRetention: "Temizleme yalnızca bu tarayıcıdaki görünümü etkiler; kayıtlar korunur.",
      localSecurityView: "Yerel güvenlik görünümü", lanAccess: "LAN ERİŞİMİ", connectPhone: "Telefonla bağlan",
      qrInstructions: "Telefonu bu ağa bağlayın ve QR kodunu tarayın.", networkAddress: "Ağ adresi",
      qrCodeAlt: "LAN bağlantı QR kodu", qrTrustNote: "İlk bağlantıda telefonda yerel CA sertifikasına güvenmeniz gerekebilir.",
      close: "Kapat", connecting: "Bağlanıyor", connected: "Canlı", reconnecting: "Yeniden bağlanıyor",
      agentActive: "Veri akışı aktif", agentWaiting: "Ajan bekleniyor", updatedAt: "Güncellendi {time}",
      waitingData: "Veri bekleniyor", appCount: "{count} uygulama", unknownApp: "Bilinmeyen uygulama",
      processCountSuffix: "{count} süreç", closeApp: "Uygulamayı kapat",
      closeAppAria: "{app} uygulamasının {count} sürecini kapat",
      confirmTerminate: "{app} uygulamasına ait listelenen {count} sürecin tamamı kapatılacak. Açık çalışmalar kaybolabilir.",
      processCloseFailure: "{closed} süreç kapatıldı; {failed} süreç kapatılamadı. {error}",
      processCloseGone: "{app}: {closed} süreç kapatıldı, {gone} süreç zaten çalışmıyordu.",
      processCloseSuccess: "{app}: {closed} süreç kapatıldı.",
      hiddenHistoryTitle: "Görüntülenen kayıt yok", noHistoryTitle: "Kayıt bulunamadı",
      hiddenHistoryCopy: "Temizlenen kullanım geçmişi bu tarayıcıda gizli; veritabanındaki kayıtlar korunuyor.",
      tryHistoryAgain: "Farklı bir uygulama veya zaman aralığı deneyin.", recordCount: "{count} kayıt",
      defaultAlertTitle: "Güvenlik uyarısı", appLabel: "Uygulama", arrivalUnknown: "Geliş zamanı bilinmiyor",
      arrivalAt: "Geliş zamanı: {time}", warning: "UYARI", hiddenAlertsTitle: "Görüntülenen uyarı yok",
      noActiveAlerts: "Aktif alarm yok", hiddenAlertsCopy: "Temizlenen uyarılar bu tarayıcıda gizli; alarm geçmişinde saklanıyor.",
      triggeredAlertsCopy: "Tetiklenen güvenlik uyarıları burada listelenir.", alertCount: "{count} alarm",
      alertsStored: "UYARILAR KAYITLI", systemMonitored: "SİSTEM İZLENİYOR",
      saveFailure: "Uyarılar temizlenemedi; tarayıcı depolama alanı kullanılamıyor.",
      historySaveFailure: "Geçmiş temizlenemedi; tarayıcı depolama alanı kullanılamıyor.",
      invalidCredentials: "Kullanıcı adı veya parola hatalı.", sessionExpired: "Oturumunuz sona erdi. Lütfen yeniden giriş yapın.",
      serverUnavailable: "Sunucuya bağlanılamadı. Yeniden deneyin.",
      metricParseFailure: "Canlı veri paketi okunamadı.",
      hiddenAlertsToast: "Uyarılar bu tarayıcıda gizlendi; kayıtlar korunuyor.",
      restoredAlertsToast: "Gizlenen uyarılar yeniden gösteriliyor.",
      hiddenHistoryToast: "Kullanım geçmişi bu tarayıcıda gizlendi; kayıtlar korunuyor.",
      restoredHistoryToast: "Gizlenen kullanım geçmişi yeniden gösteriliyor.",
      unavailableStorage: "Tarayıcı depolama alanı kullanılamıyor.",
      qrUnavailable: "Bu bilgisayarda kullanılabilir bir özel ağ adresi bulunamadı.",
      qrLoadFailure: "Bağlantı QR kodu yüklenemedi.", qrAddressLabel: "{ip} üzerinden bağlan",
      languageTitle: "Dil seçin", languageDescription: "Dashboard için bir dil seçin.",
      chooseNetwork: "Ağ arayüzü seçin", languageName: "Türkçe",
    },
    en: {
      securityCenter: "SYSTEM SECURITY CENTER", welcomeBack: "Welcome back",
      loginIntro: "Sign in to access the live system overview.", username: "Username",
      password: "Password", secureLogin: "Sign in securely", changeLanguage: "Language / Dil",
      windowsMonitor: "WINDOWS MONITOR", home: "Sentinel home", workspace: "WORKSPACE", mainNavigation: "Main navigation",
      liveMonitoring: "Live monitoring", usageHistory: "Usage history", securityAlerts: "Security alerts",
      windowsAgent: "Windows agent", waitingConnection: "Waiting for connection", logout: "Sign out",
      workspaceTitle: "Workspace", phoneQr: "Phone QR", systemOverview: "SYSTEM OVERVIEW",
      liveIntro: "Track application activity and resource use in real time.", totalCpu: "TOTAL CPU",
      applicationTotal: "Application total", totalRam: "TOTAL RAM", systemUsed: "Used across the system",
      downloadSpeed: "DOWNLOAD SPEED", uploadSpeed: "UPLOAD SPEED", perSecond: "/ sec",
      allApplications: "All applications", live: "LIVE", cpuUsage: "CPU usage",
      last60Seconds: "Last 60 seconds", cpuChartLabel: "CPU usage over the last 60 seconds",
      networkTraffic: "Network traffic", perSecondTransfer: "Transfer per second",
      downloaded: "Downloaded", uploaded: "Uploaded", networkChartLabel: "Network traffic over the last 60 seconds",
      runningApplications: "Running applications", applicationsShown: "applications shown",
      searchAppIp: "Search application or IP…", application: "APPLICATION", downloadedPerSecond: "DOWNLOADED / SEC",
      uploadedPerSecond: "UPLOADED / SEC", remoteIpAddresses: "REMOTE IP ADDRESSES", action: "ACTION",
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
    },
  };
  let language = readSavedLanguage();
  let languageSelected = Boolean(language);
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

  const loginView = $("#loginView");
  const appView = $("#appView");
  const loginForm = $("#loginForm");
  const loginButton = $("#loginButton");
  const loginError = $("#loginError");

  function readSavedLanguage() {
    try {
      const saved = window.localStorage.getItem(languageStorageKey);
      return saved === "tr" || saved === "en" ? saved : "";
    } catch (_) {
      return "";
    }
  }

  function locale() {
    return language === "en" ? "en-US" : "tr-TR";
  }

  function t(key, values = {}) {
    let message = messages[language || "tr"][key] || messages.tr[key] || key;
    for (const [name, value] of Object.entries(values)) {
      message = message.replaceAll(`{${name}}`, String(value));
    }
    return message;
  }

  function applyLanguage() {
    if (!language) return;
    document.documentElement.lang = language;
    document.title = `Sentinel | ${language === "en" ? "System Monitor" : "Sistem İzleme"}`;
    document.querySelectorAll("[data-i18n]").forEach((element) => {
      element.textContent = t(element.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
      element.placeholder = t(element.dataset.i18nPlaceholder);
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
      element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
    });
    document.querySelectorAll("[data-i18n-alt]").forEach((element) => {
      element.alt = t(element.dataset.i18nAlt);
    });
    $("#languageButton").textContent = language.toUpperCase();
    $("#languageButton").title = t("changeLanguage");
    $("#languageButton").setAttribute("aria-label", t("changeLanguage"));
    $("#qrButton").title = t("phoneQr");
    $("#connectionText").textContent = t(connectionStatusKey);
    $("#agentStatusText").textContent = t(agentStatusKey);
    $("#pageTitle").textContent = currentView === "live"
      ? t("liveMonitoring")
      : currentView === "history" ? t("usageHistory") : t("securityAlerts");
    if (!appView.hidden) {
      switchView(currentView);
      renderLive();
      renderHistory(latestSummaries);
      renderAlerts(latestAlerts);
    }
  }

  function openLanguagePicker() {
    $("#closeLanguage").hidden = !languageSelected;
    $("#languageView").hidden = false;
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

  function chooseLanguage(nextLanguage) {
    language = nextLanguage;
    languageSelected = true;
    try {
      window.localStorage.setItem(languageStorageKey, language);
    } catch (_) {
      showToast(t("unavailableStorage"));
    }
    applyLanguage();
    $("#languageView").hidden = true;
    if (loginView.hidden && appView.hidden) {
      loginView.hidden = false;
      checkSession();
    }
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
  }

  async function requestJSON(url, options = {}) {
    const response = await fetch(url, {
      credentials: "same-origin",
      cache: "no-store",
      ...options,
    });
    if (response.status === 401) {
      showLogin(t("sessionExpired"));
      throw new Error("Oturum gerekli");
    }
    if (!response.ok) {
      let detail = `İstek başarısız (${response.status})`;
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
      loginError.textContent = error.message === "Oturum gerekli"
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
    showLogin();
  }
  $("#logoutButton").addEventListener("click", logout);
  $("#mobileLogoutButton").addEventListener("click", logout);

  async function checkSession() {
    try {
      await requestJSON("/api/history?limit=1");
      showDashboard();
    } catch (error) {
      if (error.message === "Oturum gerekli") {
        showLogin();
        return;
      }
      if (error.message !== "Oturum gerekli") {
        loginError.textContent = t("serverUnavailable");
        loginError.hidden = false;
      }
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
      try {
        const metric = JSON.parse(event.data);
        if (metric && metric.type === "process_removed" && Number.isInteger(metric.pid)) {
          liveMetrics.delete(metric.pid);
          liveMetricLastSeen.delete(metric.pid);
        } else if (metric && Number.isInteger(metric.pid)) {
          liveMetrics.set(metric.pid, metric);
          liveMetricLastSeen.set(metric.pid, Date.now());
        }
      } catch (_) {
        showToast(t("metricParseFailure"));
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
    const now = Date.now();
    for (const pid of liveMetrics.keys()) {
      if (now - (liveMetricLastSeen.get(pid) || 0) > liveMetricTTL) {
        liveMetrics.delete(pid);
        liveMetricLastSeen.delete(pid);
      }
    }
    const metrics = Array.from(liveMetrics.values());
    if (metrics.length) {
      const latestSystemMetric = metrics.reduce((latest, metric) =>
        !latest || Date.parse(metric.timestamp) > Date.parse(latest.timestamp) ? metric : latest, null);
      cpu = Number(latestSystemMetric.system_cpu_percent) || 0;
      ram = Number(latestSystemMetric.system_ram_mb) || 0;
    }
    for (const metric of metrics) {
      down += Number(metric.bytes_recv) || 0;
      up += Number(metric.bytes_sent) || 0;
    }
    return { cpu, ram, down, up, metrics };
  }

  function renderLive() {
    if (appView.hidden) return;
    const totals = calculateTotals();
    $("#totalCpu").textContent = prettyNumber(totals.cpu, 1);
    $("#totalRam").textContent = prettyNumber(totals.ram, 0);
    $("#ramGb").textContent = `${prettyNumber(totals.ram / 1024, 2)} GiB`;
    $("#processCount").textContent = t("appCount", { count: groupProcessMetrics(totals.metrics).length });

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
    context.fillText(language === "en" ? "60 sec ago" : "60 sn önce", padding.left, height - 2);
    context.textAlign = "right";
    context.fillText(language === "en" ? "now" : "şimdi", width - padding.right, height - 2);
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
      const ipCell = document.createElement("td");
      appendIpCell(ipCell, group.remote_ips);
      row.append(ipCell);
      if (processTerminationEnabled) {
        const actionCell = document.createElement("td");
        const actions = document.createElement("div");
        actions.className = "process-actions";
        const terminateButton = document.createElement("button");
        terminateButton.className = "terminate-button";
        terminateButton.type = "button";
        terminateButton.dataset.terminateApp = group.app_name;
        terminateButton.disabled = terminatingApps.has(group.app_name.toLocaleLowerCase(locale()));
        terminateButton.textContent = t("closeApp");
        terminateButton.setAttribute("aria-label", t("closeAppAria", { app: group.app_name, count: group.processes.length }));
        actions.append(terminateButton);
        actionCell.append(actions);
        row.append(actionCell);
      }
      body.append(row);
    }
    $("#visibleProcessCount").textContent = String(filtered.length);
    $("#emptyProcesses").hidden = filtered.length !== 0;
  }

  function appendIpCell(cell, values) {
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
      more.textContent = t("moreIps", { count: ips.length - 2 });
      more.setAttribute("aria-expanded", "false");

      const popover = document.createElement("div");
      popover.className = "ip-popover";
      popover.setAttribute("popover", "auto");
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
      popover.append(title, ipList);
      popover.addEventListener("toggle", () => {
        more.setAttribute("aria-expanded", popover.matches(":popover-open") ? "true" : "false");
      });
      more.addEventListener("click", () => {
        if (popover.matches(":popover-open")) {
          popover.hidePopover();
          return;
        }
        const bounds = more.getBoundingClientRect();
        const width = Math.min(340, window.innerWidth - 24);
        popover.style.left = `${Math.max(12, Math.min(bounds.left, window.innerWidth - width - 12))}px`;
        popover.showPopover();
        const height = Math.min(popover.getBoundingClientRect().height, window.innerHeight - 24);
        const spaceBelow = window.innerHeight - bounds.bottom - 12;
        const top = spaceBelow >= height + 6
          ? bounds.bottom + 6
          : Math.max(12, bounds.top - height - 6);
        popover.style.top = `${top}px`;
      });
      list.append(more, popover);
    }
    if (!ips.length) list.textContent = "—";
    cell.append(list);
  }

  function groupProcessMetrics(metrics) {
    const groups = new Map();
    for (const metric of metrics) {
      const appName = String(metric.app_name || "Bilinmeyen uygulama").trim();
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
  document.querySelectorAll("[data-select-language]").forEach((button) => {
    button.addEventListener("click", () => chooseLanguage(button.dataset.selectLanguage));
  });
  $("#languageButton").addEventListener("click", openLanguagePicker);
  $("#loginLanguageButton").addEventListener("click", openLanguagePicker);
  $("#qrButton").addEventListener("click", openConnectDialog);
  $("#connectAddress").addEventListener("change", updateConnectQr);
  $("#closeConnectDialog").addEventListener("click", () => $("#connectDialog").close());
  $("#connectDialog").addEventListener("click", (event) => {
    if (event.target === $("#connectDialog")) $("#connectDialog").close();
  });
  $("#closeLanguage").addEventListener("click", () => {
    $("#languageView").hidden = true;
  });

  function switchView(view) {
    currentView = view;
    document.querySelectorAll("[data-view]").forEach((button) => {
      button.classList.toggle("active", button.dataset.view === view);
    });
    $("#livePanel").hidden = view !== "live";
    $("#historyPanel").hidden = view !== "history";
    $("#alertsPanel").hidden = view !== "alerts";
    $("#pageTitle").textContent = view === "live" ? t("liveMonitoring") : view === "history" ? t("usageHistory") : t("securityAlerts");
    if (view === "history") loadHistory().catch((error) => showToast(error.message));
    if (view === "alerts") loadHistory().catch((error) => showToast(error.message));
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
      const ipCell = document.createElement("td");
      appendIpCell(ipCell, summary.remote_ips);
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
          bytes_recv: 0n,
          bytes_sent: 0n,
          remote_ips: new Set(),
        };
        groups.set(key, group);
      }
      group.pids.add(Number(summary.pid));
      group.process_count++;
      group.avg_cpu_percent += Number(summary.avg_cpu_percent) || 0;
      group.avg_ram_mb += Number(summary.avg_ram_mb) || 0;
      try { group.bytes_recv += BigInt(summary.bytes_recv || 0); } catch {}
      try { group.bytes_sent += BigInt(summary.bytes_sent || 0); } catch {}
      for (const ip of Array.isArray(summary.remote_ips) ? summary.remote_ips : []) {
        group.remote_ips.add(ip);
      }
    }
    return Array.from(groups.values(), (group) => ({
      ...group,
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
      const headers = ["window_start", "window_end", "app_name", "process_count", "pids", "avg_cpu_percent", "avg_ram_mb", "bytes_recv", "bytes_sent", "remote_ips"];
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
    $("#clock").textContent = new Date().toLocaleTimeString(locale());
  }, 1000);

  if (languageSelected) {
    $("#languageView").hidden = true;
    loginView.hidden = false;
    applyLanguage();
    checkSession();
  } else {
    loginView.hidden = true;
  }
})();

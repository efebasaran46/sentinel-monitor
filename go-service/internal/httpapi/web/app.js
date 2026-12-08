"use strict";

(() => {
  const $ = (selector) => document.querySelector(selector);
  const liveMetrics = new Map();
  const liveMetricLastSeen = new Map();
  const terminatingApps = new Set();
  const liveMetricTTL = 3000;
  const dismissedAlertStorageKey = "supheli.dismissed-alerts.v1";
  const dismissedHistoryStorageKey = "supheli.dismissed-history.v1";
  const chartHistory = { cpu: [], down: [], up: [] };
  const maxPoints = 60;
  let socket = null;
  let reconnectTimer = null;
  let reconnectDelay = 1000;
  let toastTimer = null;
  let sortKey = "cpu_percent";
  let sortDirection = -1;
  let currentView = "live";
  let latestAlerts = [];
  let latestSummaries = [];
  let dismissedAlertKeys = readDismissedAlertKeys();
  let dismissedHistoryKeys = readDismissedHistoryKeys();
  let processTerminationEnabled = false;

  const loginView = $("#loginView");
  const appView = $("#appView");
  const loginForm = $("#loginForm");
  const loginButton = $("#loginButton");
  const loginError = $("#loginError");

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
      showToast("Uyarılar temizlenemedi; tarayıcı depolama alanı kullanılamıyor.");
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
      showToast("Geçmiş temizlenemedi; tarayıcı depolama alanı kullanılamıyor.");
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
      showLogin("Oturumunuz sona erdi. Lütfen yeniden giriş yapın.");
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
        ? "Kullanıcı adı veya parola hatalı."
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
      if (error.message !== "Oturum gerekli") {
        loginError.textContent = "Sunucuya bağlanılamadı. Yeniden deneyin.";
        loginError.hidden = false;
      }
      showLogin(loginError.textContent);
    }
  }

  function openWebSocket() {
    window.clearTimeout(reconnectTimer);
    if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
    setConnection(false, "Bağlanıyor");
    const websocketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    socket = new WebSocket(`${websocketProtocol}//${window.location.host}/ws`);
    socket.addEventListener("open", () => {
      reconnectDelay = 1000;
      setConnection(true, "Canlı");
      $("#agentStatusText").textContent = "Veri akışı aktif";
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
        showToast("Canlı veri paketi okunamadı.");
      }
    });
    socket.addEventListener("error", () => socket.close());
    socket.addEventListener("close", () => {
      setConnection(false, "Yeniden bağlanıyor");
      $("#agentStatusText").textContent = "Ajan bekleniyor";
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

  function setConnection(connected, text) {
    $("#connectionText").textContent = text;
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
    return Number.isFinite(number) ? number.toLocaleString("tr-TR", { maximumFractionDigits: digits }) : "0";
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
    $("#processCount").textContent = `${groupProcessMetrics(totals.metrics).length} uygulama`;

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
      ? `Güncellendi ${new Date().toLocaleTimeString("tr-TR")}`
      : "Veri bekleniyor";
    $("#clock").textContent = new Date().toLocaleTimeString("tr-TR");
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
    context.fillText("60 sn önce", padding.left, height - 2);
    context.textAlign = "right";
    context.fillText("şimdi", width - padding.right, height - 2);
  }

  function renderProcessTable(metrics) {
    const query = $("#processSearch").value.trim().toLocaleLowerCase("tr-TR");
    const filtered = groupProcessMetrics(metrics).filter((group) => {
      const processIds = group.processes.map((process) => process.pid).join(" ");
      const searchText = `${group.app_name} ${processIds} ${group.remote_ips.join(" ")}`.toLocaleLowerCase("tr-TR");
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
      appName.textContent = group.app_name || "Bilinmeyen uygulama";
      if (group.processes.length > 1) {
        appName.textContent += ` (${group.processes.length} süreç)`;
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
      const ipList = document.createElement("div");
      ipList.className = "ip-list";
      const ips = group.remote_ips;
      for (const ip of ips.slice(0, 2)) {
        const chip = document.createElement("span");
        chip.className = "ip-chip";
        chip.textContent = ip;
        chip.title = ip;
        ipList.append(chip);
      }
      if (ips.length > 2) {
        const more = document.createElement("span");
        more.className = "ip-more";
        more.textContent = `+${ips.length - 2}`;
        ipList.append(more);
      }
      if (!ips.length) ipList.textContent = "—";
      ipCell.append(ipList);
      row.append(ipCell);
      if (processTerminationEnabled) {
        const actionCell = document.createElement("td");
        const actions = document.createElement("div");
        actions.className = "process-actions";
        const terminateButton = document.createElement("button");
        terminateButton.className = "terminate-button";
        terminateButton.type = "button";
        terminateButton.dataset.terminateApp = group.app_name;
        terminateButton.disabled = terminatingApps.has(group.app_name.toLocaleLowerCase("tr-TR"));
        terminateButton.textContent = "Uygulamayı kapat";
        terminateButton.setAttribute("aria-label", `${group.app_name} uygulamasının ${group.processes.length} sürecini kapat`);
        actions.append(terminateButton);
        actionCell.append(actions);
        row.append(actionCell);
      }
      body.append(row);
    }
    $("#visibleProcessCount").textContent = String(filtered.length);
    $("#emptyProcesses").hidden = filtered.length !== 0;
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
    if (key === "app_name") return String(left.app_name).localeCompare(String(right.app_name), "tr-TR");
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
    const appName = button.dataset.terminateApp || "Uygulama";
    const appKey = appName.toLocaleLowerCase("tr-TR");
    const processes = Array.from(liveMetrics.values()).filter((process) =>
      String(process.app_name || "Bilinmeyen uygulama").trim().toLocaleLowerCase("tr-TR") === appKey);
    if (!processes.length || !processTerminationEnabled || terminatingApps.has(appKey)) return;
    if (!window.confirm(`${appName} uygulamasına ait listelenen ${processes.length} sürecin tamamı kapatılacak. Açık çalışmalar kaybolabilir.`)) {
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
        showToast(`${closed} süreç kapatıldı; ${failures.length} süreç kapatılamadı. ${failures[0].message}`);
      } else if (gone) {
        showToast(`${appName}: ${closed} süreç kapatıldı, ${gone} süreç zaten çalışmıyordu.`);
      } else {
        showToast(`${appName}: ${closed} süreç kapatıldı.`);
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

  function switchView(view) {
    currentView = view;
    document.querySelectorAll("[data-view]").forEach((button) => {
      button.classList.toggle("active", button.dataset.view === view);
    });
    $("#livePanel").hidden = view !== "live";
    $("#historyPanel").hidden = view !== "history";
    $("#alertsPanel").hidden = view !== "alerts";
    $("#pageTitle").textContent = view === "live" ? "Canlı izleme" : view === "history" ? "Geçmiş kullanım" : "Güvenlik alarmları";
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
    const visibleSummaries = summaries.filter((summary) => !dismissedHistoryKeys.has(summaryKey(summary)));
    const hiddenCount = summaries.length - visibleSummaries.length;
    for (const summary of visibleSummaries) {
      const row = document.createElement("tr");
      const start = new Date(summary.window_start);
      const end = new Date(summary.window_end);
      appendCell(row, `${start.toLocaleString("tr-TR")} – ${end.toLocaleTimeString("tr-TR")}`);
      appendCell(row, summary.app_name || "Bilinmeyen uygulama");
      appendCell(row, summary.pid, "pid-cell");
      appendCell(row, `${prettyNumber(summary.avg_cpu_percent, 1)}%`, "cpu-cell");
      appendCell(row, `${prettyNumber(summary.avg_ram_mb, 1)} MiB`);
      appendCell(row, prettyBytes(summary.bytes_recv));
      appendCell(row, prettyBytes(summary.bytes_sent));
      appendCell(row, (summary.remote_ips || []).join(", ") || "—");
      rows.append(row);
    }
    $("#emptyHistory").hidden = visibleSummaries.length !== 0;
    $("#emptyHistory").querySelector("strong").textContent =
      hiddenCount > 0 ? "Görüntülenen kayıt yok" : "Kayıt bulunamadı";
    $("#emptyHistory").querySelector("span:last-child").textContent = hiddenCount > 0
      ? "Temizlenen kullanım geçmişi bu tarayıcıda gizli; veritabanındaki kayıtlar korunuyor."
      : "Farklı bir uygulama veya zaman aralığı deneyin.";
    $("#historyCount").textContent = `${visibleSummaries.length} kayıt`;
    $("#clearHistory").disabled = visibleSummaries.length === 0;
    $("#restoreDismissedHistory").hidden = hiddenCount === 0;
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
      title.textContent = alert.title || "Güvenlik uyarısı";
      const message = document.createElement("p");
      message.textContent = alert.message || "";
      const meta = document.createElement("div");
      meta.className = "alert-meta";
      const application = document.createElement("span");
      application.textContent = `${alert.app_name || "Uygulama"} · PID ${alert.pid}`;
      const created = document.createElement("time");
      created.className = "alert-time";
      created.dateTime = alert.created_at;
      const createdAt = new Date(alert.created_at);
      created.textContent = Number.isNaN(createdAt.getTime())
        ? "Geliş zamanı bilinmiyor"
        : `Geliş zamanı: ${createdAt.toLocaleString("tr-TR", { dateStyle: "short", timeStyle: "medium" })}`;
      meta.append(application, created);
      if (alert.remote_ips && alert.remote_ips.length) {
        const addresses = document.createElement("span");
        addresses.textContent = alert.remote_ips.join(", ");
        meta.append(addresses);
      }
      content.append(title, message, meta);
      const rule = document.createElement("span");
      rule.className = "alert-rule";
      rule.textContent = alert.rule || alert.severity || "UYARI";
      item.append(symbol, content, rule);
      list.append(item);
    }
    $("#emptyAlerts").hidden = visibleAlerts.length !== 0;
    $("#emptyAlertsTitle").textContent = hiddenCount > 0 ? "Görüntülenen uyarı yok" : "Aktif alarm yok";
    $("#emptyAlertsCopy").textContent = hiddenCount > 0
      ? "Temizlenen uyarılar bu tarayıcıda gizli; alarm geçmişinde saklanıyor."
      : "Tetiklenen güvenlik uyarıları burada listelenir.";
    $("#alertTotal").textContent = `${visibleAlerts.length} alarm`;
    $("#alertHealth").textContent = visibleAlerts.length ? "UYARILAR KAYITLI" : "SİSTEM İZLENİYOR";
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
      showToast("Uyarılar bu tarayıcıda gizlendi; kayıtlar korunuyor.");
    }
  });
  $("#restoreDismissedAlerts").addEventListener("click", () => {
    if (saveDismissedAlertKeys(new Set())) {
      renderAlerts(latestAlerts);
      showToast("Gizlenen uyarılar yeniden gösteriliyor.");
    }
  });

  $("#clearHistory").addEventListener("click", () => {
    const keys = new Set(dismissedHistoryKeys);
    for (const summary of latestSummaries) keys.add(summaryKey(summary));
    if (saveDismissedHistoryKeys(keys)) {
      renderHistory(latestSummaries);
      showToast("Kullanım geçmişi bu tarayıcıda gizlendi; kayıtlar korunuyor.");
    }
  });
  $("#restoreDismissedHistory").addEventListener("click", () => {
    if (saveDismissedHistoryKeys(new Set())) {
      renderHistory(latestSummaries);
      showToast("Gizlenen kullanım geçmişi yeniden gösteriliyor.");
    }
  });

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
    $("#clock").textContent = new Date().toLocaleTimeString("tr-TR");
  }, 1000);

  checkSession();
})();

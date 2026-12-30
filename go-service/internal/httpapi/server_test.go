package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/auth"
	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/store"
)

func newTestServer(t *testing.T, alertURL string) (*Server, *store.Store) {
	t.Helper()
	database, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	api := New(
		database,
		aggregator.New(),
		analyzer.New(analyzer.Config{
			CPUThreshold:    85,
			UploadThreshold: 5 * 1024 * 1024,
			Cooldown:        time.Minute,
		}),
		auth.NewManager("admin", "test-password-123", time.Hour),
		Options{
			AgentAlertURL: alertURL,
			Logger:        log.New(io.Discard, "", 0),
		},
	)
	t.Cleanup(api.hub.close)
	return api, database
}

func TestEmbeddedDashboardAndAssetsAreServed(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.Handler()

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `id="loginForm"`) {
		t.Fatalf("dashboard response status=%d body=%s", response.Code, response.Body.String())
	}
	for _, marker := range []string{
		`id="qrButton"`, `id="connectDialog"`, `id="defensePanel"`,
		`id="pendingApprovalList"`, `id="whitelistList"`, `id="blockedNetworkList"`,
		`id="ransomwareList"`, `id="zeroTrustDecisionList"`,
		`id="totalDisk"`, `id="cpuTemperature"`,
	} {
		if !strings.Contains(response.Body.String(), marker) {
			t.Fatalf("embedded dashboard is missing %q", marker)
		}
	}
	if strings.Contains(response.Body.String(), `id="languageView"`) ||
		strings.Contains(response.Body.String(), `id="languageButton"`) {
		t.Fatal("embedded dashboard still contains the language selector")
	}
	csp := response.Header().Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "ws:") || !strings.Contains(csp, "wss:") {
		t.Fatal("dashboard response is missing its content security policy")
	}
	if !strings.Contains(response.Body.String(), `id="clearHistory"`) ||
		!strings.Contains(response.Body.String(), `id="restoreDismissedHistory"`) {
		t.Fatal("dashboard is missing the local usage-history visibility controls")
	}

	request = httptest.NewRequest(http.MethodGet, "/app.js", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "openWebSocket") ||
		!strings.Contains(response.Body.String(), `window.location.protocol === "https:" ? "wss:" : "ws:"`) ||
		!strings.Contains(response.Body.String(), "new WebSocket(`${websocketProtocol}//${window.location.host}/ws`)") ||
		!strings.Contains(response.Body.String(), "function openConnectDialog()") ||
		!strings.Contains(response.Body.String(), "function loadDefense()") ||
		!strings.Contains(response.Body.String(), "function performDefenseAction(") {
		t.Fatalf("embedded JavaScript response status=%d", response.Code)
	}
	if strings.Contains(response.Body.String(), "languageStorageKey") ||
		strings.Contains(response.Body.String(), "chooseLanguage") {
		t.Fatal("embedded JavaScript still contains language-selector code")
	}
}

func TestUsageHistoryHasNoDeleteEndpoint(t *testing.T) {
	api, database := newTestServer(t, "")
	if err := database.SaveAlert(context.Background(), analyzer.Alert{
		CreatedAt: time.Now().UTC(),
		PID:       9,
		AppName:   "kept.exe",
		RemoteIPs: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	api.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/api/history", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("history delete status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
	history, err := database.History(context.Background(), store.HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Summaries) != 0 || len(history.Alerts) != 1 || history.Alerts[0].AppName != "kept.exe" {
		t.Fatalf("history unexpectedly changed after rejected delete: %+v", history)
	}
}

func TestMetricsEndpointValidatesContractAndLoopback(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.Handler()

	body := `{"timestamp":"2026-12-07T10:43:00Z","pid":42,"app_name":"app.exe","cpu_percent":12.5,"ram_mb":64,"system_cpu_percent":22.5,"system_ram_mb":16384,"system_disk_percent":45.5,"system_disk_read_bytes_per_sec":2048,"system_disk_write_bytes_per_sec":4096,"cpu_temperature_c":56.5,"remote_ips":[],"remote_endpoints":[],"bytes_sent":100,"bytes_recv":200,"disk_read_bytes_per_sec":1024,"disk_write_bytes_per_sec":512}`
	request := httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(body))
	request.RemoteAddr = "192.0.2.10:4321"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("non-loopback metrics request status = %d, want %d", response.Code, http.StatusForbidden)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(`{"timestamp":"2026-12-07T10:43:00Z"}`))
	request.RemoteAddr = "127.0.0.1:4321"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("incomplete metrics request status = %d, want %d", response.Code, http.StatusBadRequest)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:4321"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("valid metrics request status = %d, want %d; body=%s", response.Code, http.StatusAccepted, response.Body)
	}
	invalidEndpoint := `{"timestamp":"2026-12-07T10:43:00Z","pid":42,"app_name":"app.exe","cpu_percent":12.5,"ram_mb":64,"system_cpu_percent":22.5,"system_ram_mb":16384,"system_disk_percent":45.5,"system_disk_read_bytes_per_sec":0,"system_disk_write_bytes_per_sec":0,"cpu_temperature_c":null,"remote_ips":[],"remote_endpoints":[{"ip":"not-an-ip","port":443}],"bytes_sent":100,"bytes_recv":200,"disk_read_bytes_per_sec":1024,"disk_write_bytes_per_sec":512}`
	request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(invalidEndpoint))
	request.RemoteAddr = "127.0.0.1:4321"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid remote endpoint status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	invalidSystemCPU := strings.Replace(body, `"system_cpu_percent":22.5`, `"system_cpu_percent":100.1`, 1)
	request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(invalidSystemCPU))
	request.RemoteAddr = "127.0.0.1:4321"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range system CPU status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	invalidMetrics := []struct {
		name string
		body string
	}{
		{name: "system disk", body: strings.Replace(body, `"system_disk_percent":45.5`, `"system_disk_percent":100.1`, 1)},
		{name: "high temperature", body: strings.Replace(body, `"cpu_temperature_c":56.5`, `"cpu_temperature_c":150.1`, 1)},
		{name: "low temperature", body: strings.Replace(body, `"cpu_temperature_c":56.5`, `"cpu_temperature_c":-20.1`, 1)},
		{name: "negative disk read", body: strings.Replace(body, `"disk_read_bytes_per_sec":1024`, `"disk_read_bytes_per_sec":-1`, 1)},
		{name: "negative disk write", body: strings.Replace(body, `"disk_write_bytes_per_sec":512`, `"disk_write_bytes_per_sec":-1`, 1)},
		{name: "missing disk read", body: strings.Replace(body, `"disk_read_bytes_per_sec":1024,`, ``, 1)},
		{name: "negative system disk read", body: strings.Replace(body, `"system_disk_read_bytes_per_sec":2048`, `"system_disk_read_bytes_per_sec":-1`, 1)},
		{name: "negative system disk write", body: strings.Replace(body, `"system_disk_write_bytes_per_sec":4096`, `"system_disk_write_bytes_per_sec":-1`, 1)},
	}
	for _, test := range invalidMetrics {
		request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(test.body))
		request.RemoteAddr = "127.0.0.1:4321"
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid %s status = %d, want %d; body=%s", test.name, response.Code, http.StatusBadRequest, response.Body)
		}
	}
	if got := len(api.latestSnapshot()); got != 1 {
		t.Fatalf("latest snapshot contains %d metrics, want 1", got)
	}
	nullableTemperature := strings.Replace(body, `"cpu_temperature_c":56.5`, `"cpu_temperature_c":null`, 1)
	request = httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(nullableTemperature))
	request.RemoteAddr = "127.0.0.1:4321"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("null temperature status = %d, want %d; body=%s", response.Code, http.StatusAccepted, response.Body)
	}
}

func TestStaleLiveMetricsArePrunedAfterThreeSeconds(t *testing.T) {
	api, _ := newTestServer(t, "")
	now := time.Now()
	api.latestMu.Lock()
	api.latestByPID[101] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 101},
		updatedAt: now.Add(-4 * time.Second),
	}
	api.latestByPID[202] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 202},
		updatedAt: now.Add(-2 * time.Second),
	}
	api.latestMu.Unlock()

	beforePrune := api.latestSnapshot()
	if len(beforePrune) != 1 || beforePrune[0].PID != 202 {
		t.Fatalf("new live snapshot = %+v, want only fresh PID 202", beforePrune)
	}
	api.pruneLatest(now)
	snapshot := api.latestSnapshot()
	if len(snapshot) != 1 || snapshot[0].PID != 202 {
		t.Fatalf("live snapshot after pruning = %+v, want only PID 202", snapshot)
	}
	api.latestMu.RLock()
	defer api.latestMu.RUnlock()
	if len(api.latestByPID) != 1 {
		t.Fatalf("live metric map has %d entries after pruning, want 1", len(api.latestByPID))
	}
}

func TestTerminateProcessRequiresSessionAndCurrentPIDIdentity(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	requestReceived := make(chan struct{}, 1)
	var agentStatus atomic.Int32
	agentStatus.Store(http.StatusOK)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Agent-Token"); got != token {
			t.Errorf("agent token = %q, want configured token", got)
			w.WriteHeader(http.StatusForbidden)
			return
		}

		var target struct {
			PID     uint32 `json:"pid"`
			AppName string `json:"app_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
			t.Errorf("decode termination request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if target.PID != 9876 || target.AppName != "sample.exe" {
			t.Errorf("agent received unexpected target: %+v", target)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requestReceived <- struct{}{}:
		default:
		}
		w.WriteHeader(int(agentStatus.Load()))
	}))
	defer agent.Close()

	api, _ := newTestServer(t, "")
	api.controlURL = agent.URL
	api.agentToken = token
	api.latestMu.Lock()
	api.latestByPID[9876] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 9876, AppName: "sample.exe"},
		updatedAt: time.Now(),
	}
	api.latestMu.Unlock()
	handler := api.Handler()

	body := `{"pid":9876,"app_name":"sample.exe"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/processes/terminate", strings.NewReader(body)))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated terminate status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	login := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	loginResponse := httptest.NewRecorder()
	handler.ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", loginResponse.Code, http.StatusOK)
	}
	cookie := loginResponse.Result().Cookies()[0]

	capabilities := httptest.NewRequest(http.MethodGet, "/api/capabilities", nil)
	capabilities.AddCookie(cookie)
	capabilitiesResponse := httptest.NewRecorder()
	handler.ServeHTTP(capabilitiesResponse, capabilities)
	if capabilitiesResponse.Code != http.StatusOK ||
		!strings.Contains(capabilitiesResponse.Body.String(), `"process_termination":true`) {
		t.Fatalf("termination capability response = %d %s", capabilitiesResponse.Code, capabilitiesResponse.Body.String())
	}

	terminateRequest := httptest.NewRequest(http.MethodPost, "/api/processes/terminate", strings.NewReader(body))
	terminateRequest.AddCookie(cookie)
	terminateResponse := httptest.NewRecorder()
	handler.ServeHTTP(terminateResponse, terminateRequest)
	if terminateResponse.Code != http.StatusOK {
		t.Fatalf("terminate status = %d, want %d; body=%s", terminateResponse.Code, http.StatusOK, terminateResponse.Body)
	}
	select {
	case <-requestReceived:
	case <-time.After(time.Second):
		t.Fatal("termination request was not forwarded to the local agent")
	}
	api.latestMu.RLock()
	_, stillLive := api.latestByPID[9876]
	api.latestMu.RUnlock()
	if stillLive {
		t.Fatal("successfully terminated process remained in the live list")
	}

	api.latestMu.Lock()
	api.latestByPID[9876] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 9876, AppName: "sample.exe"},
		updatedAt: time.Now(),
	}
	api.latestMu.Unlock()
	agentStatus.Store(http.StatusNotFound)
	alreadyExited := httptest.NewRequest(http.MethodPost, "/api/processes/terminate", strings.NewReader(body))
	alreadyExited.AddCookie(cookie)
	alreadyExitedResponse := httptest.NewRecorder()
	handler.ServeHTTP(alreadyExitedResponse, alreadyExited)
	if alreadyExitedResponse.Code != http.StatusNotFound {
		t.Fatalf("already-exited terminate status = %d, want %d",
			alreadyExitedResponse.Code, http.StatusNotFound)
	}
	api.latestMu.RLock()
	_, stillLive = api.latestByPID[9876]
	api.latestMu.RUnlock()
	if stillLive {
		t.Fatal("already-exited process remained in the live list")
	}

	api.latestMu.Lock()
	api.latestByPID[9876] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 9876, AppName: "sample.exe"},
		updatedAt: time.Now(),
	}
	api.latestMu.Unlock()
	agentStatus.Store(http.StatusUnauthorized)
	tokenMismatch := httptest.NewRequest(http.MethodPost, "/api/processes/terminate", strings.NewReader(body))
	tokenMismatch.AddCookie(cookie)
	tokenMismatchResponse := httptest.NewRecorder()
	handler.ServeHTTP(tokenMismatchResponse, tokenMismatch)
	if tokenMismatchResponse.Code != http.StatusBadGateway ||
		!strings.Contains(tokenMismatchResponse.Body.String(), "agent token mismatch") {
		t.Fatalf("agent token mismatch response = %d %s",
			tokenMismatchResponse.Code, tokenMismatchResponse.Body.String())
	}

	mismatch := httptest.NewRequest(http.MethodPost, "/api/processes/terminate",
		strings.NewReader(`{"pid":9876,"app_name":"other.exe"}`))
	mismatch.AddCookie(cookie)
	mismatchResponse := httptest.NewRecorder()
	handler.ServeHTTP(mismatchResponse, mismatch)
	if mismatchResponse.Code != http.StatusConflict {
		t.Fatalf("stale process identity status = %d, want %d", mismatchResponse.Code, http.StatusConflict)
	}
}

func TestHistoryAndWebSocketRequireAuthentication(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.Handler()

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/history", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated history status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated websocket status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	login := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	loginResponse := httptest.NewRecorder()
	handler.ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", loginResponse.Code, http.StatusOK)
	}
	cookies := loginResponse.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatalf("login did not set a protected session cookie: %v", cookies)
	}

	historyRequest := httptest.NewRequest(http.MethodGet, "/api/history?limit=10", nil)
	historyRequest.AddCookie(cookies[0])
	historyResponse := httptest.NewRecorder()
	handler.ServeHTTP(historyResponse, historyRequest)
	if historyResponse.Code != http.StatusOK {
		t.Fatalf("authenticated history status = %d, want %d", historyResponse.Code, http.StatusOK)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(historyResponse.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode history response: %v", err)
	}
	if _, ok := result["summaries"]; !ok {
		t.Fatal("history response is missing summaries")
	}
	if _, ok := result["alerts"]; !ok {
		t.Fatal("history response is missing alerts")
	}

	logoutRequest := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	logoutRequest.AddCookie(cookies[0])
	logoutResponse := httptest.NewRecorder()
	handler.ServeHTTP(logoutResponse, logoutRequest)
	if logoutResponse.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d, want %d", logoutResponse.Code, http.StatusNoContent)
	}
}

func TestLoginRateLimit(t *testing.T) {
	api, _ := newTestServer(t, "")
	handler := api.Handler()
	for attempt := 0; attempt < 5; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/login",
			strings.NewReader(`{"username":"admin","password":"wrong-password"}`))
		request.RemoteAddr = "192.168.1.20:5000"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("failed login %d status = %d, want %d", attempt+1, response.Code, http.StatusUnauthorized)
		}
	}

	request := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	request.RemoteAddr = "192.168.1.20:5000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited login status = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
}

func TestSecureCookieOptionMarksSessionCookieSecure(t *testing.T) {
	api, _ := newTestServer(t, "")
	api.secureCookie = true
	request := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	response := httptest.NewRecorder()
	api.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", response.Code, http.StatusOK)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("TLS-enabled login did not set a Secure cookie: %v", cookies)
	}
}

func TestAuthenticatedWebSocketStreamsMetrics(t *testing.T) {
	api, _ := newTestServer(t, "")
	api.latestMu.Lock()
	for pid := uint32(1000); pid < 1040; pid++ {
		api.latestByPID[pid] = liveMetric{
			metrics:   contract.ProcessMetrics{PID: pid, RemoteIPs: []string{}},
			updatedAt: time.Now(),
		}
	}
	api.latestMu.Unlock()
	httpServer := httptest.NewServer(api.Handler())
	defer httpServer.Close()

	loginResponse, err := http.Post(
		httpServer.URL+"/api/login",
		"application/json",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want %d", loginResponse.StatusCode, http.StatusOK)
	}
	cookies := loginResponse.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}

	header := http.Header{}
	header.Add("Cookie", cookies[0].Name+"="+cookies[0].Value)
	webSocketURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/ws"
	conn, _, err := websocket.DefaultDialer.Dial(webSocketURL, header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for index := 0; index < 40; index++ {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Fatalf("read initial snapshot item %d: %v", index, err)
		}
	}

	body := `{"timestamp":"2026-12-07T10:43:00Z","pid":88,"app_name":"live.exe","cpu_percent":2,"ram_mb":4,"system_cpu_percent":22.5,"system_ram_mb":16384,"system_disk_percent":45.5,"system_disk_read_bytes_per_sec":0,"system_disk_write_bytes_per_sec":0,"cpu_temperature_c":null,"remote_ips":[],"remote_endpoints":[],"bytes_sent":3,"bytes_recv":5,"disk_read_bytes_per_sec":0,"disk_write_bytes_per_sec":0}`
	metricRequest, err := http.NewRequest(http.MethodPost, httpServer.URL+"/api/metrics", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	metricResponse, err := http.DefaultClient.Do(metricRequest)
	if err != nil {
		t.Fatal(err)
	}
	metricResponse.Body.Close()
	if metricResponse.StatusCode != http.StatusAccepted {
		t.Fatalf("metrics status = %d, want %d", metricResponse.StatusCode, http.StatusAccepted)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, payload, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var metric map[string]json.RawMessage
	if err := json.Unmarshal(payload, &metric); err != nil {
		t.Fatal(err)
	}
	if string(metric["pid"]) != "88" {
		t.Fatalf("websocket delivered PID %s, want 88", metric["pid"])
	}
}

func TestMetricAnomalyIsStoredAndDispatchedToCppAgent(t *testing.T) {
	alertBody := make(chan map[string]string, 1)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode alert request: %v", err)
			return
		}
		alertBody <- payload
		w.WriteHeader(http.StatusAccepted)
	}))
	defer agent.Close()

	api, database := newTestServer(t, agent.URL)
	ctx, cancel := context.WithCancel(context.Background())
	backgroundDone := make(chan struct{})
	go func() {
		api.RunBackground(ctx)
		close(backgroundDone)
	}()
	defer func() {
		cancel()
		<-backgroundDone
	}()

	body := `{"timestamp":"2026-12-07T10:43:00Z","pid":7,"app_name":"worker.exe","cpu_percent":90,"ram_mb":64,"system_cpu_percent":22.5,"system_ram_mb":16384,"system_disk_percent":45.5,"system_disk_read_bytes_per_sec":0,"system_disk_write_bytes_per_sec":0,"cpu_temperature_c":null,"remote_ips":[],"remote_endpoints":[],"bytes_sent":100,"bytes_recv":200,"disk_read_bytes_per_sec":0,"disk_write_bytes_per_sec":0}`
	request := httptest.NewRequest(http.MethodPost, "/api/metrics", strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:4321"
	response := httptest.NewRecorder()
	api.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		cancel()
		<-backgroundDone
		t.Fatalf("metrics status = %d, want %d; body=%s", response.Code, http.StatusAccepted, response.Body)
	}

	select {
	case alert := <-alertBody:
		if alert["title"] == "" || !strings.Contains(alert["message"], "CPU") {
			t.Fatalf("incomplete agent alert payload: %+v", alert)
		}
		if !strings.Contains(alert["message"], "worker.exe") ||
			!strings.Contains(alert["message"], "PID: 7") {
			t.Fatalf("alert message does not identify its process: %+v", alert)
		}
	case <-time.After(2 * time.Second):
		cancel()
		<-backgroundDone
		t.Fatal("agent did not receive an alert")
	}

	history, err := database.History(context.Background(), store.HistoryFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Alerts) != 1 || history.Alerts[0].PID != 7 {
		t.Fatalf("alert was not persisted: %+v", history.Alerts)
	}
	cancel()
	<-backgroundDone
}

package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/store"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

const testAgentToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const zeroTrustEventJSON = `{"event_type":"ZERO_TRUST_SUSPICIOUS_EXECUTION","timestamp":"2026-12-07T10:43:00Z","approval_id":"%s","pid":%d,"process_name":"dropper.exe","process_path":"C:\\Users\\User\\AppData\\Local\\Temp\\dropper.exe","parent_pid":10,"parent_name":"winword.exe","sha256":"%s","signature_status":"UNSIGNED","is_signed":false,"high_risk_path":true,"pe_anomalies":[],"reason":"unsigned binary in high-risk path","action_taken":"SUSPENDED_PENDING_APPROVAL"}`

func loginCookie(t *testing.T, handler http.Handler) *http.Cookie {
	t.Helper()
	login := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, login)
	if response.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", response.Code, http.StatusOK)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	return cookies[0]
}

func TestSecurityEventIngestionPersistsAndBroadcasts(t *testing.T) {
	api, database := newTestServer(t, "")
	httpServer := httptest.NewServer(api.Handler())
	defer httpServer.Close()

	loginResponse, err := http.Post(httpServer.URL+"/api/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", loginResponse.StatusCode)
	}
	cookie := loginResponse.Cookies()[0]
	header := http.Header{}
	header.Add("Cookie", cookie.Name+"="+cookie.Value)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+"/ws", header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	body := `{"event_type":"BLOCKED_NETWORK","timestamp":"2026-12-07T10:43:00Z","pid":42,"process_name":"example.exe","target_domain":"malicious.invalid","remote_ip":"203.0.113.1","remote_port":53,"action_taken":"DROPPED"}`
	postResponse, err := http.Post(httpServer.URL+"/api/security-events", "application/json",
		strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer postResponse.Body.Close()
	if postResponse.StatusCode != http.StatusAccepted {
		t.Fatalf("security event status = %d, want %d", postResponse.StatusCode, http.StatusAccepted)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, payload, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var message struct {
		Type        string          `json:"type"`
		EventType   string          `json:"event_type"`
		PID         uint32          `json:"pid"`
		ProcessName string          `json:"process_name"`
		Message     string          `json:"message"`
		Event       json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal(payload, &message); err != nil {
		t.Fatal(err)
	}
	if message.Type != "security_event" || message.EventType != contract.EventTypeBlockedNetwork ||
		message.PID != 42 || message.ProcessName != "example.exe" ||
		!strings.Contains(message.Message, "malicious.invalid") {
		t.Fatalf("unexpected websocket security event: %+v", message)
	}
	var inner map[string]any
	if err := json.Unmarshal(message.Event, &inner); err != nil || inner["event_type"] != contract.EventTypeBlockedNetwork {
		t.Fatalf("unexpected embedded event payload: %s (%v)", message.Event, err)
	}

	listRequest := httptest.NewRequest(http.MethodGet, "/api/security-events?event_type=BLOCKED_NETWORK", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("list security events status = %d body=%s", listResponse.Code, listResponse.Body)
	}
	var listed struct {
		Events []struct {
			ID          int64  `json:"id"`
			EventType   string `json:"event_type"`
			ProcessName string `json:"process_name"`
		} `json:"events"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Events) != 1 || listed.Events[0].EventType != contract.EventTypeBlockedNetwork ||
		listed.Events[0].ProcessName != "example.exe" {
		t.Fatalf("unexpected listed security events: %+v", listed.Events)
	}
	events, err := database.ListSecurityEvents(context.Background(), store.SecurityEventFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("persisted events = %d, want 1", len(events))
	}

	nonLoopback := httptest.NewRequest(http.MethodPost, "/api/security-events", strings.NewReader(body))
	nonLoopback.RemoteAddr = "192.168.1.50:5000"
	forbidden := httptest.NewRecorder()
	api.Handler().ServeHTTP(forbidden, nonLoopback)
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("non-loopback security event status = %d, want %d", forbidden.Code, http.StatusForbidden)
	}
	invalid := httptest.NewRequest(http.MethodPost, "/api/security-events",
		strings.NewReader(`{"event_type":"BLOCKED_NETWORK","timestamp":"bad"}`))
	invalid.RemoteAddr = "127.0.0.1:4000"
	invalidResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid security event status = %d, want %d", invalidResponse.Code, http.StatusBadRequest)
	}
}

func TestWhitelistControlStoresHashSyncsAndAutoApproves(t *testing.T) {
	controlCommands := make(chan contract.ProcessControlCommand, 4)
	blacklistSyncs := make(chan contract.BlacklistSync, 1)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != testAgentToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/control":
			var command contract.ProcessControlCommand
			if err := json.NewDecoder(r.Body).Decode(&command); err != nil {
				t.Errorf("decode control command: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			controlCommands <- command
			w.WriteHeader(http.StatusOK)
		case "/blacklist":
			var payload contract.BlacklistSync
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode blacklist sync: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			blacklistSyncs <- payload
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer agent.Close()

	api, database := newTestServer(t, "")
	api.commandURL = agent.URL + "/control"
	api.blacklistURL = agent.URL + "/blacklist"
	api.agentToken = testAgentToken
	api.threatIntel = threatintel.New([]string{"malicious.invalid"}, []string{"203.0.113.9"}, []uint16{4444})

	hash := strings.Repeat("a", 64)
	postEvent := func(approvalID string, pid uint32) *httptest.ResponseRecorder {
		body := fmt.Sprintf(zeroTrustEventJSON, approvalID, pid, hash)
		request := httptest.NewRequest(http.MethodPost, "/api/security-events", strings.NewReader(body))
		request.RemoteAddr = "127.0.0.1:4321"
		response := httptest.NewRecorder()
		api.Handler().ServeHTTP(response, request)
		return response
	}

	first := postEvent("zt-approval-1", 4242)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first event status = %d body=%s", first.Code, first.Body)
	}
	select {
	case command := <-controlCommands:
		t.Fatalf("non-whitelisted process was unexpectedly controlled: %+v", command)
	default:
	}

	cookie := loginCookie(t, api.Handler())
	whitelistRequest := httptest.NewRequest(http.MethodPost, "/api/processes/control",
		strings.NewReader(`{"action":"whitelist","approval_id":"zt-approval-1"}`))
	whitelistRequest.AddCookie(cookie)
	whitelistResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(whitelistResponse, whitelistRequest)
	if whitelistResponse.Code != http.StatusOK ||
		!strings.Contains(whitelistResponse.Body.String(), `"status":"whitelisted"`) ||
		!strings.Contains(whitelistResponse.Body.String(), hash) {
		t.Fatalf("whitelist control response = %d %s", whitelistResponse.Code, whitelistResponse.Body)
	}
	select {
	case command := <-controlCommands:
		if command.Action != contract.CommandAllowExecution || command.ApprovalID != "zt-approval-1" ||
			command.PID != 4242 || command.AppName != "dropper.exe" {
			t.Fatalf("unexpected whitelist control command: %+v", command)
		}
	case <-time.After(time.Second):
		t.Fatal("whitelist action did not forward allow_execution to the agent")
	}
	whitelisted, err := database.IsHashWhitelisted(context.Background(), hash)
	if err != nil || !whitelisted {
		t.Fatalf("hash was not stored in the whitelist: whitelisted=%v err=%v", whitelisted, err)
	}

	if err := api.syncBlacklist(context.Background()); err != nil {
		t.Fatalf("sync blacklist: %v", err)
	}
	select {
	case payload := <-blacklistSyncs:
		if payload.Version == "" || payload.UpdatedAt == "" {
			t.Fatalf("blacklist sync is missing version metadata: %+v", payload)
		}
		if len(payload.Domains) != 1 || payload.Domains[0] != "malicious.invalid" ||
			len(payload.IPs) != 1 || payload.IPs[0] != "203.0.113.9" ||
			len(payload.BlockedPorts) != 1 || payload.BlockedPorts[0] != 4444 {
			t.Fatalf("blacklist sync is missing threat intel: %+v", payload)
		}
		if len(payload.WhitelistedHashes) != 1 || payload.WhitelistedHashes[0] != hash {
			t.Fatalf("blacklist sync is missing whitelisted hashes: %+v", payload.WhitelistedHashes)
		}
	case <-time.After(time.Second):
		t.Fatal("blacklist sync was not sent to the agent")
	}

	second := postEvent("zt-approval-2", 4243)
	if second.Code != http.StatusAccepted {
		t.Fatalf("second event status = %d body=%s", second.Code, second.Body)
	}
	select {
	case command := <-controlCommands:
		if command.Action != contract.CommandAllowExecution || command.ApprovalID != "zt-approval-2" ||
			command.PID != 4243 {
			t.Fatalf("unexpected auto-approval command: %+v", command)
		}
	case <-time.After(time.Second):
		t.Fatal("whitelisted execution was not auto-approved")
	}

	listRequest := httptest.NewRequest(http.MethodGet, "/api/whitelist", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), hash) {
		t.Fatalf("whitelist list response = %d %s", listResponse.Code, listResponse.Body)
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/whitelist?sha256="+hash, nil)
	deleteRequest.AddCookie(cookie)
	deleteResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusOK {
		t.Fatalf("whitelist delete response = %d %s", deleteResponse.Code, deleteResponse.Body)
	}
	removed, err := database.IsHashWhitelisted(context.Background(), hash)
	if err != nil || removed {
		t.Fatalf("hash should be removed after delete: removed=%v err=%v", removed, err)
	}
}

func TestExpiredApprovalResolvesWithoutAgentCall(t *testing.T) {
	agentCalls := 0
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentCalls++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer agent.Close()

	api, database := newTestServer(t, "")
	api.commandURL = agent.URL + "/control"
	api.agentToken = testAgentToken

	hash := strings.Repeat("d", 64)
	body := fmt.Sprintf(zeroTrustEventJSON, "zt-expired-1", 999999, hash)
	eventRequest := httptest.NewRequest(http.MethodPost, "/api/security-events", strings.NewReader(body))
	eventRequest.RemoteAddr = "127.0.0.1:4321"
	eventResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(eventResponse, eventRequest)
	if eventResponse.Code != http.StatusAccepted {
		t.Fatalf("event status = %d body=%s", eventResponse.Code, eventResponse.Body)
	}

	cookie := loginCookie(t, api.Handler())
	controlRequest := httptest.NewRequest(http.MethodPost, "/api/processes/control",
		strings.NewReader(`{"action":"allow_execution","approval_id":"zt-expired-1"}`))
	controlRequest.AddCookie(cookie)
	controlResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(controlResponse, controlRequest)
	if controlResponse.Code != http.StatusOK ||
		!strings.Contains(controlResponse.Body.String(), `"status":"resolved"`) {
		t.Fatalf("expired approval response = %d %s", controlResponse.Code, controlResponse.Body)
	}
	if agentCalls != 0 {
		t.Fatalf("agent was called %d times for an expired approval", agentCalls)
	}
	events, err := database.ListSecurityEvents(context.Background(), store.SecurityEventFilter{
		Limit:      10,
		EventType:  contract.EventTypeZeroTrustDecision,
		ApprovalID: "zt-expired-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ActionTaken != contract.ActionTakenTerminated {
		t.Fatalf("expired approval decision events = %+v", events)
	}
}

func TestProcessControlRESTAndWebSocketForwardCommands(t *testing.T) {
	controlCommands := make(chan contract.ProcessControlCommand, 4)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != testAgentToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var command contract.ProcessControlCommand
		if err := json.NewDecoder(r.Body).Decode(&command); err != nil {
			t.Errorf("decode control command: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		controlCommands <- command
		w.WriteHeader(http.StatusOK)
	}))
	defer agent.Close()

	api, _ := newTestServer(t, "")
	api.commandURL = agent.URL
	api.agentToken = testAgentToken
	api.latestMu.Lock()
	api.latestByPID[5002] = liveMetric{
		metrics:   contract.ProcessMetrics{PID: 5002, AppName: "term.exe"},
		updatedAt: time.Now(),
	}
	api.latestMu.Unlock()

	unauthenticated := httptest.NewRequest(http.MethodPost, "/api/processes/control",
		strings.NewReader(`{"action":"resume","pid":5000,"app_name":"sample.exe"}`))
	unauthenticatedResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(unauthenticatedResponse, unauthenticated)
	if unauthenticatedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated control status = %d, want %d",
			unauthenticatedResponse.Code, http.StatusUnauthorized)
	}

	cookie := loginCookie(t, api.Handler())
	resumeRequest := httptest.NewRequest(http.MethodPost, "/api/processes/control",
		strings.NewReader(`{"action":"resume","pid":5000,"app_name":"sample.exe"}`))
	resumeRequest.AddCookie(cookie)
	resumeResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(resumeResponse, resumeRequest)
	if resumeResponse.Code != http.StatusOK ||
		!strings.Contains(resumeResponse.Body.String(), `"action":"resume"`) {
		t.Fatalf("resume control response = %d %s", resumeResponse.Code, resumeResponse.Body)
	}
	select {
	case command := <-controlCommands:
		if command.Action != contract.CommandResume || command.PID != 5000 ||
			command.AppName != "sample.exe" {
			t.Fatalf("unexpected resume command: %+v", command)
		}
	case <-time.After(time.Second):
		t.Fatal("resume command was not forwarded to the agent")
	}

	terminateRequest := httptest.NewRequest(http.MethodPost, "/api/processes/control",
		strings.NewReader(`{"action":"terminate","pid":5002,"app_name":"term.exe"}`))
	terminateRequest.AddCookie(cookie)
	terminateResponse := httptest.NewRecorder()
	api.Handler().ServeHTTP(terminateResponse, terminateRequest)
	if terminateResponse.Code != http.StatusOK {
		t.Fatalf("terminate control response = %d %s", terminateResponse.Code, terminateResponse.Body)
	}
	select {
	case command := <-controlCommands:
		if command.Action != contract.CommandTerminate || command.PID != 5002 {
			t.Fatalf("unexpected terminate command: %+v", command)
		}
	case <-time.After(time.Second):
		t.Fatal("terminate command was not forwarded to the agent")
	}
	api.latestMu.RLock()
	_, stillLive := api.latestByPID[5002]
	api.latestMu.RUnlock()
	if stillLive {
		t.Fatal("terminated process remained in the live list")
	}

	httpServer := httptest.NewServer(api.Handler())
	defer httpServer.Close()
	loginResponse, err := http.Post(httpServer.URL+"/api/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"test-password-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", loginResponse.StatusCode)
	}
	wsCookie := loginResponse.Cookies()[0]
	header := http.Header{}
	header.Add("Cookie", wsCookie.Name+"="+wsCookie.Value)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+"/ws", header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage,
		[]byte(`{"type":"control","action":"resume","pid":5001,"app_name":"sample.exe"}`)); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	for attempts := 0; attempts < 5; attempts++ {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		var message map[string]any
		if err := json.Unmarshal(payload, &message); err != nil {
			t.Fatal(err)
		}
		if message["type"] == "command_result" {
			result = message
			break
		}
	}
	if result == nil || result["ok"] != true || result["action"] != "resume" {
		t.Fatalf("unexpected websocket command result: %+v", result)
	}
	select {
	case command := <-controlCommands:
		if command.Action != contract.CommandResume || command.PID != 5001 ||
			command.AppName != "sample.exe" {
			t.Fatalf("unexpected websocket resume command: %+v", command)
		}
	case <-time.After(time.Second):
		t.Fatal("websocket resume command was not forwarded to the agent")
	}
}

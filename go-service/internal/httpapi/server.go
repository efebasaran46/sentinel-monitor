package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"supheli-aktivite-araci/go-service/internal/aggregator"
	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/auth"
	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/store"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

const (
	maxMetricBodyBytes  = 64 * 1024
	maxLoginBodyBytes   = 8 * 1024
	maxCommandBodyBytes = 2 * 1024
	liveMetricTTL       = 3 * time.Second
)

var metricFields = []string{
	"timestamp", "pid", "app_name", "cpu_percent",
	"ram_mb", "system_cpu_percent", "system_ram_mb",
	"system_disk_percent", "system_disk_read_bytes_per_sec",
	"system_disk_write_bytes_per_sec", "cpu_temperature_c",
	"remote_ips", "remote_endpoints", "bytes_sent", "bytes_recv",
	"disk_read_bytes_per_sec", "disk_write_bytes_per_sec",
}

type Options struct {
	AgentAlertURL     string
	ProcessControlURL string
	AgentControlURL   string
	AgentBlacklistURL string
	AgentToken        string
	HistoryRetention  time.Duration
	ConnectPort       string
	SecureCookie      bool
	ThreatIntel       *threatintel.Engine
	Logger            *log.Logger
}

type Server struct {
	store            *store.Store
	aggregator       *aggregator.Aggregator
	analyzer         *analyzer.Analyzer
	sessions         *auth.Manager
	alertURL         string
	controlURL       string
	commandURL       string
	blacklistURL     string
	agentToken       string
	historyRetention time.Duration
	connectPort      string
	secureCookie     bool
	logger           *log.Logger
	alertClient      *http.Client
	pluginClient     *http.Client
	alertQueue       chan analyzer.Alert
	hub              *hub
	plugins          *pluginRegistry
	threatIntel      *threatintel.Engine
	blacklistDirty   chan struct{}
	blacklistSyncMu  sync.Mutex
	latestMu         sync.RWMutex
	latestByPID      map[uint32]liveMetric
	loginMu          sync.Mutex
	loginAttempts    map[string]loginAttempt
}

type liveMetric struct {
	metrics   contract.ProcessMetrics
	updatedAt time.Time
}

type loginAttempt struct {
	windowStarted time.Time
	failures      int
	blockedUntil  time.Time
}

func New(database *store.Store, processAggregator *aggregator.Aggregator,
	ruleAnalyzer *analyzer.Analyzer, sessions *auth.Manager, options Options) *Server {
	if options.Logger == nil {
		options.Logger = log.New(io.Discard, "", 0)
	}
	if options.ConnectPort == "" {
		options.ConnectPort = "8080"
	}
	commandURL := options.AgentControlURL
	if commandURL == "" && strings.HasSuffix(options.ProcessControlURL, "/terminate") {
		commandURL = strings.TrimSuffix(options.ProcessControlURL, "/terminate") + "/control"
	}
	threatIntel := options.ThreatIntel
	if threatIntel == nil {
		threatIntel = threatintel.New(nil, nil, nil)
	}
	return &Server{
		store:            database,
		aggregator:       processAggregator,
		analyzer:         ruleAnalyzer,
		sessions:         sessions,
		alertURL:         options.AgentAlertURL,
		controlURL:       options.ProcessControlURL,
		commandURL:       commandURL,
		blacklistURL:     options.AgentBlacklistURL,
		agentToken:       options.AgentToken,
		historyRetention: options.HistoryRetention,
		connectPort:      options.ConnectPort,
		secureCookie:     options.SecureCookie,
		logger:           options.Logger,
		threatIntel:      threatIntel,
		blacklistDirty:   make(chan struct{}, 1),
		alertClient: &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		pluginClient: &http.Client{
			Timeout: pluginActionTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		alertQueue:    make(chan analyzer.Alert, 128),
		hub:           newHub(options.Logger),
		plugins:       newPluginRegistry(),
		latestByPID:   make(map[uint32]liveMetric),
		loginAttempts: make(map[string]loginAttempt),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerAPIRoutes(mux)
	s.registerPluginRoutes(mux)
	dashboard, err := embeddedDashboard()
	if err != nil {
		s.logger.Printf("open embedded dashboard: %v", err)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusInternalServerError, "dashboard unavailable")
		})
	} else {
		mux.Handle("/", dashboard)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; connect-src 'self' ws: wss:")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/logout", s.logout)
	mux.HandleFunc("/api/metrics", s.receiveMetric)
	mux.HandleFunc("/api/history", s.history)
	mux.HandleFunc("/api/capabilities", s.capabilities)
	mux.HandleFunc("/api/connect-info", s.connectInfo)
	mux.HandleFunc("/api/connect-qr", s.connectQRCode)
	mux.HandleFunc("/api/processes/terminate", s.terminateProcess)
	mux.HandleFunc("/api/processes/control", s.controlProcess)
	mux.HandleFunc("/api/security-events", s.securityEvents)
	mux.HandleFunc("/api/events", s.securityEvents)
	mux.HandleFunc("/api/whitelist", s.whitelist)
	mux.HandleFunc("/ws", s.webSocket)
	mux.HandleFunc("/healthz", s.health)
}

func (s *Server) RuntimeHandler() http.Handler {
	mux := http.NewServeMux()
	s.registerAPIRoutes(mux)
	s.registerPluginRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; connect-src 'self' ws: wss:")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/metrics", s.receiveMetric)
	mux.HandleFunc("/api/security-events", s.securityEvents)
	mux.HandleFunc("/api/events", s.securityEvents)
	s.registerPluginRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) Subscribe(buffer int) (<-chan []byte, func()) {
	return s.hub.subscribe(buffer)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	clientIP := remoteClientIP(r)
	now := time.Now()
	if !s.loginAllowed(clientIP, now) {
		w.Header().Set("Retry-After", "300")
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeStrictJSON(w, r, maxLoginBodyBytes, &credentials); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login request")
		return
	}

	token, expiresAt, ok, err := s.sessions.Login(credentials.Username, credentials.Password, now)
	if err != nil {
		s.logger.Printf("create login session: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to create session")
		return
	}
	if !ok {
		s.recordLoginFailure(clientIP, now)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.clearLoginFailures(clientIP)
	s.sessions.SetCookie(w, token, expiresAt, s.secureCookie)
	writeJSON(w, http.StatusOK, map[string]string{"status": "authenticated"})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	token := s.sessions.TokenFromRequest(r)
	if !s.sessions.Valid(token, time.Now()) {
		s.sessions.ClearCookie(w, s.secureCookie)
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	s.sessions.Logout(token)
	s.sessions.ClearCookie(w, s.secureCookie)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) receiveMetric(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !isLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "metrics endpoint accepts loopback connections only")
		return
	}

	metrics, _, err := decodeMetrics(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	alert := s.analyzer.Analyze(metrics, time.Now())
	if alert != nil {
		if err := s.store.SaveAlert(r.Context(), *alert); err != nil {
			s.analyzer.Rollback(*alert)
			s.logger.Printf("persist security alert: %v", err)
			writeError(w, http.StatusInternalServerError, "unable to persist security alert")
			return
		}
	}

	if err := s.aggregator.Add(metrics, time.Now()); err != nil {
		if alert != nil {
			s.analyzer.Rollback(*alert)
		}
		s.logger.Printf("aggregate process metric: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to aggregate metric")
		return
	}
	s.latestMu.Lock()
	s.latestByPID[metrics.PID] = liveMetric{metrics: metrics, updatedAt: time.Now()}
	s.latestMu.Unlock()

	payload, err := json.Marshal(metrics)
	if err != nil {
		s.logger.Printf("encode websocket metric: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to publish metric")
		return
	}
	s.hub.broadcast(payload)

	if alert != nil {
		select {
		case s.alertQueue <- *alert:
		case <-r.Context().Done():
			s.logger.Printf("alert dispatch cancelled for PID %d: %v", alert.PID, r.Context().Err())
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

func decodeMetrics(w http.ResponseWriter, r *http.Request) (contract.ProcessMetrics, time.Time, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMetricBodyBytes)
	decoder := json.NewDecoder(r.Body)
	var fields map[string]json.RawMessage
	if err := decoder.Decode(&fields); err != nil {
		return contract.ProcessMetrics{}, time.Time{}, fmt.Errorf("invalid metrics JSON")
	}
	if fields == nil || len(fields) != len(metricFields) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("metrics object must contain exactly the contract fields")
	}
	for _, field := range metricFields {
		if _, ok := fields[field]; !ok {
			return contract.ProcessMetrics{}, time.Time{}, fmt.Errorf("missing required field %q", field)
		}
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("metrics request must contain one JSON object")
	}

	var metrics contract.ProcessMetrics
	for _, field := range metricFields {
		if err := json.Unmarshal(fields[field], fieldTarget(&metrics, field)); err != nil {
			return contract.ProcessMetrics{}, time.Time{}, fmt.Errorf("invalid field %q", field)
		}
	}
	if metrics.RemoteIPs == nil {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("remote_ips must be an array")
	}
	if metrics.RemoteEndpoints == nil {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("remote_endpoints must be an array")
	}
	for _, endpoint := range metrics.RemoteEndpoints {
		if _, err := netip.ParseAddr(endpoint.IP); err != nil || endpoint.Port == 0 {
			return contract.ProcessMetrics{}, time.Time{}, errors.New("remote_endpoints must contain valid IP addresses and ports")
		}
	}
	if metrics.CPUPercent < 0 || metrics.CPUPercent > 100 ||
		math.IsNaN(metrics.CPUPercent) || math.IsInf(metrics.CPUPercent, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("cpu_percent must be a finite percentage between 0 and 100")
	}
	if metrics.RAMMB < 0 || math.IsNaN(metrics.RAMMB) || math.IsInf(metrics.RAMMB, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("ram_mb must be a finite non-negative number")
	}
	if metrics.SystemCPUPercent < 0 || metrics.SystemCPUPercent > 100 ||
		math.IsNaN(metrics.SystemCPUPercent) || math.IsInf(metrics.SystemCPUPercent, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("system_cpu_percent must be a finite percentage between 0 and 100")
	}
	if metrics.SystemRAMMB < 0 || math.IsNaN(metrics.SystemRAMMB) || math.IsInf(metrics.SystemRAMMB, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("system_ram_mb must be a finite non-negative number")
	}
	if metrics.SystemDiskPercent < 0 || metrics.SystemDiskPercent > 100 ||
		math.IsNaN(metrics.SystemDiskPercent) || math.IsInf(metrics.SystemDiskPercent, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("system_disk_percent must be a finite percentage between 0 and 100")
	}
	if metrics.SystemDiskReadBPS < 0 || math.IsNaN(metrics.SystemDiskReadBPS) ||
		math.IsInf(metrics.SystemDiskReadBPS, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("system_disk_read_bytes_per_sec must be a finite non-negative number")
	}
	if metrics.SystemDiskWriteBPS < 0 || math.IsNaN(metrics.SystemDiskWriteBPS) ||
		math.IsInf(metrics.SystemDiskWriteBPS, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("system_disk_write_bytes_per_sec must be a finite non-negative number")
	}
	if metrics.CPUTemperatureC != nil &&
		(*metrics.CPUTemperatureC < -20 || *metrics.CPUTemperatureC > 150 ||
			math.IsNaN(*metrics.CPUTemperatureC) || math.IsInf(*metrics.CPUTemperatureC, 0)) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("cpu_temperature_c must be null or a finite temperature between -20 and 150")
	}
	if metrics.DiskReadBytesPerSec < 0 || math.IsNaN(metrics.DiskReadBytesPerSec) ||
		math.IsInf(metrics.DiskReadBytesPerSec, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("disk_read_bytes_per_sec must be a finite non-negative number")
	}
	if metrics.DiskWriteBytesPerSec < 0 || math.IsNaN(metrics.DiskWriteBytesPerSec) ||
		math.IsInf(metrics.DiskWriteBytesPerSec, 0) {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("disk_write_bytes_per_sec must be a finite non-negative number")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, metrics.Timestamp)
	if err != nil {
		return contract.ProcessMetrics{}, time.Time{}, errors.New("timestamp must be an RFC3339 date-time")
	}
	return metrics, timestamp.UTC(), nil
}

func fieldTarget(metrics *contract.ProcessMetrics, field string) any {
	switch field {
	case "timestamp":
		return &metrics.Timestamp
	case "pid":
		return &metrics.PID
	case "app_name":
		return &metrics.AppName
	case "cpu_percent":
		return &metrics.CPUPercent
	case "ram_mb":
		return &metrics.RAMMB
	case "system_cpu_percent":
		return &metrics.SystemCPUPercent
	case "system_ram_mb":
		return &metrics.SystemRAMMB
	case "system_disk_percent":
		return &metrics.SystemDiskPercent
	case "system_disk_read_bytes_per_sec":
		return &metrics.SystemDiskReadBPS
	case "system_disk_write_bytes_per_sec":
		return &metrics.SystemDiskWriteBPS
	case "cpu_temperature_c":
		return &metrics.CPUTemperatureC
	case "remote_ips":
		return &metrics.RemoteIPs
	case "remote_endpoints":
		return &metrics.RemoteEndpoints
	case "bytes_sent":
		return &metrics.BytesSent
	case "bytes_recv":
		return &metrics.BytesRecv
	case "disk_read_bytes_per_sec":
		return &metrics.DiskReadBytesPerSec
	case "disk_write_bytes_per_sec":
		return &metrics.DiskWriteBytesPerSec
	default:
		return nil
	}
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}

	filter, err := parseHistoryFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := s.store.History(r.Context(), filter)
	if err != nil {
		s.logger.Printf("query history: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to query history")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{
		"process_termination": s.controlURL != "" && s.agentToken != "",
		"process_control":     s.commandURL != "" && s.agentToken != "",
		"security_events":     true,
		"whitelist":           s.commandURL != "" && s.agentToken != "",
		"blacklist_sync":      s.blacklistURL != "" && s.agentToken != "",
		"plugins":             s.agentToken != "",
	})
}

func (s *Server) terminateProcess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	if s.controlURL == "" || s.agentToken == "" {
		writeError(w, http.StatusServiceUnavailable, "process termination is not configured")
		return
	}

	var target struct {
		PID     uint32 `json:"pid"`
		AppName string `json:"app_name"`
	}
	if err := decodeStrictJSON(w, r, maxCommandBodyBytes, &target); err != nil ||
		target.PID <= 4 || strings.TrimSpace(target.AppName) == "" ||
		strings.ContainsAny(target.AppName, `/\:`) {
		writeError(w, http.StatusBadRequest, "invalid process termination request")
		return
	}

	s.latestMu.RLock()
	current, ok := s.latestByPID[target.PID]
	s.latestMu.RUnlock()
	if !ok || !current.updatedAt.After(time.Now().Add(-liveMetricTTL)) ||
		!strings.EqualFold(strings.TrimSpace(current.metrics.AppName), strings.TrimSpace(target.AppName)) {
		writeError(w, http.StatusConflict, "process is no longer present in the live process list")
		return
	}

	payload, err := json.Marshal(target)
	if err != nil {
		s.logger.Printf("encode process termination request: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to encode process termination request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.controlURL, bytes.NewReader(payload))
	if err != nil {
		s.logger.Printf("create process termination request: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to create process termination request")
		return
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Agent-Token", s.agentToken)
	response, err := s.alertClient.Do(request)
	if err != nil {
		s.logger.Printf("terminate PID %d through local agent: %v", target.PID, err)
		writeError(w, http.StatusBadGateway, "local agent did not complete the request")
		return
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	switch response.StatusCode {
	case http.StatusOK:
		s.removeLatestProcess(target.PID, current.updatedAt)
		writeJSON(w, http.StatusOK, map[string]string{"status": "terminated"})
	case http.StatusNotFound:
		s.removeLatestProcess(target.PID, current.updatedAt)
		writeError(w, http.StatusNotFound, "process has already exited")
	case http.StatusConflict:
		s.removeLatestProcess(target.PID, current.updatedAt)
		writeError(w, http.StatusConflict, "process identity changed; refresh the live list")
	case http.StatusUnauthorized:
		s.logger.Printf("local agent rejected termination for PID %d: SENTINEL_AGENT_TOKEN does not match", target.PID)
		writeError(w, http.StatusBadGateway,
			"agent token mismatch; restart the Go service and C++ agent with the same SENTINEL_AGENT_TOKEN")
	case http.StatusForbidden:
		writeError(w, http.StatusForbidden, "agent refused to terminate a protected process")
	default:
		s.logger.Printf("local agent rejected termination for PID %d with HTTP %d",
			target.PID, response.StatusCode)
		writeError(w, http.StatusBadGateway, "local agent could not terminate the process")
	}
}

func (s *Server) removeLatestProcess(pid uint32, updatedAt time.Time) {
	s.latestMu.Lock()
	current, ok := s.latestByPID[pid]
	if ok && current.updatedAt.Equal(updatedAt) {
		delete(s.latestByPID, pid)
	}
	s.latestMu.Unlock()
	if !ok || !current.updatedAt.Equal(updatedAt) {
		return
	}
	payload := []byte(`{"type":"process_removed","pid":` + strconv.FormatUint(uint64(pid), 10) + `}`)
	s.hub.broadcast(payload)
}

func parseHistoryFilter(query url.Values) (store.HistoryFilter, error) {
	filter := store.HistoryFilter{Limit: 100}
	if rawPID := query.Get("pid"); rawPID != "" {
		pid, err := strconv.ParseUint(rawPID, 10, 32)
		if err != nil {
			return store.HistoryFilter{}, errors.New("pid must be an unsigned 32-bit integer")
		}
		converted := uint32(pid)
		filter.PID = &converted
	}
	filter.AppName = query.Get("app_name")
	if rawLimit := query.Get("limit"); rawLimit != "" {
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit < 1 || limit > 1000 {
			return store.HistoryFilter{}, errors.New("limit must be between 1 and 1000")
		}
		filter.Limit = limit
	}
	if rawFrom := query.Get("from"); rawFrom != "" {
		from, err := time.Parse(time.RFC3339Nano, rawFrom)
		if err != nil {
			return store.HistoryFilter{}, errors.New("from must be an RFC3339 date-time")
		}
		filter.From = &from
	}
	if rawTo := query.Get("to"); rawTo != "" {
		to, err := time.Parse(time.RFC3339Nano, rawTo)
		if err != nil {
			return store.HistoryFilter{}, errors.New("to must be an RFC3339 date-time")
		}
		filter.To = &to
	}
	if filter.From != nil && filter.To != nil && filter.To.Before(*filter.From) {
		return store.HistoryFilter{}, errors.New("to must not be earlier than from")
	}
	return filter, nil
}

func (s *Server) webSocket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	token := s.sessions.TokenFromRequest(r)
	if !s.sessions.Valid(token, time.Now()) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := s.hub.register(conn)
	if client == nil {
		return
	}
	client.validate = func() bool {
		return s.sessions.Valid(token, time.Now())
	}
	client.onMessage = func(payload []byte) {
		s.handleWebSocketCommand(client, payload)
	}
	go s.hub.writePump(client)

	for _, metric := range s.latestSnapshot() {
		payload, err := json.Marshal(metric)
		if err != nil {
			s.logger.Printf("encode initial websocket metric: %v", err)
			continue
		}
		select {
		case client.send <- payload:
		case <-client.done:
			s.hub.unregister(client)
			return
		}
	}
	for _, plugin := range s.plugins.list() {
		payload, err := json.Marshal(wsPluginUpdateMessage{Type: "plugin_update", Plugin: plugin})
		if err != nil {
			s.logger.Printf("encode initial websocket plugin state: %v", err)
			continue
		}
		select {
		case client.send <- payload:
		case <-client.done:
			s.hub.unregister(client)
			return
		}
	}
	s.hub.readPump(client)
}

func (s *Server) latestSnapshot() []contract.ProcessMetrics {
	s.latestMu.RLock()
	defer s.latestMu.RUnlock()
	snapshot := make([]contract.ProcessMetrics, 0, len(s.latestByPID))
	cutoff := time.Now().Add(-liveMetricTTL)
	for _, current := range s.latestByPID {
		if current.updatedAt.After(cutoff) {
			snapshot = append(snapshot, current.metrics)
		}
	}
	sortMetrics(snapshot)
	return snapshot
}

func (s *Server) pruneLatest(now time.Time) {
	cutoff := now.Add(-liveMetricTTL)
	s.latestMu.Lock()
	for pid, current := range s.latestByPID {
		if !current.updatedAt.After(cutoff) {
			delete(s.latestByPID, pid)
		}
	}
	s.latestMu.Unlock()
}

func sortMetrics(metrics []contract.ProcessMetrics) {
	sort.Slice(metrics, func(i, j int) bool {
		return metrics[i].PID < metrics[j].PID
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) requireAuthentication(w http.ResponseWriter, r *http.Request) bool {
	token := s.sessions.TokenFromRequest(r)
	if !s.sessions.Valid(token, time.Now()) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	return true
}

func (s *Server) loginAllowed(clientIP string, now time.Time) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	s.pruneLoginAttemptsLocked(now)
	attempt, ok := s.loginAttempts[clientIP]
	if !ok {
		return true
	}
	if now.Before(attempt.blockedUntil) {
		return false
	}
	if now.Sub(attempt.windowStarted) >= time.Minute {
		delete(s.loginAttempts, clientIP)
		return true
	}
	return attempt.failures < 5
}

func (s *Server) recordLoginFailure(clientIP string, now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	attempt := s.loginAttempts[clientIP]
	if attempt.windowStarted.IsZero() || now.Sub(attempt.windowStarted) >= time.Minute {
		attempt = loginAttempt{windowStarted: now}
	}
	attempt.failures++
	if attempt.failures >= 5 {
		attempt.blockedUntil = now.Add(5 * time.Minute)
	}
	s.loginAttempts[clientIP] = attempt
}

func (s *Server) clearLoginFailures(clientIP string) {
	s.loginMu.Lock()
	delete(s.loginAttempts, clientIP)
	s.loginMu.Unlock()
}

func (s *Server) pruneLoginAttemptsLocked(now time.Time) {
	for clientIP, attempt := range s.loginAttempts {
		if !attempt.blockedUntil.After(now) && now.Sub(attempt.windowStarted) >= 5*time.Minute {
			delete(s.loginAttempts, clientIP)
		}
	}
}

func (s *Server) RunBackground(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Add(5)
	go func() {
		defer workers.Done()
		s.summaryWriter(ctx)
	}()
	go func() {
		defer workers.Done()
		s.historyMaintainer(ctx)
	}()
	go func() {
		defer workers.Done()
		s.alertDispatcher(ctx)
	}()
	go func() {
		defer workers.Done()
		s.blacklistSyncer(ctx)
	}()
	go func() {
		defer workers.Done()
		s.plugins.run(ctx, func(state contract.PluginState) {
			s.broadcastJSON(wsPluginUpdateMessage{Type: "plugin_update", Plugin: state})
		})
	}()
	<-ctx.Done()
	s.hub.close()
	workers.Wait()
}

func (s *Server) historyMaintainer(ctx context.Context) {
	retention := s.historyRetention
	if retention <= 0 {
		retention = 90 * 24 * time.Hour
	}
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	maintain := func() {
		cutoff := time.Now().Add(-retention)
		removed, err := s.store.PruneHistory(ctx, cutoff)
		if err != nil {
			s.logger.Printf("prune expired history: %v", err)
			return
		}
		if removed == 0 {
			return
		}
		s.logger.Printf("pruned %d expired history records", removed)
		if err := s.store.Compact(ctx); err != nil {
			s.logger.Printf("compact SQLite database after history pruning: %v", err)
		}
	}
	maintain()
	for {
		select {
		case <-ticker.C:
			maintain()
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) summaryWriter(ctx context.Context) {
	summaryTicker := time.NewTicker(time.Minute)
	defer summaryTicker.Stop()
	pruneTicker := time.NewTicker(time.Second)
	defer pruneTicker.Stop()
	for {
		select {
		case now := <-summaryTicker.C:
			s.persistSummaries(ctx, s.aggregator.DrainBefore(now))
		case now := <-pruneTicker.C:
			s.pruneLatest(now)
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) persistSummaries(ctx context.Context, summaries []aggregator.Summary) {
	if len(summaries) == 0 {
		return
	}
	if err := s.store.SaveSummaries(ctx, summaries); err != nil {
		if restoreErr := s.aggregator.Restore(summaries); restoreErr != nil {
			s.logger.Printf("restore pending summaries after database error: %v", restoreErr)
		}
		s.logger.Printf("persist minute summaries: %v", err)
	}
}

func (s *Server) alertDispatcher(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			s.drainAlertQueue()
			return
		}
		select {
		case alert := <-s.alertQueue:
			s.sendAlert(context.Background(), alert)
		case <-ctx.Done():
			s.drainAlertQueue()
			return
		}
	}
}

func (s *Server) drainAlertQueue() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if ctx.Err() != nil {
			if pending := len(s.alertQueue); pending > 0 {
				s.logger.Printf("alert dispatch shutdown drain timed out with %d queued alerts", pending)
			}
			return
		}
		select {
		case alert := <-s.alertQueue:
			s.sendAlert(ctx, alert)
		case <-ctx.Done():
			continue
		default:
			return
		}
	}
}

func (s *Server) sendAlert(parent context.Context, alert analyzer.Alert) {
	if s.alertURL == "" {
		s.logger.Printf("cannot dispatch alert for PID %d: agent alert URL is empty", alert.PID)
		return
	}
	payload, err := json.Marshal(struct {
		Title   string `json:"title"`
		Message string `json:"message"`
	}{
		Title:   alert.Title,
		Message: alert.Message,
	})
	if err != nil {
		s.logger.Printf("encode alert for PID %d: %v", alert.PID, err)
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.alertURL, bytes.NewReader(payload))
	if err != nil {
		s.logger.Printf("create agent alert request: %v", err)
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := s.alertClient.Do(request)
	if err != nil {
		s.logger.Printf("dispatch alert for PID %d: %v", alert.PID, err)
		return
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		s.logger.Printf("agent rejected alert for PID %d with HTTP %d", alert.PID, response.StatusCode)
	}
}

func isLoopbackRequest(r *http.Request) bool {
	ipText := remoteClientIP(r)
	ip, err := netip.ParseAddr(ipText)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

func remoteClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	return ip.Unmap().String()
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, limit int64, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

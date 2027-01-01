package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"supheli-aktivite-araci/go-service/internal/contract"
)

const (
	defaultBaseURL      = "https://localhost:8080"
	maxResponseBytes    = 8 << 20
	monitorProbeTimeout = 1500 * time.Millisecond
)

type apiError struct {
	StatusCode int
	Message    string
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	return e.Message
}

func isStatusCode(err error, status int) bool {
	var target *apiError
	return errors.As(err, &target) && target.StatusCode == status
}

type apiClient struct {
	baseURL    string
	httpClient *http.Client
	jar        http.CookieJar
	tlsConfig  *tls.Config
	standalone bool
	authMu     sync.Mutex
	credMu     sync.RWMutex
	username   string
	password   string
}

func normalizeBaseURL(raw string) (string, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(raw), "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", fmt.Errorf("invalid monitor URL %q", raw)
	}
	return baseURL, nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func proxyForRequest(request *http.Request) (*url.URL, error) {
	if request != nil && request.URL != nil && isLoopbackHostname(request.URL.Hostname()) {
		return nil, nil
	}
	return http.ProxyFromEnvironment(request)
}

func newAPIClient(baseURL string, roots *x509.CertPool) (*apiClient, error) {
	baseURL, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
		Proxy:           proxyForRequest,
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}
	return &apiClient{
		baseURL:   baseURL,
		jar:       jar,
		tlsConfig: tlsConfig,
		httpClient: &http.Client{
			Timeout:   8 * time.Second,
			Transport: transport,
			Jar:       jar,
		},
	}, nil
}

func probeMonitor(ctx context.Context, baseURL string, roots *x509.CertPool) bool {
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	transport := &http.Transport{
		TLSClientConfig:   tlsConfig,
		Proxy:             proxyForRequest,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	probeClient := &http.Client{Transport: transport, Timeout: monitorProbeTimeout}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
	if err != nil {
		return false
	}
	response, err := probeClient.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode == http.StatusOK
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (c *apiClient) Login(ctx context.Context, username, password string) error {
	if err := c.doJSON(ctx, http.MethodPost, "/api/login",
		loginRequest{Username: username, Password: password}, nil); err != nil {
		return err
	}
	c.credMu.Lock()
	c.username = username
	c.password = password
	c.credMu.Unlock()
	return nil
}

func (c *apiClient) relogin(ctx context.Context) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.credMu.RLock()
	username, password := c.username, c.password
	c.credMu.RUnlock()
	if username == "" {
		return errors.New("authentication required")
	}
	return c.doJSON(ctx, http.MethodPost, "/api/login",
		loginRequest{Username: username, Password: password}, nil)
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, payload, out any) error {
	var encoded []byte
	if payload != nil {
		var err error
		encoded, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
	}
	response, data, err := c.sendJSON(ctx, method, path, encoded)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusUnauthorized && path != "/api/login" {
		if loginErr := c.relogin(ctx); loginErr == nil {
			response, data, err = c.sendJSON(ctx, method, path, encoded)
			if err != nil {
				return err
			}
		}
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return &apiError{StatusCode: response.StatusCode, Message: apiErrorMessage(response.StatusCode, data)}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("parse response from %s: %w", path, err)
		}
	}
	return nil
}

func (c *apiClient) sendJSON(ctx context.Context, method, path string, encoded []byte) (*http.Response, []byte, error) {
	var body io.Reader
	if encoded != nil {
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, nil, fmt.Errorf("create request: %w", err)
	}
	if encoded != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, nil, fmt.Errorf("monitor service is unavailable: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("read monitor response: %w", err)
	}
	return response, data, nil
}

func apiErrorMessage(status int, data []byte) string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		return strings.TrimSpace(payload.Error)
	}
	text := strings.TrimSpace(string(data))
	if text != "" && len(text) <= 240 {
		return text
	}
	return http.StatusText(status)
}

type historyAlert struct {
	CreatedAt time.Time `json:"created_at"`
	PID       uint32    `json:"pid"`
	AppName   string    `json:"app_name"`
	Severity  string    `json:"severity"`
	Rule      string    `json:"rule"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	RemoteIPs []string  `json:"remote_ips"`
}

type historyResponse struct {
	Alerts []historyAlert `json:"alerts"`
}

type eventRecord struct {
	ID          int64           `json:"id"`
	EventType   string          `json:"event_type"`
	OccurredAt  time.Time       `json:"occurred_at"`
	ReceivedAt  time.Time       `json:"received_at"`
	PID         uint32          `json:"pid"`
	ProcessName string          `json:"process_name"`
	ApprovalID  string          `json:"approval_id"`
	ActionTaken string          `json:"action_taken"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Message     string          `json:"message"`
	Event       json.RawMessage `json:"event"`
}

type eventDetails struct {
	ProcessPath     string   `json:"process_path"`
	SHA256          string   `json:"sha256"`
	SignatureStatus string   `json:"signature_status"`
	PEAnomalies     []string `json:"pe_anomalies"`
	Reason          string   `json:"reason"`
	Decision        string   `json:"decision"`
}

func (e eventRecord) details() eventDetails {
	var result eventDetails
	if len(e.Event) > 0 {
		_ = json.Unmarshal(e.Event, &result)
	}
	return result
}

func (e eventRecord) time() time.Time {
	if !e.OccurredAt.IsZero() {
		return e.OccurredAt
	}
	return e.ReceivedAt
}

type whitelistEntry struct {
	SHA256      string    `json:"sha256"`
	ProcessName string    `json:"process_name"`
	ProcessPath string    `json:"process_path"`
	ApprovedAt  time.Time `json:"approved_at"`
}

type capabilities struct {
	ProcessTermination bool `json:"process_termination"`
	ProcessControl     bool `json:"process_control"`
	SecurityEvents     bool `json:"security_events"`
	Whitelist          bool `json:"whitelist"`
	Plugins            bool `json:"plugins"`
}

type controlRequest struct {
	Action     string `json:"action"`
	PID        uint32 `json:"pid"`
	AppName    string `json:"app_name"`
	ApprovalID string `json:"approval_id,omitempty"`
}

type controlResponse struct {
	Status     string `json:"status"`
	Action     string `json:"action"`
	PID        uint32 `json:"pid"`
	AppName    string `json:"app_name"`
	ApprovalID string `json:"approval_id"`
}

type pluginActionResponse struct {
	Status   string          `json:"status"`
	PluginID string          `json:"plugin_id"`
	ActionID string          `json:"action_id"`
	Result   json.RawMessage `json:"result"`
}

func (r pluginActionResponse) message() string {
	trimmed := bytes.TrimSpace(r.Result)
	if len(trimmed) == 0 {
		return ""
	}
	var text string
	if json.Unmarshal(trimmed, &text) == nil {
		return text
	}
	var object map[string]any
	if json.Unmarshal(trimmed, &object) == nil {
		if message, ok := object["message"].(string); ok {
			return message
		}
		return ""
	}
	return ""
}

func (c *apiClient) History(ctx context.Context, limit int) (historyResponse, error) {
	if limit <= 0 {
		limit = 300
	}
	var result historyResponse
	err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/history?limit=%d", limit), nil, &result)
	return result, err
}

func (c *apiClient) SecurityEvents(ctx context.Context, limit int) ([]eventRecord, error) {
	if limit <= 0 {
		limit = 300
	}
	var result struct {
		Events []eventRecord `json:"events"`
	}
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/security-events?limit=%d", limit), nil, &result); err != nil {
		return nil, err
	}
	return result.Events, nil
}

func (c *apiClient) Plugins(ctx context.Context) ([]contract.PluginState, error) {
	var result struct {
		Plugins []contract.PluginState `json:"plugins"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/ui/plugins", nil, &result); err != nil {
		return nil, err
	}
	return result.Plugins, nil
}

func (c *apiClient) Whitelist(ctx context.Context) ([]whitelistEntry, error) {
	var result struct {
		Entries []whitelistEntry `json:"entries"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/whitelist", nil, &result); err != nil {
		return nil, err
	}
	return result.Entries, nil
}

func (c *apiClient) Capabilities(ctx context.Context) (capabilities, error) {
	var result capabilities
	err := c.doJSON(ctx, http.MethodGet, "/api/capabilities", nil, &result)
	return result, err
}

func (c *apiClient) ControlProcess(ctx context.Context, request controlRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/api/processes/control", request, nil)
}

func (c *apiClient) PluginAction(ctx context.Context, pluginID, actionID string) (pluginActionResponse, error) {
	var result pluginActionResponse
	path := "/api/ui/plugins/" + url.PathEscape(pluginID) + "/action/" + url.PathEscape(actionID)
	err := c.doJSON(ctx, http.MethodPost, path, nil, &result)
	return result, err
}

func (c *apiClient) dialWebSocket(ctx context.Context) (*websocket.Conn, error) {
	parsed, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse monitor URL: %w", err)
	}
	if parsed.Scheme == "https" {
		parsed.Scheme = "wss"
	} else {
		parsed.Scheme = "ws"
	}
	parsed.Path = "/ws"
	parsed.RawQuery = ""
	parsed.Fragment = ""

	header := http.Header{}
	if cookies := c.jar.Cookies(parsed); len(cookies) > 0 {
		parts := make([]string, 0, len(cookies))
		for _, cookie := range cookies {
			parts = append(parts, cookie.Name+"="+cookie.Value)
		}
		header.Set("Cookie", strings.Join(parts, "; "))
	}
	dialer := websocket.Dialer{
		Proxy:            proxyForRequest,
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig:  c.tlsConfig.Clone(),
	}
	conn, response, err := dialer.DialContext(ctx, parsed.String(), header)
	if err != nil {
		if response != nil && response.Body != nil {
			defer response.Body.Close()
			data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			return nil, &apiError{StatusCode: response.StatusCode, Message: apiErrorMessage(response.StatusCode, data)}
		}
		return nil, err
	}
	return conn, nil
}

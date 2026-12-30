package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"supheli-aktivite-araci/go-service/internal/analyzer"
	"supheli-aktivite-araci/go-service/internal/contract"
)

const (
	pluginHeartbeatTTL   = 30 * time.Second
	pluginSweepInterval  = 2 * time.Second
	pluginActionTimeout  = 10 * time.Second
	maxPluginBodyBytes   = 64 * 1024
	maxPluginCards       = 12
	maxPluginCardUnit    = 16
	maxPluginIcon        = 8
	maxPluginTableCols   = 20
	maxPluginTableRows   = 200
	maxPluginActions     = 10
	maxPluginTextLength  = 80
	maxPluginKeyLength   = 64
	maxPluginCellLength  = 1024
	maxPluginMetaEntries = 16
	maxPluginResponse    = 64 * 1024
)

var (
	pluginIdentifierPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	pluginColumnKeyPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	errPluginNotFound       = errors.New("plugin is not registered")
)

type pluginEntry struct {
	registration contract.PluginRegisterRequest
	cards        map[string]any
	rows         []map[string]any
	timestamp    string
	lastSeen     time.Time
	online       bool
}

func (e *pluginEntry) state() contract.PluginState {
	status := contract.PluginStatusOffline
	if e.online {
		status = contract.PluginStatusOnline
	}
	cards := make(map[string]any, len(e.cards))
	for key, value := range e.cards {
		cards[key] = value
	}
	rows := make([]map[string]any, len(e.rows))
	for index, row := range e.rows {
		copied := make(map[string]any, len(row))
		for key, value := range row {
			copied[key] = value
		}
		rows[index] = copied
	}
	return contract.PluginState{
		ID:        e.registration.ID,
		Name:      e.registration.Name,
		Version:   e.registration.Version,
		Status:    status,
		LastSeen:  e.lastSeen.UTC(),
		Timestamp: e.timestamp,
		Cards:     cards,
		Rows:      rows,
		UI:        e.registration.UI,
	}
}

type pluginRegistry struct {
	mu      sync.Mutex
	plugins map[string]*pluginEntry
	now     func() time.Time
	ttl     time.Duration
}

func newPluginRegistry() *pluginRegistry {
	return &pluginRegistry{
		plugins: make(map[string]*pluginEntry),
		now:     time.Now,
		ttl:     pluginHeartbeatTTL,
	}
}

func (r *pluginRegistry) register(request contract.PluginRegisterRequest) contract.PluginState {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := &pluginEntry{
		registration: request,
		cards:        make(map[string]any),
		rows:         []map[string]any{},
		lastSeen:     r.now().UTC(),
		online:       true,
	}
	r.plugins[request.ID] = entry
	return entry.state()
}

func (r *pluginRegistry) heartbeat(pluginID string) (contract.PluginState, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.plugins[pluginID]
	if !ok {
		return contract.PluginState{}, false, errPluginNotFound
	}
	entry.lastSeen = r.now().UTC()
	cameOnline := !entry.online
	entry.online = true
	return entry.state(), cameOnline, nil
}

func (r *pluginRegistry) storeData(payload contract.PluginDataPayload) (contract.PluginState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.plugins[payload.PluginID]
	if !ok {
		return contract.PluginState{}, errPluginNotFound
	}
	if err := validatePluginDataPayload(entry.registration, payload); err != nil {
		return contract.PluginState{}, err
	}
	cards := make(map[string]any, len(payload.Cards))
	for key, value := range payload.Cards {
		cards[key] = value
	}
	rows := make([]map[string]any, len(payload.Rows))
	for index, row := range payload.Rows {
		copied := make(map[string]any, len(row))
		for key, value := range row {
			copied[key] = value
		}
		rows[index] = copied
	}
	entry.cards = cards
	entry.rows = rows
	entry.timestamp = payload.Timestamp
	entry.lastSeen = r.now().UTC()
	entry.online = true
	return entry.state(), nil
}

func (r *pluginRegistry) snapshot(pluginID string) (contract.PluginRegisterRequest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.plugins[pluginID]
	if !ok {
		return contract.PluginRegisterRequest{}, false
	}
	return entry.registration, true
}

func (r *pluginRegistry) list() []contract.PluginState {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	result := make([]contract.PluginState, 0, len(r.plugins))
	for _, entry := range r.plugins {
		if entry.online && now.Sub(entry.lastSeen) > r.ttl {
			entry.online = false
		}
		result = append(result, entry.state())
	}
	sort.Slice(result, func(i, j int) bool {
		left := strings.ToLower(result[i].Name)
		right := strings.ToLower(result[j].Name)
		if left == right {
			return result[i].ID < result[j].ID
		}
		return left < right
	})
	return result
}

func (r *pluginRegistry) sweepOffline() []contract.PluginState {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var changed []contract.PluginState
	for _, entry := range r.plugins {
		if entry.online && now.Sub(entry.lastSeen) > r.ttl {
			entry.online = false
			changed = append(changed, entry.state())
		}
	}
	return changed
}

func (r *pluginRegistry) run(ctx context.Context, onChange func(contract.PluginState)) {
	ticker := time.NewTicker(pluginSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			for _, state := range r.sweepOffline() {
				onChange(state)
			}
		case <-ctx.Done():
			return
		}
	}
}

type wsPluginUpdateMessage struct {
	Type   string               `json:"type"`
	Plugin contract.PluginState `json:"plugin"`
}

type wsPluginAlertMessage struct {
	Type        string            `json:"type"`
	PluginID    string            `json:"plugin_id"`
	PluginName  string            `json:"plugin_name"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Target      string            `json:"target,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

func (s *Server) registerPluginRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/plugins/register", s.pluginRegister)
	mux.HandleFunc("/api/plugins/heartbeat", s.pluginHeartbeat)
	mux.HandleFunc("/api/plugins/data", s.pluginData)
	mux.HandleFunc("/api/plugins/alert", s.pluginAlert)
	mux.HandleFunc("/api/ui/plugins", s.uiPlugins)
	mux.HandleFunc("/api/ui/plugins/", s.uiPluginAction)
}

func (s *Server) requirePluginAccess(w http.ResponseWriter, r *http.Request) bool {
	if !isLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "plugin endpoint accepts loopback connections only")
		return false
	}
	if s.agentToken == "" {
		writeError(w, http.StatusServiceUnavailable, "plugin API is not configured")
		return false
	}
	token := strings.TrimSpace(r.Header.Get("X-Sentinel-Token"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.agentToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid plugin token")
		return false
	}
	return true
}

func (s *Server) pluginRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requirePluginAccess(w, r) {
		return
	}
	var request contract.PluginRegisterRequest
	if err := decodeStrictJSON(w, r, maxPluginBodyBytes, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid plugin registration request")
		return
	}
	if err := validatePluginRegistration(&request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	state := s.plugins.register(request)
	s.broadcastJSON(wsPluginUpdateMessage{Type: "plugin_update", Plugin: state})
	writeJSON(w, http.StatusCreated, map[string]any{"status": "registered", "plugin": state})
}

func (s *Server) pluginHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requirePluginAccess(w, r) {
		return
	}
	var request contract.PluginHeartbeatPayload
	if err := decodeStrictJSON(w, r, maxPluginBodyBytes, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid plugin heartbeat request")
		return
	}
	request.PluginID = strings.TrimSpace(request.PluginID)
	if !pluginIdentifierPattern.MatchString(request.PluginID) {
		writeError(w, http.StatusBadRequest, "plugin_id must be a lowercase identifier")
		return
	}
	state, cameOnline, err := s.plugins.heartbeat(request.PluginID)
	if errors.Is(err, errPluginNotFound) {
		writeError(w, http.StatusNotFound, "plugin is not registered")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to record plugin heartbeat")
		return
	}
	if cameOnline {
		s.broadcastJSON(wsPluginUpdateMessage{Type: "plugin_update", Plugin: state})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "plugin": state})
}

func (s *Server) pluginData(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requirePluginAccess(w, r) {
		return
	}
	var payload contract.PluginDataPayload
	if err := decodeStrictJSON(w, r, maxPluginBodyBytes, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid plugin data payload")
		return
	}
	payload.PluginID = strings.TrimSpace(payload.PluginID)
	if !pluginIdentifierPattern.MatchString(payload.PluginID) {
		writeError(w, http.StatusBadRequest, "plugin_id must be a lowercase identifier")
		return
	}
	state, err := s.plugins.storeData(payload)
	if errors.Is(err, errPluginNotFound) {
		writeError(w, http.StatusNotFound, "plugin is not registered")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.broadcastJSON(wsPluginUpdateMessage{Type: "plugin_update", Plugin: state})
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) pluginAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requirePluginAccess(w, r) {
		return
	}
	var payload contract.PluginAlertPayload
	if err := decodeStrictJSON(w, r, maxPluginBodyBytes, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid plugin alert payload")
		return
	}
	payload.PluginID = strings.TrimSpace(payload.PluginID)
	if err := validatePluginAlertPayload(&payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	registration, ok := s.plugins.snapshot(payload.PluginID)
	if !ok {
		writeError(w, http.StatusNotFound, "plugin is not registered")
		return
	}
	message := payload.Description
	if payload.Target != "" {
		message += " (target: " + payload.Target + ")"
	}
	if len(payload.Metadata) > 0 {
		keys := make([]string, 0, len(payload.Metadata))
		for key := range payload.Metadata {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+"="+payload.Metadata[key])
		}
		message += " [" + strings.Join(parts, ", ") + "]"
	}
	createdAt := time.Now().UTC()
	alert := analyzer.Alert{
		CreatedAt: createdAt,
		PID:       0,
		AppName:   registration.Name,
		Severity:  payload.Severity,
		Rule:      "PLUGIN:" + payload.PluginID,
		Title:     payload.Title,
		Message:   message,
		RemoteIPs: []string{},
	}
	if err := s.store.SaveAlert(r.Context(), alert); err != nil {
		s.logger.Printf("persist plugin alert for %s: %v", payload.PluginID, err)
		writeError(w, http.StatusInternalServerError, "unable to persist plugin alert")
		return
	}
	s.broadcastJSON(wsPluginAlertMessage{
		Type:        "plugin_alert",
		PluginID:    payload.PluginID,
		PluginName:  registration.Name,
		Severity:    payload.Severity,
		Title:       payload.Title,
		Description: payload.Description,
		Target:      payload.Target,
		Metadata:    payload.Metadata,
		CreatedAt:   createdAt,
	})
	select {
	case s.alertQueue <- alert:
	case <-r.Context().Done():
		s.logger.Printf("plugin alert dispatch cancelled for %s: %v", payload.PluginID, r.Context().Err())
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (s *Server) uiPlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": s.plugins.list()})
}

func (s *Server) uiPluginAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/ui/plugins/")
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[1] != "action" ||
		!pluginIdentifierPattern.MatchString(parts[0]) ||
		!pluginIdentifierPattern.MatchString(parts[2]) {
		writeError(w, http.StatusNotFound, "plugin action was not found")
		return
	}
	pluginID, actionID := parts[0], parts[2]
	registration, ok := s.plugins.snapshot(pluginID)
	if !ok {
		writeError(w, http.StatusNotFound, "plugin is not registered")
		return
	}
	declared := false
	for _, action := range registration.UI.Actions {
		if action.ID == actionID {
			declared = true
			break
		}
	}
	if !declared {
		writeError(w, http.StatusBadRequest, "plugin action is not declared")
		return
	}
	if s.agentToken == "" {
		writeError(w, http.StatusServiceUnavailable, "plugin API is not configured")
		return
	}
	requestBody, err := json.Marshal(contract.PluginActionRequest{PluginID: pluginID, ActionID: actionID})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to encode plugin action")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pluginActionTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		registration.ControlURL+"/action/"+actionID, strings.NewReader(string(requestBody)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create plugin action request")
		return
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Sentinel-Token", s.agentToken)
	response, err := s.pluginClient.Do(request)
	if err != nil {
		s.logger.Printf("plugin action %s/%s failed: %v", pluginID, actionID, err)
		writeError(w, http.StatusBadGateway, "plugin did not respond to the action")
		return
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, maxPluginResponse))
	if readErr != nil {
		writeError(w, http.StatusBadGateway, "unable to read plugin action response")
		return
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		s.logger.Printf("plugin %s rejected action %s with HTTP %d", pluginID, actionID, response.StatusCode)
		writeError(w, http.StatusBadGateway, fmt.Sprintf("plugin rejected the action with HTTP %d", response.StatusCode))
		return
	}
	body := map[string]any{"status": "ok", "plugin_id": pluginID, "action_id": actionID}
	trimmed := strings.TrimSpace(string(responseBody))
	if trimmed != "" {
		if json.Valid([]byte(trimmed)) {
			body["result"] = json.RawMessage(trimmed)
		} else {
			body["result"] = trimmed
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func validatePluginRegistration(request *contract.PluginRegisterRequest) error {
	request.ID = strings.TrimSpace(request.ID)
	request.Name = strings.TrimSpace(request.Name)
	request.Version = strings.TrimSpace(request.Version)
	request.ControlURL = strings.TrimSpace(request.ControlURL)
	if !pluginIdentifierPattern.MatchString(request.ID) {
		return errors.New("id must be a lowercase identifier of 1 to 64 characters")
	}
	if !validPluginText(request.Name, 80) {
		return errors.New("name is required and must not exceed 80 characters")
	}
	if !validPluginText(request.Version, 32) {
		return errors.New("version is required and must not exceed 32 characters")
	}
	normalizedURL, err := validatePluginControlURL(request.ControlURL)
	if err != nil {
		return err
	}
	request.ControlURL = normalizedURL
	if err := validateLocalizedText(request.UI.TabTitle, maxPluginTextLength, true); err != nil {
		return fmt.Errorf("ui.tab_title: %w", err)
	}
	if len([]rune(request.UI.Icon)) > maxPluginIcon || hasControlCharacters(request.UI.Icon) {
		return errors.New("ui.icon must be at most 8 characters without control characters")
	}
	if len(request.UI.Cards) > maxPluginCards {
		return fmt.Errorf("ui.cards must contain at most %d cards", maxPluginCards)
	}
	cardIDs := make(map[string]struct{}, len(request.UI.Cards))
	for index := range request.UI.Cards {
		card := &request.UI.Cards[index]
		card.ID = strings.TrimSpace(card.ID)
		if !pluginIdentifierPattern.MatchString(card.ID) {
			return fmt.Errorf("ui.cards[%d].id must be a lowercase identifier", index)
		}
		if _, exists := cardIDs[card.ID]; exists {
			return fmt.Errorf("ui.cards[%d].id is duplicated", index)
		}
		cardIDs[card.ID] = struct{}{}
		if err := validateLocalizedText(card.Label, maxPluginTextLength, true); err != nil {
			return fmt.Errorf("ui.cards[%d].label: %w", index, err)
		}
		if len([]rune(card.Unit)) > maxPluginCardUnit || hasControlCharacters(card.Unit) {
			return fmt.Errorf("ui.cards[%d].unit must be at most 16 characters", index)
		}
		if len([]rune(card.Icon)) > maxPluginIcon || hasControlCharacters(card.Icon) {
			return fmt.Errorf("ui.cards[%d].icon must be at most 8 characters", index)
		}
	}
	if request.UI.Table != nil {
		table := request.UI.Table
		if table.Title != nil {
			if err := validateLocalizedText(*table.Title, maxPluginTextLength, false); err != nil {
				return fmt.Errorf("ui.table.title: %w", err)
			}
		}
		if len(table.Columns) == 0 || len(table.Columns) > maxPluginTableCols {
			return fmt.Errorf("ui.table.columns must contain 1 to %d columns", maxPluginTableCols)
		}
		columns := make(map[string]struct{}, len(table.Columns))
		for index := range table.Columns {
			column := &table.Columns[index]
			column.Key = strings.TrimSpace(column.Key)
			if !pluginColumnKeyPattern.MatchString(column.Key) {
				return fmt.Errorf("ui.table.columns[%d].key must be an identifier", index)
			}
			if _, exists := columns[column.Key]; exists {
				return fmt.Errorf("ui.table.columns[%d].key is duplicated", index)
			}
			columns[column.Key] = struct{}{}
			if err := validateLocalizedText(column.Label, maxPluginTextLength, true); err != nil {
				return fmt.Errorf("ui.table.columns[%d].label: %w", index, err)
			}
		}
		if len(table.Filters) > 4 {
			return errors.New("ui.table.filters must contain at most 4 columns")
		}
		for _, filter := range table.Filters {
			if _, exists := columns[filter]; !exists {
				return fmt.Errorf("ui.table.filters references unknown column %q", filter)
			}
		}
	}
	if len(request.UI.Actions) > maxPluginActions {
		return fmt.Errorf("ui.actions must contain at most %d actions", maxPluginActions)
	}
	actionIDs := make(map[string]struct{}, len(request.UI.Actions))
	for index := range request.UI.Actions {
		action := &request.UI.Actions[index]
		action.ID = strings.TrimSpace(action.ID)
		if !pluginIdentifierPattern.MatchString(action.ID) {
			return fmt.Errorf("ui.actions[%d].id must be a lowercase identifier", index)
		}
		if _, exists := actionIDs[action.ID]; exists {
			return fmt.Errorf("ui.actions[%d].id is duplicated", index)
		}
		actionIDs[action.ID] = struct{}{}
		if err := validateLocalizedText(action.Label, maxPluginTextLength, true); err != nil {
			return fmt.Errorf("ui.actions[%d].label: %w", index, err)
		}
		if len([]rune(action.Icon)) > maxPluginIcon || hasControlCharacters(action.Icon) {
			return fmt.Errorf("ui.actions[%d].icon must be at most 8 characters", index)
		}
		switch action.Style {
		case "", "primary", "secondary", "danger":
		default:
			return fmt.Errorf("ui.actions[%d].style must be primary, secondary, or danger", index)
		}
		if action.Confirm != nil {
			if err := validateLocalizedText(*action.Confirm, maxPluginTextLength*4, false); err != nil {
				return fmt.Errorf("ui.actions[%d].confirm: %w", index, err)
			}
		}
	}
	return nil
}

func validatePluginControlURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("control_url must be a valid loopback HTTP URL")
	}
	if parsed.Scheme != "http" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("control_url must be a loopback HTTP URL without credentials, query, or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("control_url must not contain a path")
	}
	host := parsed.Hostname()
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return "", errors.New("control_url host must be a loopback address")
	}
	portRaw := parsed.Port()
	if portRaw == "" {
		return "", errors.New("control_url must include an explicit port")
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("control_url port must be between 1 and 65535")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func validatePluginDataPayload(registration contract.PluginRegisterRequest, payload contract.PluginDataPayload) error {
	if _, err := time.Parse(time.RFC3339Nano, payload.Timestamp); err != nil {
		return errors.New("timestamp must be an RFC3339 date-time")
	}
	cardIDs := make(map[string]struct{}, len(registration.UI.Cards))
	for _, card := range registration.UI.Cards {
		cardIDs[card.ID] = struct{}{}
	}
	for key, value := range payload.Cards {
		if _, exists := cardIDs[key]; !exists {
			return fmt.Errorf("cards references undeclared card %q", key)
		}
		if _, ok := normalizePluginScalar(value); !ok {
			return fmt.Errorf("cards.%s must be a scalar value", key)
		}
	}
	if len(payload.Rows) > maxPluginTableRows {
		return fmt.Errorf("rows must contain at most %d items", maxPluginTableRows)
	}
	if payload.Rows != nil && registration.UI.Table == nil {
		return errors.New("rows require a declared ui.table")
	}
	columns := make(map[string]struct{})
	if registration.UI.Table != nil {
		for _, column := range registration.UI.Table.Columns {
			columns[column.Key] = struct{}{}
		}
	}
	for index, row := range payload.Rows {
		for key, value := range row {
			if _, exists := columns[key]; !exists {
				return fmt.Errorf("rows[%d] references undeclared column %q", index, key)
			}
			if _, ok := normalizePluginScalar(value); !ok {
				return fmt.Errorf("rows[%d].%s must be a scalar value", index, key)
			}
		}
	}
	return nil
}

func validatePluginAlertPayload(payload *contract.PluginAlertPayload) error {
	if !pluginIdentifierPattern.MatchString(payload.PluginID) {
		return errors.New("plugin_id must be a lowercase identifier")
	}
	switch payload.Severity {
	case "low", "medium", "high", "critical":
	default:
		return errors.New("severity must be low, medium, high, or critical")
	}
	payload.Title = strings.TrimSpace(payload.Title)
	payload.Description = strings.TrimSpace(payload.Description)
	payload.Target = strings.TrimSpace(payload.Target)
	if !validPluginText(payload.Title, 120) {
		return errors.New("title is required and must not exceed 120 characters")
	}
	if !validPluginText(payload.Description, 2000) {
		return errors.New("description is required and must not exceed 2000 characters")
	}
	if len([]rune(payload.Target)) > 260 || hasControlCharacters(payload.Target) {
		return errors.New("target must not exceed 260 characters")
	}
	if len(payload.Metadata) > maxPluginMetaEntries {
		return fmt.Errorf("metadata must contain at most %d entries", maxPluginMetaEntries)
	}
	for key, value := range payload.Metadata {
		if !validPluginText(key, 64) || len([]rune(value)) > 256 || hasControlCharacters(value) {
			return errors.New("metadata keys must be at most 64 characters and values at most 256 characters")
		}
	}
	return nil
}

func normalizePluginScalar(value any) (any, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case string:
		if utf8.RuneCountInString(typed) > maxPluginCellLength || hasControlCharacters(typed) {
			return nil, false
		}
		return typed, true
	case bool:
		return typed, true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return nil, false
		}
		return typed, true
	default:
		return nil, false
	}
}

func validateLocalizedText(value contract.LocalizedText, maxLength int, required bool) error {
	en := strings.TrimSpace(value.En)
	tr := strings.TrimSpace(value.Tr)
	if en == "" && tr == "" {
		if required {
			return errors.New("text is required")
		}
		return nil
	}
	if !validPluginText(value.En, maxLength) || !validPluginText(value.Tr, maxLength) {
		return fmt.Errorf("text must not exceed %d characters", maxLength)
	}
	return nil
}

func validPluginText(value string, maxLength int) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > maxLength {
		return false
	}
	return !hasControlCharacters(value)
}

func hasControlCharacters(value string) bool {
	for _, r := range value {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return true
		}
	}
	return false
}

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/store"
)

const maxSecurityEventBodyBytes = 64 * 1024

var errControlNotConfigured = errors.New("process control is not configured")

type processControlRequest struct {
	Action     string `json:"action"`
	PID        uint32 `json:"pid"`
	AppName    string `json:"app_name"`
	ApprovalID string `json:"approval_id,omitempty"`
}

type wsSecurityEventMessage struct {
	Type string `json:"type"`
	store.SecurityEventRecord
}

func (s *Server) securityEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.receiveSecurityEvent(w, r)
	case http.MethodGet:
		if !s.requireAuthentication(w, r) {
			return
		}
		filter := store.SecurityEventFilter{Limit: 100, EventType: r.URL.Query().Get("event_type"),
			ApprovalID: r.URL.Query().Get("approval_id")}
		if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
			limit, err := strconv.Atoi(rawLimit)
			if err != nil || limit < 1 || limit > 1000 {
				writeError(w, http.StatusBadRequest, "limit must be between 1 and 1000")
				return
			}
			filter.Limit = limit
		}
		events, err := s.store.ListSecurityEvents(r.Context(), filter)
		if err != nil {
			s.logger.Printf("query security events: %v", err)
			writeError(w, http.StatusInternalServerError, "unable to query security events")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	default:
		methodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) receiveSecurityEvent(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "security event endpoint accepts loopback connections only")
		return
	}
	event, occurredAt, err := decodeSecurityEvent(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	severity, title, message := describeSecurityEvent(event)
	record, err := s.store.SaveSecurityEvent(r.Context(), event, occurredAt, time.Now().UTC(),
		severity, title, message)
	if err != nil {
		s.logger.Printf("persist security event: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to persist security event")
		return
	}
	s.broadcastJSON(wsSecurityEventMessage{Type: "security_event", SecurityEventRecord: record})

	if execution, ok := event.(contract.ZeroTrustExecutionEvent); ok {
		whitelisted, whitelistErr := s.store.IsHashWhitelisted(r.Context(), execution.SHA256)
		if whitelistErr != nil {
			s.logger.Printf("check execution whitelist for approval %s: %v", execution.ApprovalID, whitelistErr)
		} else if whitelisted {
			command := contract.ProcessControlCommand{
				Action:     contract.CommandAllowExecution,
				PID:        execution.PID,
				AppName:    execution.ProcessName,
				ApprovalID: execution.ApprovalID,
			}
			if status, err := s.sendControlCommand(r.Context(), command); err != nil {
				s.logger.Printf("auto-approve whitelisted process PID %d: %v", execution.PID, err)
			} else if status != http.StatusOK {
				s.logger.Printf("agent rejected whitelisted process auto-approval for PID %d with HTTP %d",
					execution.PID, status)
			}
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

func decodeSecurityEvent(w http.ResponseWriter, r *http.Request) (contract.SecurityEvent, time.Time, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSecurityEventBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, time.Time{}, errors.New("invalid security event body")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, time.Time{}, errors.New("invalid security event JSON")
	}
	var eventType string
	if err := json.Unmarshal(raw["event_type"], &eventType); err != nil {
		return nil, time.Time{}, errors.New("security event event_type must be a string")
	}

	switch eventType {
	case contract.EventTypeBlockedNetwork:
		var event contract.BlockedNetworkEvent
		if err := decodeStrictBytes(data, &event); err != nil {
			return nil, time.Time{}, errors.New("invalid BLOCKED_NETWORK event")
		}
		occurredAt, err := validateBlockedNetworkEvent(event)
		if err != nil {
			return nil, time.Time{}, err
		}
		return event, occurredAt, nil
	case contract.EventTypeRansomwareSuspended:
		var event contract.RansomwareSuspendedEvent
		if err := decodeStrictBytes(data, &event); err != nil {
			return nil, time.Time{}, errors.New("invalid RANSOMWARE_SUSPENDED event")
		}
		occurredAt, err := validateRansomwareSuspendedEvent(event)
		if err != nil {
			return nil, time.Time{}, err
		}
		return event, occurredAt, nil
	case contract.EventTypeZeroTrustExecution:
		var event contract.ZeroTrustExecutionEvent
		if err := decodeStrictBytes(data, &event); err != nil {
			return nil, time.Time{}, errors.New("invalid ZERO_TRUST_SUSPICIOUS_EXECUTION event")
		}
		occurredAt, err := validateZeroTrustExecutionEvent(event)
		if err != nil {
			return nil, time.Time{}, err
		}
		return event, occurredAt, nil
	case contract.EventTypeZeroTrustDecision:
		var event contract.ZeroTrustDecisionEvent
		if err := decodeStrictBytes(data, &event); err != nil {
			return nil, time.Time{}, errors.New("invalid ZERO_TRUST_DECISION event")
		}
		occurredAt, err := validateZeroTrustDecisionEvent(event)
		if err != nil {
			return nil, time.Time{}, err
		}
		return event, occurredAt, nil
	default:
		return nil, time.Time{}, errors.New("unsupported security event_type")
	}
}

func validateBlockedNetworkEvent(event contract.BlockedNetworkEvent) (time.Time, error) {
	occurredAt, err := parseEventTimestamp(event.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	if event.EventType != contract.EventTypeBlockedNetwork {
		return time.Time{}, errors.New("event_type does not match BLOCKED_NETWORK")
	}
	if !validEventText(event.ProcessName, 260) {
		return time.Time{}, errors.New("process_name is required")
	}
	if len(event.TargetDomain) > 253 {
		return time.Time{}, errors.New("target_domain is too long")
	}
	if _, err := netip.ParseAddr(event.RemoteIP); err != nil {
		return time.Time{}, errors.New("remote_ip must be a valid IP address")
	}
	if event.RemotePort == 0 {
		return time.Time{}, errors.New("remote_port must be between 1 and 65535")
	}
	if event.ActionTaken != contract.ActionTakenDropped {
		return time.Time{}, errors.New("action_taken must be DROPPED")
	}
	return occurredAt, nil
}

func validateRansomwareSuspendedEvent(event contract.RansomwareSuspendedEvent) (time.Time, error) {
	occurredAt, err := parseEventTimestamp(event.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	if event.EventType != contract.EventTypeRansomwareSuspended {
		return time.Time{}, errors.New("event_type does not match RANSOMWARE_SUSPENDED")
	}
	if !validEventText(event.ProcessName, 260) {
		return time.Time{}, errors.New("process_name is required")
	}
	switch event.Trigger {
	case "CANARY_MODIFIED", "ENTROPY_SPIKE", "MASS_MODIFICATION":
	default:
		return time.Time{}, errors.New("trigger is not a recognized ransomware trigger")
	}
	if !validEventText(event.TargetPath, 4096) {
		return time.Time{}, errors.New("target_path is required")
	}
	if event.AffectedPaths == nil {
		return time.Time{}, errors.New("affected_paths must be an array")
	}
	if math.IsNaN(event.EntropyScore) || math.IsInf(event.EntropyScore, 0) ||
		event.EntropyScore < 0 || event.EntropyScore > 8 {
		return time.Time{}, errors.New("entropy_score must be between 0 and 8")
	}
	if event.ActionTaken != contract.ActionTakenSuspended {
		return time.Time{}, errors.New("action_taken must be SUSPENDED")
	}
	return occurredAt, nil
}

func validateZeroTrustExecutionEvent(event contract.ZeroTrustExecutionEvent) (time.Time, error) {
	occurredAt, err := parseEventTimestamp(event.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	if event.EventType != contract.EventTypeZeroTrustExecution {
		return time.Time{}, errors.New("event_type does not match ZERO_TRUST_SUSPICIOUS_EXECUTION")
	}
	if !validEventText(event.ApprovalID, 128) {
		return time.Time{}, errors.New("approval_id is required")
	}
	if !validEventText(event.ProcessName, 260) {
		return time.Time{}, errors.New("process_name is required")
	}
	if !validEventText(event.ProcessPath, 4096) {
		return time.Time{}, errors.New("process_path is required")
	}
	if _, ok := normalizeSHA256Hex(event.SHA256); !ok {
		return time.Time{}, errors.New("sha256 must be 64 lowercase hexadecimal characters")
	}
	switch event.SignatureStatus {
	case "VALID", "UNSIGNED", "INVALID", "UNTRUSTED", "VERIFICATION_ERROR":
	default:
		return time.Time{}, errors.New("signature_status is not recognized")
	}
	if event.PEAnomalies == nil {
		return time.Time{}, errors.New("pe_anomalies must be an array")
	}
	if !validEventText(event.Reason, 4096) {
		return time.Time{}, errors.New("reason is required")
	}
	if event.ActionTaken != contract.ActionTakenSuspendedPending {
		return time.Time{}, errors.New("action_taken must be SUSPENDED_PENDING_APPROVAL")
	}
	return occurredAt, nil
}

func validateZeroTrustDecisionEvent(event contract.ZeroTrustDecisionEvent) (time.Time, error) {
	occurredAt, err := parseEventTimestamp(event.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	if event.EventType != contract.EventTypeZeroTrustDecision {
		return time.Time{}, errors.New("event_type does not match ZERO_TRUST_DECISION")
	}
	if !validEventText(event.ApprovalID, 128) {
		return time.Time{}, errors.New("approval_id is required")
	}
	if !validEventText(event.ProcessName, 260) {
		return time.Time{}, errors.New("process_name is required")
	}
	if event.Decision != "ALLOWED" && event.Decision != "DENIED" {
		return time.Time{}, errors.New("decision must be ALLOWED or DENIED")
	}
	if event.ActionTaken != contract.ActionTakenResumed && event.ActionTaken != contract.ActionTakenTerminated {
		return time.Time{}, errors.New("action_taken must be RESUMED or TERMINATED")
	}
	return occurredAt, nil
}

func parseEventTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, errors.New("timestamp must be an RFC3339 date-time")
	}
	return parsed.UTC(), nil
}

func validEventText(value string, maxLength int) bool {
	if strings.TrimSpace(value) == "" || len(value) > maxLength {
		return false
	}
	for _, r := range value {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func describeSecurityEvent(event contract.SecurityEvent) (string, string, string) {
	switch typed := event.(type) {
	case contract.BlockedNetworkEvent:
		target := typed.TargetDomain
		if target == "" {
			target = typed.RemoteIP
		}
		return "warning", "Blocked network connection",
			fmt.Sprintf("%s (PID %d) blocked connection to %s (%s:%d)",
				typed.ProcessName, typed.PID, target, typed.RemoteIP, typed.RemotePort)
	case contract.RansomwareSuspendedEvent:
		return "critical", "Ransomware activity blocked",
			fmt.Sprintf("%s (PID %d) suspended by honeypot (%s): %s",
				typed.ProcessName, typed.PID, typed.Trigger, typed.TargetPath)
	case contract.ZeroTrustExecutionEvent:
		return "high", "Suspicious process suspended",
			fmt.Sprintf("%s (PID %d) from %s suspended pending approval: %s",
				typed.ProcessName, typed.PID, typed.ProcessPath, typed.Reason)
	case contract.ZeroTrustDecisionEvent:
		return "info", "Zero-trust decision",
			fmt.Sprintf("%s (PID %d) execution decision: %s",
				typed.ProcessName, typed.PID, typed.Decision)
	default:
		return "info", "Security event", "Security event received"
	}
}

func (s *Server) controlProcess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	var request processControlRequest
	if err := decodeStrictJSON(w, r, maxCommandBodyBytes, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid process control request")
		return
	}
	status, body, errMessage := s.executeControl(r.Context(), request)
	if errMessage != "" {
		writeError(w, status, errMessage)
		return
	}
	writeJSON(w, status, body)
}

func validateControlRequest(request processControlRequest) string {
	switch request.Action {
	case contract.CommandTerminate, contract.CommandSuspend, contract.CommandResume, contract.CommandQuarantine:
		if request.PID <= 4 {
			return "pid must be greater than 4"
		}
		if !validProcessName(request.AppName) {
			return "app_name is required and must not contain path separators or colons"
		}
	case contract.CommandAllowExecution, contract.CommandDenyExecution:
		if request.ApprovalID == "" && request.PID <= 4 {
			return "approval_id or a valid pid is required"
		}
		if request.ApprovalID != "" && len(request.ApprovalID) > 128 {
			return "approval_id is too long"
		}
		if request.AppName != "" && !validProcessName(request.AppName) {
			return "app_name must not contain path separators or colons"
		}
	case "whitelist":
		if !validEventText(request.ApprovalID, 128) {
			return "approval_id is required for whitelisting"
		}
	default:
		return "unsupported control action"
	}
	return ""
}

func validProcessName(name string) bool {
	if name == "" || len(name) > 260 || strings.ContainsAny(name, `/\:`) {
		return false
	}
	return validEventText(name, 260)
}

func (s *Server) executeControl(ctx context.Context, request processControlRequest) (int, map[string]any, string) {
	request.Action = strings.ToLower(strings.TrimSpace(request.Action))
	request.AppName = strings.TrimSpace(request.AppName)
	request.ApprovalID = strings.TrimSpace(request.ApprovalID)
	if message := validateControlRequest(request); message != "" {
		return http.StatusBadRequest, nil, message
	}
	if s.commandURL == "" || s.agentToken == "" {
		return http.StatusServiceUnavailable, nil, "process control is not configured"
	}
	if request.Action == "whitelist" {
		return s.executeWhitelist(ctx, request)
	}

	command := contract.ProcessControlCommand{
		Action:     request.Action,
		PID:        request.PID,
		AppName:    request.AppName,
		ApprovalID: request.ApprovalID,
	}
	isApprovalAction := request.Action == contract.CommandAllowExecution ||
		request.Action == contract.CommandDenyExecution
	if isApprovalAction && request.ApprovalID != "" {
		record, ok, err := s.store.SecurityEventByApprovalID(ctx, request.ApprovalID)
		if err != nil {
			s.logger.Printf("look up pending approval %s: %v", request.ApprovalID, err)
		} else if ok {
			var event contract.ZeroTrustExecutionEvent
			if err := json.Unmarshal(record.Event, &event); err == nil {
				if command.PID == 0 {
					command.PID = event.PID
				}
				if command.AppName == "" {
					command.AppName = event.ProcessName
				}
			}
		}
		if command.AppName == "" {
			command.AppName = "pending-process"
		}
		if command.PID > 4 && !processExists(command.PID) {
			return s.resolveExpiredApproval(ctx, command)
		}
	}

	var latest liveMetric
	hasLatest := false
	if request.Action == contract.CommandTerminate && request.PID > 4 {
		s.latestMu.RLock()
		latest, hasLatest = s.latestByPID[request.PID]
		s.latestMu.RUnlock()
	}

	status, err := s.sendControlCommand(ctx, command)
	if err != nil {
		if errors.Is(err, errControlNotConfigured) {
			return http.StatusServiceUnavailable, nil, err.Error()
		}
		s.logger.Printf("send %s command for PID %d to local agent: %v", command.Action, command.PID, err)
		return http.StatusBadGateway, nil, "local agent did not complete the control command"
	}
	if status != http.StatusOK {
		mappedStatus, message := mapAgentControlStatus(status)
		s.logger.Printf("local agent rejected %s command for PID %d with HTTP %d",
			command.Action, command.PID, status)
		if hasLatest && (status == http.StatusNotFound || status == http.StatusConflict) {
			s.removeLatestProcess(command.PID, latest.updatedAt)
		}
		if status == http.StatusNotFound && isApprovalAction && command.ApprovalID != "" &&
			(command.PID <= 4 || !processExists(command.PID)) {
			return s.resolveExpiredApproval(ctx, command)
		}
		return mappedStatus, nil, message
	}
	if hasLatest && command.Action == contract.CommandTerminate {
		s.removeLatestProcess(command.PID, latest.updatedAt)
	}
	body := map[string]any{"status": "ok", "action": command.Action, "pid": command.PID,
		"app_name": command.AppName}
	if command.ApprovalID != "" {
		body["approval_id"] = command.ApprovalID
	}
	controlEvent := map[string]any{"type": "process_control", "status": "ok",
		"action": command.Action, "pid": command.PID, "app_name": command.AppName}
	if command.ApprovalID != "" {
		controlEvent["approval_id"] = command.ApprovalID
	}
	s.broadcastJSON(controlEvent)
	return http.StatusOK, body, ""
}

func (s *Server) resolveExpiredApproval(ctx context.Context,
	command contract.ProcessControlCommand) (int, map[string]any, string) {
	now := time.Now().UTC()
	decision := contract.ZeroTrustDecisionEvent{
		EventType:   contract.EventTypeZeroTrustDecision,
		Timestamp:   now.Format(time.RFC3339),
		ApprovalID:  command.ApprovalID,
		PID:         command.PID,
		ProcessName: command.AppName,
		Decision:    "DENIED",
		ActionTaken: contract.ActionTakenTerminated,
	}
	severity, title, message := describeSecurityEvent(decision)
	record, err := s.store.SaveSecurityEvent(ctx, decision, now, now, severity, title, message)
	if err != nil {
		s.logger.Printf("persist expired approval %s: %v", command.ApprovalID, err)
		return http.StatusInternalServerError, nil, "unable to persist expired approval resolution"
	}
	s.broadcastJSON(wsSecurityEventMessage{Type: "security_event", SecurityEventRecord: record})
	controlEvent := map[string]any{
		"type":        "process_control",
		"status":      "ok",
		"action":      command.Action,
		"pid":         command.PID,
		"app_name":    command.AppName,
		"approval_id": command.ApprovalID,
		"resolved":    true,
	}
	s.broadcastJSON(controlEvent)
	body := map[string]any{
		"status":      "resolved",
		"action":      command.Action,
		"pid":         command.PID,
		"app_name":    command.AppName,
		"approval_id": command.ApprovalID,
	}
	return http.StatusOK, body, ""
}

func (s *Server) executeWhitelist(ctx context.Context, request processControlRequest) (int, map[string]any, string) {
	record, ok, err := s.store.SecurityEventByApprovalID(ctx, request.ApprovalID)
	if err != nil {
		s.logger.Printf("look up approval %s for whitelist: %v", request.ApprovalID, err)
		return http.StatusInternalServerError, nil, "unable to look up pending approval"
	}
	if !ok {
		return http.StatusNotFound, nil, "pending approval was not found"
	}
	var event contract.ZeroTrustExecutionEvent
	if err := json.Unmarshal(record.Event, &event); err != nil {
		s.logger.Printf("decode pending approval %s: %v", request.ApprovalID, err)
		return http.StatusInternalServerError, nil, "stored approval event is invalid"
	}
	if _, valid := normalizeSHA256Hex(event.SHA256); !valid {
		return http.StatusBadRequest, nil, "pending approval does not contain a valid SHA-256 hash"
	}
	entry, err := s.store.AddWhitelistedHash(ctx, event.SHA256, event.ProcessName,
		event.ProcessPath, time.Now().UTC())
	if err != nil {
		s.logger.Printf("persist whitelisted hash for approval %s: %v", request.ApprovalID, err)
		return http.StatusInternalServerError, nil, "unable to persist whitelist entry"
	}
	s.scheduleBlacklistSync()

	command := contract.ProcessControlCommand{
		Action:     contract.CommandAllowExecution,
		PID:        event.PID,
		AppName:    event.ProcessName,
		ApprovalID: event.ApprovalID,
	}
	status, err := s.sendControlCommand(ctx, command)
	if err != nil {
		if errors.Is(err, errControlNotConfigured) {
			return http.StatusServiceUnavailable, nil, err.Error()
		}
		s.logger.Printf("send allow_execution for whitelisted PID %d: %v", event.PID, err)
		return http.StatusBadGateway, nil, "local agent did not complete the control command"
	}
	if status != http.StatusOK {
		mappedStatus, message := mapAgentControlStatus(status)
		s.logger.Printf("local agent rejected whitelisted allow_execution for PID %d with HTTP %d",
			event.PID, status)
		return mappedStatus, nil, message
	}
	s.broadcastJSON(map[string]any{"type": "whitelist_updated", "entry": entry})
	controlEvent := map[string]any{"type": "process_control", "status": "ok",
		"action": request.Action, "pid": event.PID, "app_name": event.ProcessName,
		"approval_id": event.ApprovalID}
	s.broadcastJSON(controlEvent)
	return http.StatusOK, map[string]any{
		"status":       "whitelisted",
		"sha256":       entry.SHA256,
		"process_name": entry.ProcessName,
		"approval_id":  event.ApprovalID,
	}, ""
}

func mapAgentControlStatus(status int) (int, string) {
	switch status {
	case http.StatusNotFound:
		return http.StatusNotFound, "process is not present or has no pending approval"
	case http.StatusConflict:
		return http.StatusConflict, "process identity changed; refresh the live list"
	case http.StatusForbidden:
		return http.StatusForbidden, "agent refused to control a protected process"
	case http.StatusBadRequest:
		return http.StatusBadRequest, "agent rejected the control command"
	case http.StatusUnauthorized:
		return http.StatusBadGateway,
			"agent token mismatch; restart the Go service and C++ agent with the same SENTINEL_AGENT_TOKEN"
	case http.StatusServiceUnavailable:
		return http.StatusServiceUnavailable, "agent control handler is unavailable"
	default:
		return http.StatusBadGateway, "local agent could not complete the control command"
	}
}

func (s *Server) sendControlCommand(ctx context.Context, command contract.ProcessControlCommand) (int, error) {
	if s.commandURL == "" || s.agentToken == "" {
		return 0, errControlNotConfigured
	}
	payload, err := json.Marshal(command)
	if err != nil {
		return 0, fmt.Errorf("encode process control command: %w", err)
	}
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, s.commandURL,
		bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("create process control request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Agent-Token", s.agentToken)
	response, err := s.alertClient.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode, nil
}

func (s *Server) whitelist(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuthentication(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		entries, err := s.store.ListWhitelistedHashes(r.Context())
		if err != nil {
			s.logger.Printf("list execution whitelist: %v", err)
			writeError(w, http.StatusInternalServerError, "unable to read execution whitelist")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
	case http.MethodDelete:
		rawHash := r.URL.Query().Get("sha256")
		if rawHash == "" {
			var body struct {
				SHA256 string `json:"sha256"`
			}
			if err := decodeStrictJSON(w, r, maxCommandBodyBytes, &body); err != nil {
				writeError(w, http.StatusBadRequest, "sha256 is required")
				return
			}
			rawHash = body.SHA256
		}
		normalized, ok := normalizeSHA256Hex(rawHash)
		if !ok {
			writeError(w, http.StatusBadRequest, "sha256 must be 64 hexadecimal characters")
			return
		}
		removed, err := s.store.DeleteWhitelistedHash(r.Context(), normalized)
		if err != nil {
			s.logger.Printf("delete whitelisted hash: %v", err)
			writeError(w, http.StatusInternalServerError, "unable to update execution whitelist")
			return
		}
		if !removed {
			writeError(w, http.StatusNotFound, "whitelisted hash was not found")
			return
		}
		s.scheduleBlacklistSync()
		s.broadcastJSON(map[string]any{"type": "whitelist_removed", "sha256": normalized})
		writeJSON(w, http.StatusOK, map[string]string{"status": "removed", "sha256": normalized})
	default:
		methodNotAllowed(w, "GET, DELETE")
	}
}

func (s *Server) handleWebSocketCommand(client *webSocketClient, payload []byte) {
	var message struct {
		Type       string `json:"type"`
		Action     string `json:"action"`
		PID        uint32 `json:"pid"`
		AppName    string `json:"app_name"`
		ApprovalID string `json:"approval_id,omitempty"`
	}
	if err := decodeStrictBytes(payload, &message); err != nil {
		s.sendWebSocketResult(client, map[string]any{
			"type": "command_result", "ok": false, "error": "invalid command message",
		})
		return
	}
	messageType := strings.ToLower(strings.TrimSpace(message.Type))
	if messageType != "" && messageType != "command" && messageType != "control" {
		s.sendWebSocketResult(client, map[string]any{
			"type": "command_result", "ok": false, "error": "unsupported message type",
		})
		return
	}
	request := processControlRequest{
		Action:     message.Action,
		PID:        message.PID,
		AppName:    message.AppName,
		ApprovalID: message.ApprovalID,
	}
	status, body, errMessage := s.executeControl(context.Background(), request)
	result := map[string]any{"type": "command_result", "ok": errMessage == "",
		"action": request.Action, "status_code": status}
	if errMessage != "" {
		result["error"] = errMessage
	} else {
		for key, value := range body {
			result[key] = value
		}
	}
	s.sendWebSocketResult(client, result)
}

func (s *Server) sendWebSocketResult(client *webSocketClient, value any) {
	payload, err := json.Marshal(value)
	if err != nil {
		s.logger.Printf("encode websocket command result: %v", err)
		return
	}
	select {
	case client.send <- payload:
	case <-client.done:
	default:
		s.logger.Printf("dropping websocket command result: outbound queue is full")
	}
}

func (s *Server) scheduleBlacklistSync() {
	select {
	case s.blacklistDirty <- struct{}{}:
	default:
	}
}

func (s *Server) blacklistSyncer(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	s.pushBlacklist(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pushBlacklist(ctx)
		case <-s.blacklistDirty:
			s.pushBlacklist(ctx)
		}
	}
}

func (s *Server) pushBlacklist(ctx context.Context) {
	if err := s.syncBlacklist(ctx); err != nil {
		s.logger.Printf("sync threat-intel blacklist to agent: %v", err)
	}
}

func (s *Server) syncBlacklist(ctx context.Context) error {
	if s.blacklistURL == "" || s.agentToken == "" {
		return nil
	}
	s.blacklistSyncMu.Lock()
	defer s.blacklistSyncMu.Unlock()

	entries, err := s.store.ListWhitelistedHashes(ctx)
	if err != nil {
		return fmt.Errorf("load execution whitelist: %w", err)
	}
	snapshot := s.threatIntel.Snapshot()
	hashes := make([]string, 0, len(entries))
	for _, entry := range entries {
		hashes = append(hashes, entry.SHA256)
	}
	snapshot.WhitelistedHashes = hashes
	if snapshot.Domains == nil {
		snapshot.Domains = []string{}
	}
	if snapshot.IPs == nil {
		snapshot.IPs = []string{}
	}
	if snapshot.BlockedPorts == nil {
		snapshot.BlockedPorts = []uint16{}
	}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("encode blacklist sync: %w", err)
	}
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, s.blacklistURL,
		bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create blacklist sync request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Agent-Token", s.agentToken)
	response, err := s.alertClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("agent rejected blacklist sync with HTTP %d", response.StatusCode)
	}
	return nil
}

func (s *Server) broadcastJSON(value any) {
	payload, err := json.Marshal(value)
	if err != nil {
		s.logger.Printf("encode websocket message: %v", err)
		return
	}
	s.hub.broadcast(payload)
}

func decodeStrictBytes(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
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

func normalizeSHA256Hex(value string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if len(normalized) != 64 {
		return "", false
	}
	for _, r := range normalized {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return normalized, true
}

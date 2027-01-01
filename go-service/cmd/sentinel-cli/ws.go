package main

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"supheli-aktivite-araci/go-service/internal/contract"
)

type wsEventKind int

const (
	wsMetric wsEventKind = iota
	wsSecurityEvent
	wsPluginUpdate
	wsPluginAlert
	wsProcessRemoved
	wsApprovalResolved
	wsRefreshNeeded
)

type wsEvent struct {
	kind        wsEventKind
	metric      contract.ProcessMetrics
	event       eventRecord
	plugin      contract.PluginState
	pid         uint32
	approvalID  string
	pluginID    string
	pluginName  string
	title       string
	description string
	severity    string
}

type wsStatus struct {
	connected bool
	message   string
}

func parseWSMessage(data []byte) (wsEvent, bool) {
	var head struct {
		Type       string  `json:"type"`
		PID        *uint32 `json:"pid"`
		AppName    string  `json:"app_name"`
		ApprovalID string  `json:"approval_id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return wsEvent{}, false
	}
	switch head.Type {
	case "":
		if head.PID == nil {
			return wsEvent{}, false
		}
		var metric contract.ProcessMetrics
		if err := json.Unmarshal(data, &metric); err != nil {
			return wsEvent{}, false
		}
		return wsEvent{kind: wsMetric, metric: metric}, true
	case "security_event":
		var event eventRecord
		if err := json.Unmarshal(data, &event); err != nil {
			return wsEvent{}, false
		}
		return wsEvent{kind: wsSecurityEvent, event: event}, true
	case "plugin_update":
		var message struct {
			Plugin contract.PluginState `json:"plugin"`
		}
		if err := json.Unmarshal(data, &message); err != nil || message.Plugin.ID == "" {
			return wsEvent{}, false
		}
		return wsEvent{kind: wsPluginUpdate, plugin: message.Plugin}, true
	case "plugin_alert":
		var message struct {
			PluginID    string `json:"plugin_id"`
			PluginName  string `json:"plugin_name"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Severity    string `json:"severity"`
		}
		if err := json.Unmarshal(data, &message); err != nil {
			return wsEvent{}, false
		}
		return wsEvent{
			kind:        wsPluginAlert,
			pluginID:    message.PluginID,
			pluginName:  message.PluginName,
			title:       message.Title,
			description: message.Description,
			severity:    message.Severity,
		}, true
	case "process_removed":
		if head.PID == nil {
			return wsEvent{}, false
		}
		return wsEvent{kind: wsProcessRemoved, pid: *head.PID}, true
	case "process_control":
		if head.ApprovalID == "" {
			return wsEvent{}, false
		}
		return wsEvent{kind: wsApprovalResolved, approvalID: head.ApprovalID}, true
	case "whitelist_updated", "whitelist_removed":
		return wsEvent{kind: wsRefreshNeeded}, true
	default:
		return wsEvent{}, false
	}
}

func runInMemoryFeed(ctx context.Context, source <-chan []byte, statusCh chan<- wsStatus, eventCh chan<- wsEvent) {
	if !sendWSStatus(ctx, statusCh, wsStatus{connected: true, message: "local runtime"}) {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case payload, ok := <-source:
			if !ok {
				sendWSStatus(ctx, statusCh, wsStatus{connected: false, message: "local runtime stopped"})
				return
			}
			event, parsed := parseWSMessage(payload)
			if !parsed {
				continue
			}
			select {
			case eventCh <- event:
			case <-ctx.Done():
				return
			}
		}
	}
}

func runWebSocketLoop(ctx context.Context, client *apiClient, statusCh chan<- wsStatus, eventCh chan<- wsEvent) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := client.dialWebSocket(ctx)
		if err != nil && isStatusCode(err, http.StatusUnauthorized) {
			if reloginErr := client.relogin(ctx); reloginErr == nil {
				conn, err = client.dialWebSocket(ctx)
			}
		}
		if err != nil {
			if !sendWSStatus(ctx, statusCh, wsStatus{connected: false, message: err.Error()}) {
				return
			}
			if !sleepContext(ctx, backoff) {
				return
			}
			if backoff < 20*time.Second {
				backoff *= 2
				if backoff > 20*time.Second {
					backoff = 20 * time.Second
				}
			}
			continue
		}
		backoff = time.Second
		if !sendWSStatus(ctx, statusCh, wsStatus{connected: true}) {
			conn.Close()
			return
		}

		done := make(chan struct{})
		var closeOnce sync.Once
		go func() {
			select {
			case <-ctx.Done():
				conn.Close()
			case <-done:
			}
		}()
		conn.SetReadLimit(256 * 1024)
		_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
		conn.SetPingHandler(func(appData string) error {
			_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
			return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(2*time.Second))
		})

		for {
			messageType, payload, readErr := conn.ReadMessage()
			if readErr != nil {
				break
			}
			if messageType != websocket.TextMessage {
				continue
			}
			event, ok := parseWSMessage(payload)
			if !ok {
				continue
			}
			select {
			case eventCh <- event:
			case <-ctx.Done():
				break
			}
			if ctx.Err() != nil {
				break
			}
		}
		closeOnce.Do(func() { close(done) })
		conn.Close()
		if ctx.Err() != nil {
			return
		}
		if !sendWSStatus(ctx, statusCh, wsStatus{connected: false, message: "connection lost; reconnecting"}) {
			return
		}
		if !sleepContext(ctx, backoff) {
			return
		}
	}
}

func sendWSStatus(ctx context.Context, statusCh chan<- wsStatus, status wsStatus) bool {
	select {
	case statusCh <- status:
		return true
	case <-ctx.Done():
		return false
	}
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

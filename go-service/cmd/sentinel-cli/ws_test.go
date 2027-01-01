package main

import "testing"

func TestParseWSMessage(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		wantKind wsEventKind
		wantOK   bool
	}{
		{
			name:     "metric",
			payload:  `{"timestamp":"2026-01-01T10:00:00Z","pid":123,"app_name":"app.exe","cpu_percent":5.5}`,
			wantKind: wsMetric,
			wantOK:   true,
		},
		{
			name:    "metric without pid is rejected",
			payload: `{"timestamp":"2026-01-01T10:00:00Z","app_name":"app.exe"}`,
			wantOK:  false,
		},
		{
			name:     "security event",
			payload:  `{"type":"security_event","id":7,"event_type":"ZERO_TRUST_SUSPICIOUS_EXECUTION","approval_id":"a-1","pid":42}`,
			wantKind: wsSecurityEvent,
			wantOK:   true,
		},
		{
			name:     "plugin update",
			payload:  `{"type":"plugin_update","plugin":{"id":"drive","name":"Drive","status":"online"}}`,
			wantKind: wsPluginUpdate,
			wantOK:   true,
		},
		{
			name:    "plugin update without id is rejected",
			payload: `{"type":"plugin_update","plugin":{"name":"Drive"}}`,
			wantOK:  false,
		},
		{
			name:     "plugin alert",
			payload:  `{"type":"plugin_alert","plugin_id":"drive","plugin_name":"Drive","title":"Low space","severity":"high"}`,
			wantKind: wsPluginAlert,
			wantOK:   true,
		},
		{
			name:     "process removed",
			payload:  `{"type":"process_removed","pid":55}`,
			wantKind: wsProcessRemoved,
			wantOK:   true,
		},
		{
			name:     "process control with approval",
			payload:  `{"type":"process_control","status":"ok","approval_id":"a-1","pid":42}`,
			wantKind: wsApprovalResolved,
			wantOK:   true,
		},
		{
			name:    "process control without approval is ignored",
			payload: `{"type":"process_control","status":"ok","pid":42}`,
			wantOK:  false,
		},
		{
			name:     "whitelist update requests refresh",
			payload:  `{"type":"whitelist_updated","entry":{"sha256":"abc"}}`,
			wantKind: wsRefreshNeeded,
			wantOK:   true,
		},
		{
			name:    "unknown type",
			payload: `{"type":"heartbeat"}`,
			wantOK:  false,
		},
		{
			name:    "invalid json",
			payload: `{`,
			wantOK:  false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event, ok := parseWSMessage([]byte(test.payload))
			if ok != test.wantOK {
				t.Fatalf("parseWSMessage() ok = %v, want %v", ok, test.wantOK)
			}
			if ok && event.kind != test.wantKind {
				t.Fatalf("parseWSMessage() kind = %v, want %v", event.kind, test.wantKind)
			}
		})
	}
}

func TestParseWSMessageFields(t *testing.T) {
	event, ok := parseWSMessage([]byte(`{"type":"security_event","id":7,"event_type":"BLOCKED_NETWORK","approval_id":"a-1","pid":42,"process_name":"bad.exe"}`))
	if !ok || event.kind != wsSecurityEvent {
		t.Fatalf("unexpected parse result: ok=%v event=%+v", ok, event)
	}
	if event.event.ID != 7 || event.event.ApprovalID != "a-1" || event.event.PID != 42 || event.event.ProcessName != "bad.exe" {
		t.Fatalf("unexpected security event: %+v", event.event)
	}

	removed, ok := parseWSMessage([]byte(`{"type":"process_removed","pid":55}`))
	if !ok || removed.pid != 55 {
		t.Fatalf("unexpected process_removed: ok=%v pid=%d", ok, removed.pid)
	}

	alert, ok := parseWSMessage([]byte(`{"type":"plugin_alert","plugin_id":"drive","plugin_name":"Drive Health","title":"Low space","severity":"critical"}`))
	if !ok || alert.pluginName != "Drive Health" || alert.title != "Low space" || alert.severity != "critical" {
		t.Fatalf("unexpected plugin alert: ok=%v %+v", ok, alert)
	}
}

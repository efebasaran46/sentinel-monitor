package contract

import (
	"encoding/json"
	"testing"
)

func TestProcessMetricsJSONContract(t *testing.T) {
	metrics := ProcessMetrics{
		Timestamp:          "2026-12-07T10:43:00Z",
		PID:                42,
		AppName:            "example.exe",
		CPUPercent:         12.5,
		RAMMB:              64,
		SystemCPUPercent:   22.5,
		SystemRAMMB:        16384,
		SystemDiskPercent:  45.5,
		SystemDiskReadBPS:  2048,
		SystemDiskWriteBPS: 4096,
		RemoteIPs:          []string{},
		RemoteEndpoints: []RemoteEndpoint{
			{IP: "203.0.113.1", Port: 443},
		},
		BytesSent:            100,
		BytesRecv:            200,
		DiskReadBytesPerSec:  1024,
		DiskWriteBytesPerSec: 512,
	}

	data, err := json.Marshal(metrics)
	if err != nil {
		t.Fatalf("marshal metrics: %v", err)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("unmarshal metrics: %v", err)
	}

	required := []string{
		"timestamp", "pid", "app_name", "cpu_percent",
		"ram_mb", "system_cpu_percent", "system_ram_mb",
		"system_disk_percent", "system_disk_read_bytes_per_sec",
		"system_disk_write_bytes_per_sec", "cpu_temperature_c",
		"remote_ips", "remote_endpoints", "bytes_sent", "bytes_recv",
		"disk_read_bytes_per_sec", "disk_write_bytes_per_sec",
	}
	if len(fields) != len(required) {
		t.Fatalf("got %d JSON fields, want exactly %d: %s", len(fields), len(required), data)
	}
	for _, field := range required {
		if _, ok := fields[field]; !ok {
			t.Errorf("missing required JSON field %q", field)
		}
	}
	if got := string(fields["remote_ips"]); got != "[]" {
		t.Errorf("remote_ips = %s, want []", got)
	}
	if got := string(fields["remote_endpoints"]); got != `[{"ip":"203.0.113.1","port":443}]` {
		t.Errorf("remote_endpoints = %s, want endpoint with IP and port", got)
	}
}

func TestSecurityEventJSONContracts(t *testing.T) {
	events := []struct {
		name     string
		event    SecurityEvent
		wantType string
	}{
		{
			name: "blocked network",
			event: BlockedNetworkEvent{
				EventType: EventTypeBlockedNetwork, Timestamp: "2026-12-07T10:43:00Z",
				PID: 42, ProcessName: "example.exe", TargetDomain: "malicious.invalid",
				RemoteIP: "203.0.113.1", RemotePort: 53, ActionTaken: ActionTakenDropped,
			},
			wantType: "BLOCKED_NETWORK",
		},
		{
			name: "ransomware suspended",
			event: RansomwareSuspendedEvent{
				EventType: EventTypeRansomwareSuspended, Timestamp: "2026-12-07T10:43:00Z",
				PID: 42, ProcessName: "locker.exe", Trigger: "CANARY_MODIFIED",
				TargetPath: `C:\Users\User\Documents\canary.docx`, AffectedPaths: []string{},
				EntropyScore: 7.9, ActionTaken: ActionTakenSuspended,
			},
			wantType: "RANSOMWARE_SUSPENDED",
		},
		{
			name: "zero trust execution",
			event: ZeroTrustExecutionEvent{
				EventType: EventTypeZeroTrustExecution, Timestamp: "2026-12-07T10:43:00Z",
				ApprovalID: "approval-1", PID: 42, ProcessName: "dropper.exe",
				ProcessPath: `C:\Users\User\AppData\Local\Temp\dropper.exe`, ParentPID: 10,
				ParentName: "winword.exe", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				SignatureStatus: "UNSIGNED", IsSigned: false, HighRiskPath: true,
				PEAnomalies: []string{}, Reason: "unsigned binary in high-risk path",
				ActionTaken: ActionTakenSuspendedPending,
			},
			wantType: "ZERO_TRUST_SUSPICIOUS_EXECUTION",
		},
		{
			name: "zero trust decision",
			event: ZeroTrustDecisionEvent{
				EventType: EventTypeZeroTrustDecision, Timestamp: "2026-12-07T10:43:00Z",
				ApprovalID: "approval-1", PID: 42, ProcessName: "dropper.exe",
				Decision: "DENIED", ActionTaken: ActionTakenTerminated,
			},
			wantType: "ZERO_TRUST_DECISION",
		},
	}
	for _, tc := range events {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.event)
			if err != nil {
				t.Fatalf("marshal event: %v", err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatalf("unmarshal event: %v", err)
			}
			if got := string(fields["event_type"]); got != `"`+tc.wantType+`"` {
				t.Errorf("event_type = %s, want %q", got, tc.wantType)
			}
		})
	}
}

func TestAgentControlJSONContracts(t *testing.T) {
	command, err := json.Marshal(ProcessControlCommand{
		Action: CommandResume, PID: 42, AppName: "example.exe",
	})
	if err != nil {
		t.Fatalf("marshal process control command: %v", err)
	}
	want := `{"action":"resume","pid":42,"app_name":"example.exe"}`
	if string(command) != want {
		t.Errorf("command = %s, want %s", command, want)
	}

	blacklist, err := json.Marshal(BlacklistSync{
		Version: "2026-12-07T10:43:00Z", UpdatedAt: "2026-12-07T10:43:00Z",
		Domains: []string{"malicious.invalid"}, IPs: []string{"203.0.113.1"},
		BlockedPorts:      []uint16{4444},
		WhitelistedHashes: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	})
	if err != nil {
		t.Fatalf("marshal blacklist sync: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(blacklist, &fields); err != nil {
		t.Fatalf("unmarshal blacklist sync: %v", err)
	}
	for _, field := range []string{"version", "updated_at", "domains", "ips", "blocked_ports", "whitelisted_hashes"} {
		if _, ok := fields[field]; !ok {
			t.Errorf("missing blacklist JSON field %q", field)
		}
	}
}

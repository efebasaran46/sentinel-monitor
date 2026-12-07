package contract

import (
	"encoding/json"
	"testing"
)

func TestProcessMetricsJSONContract(t *testing.T) {
	metrics := ProcessMetrics{
		Timestamp:        "2026-12-07T10:43:00Z",
		PID:              42,
		AppName:          "example.exe",
		CPUPercent:       12.5,
		RAMMB:            64,
		SystemCPUPercent: 22.5,
		SystemRAMMB:      16384,
		RemoteIPs:        []string{},
		RemoteEndpoints: []RemoteEndpoint{
			{IP: "203.0.113.1", Port: 443},
		},
		BytesSent: 100,
		BytesRecv: 200,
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
		"remote_ips", "remote_endpoints", "bytes_sent", "bytes_recv",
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

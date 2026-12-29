package analyzer

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

func TestAnalyzeRulesAndCooldown(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	a := New(Config{
		CPUThreshold:    85,
		UploadThreshold: 1024,
		Cooldown:        time.Minute,
	})
	metrics := contract.ProcessMetrics{
		PID:             17,
		AppName:         "worker.exe",
		CPUPercent:      90,
		BytesSent:       2048,
		RemoteIPs:       []string{"8.8.8.8", "192.168.1.5"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "8.8.8.8", Port: 443}},
	}

	alert := a.Analyze(metrics, now)
	if alert == nil {
		t.Fatal("expected an alert")
	}
	if alert.Rule != "high_cpu,high_upload" {
		t.Fatalf("unexpected rules: %q", alert.Rule)
	}
	if len(alert.RemoteIPs) != 1 || alert.RemoteIPs[0] != "8.8.8.8" {
		t.Fatalf("unexpected related IPs: %v", alert.RemoteIPs)
	}
	for _, expected := range []string{"worker.exe", "PID: 17", "8.8.8.8:443"} {
		if !strings.Contains(alert.Message, expected) {
			t.Errorf("alert message %q does not contain %q", alert.Message, expected)
		}
	}
	if got := a.Analyze(metrics, now.Add(30*time.Second)); got != nil {
		t.Fatal("cooldown should suppress a repeated alert")
	}
	metrics.PID = 18
	metrics.AppName = "WORKER.EXE"
	if got := a.Analyze(metrics, now.Add(30*time.Second)); got != nil {
		t.Fatal("cooldown should apply to another process of the same application")
	}
	if got := a.Analyze(metrics, now.Add(time.Minute)); got == nil {
		t.Fatal("alert should be allowed when cooldown expires")
	}
}

func TestAnalyzeDoesNotAlertOnPrivateIPOrThresholdEquality(t *testing.T) {
	a := New(Config{
		CPUThreshold:    85,
		UploadThreshold: 1024,
		Cooldown:        time.Minute,
	})
	metrics := contract.ProcessMetrics{
		PID:             1,
		CPUPercent:      85,
		BytesSent:       1024,
		RemoteIPs:       []string{"8.8.8.8"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "8.8.8.8", Port: 443}},
	}

	if got := a.Analyze(metrics, time.Now()); got != nil {
		t.Fatalf("unexpected alert: %+v", got)
	}
}

func TestBlockedIPOrPortAlertsButNormalPublicIPDoesNot(t *testing.T) {
	now := time.Now()
	metrics := contract.ProcessMetrics{
		PID:             9,
		AppName:         "browser.exe",
		RemoteIPs:       []string{"8.8.8.8", "203.0.113.9", "1.1.1.1"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "8.8.8.8", Port: 443}},
	}
	normalAnalyzer := New(Config{CPUThreshold: 85, UploadThreshold: 5 * 1024 * 1024})
	if alert := normalAnalyzer.Analyze(metrics, now); alert != nil {
		t.Fatalf("normal public IP connection triggered an alert: %+v", alert)
	}

	blockedAnalyzer := New(Config{
		CPUThreshold: 85,
		BlockedIPs:   []netip.Addr{netip.MustParseAddr("203.0.113.9")},
		BlockedPorts: []uint16{4444},
	})
	metrics.RemoteEndpoints = []contract.RemoteEndpoint{
		{IP: "203.0.113.9", Port: 443},
		{IP: "1.1.1.1", Port: 4444},
	}
	alert := blockedAnalyzer.Analyze(metrics, now)
	if alert == nil {
		t.Fatal("expected a blocked IP or port alert")
	}
	if alert.Rule != "blocked_destination" {
		t.Fatalf("unexpected blocked destination rule: %q", alert.Rule)
	}
	for _, expected := range []string{"browser.exe (PID: 9)", "203.0.113.9:443", "1.1.1.1:4444"} {
		if !strings.Contains(alert.Message, expected) {
			t.Errorf("alert message %q does not contain %q", alert.Message, expected)
		}
	}
}

func TestConcurrentAnalyzeEnforcesCooldownWithoutMapRaces(t *testing.T) {
	a := New(Config{CPUThreshold: 85, Cooldown: time.Minute})
	now := time.Now()
	var alerts atomic.Int32
	var workers sync.WaitGroup
	for pid := uint32(1); pid <= 64; pid++ {
		workers.Add(1)
		go func(pid uint32) {
			defer workers.Done()
			if a.Analyze(contract.ProcessMetrics{
				PID:        pid,
				AppName:    "same-app.exe",
				CPUPercent: 90,
			}, now) != nil {
				alerts.Add(1)
			}
		}(pid)
	}
	workers.Wait()
	if got := alerts.Load(); got != 1 {
		t.Fatalf("got %d alerts for one app during cooldown, want 1", got)
	}
}

func TestDataExfiltrationRequiresCumulativeThresholdAndDiversity(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	a := New(Config{
		CPUThreshold:           85,
		UploadThreshold:        ^uint64(0),
		Cooldown:               time.Minute,
		ExfilWindow:            time.Minute,
		ExfilBytesThreshold:    1000,
		ExfilEndpointThreshold: 3,
		ExfilRatioThreshold:    100,
	})
	for index, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		metrics := contract.ProcessMetrics{
			PID:             21,
			AppName:         "stealer.exe",
			BytesSent:       400,
			BytesRecv:       400,
			RemoteIPs:       []string{ip},
			RemoteEndpoints: []contract.RemoteEndpoint{{IP: ip, Port: 443}},
		}
		alert := a.Analyze(metrics, now.Add(time.Duration(index)*10*time.Second))
		if index < 2 && alert != nil {
			t.Fatalf("unexpected alert before threshold was crossed: %+v", alert)
		}
		if index == 2 {
			if alert == nil {
				t.Fatal("expected a data exfiltration alert")
			}
			if !strings.Contains(alert.Rule, "data_exfiltration") {
				t.Fatalf("unexpected rules: %q", alert.Rule)
			}
			for _, expected := range []string{"stealer.exe", "data exfiltration pattern",
				"across 3 destinations"} {
				if !strings.Contains(alert.Message, expected) {
					t.Errorf("alert message %q does not contain %q", alert.Message, expected)
				}
			}
			if len(alert.RemoteIPs) != 3 {
				t.Fatalf("unexpected related IPs: %v", alert.RemoteIPs)
			}
		}
	}

	again := a.Analyze(contract.ProcessMetrics{
		PID: 21, AppName: "stealer.exe", BytesSent: 400, BytesRecv: 400,
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "203.0.113.4", Port: 443}},
	}, now.Add(40*time.Second))
	if again != nil {
		t.Fatalf("cooldown should suppress repeated exfiltration alert: %+v", again)
	}
}

func TestDataExfiltrationRatioTriggersForSingleDestination(t *testing.T) {
	now := time.Now().UTC()
	a := New(Config{
		CPUThreshold:           85,
		UploadThreshold:        ^uint64(0),
		Cooldown:               time.Minute,
		ExfilWindow:            time.Minute,
		ExfilBytesThreshold:    1000,
		ExfilEndpointThreshold: 10,
		ExfilRatioThreshold:    4,
	})
	alert := a.Analyze(contract.ProcessMetrics{
		PID:             33,
		AppName:         "uploader.exe",
		BytesSent:       1500,
		BytesRecv:       100,
		RemoteIPs:       []string{"203.0.113.55"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "203.0.113.55", Port: 8443}},
	}, now)
	if alert == nil || !strings.Contains(alert.Rule, "data_exfiltration") {
		t.Fatalf("expected ratio-based exfiltration alert, got %+v", alert)
	}
	if !strings.Contains(alert.Message, "upload/download ratio 15.0") {
		t.Fatalf("unexpected alert message: %q", alert.Message)
	}
}

func TestDataExfiltrationHistoryExpiresOutsideWindow(t *testing.T) {
	now := time.Now().UTC()
	a := New(Config{
		CPUThreshold:           85,
		UploadThreshold:        ^uint64(0),
		Cooldown:               time.Minute,
		ExfilWindow:            time.Minute,
		ExfilBytesThreshold:    1000,
		ExfilEndpointThreshold: 3,
		ExfilRatioThreshold:    100,
	})
	metrics := contract.ProcessMetrics{
		PID: 44, AppName: "slow.exe", BytesSent: 600, BytesRecv: 600,
		RemoteIPs:       []string{"203.0.113.11"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "203.0.113.11", Port: 443}},
	}
	if alert := a.Analyze(metrics, now); alert != nil {
		t.Fatalf("unexpected alert for first sample: %+v", alert)
	}
	metrics.RemoteIPs = []string{"203.0.113.12"}
	metrics.RemoteEndpoints = []contract.RemoteEndpoint{{IP: "203.0.113.12", Port: 443}}
	if alert := a.Analyze(metrics, now.Add(2*time.Minute)); alert != nil {
		t.Fatalf("stale samples should not contribute to exfiltration detection: %+v", alert)
	}
}

func TestThreatIntelMatchTriggersBlockedDestination(t *testing.T) {
	intel := threatintel.New([]string{"malicious.invalid"}, []string{"203.0.113.99"}, []uint16{4444})
	a := New(Config{CPUThreshold: 85, UploadThreshold: ^uint64(0), ThreatIntel: intel})
	alert := a.Analyze(contract.ProcessMetrics{
		PID:             55,
		AppName:         "downloader.exe",
		RemoteIPs:       []string{"203.0.113.99"},
		RemoteEndpoints: []contract.RemoteEndpoint{{IP: "203.0.113.99", Port: 443}},
	}, time.Now())
	if alert == nil || !strings.Contains(alert.Rule, "blocked_destination") {
		t.Fatalf("expected blocked destination alert for threat intel match, got %+v", alert)
	}
	if !strings.Contains(alert.Message, "threat-intelligence match: 203.0.113.99:443") {
		t.Fatalf("unexpected alert message: %q", alert.Message)
	}
}

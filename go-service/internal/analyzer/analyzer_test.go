package analyzer

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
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

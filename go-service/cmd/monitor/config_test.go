package main

import "testing"

func TestLoadConfigRequiresCredentialsAndKeepsDefaults(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "")
	t.Setenv("MONITOR_PASSWORD", "")
	t.Setenv("MONITOR_ADDR", "")
	t.Setenv("MONITOR_DB_PATH", "")
	t.Setenv("MONITOR_TLS_CERT", "")
	t.Setenv("MONITOR_TLS_KEY", "")
	t.Setenv("MONITOR_CPU_THRESHOLD", "")
	t.Setenv("MONITOR_UPLOAD_THRESHOLD_BYTES", "")
	t.Setenv("MONITOR_ALERT_COOLDOWN", "")
	t.Setenv("MONITOR_BLOCKED_IPS", "")
	t.Setenv("MONITOR_BLOCKED_PORTS", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected credentials to be required")
	}

	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.address != "0.0.0.0:8080" || cfg.databasePath != "monitor.db" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.alertConfig.CPUThreshold != 85 ||
		cfg.alertConfig.UploadThreshold != 5*1024*1024 ||
		cfg.alertConfig.Cooldown.Seconds() != 60 {
		t.Fatalf("unexpected analyzer defaults: %+v", cfg.alertConfig)
	}
}

func TestLoadConfigParsesBlockedDestinations(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("MONITOR_BLOCKED_IPS", "203.0.113.8, 2001:db8::1")
	t.Setenv("MONITOR_BLOCKED_PORTS", "4444, 8443")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.alertConfig.BlockedIPs) != 2 ||
		cfg.alertConfig.BlockedIPs[0].String() != "203.0.113.8" ||
		cfg.alertConfig.BlockedIPs[1].String() != "2001:db8::1" {
		t.Fatalf("unexpected blocked IPs: %v", cfg.alertConfig.BlockedIPs)
	}
	if len(cfg.alertConfig.BlockedPorts) != 2 ||
		cfg.alertConfig.BlockedPorts[0] != 4444 ||
		cfg.alertConfig.BlockedPorts[1] != 8443 {
		t.Fatalf("unexpected blocked ports: %v", cfg.alertConfig.BlockedPorts)
	}
}

func TestLoadConfigRejectsInvalidBlockedDestinations(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("MONITOR_BLOCKED_IPS", "not-an-ip")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected invalid blocked IP to be rejected")
	}
	t.Setenv("MONITOR_BLOCKED_IPS", "")
	t.Setenv("MONITOR_BLOCKED_PORTS", "0,65536")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected invalid blocked ports to be rejected")
	}
}

func TestLoadConfigRejectsMismatchedTLSFiles(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("MONITOR_TLS_CERT", "cert.pem")
	t.Setenv("MONITOR_TLS_KEY", "")
	t.Setenv("MONITOR_BLOCKED_IPS", "")
	t.Setenv("MONITOR_BLOCKED_PORTS", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected incomplete TLS configuration to be rejected")
	}
}

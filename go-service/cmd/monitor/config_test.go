package main

import (
	"path/filepath"
	"testing"
)

func TestLoadConfigRequiresCredentialsAndKeepsDefaults(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "")
	t.Setenv("MONITOR_PASSWORD", "")
	t.Setenv("MONITOR_ADDR", "")
	t.Setenv("MONITOR_TLS_CERT_FILE", "")
	t.Setenv("MONITOR_TLS_KEY_FILE", "")
	t.Setenv("MONITOR_DB_PATH", "")
	t.Setenv("MONITOR_RETENTION_DAYS", "")
	t.Setenv("MONITOR_CPU_THRESHOLD", "")
	t.Setenv("MONITOR_UPLOAD_THRESHOLD_BYTES", "")
	t.Setenv("MONITOR_ALERT_COOLDOWN", "")
	t.Setenv("MONITOR_BLOCKED_IPS", "")
	t.Setenv("MONITOR_BLOCKED_PORTS", "")
	t.Setenv("SENTINEL_AGENT_TOKEN", "")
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
	if cfg.tlsCertFile != filepath.Join("..", "sertificate", "certs", "localhost.crt") ||
		cfg.tlsKeyFile != filepath.Join("..", "sertificate", "certs", "localhost-key.pem") {
		t.Fatalf("unexpected default TLS paths: cert=%q key=%q", cfg.tlsCertFile, cfg.tlsKeyFile)
	}
	if cfg.retentionDays != 90 {
		t.Fatalf("retention days = %d, want default 90", cfg.retentionDays)
	}
	if cfg.alertConfig.CPUThreshold != 85 ||
		cfg.alertConfig.UploadThreshold != 5*1024*1024 ||
		cfg.alertConfig.Cooldown.Seconds() != 60 {
		t.Fatalf("unexpected analyzer defaults: %+v", cfg.alertConfig)
	}
}

func TestConfigRequiresTLSCertificateAndKeyTogether(t *testing.T) {
	cfg := config{address: "127.0.0.1:8080", databasePath: "monitor.db", retentionDays: 90}
	cfg.tlsCertFile = "server.crt"
	if err := cfg.validate(); err == nil {
		t.Fatal("expected certificate without key to be rejected")
	}
	cfg.tlsKeyFile = "server.key"
	if err := cfg.validate(); err != nil {
		t.Fatalf("certificate and key should be accepted together: %v", err)
	}
}

func TestLoadConfigValidatesRetentionDays(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("MONITOR_RETENTION_DAYS", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected invalid retention period to be rejected")
	}
	t.Setenv("MONITOR_RETENTION_DAYS", "120")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.retentionDays != 120 {
		t.Fatalf("retention days = %d, want 120", cfg.retentionDays)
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

func TestLoadConfigParsesBlockedDomains(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("MONITOR_BLOCKED_DOMAINS", "Malicious.INVALID., phishing.invalid")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.blockedDomains) != 2 || cfg.blockedDomains[0] != "malicious.invalid" ||
		cfg.blockedDomains[1] != "phishing.invalid" {
		t.Fatalf("unexpected blocked domains: %v", cfg.blockedDomains)
	}
	t.Setenv("MONITOR_BLOCKED_DOMAINS", "not a domain")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected invalid blocked domain to be rejected")
	}
}

func TestLoadConfigValidatesAgentToken(t *testing.T) {
	t.Setenv("MONITOR_USERNAME", "admin")
	t.Setenv("MONITOR_PASSWORD", "long-enough-test-password")
	t.Setenv("SENTINEL_AGENT_TOKEN", "too-short")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected malformed agent token to be rejected")
	}
	t.Setenv("SENTINEL_AGENT_TOKEN", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.agentToken == "" {
		t.Fatal("agent token was not loaded")
	}
}

package main

import (
	"encoding/hex"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"supheli-aktivite-araci/go-service/internal/analyzer"
)

type config struct {
	address        string
	tlsCertFile    string
	tlsKeyFile     string
	databasePath   string
	username       string
	password       string
	agentToken     string
	retentionDays  int
	blockedDomains []string
	alertConfig    analyzer.Config
}

func loadConfig() (config, error) {
	cfg := config{
		address:       envOrDefault("MONITOR_ADDR", "0.0.0.0:8080"),
		tlsCertFile:   envOrDefault("MONITOR_TLS_CERT_FILE", filepath.Join("..", "sertificate", "certs", "localhost.crt")),
		tlsKeyFile:    envOrDefault("MONITOR_TLS_KEY_FILE", filepath.Join("..", "sertificate", "certs", "localhost-key.pem")),
		databasePath:  envOrDefault("MONITOR_DB_PATH", "monitor.db"),
		username:      strings.TrimSpace(os.Getenv("MONITOR_USERNAME")),
		password:      os.Getenv("MONITOR_PASSWORD"),
		agentToken:    strings.TrimSpace(os.Getenv("SENTINEL_AGENT_TOKEN")),
		retentionDays: 90,
		alertConfig: analyzer.Config{
			CPUThreshold:    85,
			UploadThreshold: 5 * 1024 * 1024,
			Cooldown:        time.Minute,
		},
	}
	if cfg.username == "" || cfg.password == "" {
		return config{}, errors.New("MONITOR_USERNAME and MONITOR_PASSWORD must both be configured")
	}
	if len(cfg.password) < 12 {
		return config{}, errors.New("MONITOR_PASSWORD must contain at least 12 characters")
	}
	if cfg.agentToken != "" {
		decoded, err := hex.DecodeString(cfg.agentToken)
		if err != nil || len(decoded) != 32 {
			return config{}, errors.New("SENTINEL_AGENT_TOKEN must be exactly 64 hexadecimal characters")
		}
	}

	var err error
	if raw := os.Getenv("MONITOR_RETENTION_DAYS"); raw != "" {
		cfg.retentionDays, err = strconv.Atoi(raw)
		if err != nil || cfg.retentionDays < 1 || cfg.retentionDays > 36500 {
			return config{}, errors.New("MONITOR_RETENTION_DAYS must be an integer from 1 to 36500")
		}
	}
	if raw := os.Getenv("MONITOR_CPU_THRESHOLD"); raw != "" {
		cfg.alertConfig.CPUThreshold, err = strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(cfg.alertConfig.CPUThreshold) ||
			math.IsInf(cfg.alertConfig.CPUThreshold, 0) || cfg.alertConfig.CPUThreshold < 0 {
			return config{}, errors.New("MONITOR_CPU_THRESHOLD must be a non-negative number")
		}
	}
	if raw := os.Getenv("MONITOR_UPLOAD_THRESHOLD_BYTES"); raw != "" {
		cfg.alertConfig.UploadThreshold, err = strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return config{}, errors.New("MONITOR_UPLOAD_THRESHOLD_BYTES must be an unsigned integer")
		}
	}
	if raw := os.Getenv("MONITOR_ALERT_COOLDOWN"); raw != "" {
		cfg.alertConfig.Cooldown, err = time.ParseDuration(raw)
		if err != nil || cfg.alertConfig.Cooldown < 0 {
			return config{}, errors.New("MONITOR_ALERT_COOLDOWN must be a non-negative duration")
		}
	}
	cfg.alertConfig.BlockedIPs, err = parseBlockedIPs(os.Getenv("MONITOR_BLOCKED_IPS"))
	if err != nil {
		return config{}, err
	}
	cfg.alertConfig.BlockedPorts, err = parseBlockedPorts(os.Getenv("MONITOR_BLOCKED_PORTS"))
	if err != nil {
		return config{}, err
	}
	cfg.blockedDomains, err = parseBlockedDomains(os.Getenv("MONITOR_BLOCKED_DOMAINS"))
	if err != nil {
		return config{}, err
	}
	return cfg, nil
}

func parseBlockedIPs(value string) ([]netip.Addr, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var addresses []netip.Addr
	for _, raw := range strings.Split(value, ",") {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return nil, errors.New("MONITOR_BLOCKED_IPS must be a comma-separated list of IP addresses")
		}
		addresses = append(addresses, address.Unmap())
	}
	return addresses, nil
}

func parseBlockedPorts(value string) ([]uint16, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var ports []uint16
	for _, raw := range strings.Split(value, ",") {
		port, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
		if err != nil || port == 0 {
			return nil, errors.New("MONITOR_BLOCKED_PORTS must be a comma-separated list of ports from 1 to 65535")
		}
		ports = append(ports, uint16(port))
	}
	return ports, nil
}

func parseBlockedDomains(value string) ([]string, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var domains []string
	for _, raw := range strings.Split(value, ",") {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, " \t\r\n/\\:") {
			return nil, errors.New("MONITOR_BLOCKED_DOMAINS must be a comma-separated list of domain names")
		}
		domains = append(domains, domain)
	}
	return domains, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func (c config) validate() error {
	if strings.TrimSpace(c.address) == "" {
		return errors.New("MONITOR_ADDR cannot be empty")
	}
	if strings.TrimSpace(c.databasePath) == "" {
		return errors.New("MONITOR_DB_PATH cannot be empty")
	}
	if c.tlsCertFile == "" || c.tlsKeyFile == "" {
		return errors.New("MONITOR_TLS_CERT_FILE and MONITOR_TLS_KEY_FILE must both be configured")
	}
	if c.retentionDays < 1 || c.retentionDays > 36500 {
		return errors.New("MONITOR_RETENTION_DAYS must be an integer from 1 to 36500")
	}
	if c.alertConfig.Cooldown < 0 {
		return errors.New("alert cooldown cannot be negative")
	}
	return nil
}

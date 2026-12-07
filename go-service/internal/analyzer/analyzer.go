package analyzer

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

type Config struct {
	CPUThreshold    float64
	UploadThreshold uint64
	Cooldown        time.Duration
	BlockedIPs      []netip.Addr
	BlockedPorts    []uint16
}

type Alert struct {
	CreatedAt time.Time `json:"created_at"`
	PID       uint32    `json:"pid"`
	AppName   string    `json:"app_name"`
	Severity  string    `json:"severity"`
	Rule      string    `json:"rule"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	RemoteIPs []string  `json:"remote_ips"`
}

type Analyzer struct {
	config       Config
	blockedIPs   map[netip.Addr]struct{}
	blockedPorts map[uint16]struct{}
	mu           sync.Mutex
	lastAlert    map[string]time.Time
}

func New(config Config) *Analyzer {
	a := &Analyzer{
		config:       config,
		blockedIPs:   make(map[netip.Addr]struct{}, len(config.BlockedIPs)),
		blockedPorts: make(map[uint16]struct{}, len(config.BlockedPorts)),
		lastAlert:    make(map[string]time.Time),
	}
	for _, address := range config.BlockedIPs {
		a.blockedIPs[address.Unmap()] = struct{}{}
	}
	for _, port := range config.BlockedPorts {
		a.blockedPorts[port] = struct{}{}
	}
	return a
}

func (a *Analyzer) Analyze(metrics contract.ProcessMetrics, now time.Time) *Alert {
	var rules []string
	var details []string
	var contextEndpoints []contract.RemoteEndpoint
	var uploadStats string

	if metrics.CPUPercent > a.config.CPUThreshold {
		rules = append(rules, "high_cpu")
		details = append(details, fmt.Sprintf("CPU kullanımı %.2f%% (eşik: %.2f%%)", metrics.CPUPercent, a.config.CPUThreshold))
	}
	if metrics.BytesSent > a.config.UploadThreshold {
		rules = append(rules, "high_upload")
		uploadStats = fmt.Sprintf("%d bayt/s (eşik: %d bayt/s)", metrics.BytesSent, a.config.UploadThreshold)
		contextEndpoints = append(contextEndpoints, metrics.RemoteEndpoints...)
	}

	var blockedEndpoints []contract.RemoteEndpoint
	for _, endpoint := range metrics.RemoteEndpoints {
		address, err := netip.ParseAddr(endpoint.IP)
		if err != nil {
			continue
		}
		address = address.Unmap()
		_, ipBlocked := a.blockedIPs[address]
		_, portBlocked := a.blockedPorts[endpoint.Port]
		if ipBlocked || portBlocked {
			blockedEndpoints = append(blockedEndpoints, endpoint)
			if ipBlocked {
				details = append(details, "yasaklı IP bağlantısı")
			} else {
				details = append(details, fmt.Sprintf("yasaklı porta bağlantı: %d", endpoint.Port))
			}
		}
	}
	if len(blockedEndpoints) > 0 {
		rules = append(rules, "blocked_destination")
		contextEndpoints = append(contextEndpoints, blockedEndpoints...)
	}
	if len(rules) == 0 {
		return nil
	}

	contextEndpoints = uniqueEndpoints(contextEndpoints)
	var remoteIPs []string
	for _, endpoint := range contextEndpoints {
		remoteIPs = append(remoteIPs, endpoint.IP)
	}
	sort.Strings(remoteIPs)
	remoteIPs = uniqueStrings(remoteIPs)

	appName := strings.TrimSpace(metrics.AppName)
	if appName == "" {
		appName = "bilinmeyen uygulama"
	}
	message := fmt.Sprintf("%s (PID: %d)", appName, metrics.PID)
	if uploadStats != "" && len(contextEndpoints) > 0 {
		message += fmt.Sprintf(" -> %s adresine yüksek veri gönderiyor! %s",
			strings.Join(formatEndpoints(contextEndpoints, 3), ", "), uploadStats)
		if len(details) > 0 {
			message += "; " + strings.Join(details, "; ")
		}
	} else {
		if uploadStats != "" {
			details = append(details, "yüksek veri gönderimi: "+uploadStats)
		}
		if len(contextEndpoints) > 0 {
			message += " -> " + strings.Join(formatEndpoints(contextEndpoints, 3), ", ")
		}
		if len(details) > 0 {
			message += ": " + strings.Join(details, "; ")
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now = now.UTC()
	key := cooldownKey(metrics.PID, metrics.AppName)
	if last, ok := a.lastAlert[key]; ok && now.Sub(last) < a.config.Cooldown {
		return nil
	}
	a.lastAlert[key] = now

	return &Alert{
		CreatedAt: now,
		PID:       metrics.PID,
		AppName:   metrics.AppName,
		Severity:  "warning",
		Rule:      strings.Join(rules, ","),
		Title:     "Supheli etkinlik algilandi",
		Message:   message,
		RemoteIPs: remoteIPs,
	}
}

func (a *Analyzer) Rollback(alert Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := cooldownKey(alert.PID, alert.AppName)
	if last, ok := a.lastAlert[key]; ok && last.Equal(alert.CreatedAt) {
		delete(a.lastAlert, key)
	}
}

func cooldownKey(pid uint32, appName string) string {
	if name := strings.ToLower(strings.TrimSpace(appName)); name != "" {
		return "app:" + name
	}
	return fmt.Sprintf("pid:%d", pid)
}

func formatEndpoints(endpoints []contract.RemoteEndpoint, limit int) []string {
	count := len(endpoints)
	if count > limit {
		endpoints = endpoints[:limit]
	}
	formatted := make([]string, 0, len(endpoints)+1)
	for _, endpoint := range endpoints {
		formatted = append(formatted, net.JoinHostPort(endpoint.IP, strconv.Itoa(int(endpoint.Port))))
	}
	if count > limit {
		formatted = append(formatted, fmt.Sprintf("+%d daha", count-limit))
	}
	return formatted
}

func uniqueEndpoints(endpoints []contract.RemoteEndpoint) []contract.RemoteEndpoint {
	seen := make(map[contract.RemoteEndpoint]struct{}, len(endpoints))
	unique := make([]contract.RemoteEndpoint, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if _, ok := seen[endpoint]; ok {
			continue
		}
		seen[endpoint] = struct{}{}
		unique = append(unique, endpoint)
	}
	return unique
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	unique := values[:1]
	for _, value := range values[1:] {
		if value != unique[len(unique)-1] {
			unique = append(unique, value)
		}
	}
	return unique
}

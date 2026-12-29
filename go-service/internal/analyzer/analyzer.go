package analyzer

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
	"supheli-aktivite-araci/go-service/internal/threatintel"
)

const (
	defaultExfilWindow            = time.Minute
	defaultExfilBytesThreshold    = 10 * 1024 * 1024
	defaultExfilEndpointThreshold = 4
	defaultExfilRatioThreshold    = 4.0
)

type Config struct {
	CPUThreshold           float64
	UploadThreshold        uint64
	Cooldown               time.Duration
	BlockedIPs             []netip.Addr
	BlockedPorts           []uint16
	ThreatIntel            *threatintel.Engine
	ExfilWindow            time.Duration
	ExfilBytesThreshold    uint64
	ExfilEndpointThreshold int
	ExfilRatioThreshold    float64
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

type uploadSample struct {
	timestamp time.Time
	bytesSent uint64
	bytesRecv uint64
	endpoints []contract.RemoteEndpoint
	ips       []string
}

type exfiltrationStats struct {
	triggered        bool
	detail           string
	remoteIPs        []string
	contextEndpoints []contract.RemoteEndpoint
}

type Analyzer struct {
	config       Config
	blockedIPs   map[netip.Addr]struct{}
	blockedPorts map[uint16]struct{}
	mu           sync.Mutex
	lastAlert    map[string]time.Time
	uploads      map[string][]uploadSample
}

func New(config Config) *Analyzer {
	if config.ExfilWindow <= 0 {
		config.ExfilWindow = defaultExfilWindow
	}
	if config.ExfilBytesThreshold == 0 {
		config.ExfilBytesThreshold = defaultExfilBytesThreshold
	}
	if config.ExfilEndpointThreshold <= 0 {
		config.ExfilEndpointThreshold = defaultExfilEndpointThreshold
	}
	if config.ExfilRatioThreshold <= 0 {
		config.ExfilRatioThreshold = defaultExfilRatioThreshold
	}
	a := &Analyzer{
		config:       config,
		blockedIPs:   make(map[netip.Addr]struct{}, len(config.BlockedIPs)),
		blockedPorts: make(map[uint16]struct{}, len(config.BlockedPorts)),
		lastAlert:    make(map[string]time.Time),
		uploads:      make(map[string][]uploadSample),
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
	now = now.UTC()
	key := cooldownKey(metrics.PID, metrics.AppName)

	exfil := a.evaluateExfiltration(metrics, key, now)

	var rules []string
	var details []string
	var contextEndpoints []contract.RemoteEndpoint
	var uploadStats string

	if metrics.CPUPercent > a.config.CPUThreshold {
		rules = append(rules, "high_cpu")
		details = append(details, fmt.Sprintf("CPU usage %.2f%% (threshold: %.2f%%)",
			metrics.CPUPercent, a.config.CPUThreshold))
	}
	if metrics.BytesSent > a.config.UploadThreshold {
		rules = append(rules, "high_upload")
		uploadStats = fmt.Sprintf("%d bytes/s (threshold: %d bytes/s)",
			metrics.BytesSent, a.config.UploadThreshold)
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
		intelBlocked := a.config.ThreatIntel != nil &&
			a.config.ThreatIntel.LookupEndpoint(address.String(), endpoint.Port)
		if ipBlocked || portBlocked || intelBlocked {
			blockedEndpoints = append(blockedEndpoints, endpoint)
			switch {
			case ipBlocked:
				details = append(details, fmt.Sprintf("blocked IP connection: %s", endpoint.IP))
			case portBlocked:
				details = append(details, fmt.Sprintf("blocked port connection: %d", endpoint.Port))
			default:
				details = append(details, fmt.Sprintf("threat-intelligence match: %s:%d",
					endpoint.IP, endpoint.Port))
			}
		}
	}
	if len(blockedEndpoints) > 0 {
		rules = append(rules, "blocked_destination")
		contextEndpoints = append(contextEndpoints, blockedEndpoints...)
	}
	if exfil.triggered {
		rules = append(rules, "data_exfiltration")
		details = append(details, exfil.detail)
		contextEndpoints = append(contextEndpoints, exfil.contextEndpoints...)
	}
	if len(rules) == 0 {
		return nil
	}

	contextEndpoints = uniqueEndpoints(contextEndpoints)
	var remoteIPs []string
	for _, endpoint := range contextEndpoints {
		remoteIPs = append(remoteIPs, endpoint.IP)
	}
	remoteIPs = append(remoteIPs, exfil.remoteIPs...)
	sort.Strings(remoteIPs)
	remoteIPs = uniqueStrings(remoteIPs)

	appName := strings.TrimSpace(metrics.AppName)
	if appName == "" {
		appName = "unknown application"
	}
	message := fmt.Sprintf("%s (PID: %d)", appName, metrics.PID)
	if len(contextEndpoints) > 0 {
		message += " -> " + strings.Join(formatEndpoints(contextEndpoints, 3), ", ")
	}
	if uploadStats != "" {
		details = append([]string{"high upload rate: " + uploadStats}, details...)
	}
	if len(details) > 0 {
		message += ": " + strings.Join(details, "; ")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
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
		Title:     "Suspicious activity detected",
		Message:   message,
		RemoteIPs: remoteIPs,
	}
}

func (a *Analyzer) evaluateExfiltration(metrics contract.ProcessMetrics, key string,
	now time.Time) exfiltrationStats {
	cutoff := now.Add(-a.config.ExfilWindow)
	sample := uploadSample{
		timestamp: now,
		bytesSent: metrics.BytesSent,
		bytesRecv: metrics.BytesRecv,
		endpoints: append([]contract.RemoteEndpoint(nil), metrics.RemoteEndpoints...),
	}
	ipSet := make(map[string]struct{})
	for _, ip := range metrics.RemoteIPs {
		if trimmed := strings.TrimSpace(ip); trimmed != "" {
			ipSet[trimmed] = struct{}{}
		}
	}
	for _, endpoint := range metrics.RemoteEndpoints {
		if trimmed := strings.TrimSpace(endpoint.IP); trimmed != "" {
			ipSet[trimmed] = struct{}{}
		}
	}
	for ip := range ipSet {
		sample.ips = append(sample.ips, ip)
	}
	sort.Strings(sample.ips)

	a.mu.Lock()
	history := append(a.uploads[key], sample)
	pruned := history[:0]
	for _, entry := range history {
		if !entry.timestamp.Before(cutoff) {
			pruned = append(pruned, entry)
		}
	}
	a.uploads[key] = pruned
	snapshot := append([]uploadSample(nil), pruned...)
	a.mu.Unlock()

	var totalSent, totalRecv uint64
	destinations := make(map[string]struct{})
	endpointKeys := make(map[string]struct{})
	var contextEndpoints []contract.RemoteEndpoint
	for _, entry := range snapshot {
		totalSent += entry.bytesSent
		totalRecv += entry.bytesRecv
		if entry.bytesSent == 0 {
			continue
		}
		for _, ip := range entry.ips {
			destinations[ip] = struct{}{}
		}
		for _, endpoint := range entry.endpoints {
			destinations[endpoint.IP] = struct{}{}
			endpointKey := endpoint.IP + ":" + strconv.Itoa(int(endpoint.Port))
			if _, seen := endpointKeys[endpointKey]; !seen {
				endpointKeys[endpointKey] = struct{}{}
				contextEndpoints = append(contextEndpoints, endpoint)
			}
		}
	}

	if totalSent < a.config.ExfilBytesThreshold {
		return exfiltrationStats{}
	}

	ratio := 0.0
	ratioText := "0.0"
	if totalRecv == 0 {
		if totalSent > 0 {
			ratio = math.Inf(1)
			ratioText = "unbounded"
		}
	} else {
		ratio = float64(totalSent) / float64(totalRecv)
		ratioText = fmt.Sprintf("%.1f", ratio)
	}
	triggered := len(destinations) >= a.config.ExfilEndpointThreshold ||
		ratio >= a.config.ExfilRatioThreshold
	if !triggered {
		return exfiltrationStats{}
	}

	sort.Slice(contextEndpoints, func(i, j int) bool {
		if contextEndpoints[i].IP != contextEndpoints[j].IP {
			return contextEndpoints[i].IP < contextEndpoints[j].IP
		}
		return contextEndpoints[i].Port < contextEndpoints[j].Port
	})
	remoteIPs := make([]string, 0, len(destinations))
	for ip := range destinations {
		remoteIPs = append(remoteIPs, ip)
	}
	sort.Strings(remoteIPs)
	detail := fmt.Sprintf(
		"data exfiltration pattern: %d bytes uploaded in %s across %d destinations (upload/download ratio %s)",
		totalSent, a.config.ExfilWindow, len(destinations), ratioText)
	return exfiltrationStats{
		triggered:        true,
		detail:           detail,
		remoteIPs:        remoteIPs,
		contextEndpoints: contextEndpoints,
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
		formatted = append(formatted, fmt.Sprintf("+%d more", count-limit))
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

package threatintel

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"supheli-aktivite-araci/go-service/internal/contract"
)

const bloomFalsePositiveRate = 0.01

// Engine stores threat-intelligence indicators in exact maps for enumeration
// and mirrors them in Bloom filters for fast negative lookups.
type Engine struct {
	mu           sync.RWMutex
	domains      map[string]struct{}
	ips          map[string]struct{}
	ports        map[uint16]struct{}
	domainFilter *BloomFilter
	ipFilter     *BloomFilter
	portFilter   *BloomFilter
	domainCap    int
	ipCap        int
	portCap      int
	version      uint64
	updatedAt    time.Time
}

func New(domains []string, ips []string, ports []uint16) *Engine {
	engine := &Engine{
		domains:   make(map[string]struct{}),
		ips:       make(map[string]struct{}),
		ports:     make(map[uint16]struct{}),
		version:   1,
		updatedAt: time.Now().UTC(),
	}
	for _, domain := range domains {
		if normalized := normalizeDomain(domain); normalized != "" {
			engine.domains[normalized] = struct{}{}
		}
	}
	for _, ip := range ips {
		if normalized, ok := normalizeIP(ip); ok {
			engine.ips[normalized] = struct{}{}
		}
	}
	for _, port := range ports {
		if port != 0 {
			engine.ports[port] = struct{}{}
		}
	}
	engine.domainCap = maxInt(64, len(engine.domains)*2)
	engine.ipCap = maxInt(64, len(engine.ips)*2)
	engine.portCap = maxInt(64, len(engine.ports)*2)
	engine.domainFilter = newDomainBloom(engine.domains, engine.domainCap)
	engine.ipFilter = newIPBloom(engine.ips, engine.ipCap)
	engine.portFilter = newPortBloom(engine.ports, engine.portCap)
	return engine
}

func (e *Engine) LookupDomain(domain string) bool {
	normalized := normalizeDomain(domain)
	if normalized == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.domainFilter.Contains(normalized) {
		return false
	}
	_, ok := e.domains[normalized]
	return ok
}

func (e *Engine) LookupIP(ip string) bool {
	normalized, ok := normalizeIP(ip)
	if !ok {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.ipFilter.Contains(normalized) {
		return false
	}
	_, ok = e.ips[normalized]
	return ok
}

func (e *Engine) LookupPort(port uint16) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.portFilter.Contains(strconv.FormatUint(uint64(port), 10)) {
		return false
	}
	_, ok := e.ports[port]
	return ok
}

func (e *Engine) LookupEndpoint(ip string, port uint16) bool {
	return e.LookupIP(ip) || e.LookupPort(port)
}

func (e *Engine) AddDomain(domain string) bool {
	normalized := normalizeDomain(domain)
	if normalized == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.domains[normalized]; exists {
		return false
	}
	e.domains[normalized] = struct{}{}
	if len(e.domains) > e.domainCap {
		e.domainCap = maxInt(64, len(e.domains)*2)
		e.domainFilter = newDomainBloom(e.domains, e.domainCap)
	} else {
		e.domainFilter.Add(normalized)
	}
	e.bumpLocked()
	return true
}

func (e *Engine) AddIP(ip string) bool {
	normalized, ok := normalizeIP(ip)
	if !ok {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.ips[normalized]; exists {
		return false
	}
	e.ips[normalized] = struct{}{}
	if len(e.ips) > e.ipCap {
		e.ipCap = maxInt(64, len(e.ips)*2)
		e.ipFilter = newIPBloom(e.ips, e.ipCap)
	} else {
		e.ipFilter.Add(normalized)
	}
	e.bumpLocked()
	return true
}

func (e *Engine) AddPort(port uint16) bool {
	if port == 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.ports[port]; exists {
		return false
	}
	e.ports[port] = struct{}{}
	if len(e.ports) > e.portCap {
		e.portCap = maxInt(64, len(e.ports)*2)
		e.portFilter = newPortBloom(e.ports, e.portCap)
	} else {
		e.portFilter.Add(strconv.FormatUint(uint64(port), 10))
	}
	e.bumpLocked()
	return true
}

func (e *Engine) AddThreatIntel(domains []string, ips []string, ports []uint16) {
	for _, domain := range domains {
		e.AddDomain(domain)
	}
	for _, ip := range ips {
		e.AddIP(ip)
	}
	for _, port := range ports {
		e.AddPort(port)
	}
}

func (e *Engine) Snapshot() contract.BlacklistSync {
	e.mu.RLock()
	defer e.mu.RUnlock()
	domains := sortedKeys(e.domains)
	ips := sortedKeys(e.ips)
	ports := make([]uint16, 0, len(e.ports))
	for port := range e.ports {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return contract.BlacklistSync{
		Version:           strconv.FormatUint(e.version, 10),
		UpdatedAt:         e.updatedAt.UTC().Format(time.RFC3339Nano),
		Domains:           domains,
		IPs:               ips,
		BlockedPorts:      ports,
		WhitelistedHashes: []string{},
	}
}

func (e *Engine) Version() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return strconv.FormatUint(e.version, 10)
}

func (e *Engine) bumpLocked() {
	e.version++
	e.updatedAt = time.Now().UTC()
}

func newDomainBloom(domains map[string]struct{}, expected int) *BloomFilter {
	filter := NewBloom(expected, bloomFalsePositiveRate)
	for domain := range domains {
		filter.Add(domain)
	}
	return filter
}

func newIPBloom(ips map[string]struct{}, expected int) *BloomFilter {
	filter := NewBloom(expected, bloomFalsePositiveRate)
	for ip := range ips {
		filter.Add(ip)
	}
	return filter
}

func newPortBloom(ports map[uint16]struct{}, expected int) *BloomFilter {
	filter := NewBloom(expected, bloomFalsePositiveRate)
	for port := range ports {
		filter.Add(strconv.FormatUint(uint64(port), 10))
	}
	return filter
}

func normalizeDomain(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.TrimSuffix(normalized, ".")
	if normalized == "" || strings.ContainsAny(normalized, " \t\r\n") {
		return ""
	}
	return normalized
}

func normalizeIP(value string) (string, bool) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	return address.Unmap().String(), true
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

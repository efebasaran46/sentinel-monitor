package contract

const (
	EventTypeBlockedNetwork      = "BLOCKED_NETWORK"
	EventTypeRansomwareSuspended = "RANSOMWARE_SUSPENDED"
	EventTypeZeroTrustExecution  = "ZERO_TRUST_SUSPICIOUS_EXECUTION"
	EventTypeZeroTrustDecision   = "ZERO_TRUST_DECISION"
)

const (
	ActionTakenDropped          = "DROPPED"
	ActionTakenSuspended        = "SUSPENDED"
	ActionTakenSuspendedPending = "SUSPENDED_PENDING_APPROVAL"
	ActionTakenResumed          = "RESUMED"
	ActionTakenTerminated       = "TERMINATED"
)

const (
	CommandTerminate      = "terminate"
	CommandSuspend        = "suspend"
	CommandResume         = "resume"
	CommandQuarantine     = "quarantine"
	CommandAllowExecution = "allow_execution"
	CommandDenyExecution  = "deny_execution"
)

type RemoteEndpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// ProcessMetrics mirrors contracts/metrics.schema.json. Keep JSON field names
// stable: the C++ agent and Go service communicate using this shared contract.
type ProcessMetrics struct {
	Timestamp            string           `json:"timestamp"`
	PID                  uint32           `json:"pid"`
	AppName              string           `json:"app_name"`
	CPUPercent           float64          `json:"cpu_percent"`
	RAMMB                float64          `json:"ram_mb"`
	SystemCPUPercent     float64          `json:"system_cpu_percent"`
	SystemRAMMB          float64          `json:"system_ram_mb"`
	SystemDiskPercent    float64          `json:"system_disk_percent"`
	SystemDiskReadBPS    float64          `json:"system_disk_read_bytes_per_sec"`
	SystemDiskWriteBPS   float64          `json:"system_disk_write_bytes_per_sec"`
	CPUTemperatureC      *float64         `json:"cpu_temperature_c"`
	RemoteIPs            []string         `json:"remote_ips"`
	RemoteEndpoints      []RemoteEndpoint `json:"remote_endpoints"`
	BytesSent            uint64           `json:"bytes_sent"`
	BytesRecv            uint64           `json:"bytes_recv"`
	DiskReadBytesPerSec  float64          `json:"disk_read_bytes_per_sec"`
	DiskWriteBytesPerSec float64          `json:"disk_write_bytes_per_sec"`
}

// SecurityEvent is implemented by every structured active-defense event in
// contracts/metrics.schema.json ($defs.SecurityEvent). Concrete types are
// selected by EventType when decoded from POST /api/security-events.
type SecurityEvent interface {
	securityEvent()
}

type BlockedNetworkEvent struct {
	EventType    string `json:"event_type"`
	Timestamp    string `json:"timestamp"`
	PID          uint32 `json:"pid"`
	ProcessName  string `json:"process_name"`
	TargetDomain string `json:"target_domain"`
	RemoteIP     string `json:"remote_ip"`
	RemotePort   uint16 `json:"remote_port"`
	ActionTaken  string `json:"action_taken"`
}

func (BlockedNetworkEvent) securityEvent() {}

type RansomwareSuspendedEvent struct {
	EventType     string   `json:"event_type"`
	Timestamp     string   `json:"timestamp"`
	PID           uint32   `json:"pid"`
	ProcessName   string   `json:"process_name"`
	Trigger       string   `json:"trigger"`
	TargetPath    string   `json:"target_path"`
	AffectedPaths []string `json:"affected_paths"`
	EntropyScore  float64  `json:"entropy_score"`
	ActionTaken   string   `json:"action_taken"`
}

func (RansomwareSuspendedEvent) securityEvent() {}

type ZeroTrustExecutionEvent struct {
	EventType       string   `json:"event_type"`
	Timestamp       string   `json:"timestamp"`
	ApprovalID      string   `json:"approval_id"`
	PID             uint32   `json:"pid"`
	ProcessName     string   `json:"process_name"`
	ProcessPath     string   `json:"process_path"`
	ParentPID       uint32   `json:"parent_pid"`
	ParentName      string   `json:"parent_name"`
	SHA256          string   `json:"sha256"`
	SignatureStatus string   `json:"signature_status"`
	IsSigned        bool     `json:"is_signed"`
	HighRiskPath    bool     `json:"high_risk_path"`
	PEAnomalies     []string `json:"pe_anomalies"`
	Reason          string   `json:"reason"`
	ActionTaken     string   `json:"action_taken"`
}

func (ZeroTrustExecutionEvent) securityEvent() {}

type ZeroTrustDecisionEvent struct {
	EventType   string `json:"event_type"`
	Timestamp   string `json:"timestamp"`
	ApprovalID  string `json:"approval_id"`
	PID         uint32 `json:"pid"`
	ProcessName string `json:"process_name"`
	Decision    string `json:"decision"`
	ActionTaken string `json:"action_taken"`
}

func (ZeroTrustDecisionEvent) securityEvent() {}

// ProcessControlCommand mirrors $defs.ProcessControlCommand and is sent from
// the Go service to the agent over the token-protected loopback control API.
type ProcessControlCommand struct {
	Action     string `json:"action"`
	PID        uint32 `json:"pid"`
	AppName    string `json:"app_name"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// BlacklistSync mirrors $defs.BlacklistSync and is pushed from the Go service
// to the agent's in-memory packet filter.
type BlacklistSync struct {
	Version           string   `json:"version"`
	UpdatedAt         string   `json:"updated_at"`
	Domains           []string `json:"domains"`
	IPs               []string `json:"ips"`
	BlockedPorts      []uint16 `json:"blocked_ports"`
	WhitelistedHashes []string `json:"whitelisted_hashes"`
}

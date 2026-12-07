package contract

type RemoteEndpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// ProcessMetrics mirrors contracts/metrics.schema.json. Keep JSON field names
// stable: the C++ agent and Go service communicate using this shared contract.
type ProcessMetrics struct {
	Timestamp        string           `json:"timestamp"`
	PID              uint32           `json:"pid"`
	AppName          string           `json:"app_name"`
	CPUPercent       float64          `json:"cpu_percent"`
	RAMMB            float64          `json:"ram_mb"`
	SystemCPUPercent float64          `json:"system_cpu_percent"`
	SystemRAMMB      float64          `json:"system_ram_mb"`
	RemoteIPs        []string         `json:"remote_ips"`
	RemoteEndpoints  []RemoteEndpoint `json:"remote_endpoints"`
	BytesSent        uint64           `json:"bytes_sent"`
	BytesRecv        uint64           `json:"bytes_recv"`
}

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace monitor {

struct RemoteEndpoint {
    std::string ip;
    std::uint16_t port{};
};

// Field names and meanings must stay aligned with contracts/metrics.schema.json.
struct ProcessMetrics {
    std::string timestamp;
    std::uint32_t pid{};
    std::string app_name;
    double cpu_percent{};
    double ram_mb{};
    double system_cpu_percent{};
    double system_ram_mb{};
    double system_disk_percent{};
    double system_disk_read_bytes_per_sec{};
    double system_disk_write_bytes_per_sec{};
    std::optional<double> cpu_temperature_c;
    std::vector<std::string> remote_ips;
    std::vector<RemoteEndpoint> remote_endpoints;
    std::uint64_t bytes_sent{};
    std::uint64_t bytes_recv{};
    double disk_read_bytes_per_sec{};
    double disk_write_bytes_per_sec{};
};

// Active-defense event structs mirror contracts/metrics.schema.json $defs.
struct BlockedNetworkEvent {
    std::string event_type{"BLOCKED_NETWORK"};
    std::string timestamp;
    std::uint32_t pid{};
    std::string process_name;
    std::string target_domain;
    std::string remote_ip;
    std::uint16_t remote_port{};
    std::string action_taken{"DROPPED"};
};

struct RansomwareSuspendedEvent {
    std::string event_type{"RANSOMWARE_SUSPENDED"};
    std::string timestamp;
    std::uint32_t pid{};
    std::string process_name;
    std::string trigger;
    std::string target_path;
    std::vector<std::string> affected_paths;
    double entropy_score{};
    std::string action_taken{"SUSPENDED"};
};

struct ZeroTrustExecutionEvent {
    std::string event_type{"ZERO_TRUST_SUSPICIOUS_EXECUTION"};
    std::string timestamp;
    std::string approval_id;
    std::uint32_t pid{};
    std::string process_name;
    std::string process_path;
    std::uint32_t parent_pid{};
    std::string parent_name;
    std::string sha256;
    std::string signature_status;
    bool is_signed{};
    bool high_risk_path{};
    std::vector<std::string> pe_anomalies;
    std::string reason;
    std::string action_taken{"SUSPENDED_PENDING_APPROVAL"};
};

struct ZeroTrustDecisionEvent {
    std::string event_type{"ZERO_TRUST_DECISION"};
    std::string timestamp;
    std::string approval_id;
    std::uint32_t pid{};
    std::string process_name;
    std::string decision;
    std::string action_taken;
};

// Commands and blacklist updates are sent by the Go service to the agent.
struct ProcessControlCommand {
    std::string action;
    std::uint32_t pid{};
    std::string app_name;
    std::string approval_id;
};

struct BlacklistSync {
    std::string version;
    std::string updated_at;
    std::vector<std::string> domains;
    std::vector<std::string> ips;
    std::vector<std::uint16_t> blocked_ports;
    std::vector<std::string> whitelisted_hashes;
};

}  // namespace monitor

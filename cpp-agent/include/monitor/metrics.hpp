#pragma once

#include <cstdint>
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
    std::vector<std::string> remote_ips;
    std::vector<RemoteEndpoint> remote_endpoints;
    std::uint64_t bytes_sent{};
    std::uint64_t bytes_recv{};
};

}  // namespace monitor

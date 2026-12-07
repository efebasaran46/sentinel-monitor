#pragma once

#include "monitor/metrics.hpp"
#include "monitor/network_trace.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <unordered_map>

namespace monitor {

class ProcessCollector {
public:
    std::map<std::uint32_t, ProcessMetrics> Collect(
        const std::unordered_map<std::uint32_t, TrafficCounters>& traffic);

private:
    struct CpuTimes {
        std::uint64_t creationTime{};
        std::uint64_t processTime{};
        std::chrono::steady_clock::time_point sampledAt{};
    };

    std::unordered_map<std::uint32_t, CpuTimes> previousTimes_;
    std::uint64_t previousSystemIdleTime_{};
    std::uint64_t previousSystemTotalTime_{};
    bool havePreviousSystemTimes_{};
};

}  // namespace monitor

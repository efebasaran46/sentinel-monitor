#pragma once

#include "monitor/cpu_temperature.hpp"
#include "monitor/metrics.hpp"
#include "monitor/network_trace.hpp"
#include "monitor/system_disk_io.hpp"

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
        std::uint64_t readBytes{};
        std::uint64_t writeBytes{};
        std::chrono::steady_clock::time_point sampledAt{};
    };

    std::unordered_map<std::uint32_t, CpuTimes> previousTimes_;
    std::uint64_t previousSystemIdleTime_{};
    std::uint64_t previousSystemTotalTime_{};
    bool havePreviousSystemTimes_{};
    CpuTemperatureReader temperatureReader_;
    SystemDiskIoReader systemDiskIoReader_;
};

}  // namespace monitor

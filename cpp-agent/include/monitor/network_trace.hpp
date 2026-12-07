#pragma once

#include <Windows.h>
#include <evntrace.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace monitor {

struct TrafficCounters {
    std::uint64_t bytes_sent{};
    std::uint64_t bytes_recv{};
};

class NetworkTrace {
public:
    NetworkTrace() = default;
    NetworkTrace(const NetworkTrace&) = delete;
    NetworkTrace& operator=(const NetworkTrace&) = delete;
    ~NetworkTrace();

    bool Start();
    void Stop();
    std::unordered_map<std::uint32_t, TrafficCounters> Drain();

private:
    static void WINAPI OnEvent(PEVENT_RECORD eventRecord);
    void HandleEvent(PEVENT_RECORD eventRecord);

    std::mutex countersMutex_;
    std::unordered_map<std::uint32_t, TrafficCounters> counters_;
    std::wstring sessionName_;
    TRACEHANDLE sessionHandle_{};
    TRACEHANDLE consumerHandle_{INVALID_PROCESSTRACE_HANDLE};
    std::thread consumerThread_;
    bool sessionStarted_{};
};

}  // namespace monitor

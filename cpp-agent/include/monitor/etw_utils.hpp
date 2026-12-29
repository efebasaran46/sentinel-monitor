#pragma once

#include <Windows.h>
#include <evntcons.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace monitor {

std::wstring GetEventPropertyString(PEVENT_RECORD eventRecord,
                                    const std::vector<std::wstring>& candidateNames);
bool GetEventPropertyUInt32(PEVENT_RECORD eventRecord,
                            const std::vector<std::wstring>& candidateNames,
                            std::uint32_t& value);
std::string UtcTimestampNow();

class RealtimeEtwSession {
public:
    using EventCallback = std::function<void(PEVENT_RECORD)>;

    RealtimeEtwSession() = default;
    RealtimeEtwSession(const RealtimeEtwSession&) = delete;
    RealtimeEtwSession& operator=(const RealtimeEtwSession&) = delete;
    ~RealtimeEtwSession();

    bool Start(const std::wstring& sessionName, const GUID& providerGuid,
               EventCallback callback);
    void Stop();
    bool IsRunning() const { return sessionStarted_.load(); }

private:
    static void WINAPI OnEvent(PEVENT_RECORD eventRecord);
    void HandleEvent(PEVENT_RECORD eventRecord);

    std::wstring sessionName_;
    TRACEHANDLE sessionHandle_{0};
    TRACEHANDLE consumerHandle_{INVALID_PROCESSTRACE_HANDLE};
    std::atomic<bool> sessionStarted_{false};
    std::atomic<bool> stopping_{false};
    std::thread consumerThread_;
    EventCallback callback_;
};

}  // namespace monitor

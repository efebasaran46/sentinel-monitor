#pragma once

#include "monitor/metrics.hpp"

#include <Windows.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace monitor {

class HoneypotShield {
public:
    using RansomwareCallback = std::function<void(const RansomwareSuspendedEvent&)>;
    using CulpritResolver = std::function<std::pair<std::uint32_t, std::string>()>;

    HoneypotShield() = default;
    HoneypotShield(const HoneypotShield&) = delete;
    HoneypotShield& operator=(const HoneypotShield&) = delete;
    ~HoneypotShield();

    bool Start(RansomwareCallback callback, CulpritResolver culpritResolver);
    void Stop();

private:
    struct WatchDirectory {
        std::wstring path;
        HANDLE handle{INVALID_HANDLE_VALUE};
        HANDLE event{nullptr};
        OVERLAPPED overlapped{};
        std::thread thread;
    };

    struct CanaryInfo {
        std::wstring path;
        double baselineEntropy{};
    };

    struct ModificationRecord {
        std::wstring path;
        std::chrono::steady_clock::time_point time;
    };

    bool CreateCanary(const std::wstring& directory, const std::wstring& extension);
    void StartWatching(const std::wstring& directory);
    void WatchLoop(WatchDirectory* watch);
    void HandleNotification(const std::wstring& directory, const std::wstring& relativePath);
    void PeriodicLoop();
    void CheckCanaries();
    void Trigger(const std::string& trigger, const std::wstring& targetPath,
                 const std::vector<std::string>& affectedPaths, double entropyScore);

    std::atomic<bool> running_{false};
    std::thread periodicThread_;
    std::vector<std::unique_ptr<WatchDirectory>> watches_;
    std::mutex mutex_;
    std::unordered_map<std::wstring, CanaryInfo> canaries_;
    std::deque<ModificationRecord> modifications_;
    std::chrono::steady_clock::time_point lastTrigger_{};
    RansomwareCallback callback_;
    CulpritResolver culpritResolver_;
};

}  // namespace monitor

#pragma once

#include "monitor/etw_utils.hpp"
#include "monitor/metrics.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace monitor {

enum class CommandOutcome {
    Ok,
    NotFound,
    IdentityMismatch,
    Protected,
    Failed,
    BadRequest,
};

class ProcessGuard {
public:
    using EventCallback = std::function<void(const ZeroTrustExecutionEvent&)>;
    using DecisionCallback = std::function<void(const ZeroTrustDecisionEvent&)>;
    using NetworkQuarantineCallback =
        std::function<bool(std::uint32_t, const std::string&)>;

    ProcessGuard() = default;
    ProcessGuard(const ProcessGuard&) = delete;
    ProcessGuard& operator=(const ProcessGuard&) = delete;
    ~ProcessGuard();

    bool Start(EventCallback eventCallback, DecisionCallback decisionCallback,
               NetworkQuarantineCallback quarantineCallback);
    void Stop();
    void UpdateWhitelist(const std::vector<std::string>& hashes);
    CommandOutcome HandleCommand(const ProcessControlCommand& command);
    std::pair<std::uint32_t, std::string> NewestRecentProcess(
        std::chrono::milliseconds maxAge) const;

private:
    struct WorkItem {
        enum class Kind {
            ProcessStart,
            ImageLoad,
        };
        Kind kind{Kind::ProcessStart};
        std::uint32_t pid{};
        std::wstring modulePath;
        std::chrono::steady_clock::time_point readyAt;
    };

    struct RecentProcess {
        std::uint32_t pid{};
        std::string name;
        std::chrono::steady_clock::time_point seen;
    };

    struct PendingApproval {
        std::string approvalId;
        std::uint32_t pid{};
        std::string processName;
    };

    void HandleEvent(PEVENT_RECORD eventRecord);
    void WorkerLoop();
    void EvaluateProcessStart(std::uint32_t pid);
    void EvaluateImageLoad(std::uint32_t pid, const std::wstring& modulePath);
    bool BuildExecutionEvent(std::uint32_t pid, const std::wstring& modulePath,
                             ZeroTrustExecutionEvent& event);
    bool SuspendAndEmit(ZeroTrustExecutionEvent& event);
    static std::string GenerateApprovalId();
    PendingApproval* FindPendingLocked(const ProcessControlCommand& command);

    RealtimeEtwSession session_;
    std::thread worker_;
    std::atomic<bool> running_{false};
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<WorkItem> queue_;
    std::deque<RecentProcess> recent_;
    std::unordered_map<std::string, PendingApproval> pendingByApproval_;
    std::unordered_map<std::uint32_t, std::string> approvalByPid_;
    std::unordered_set<std::string> whitelistedHashes_;
    EventCallback eventCallback_;
    DecisionCallback decisionCallback_;
    NetworkQuarantineCallback quarantineCallback_;
    std::uint64_t idCounter_{0};
};

}  // namespace monitor

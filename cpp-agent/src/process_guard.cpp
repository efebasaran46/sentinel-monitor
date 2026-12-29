#include "monitor/process_guard.hpp"

#include "monitor/file_inspection.hpp"
#include "monitor/process_control.hpp"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <random>
#include <sstream>
#include <utility>
#include <vector>

namespace monitor {
namespace {

const GUID kKernelProcessProvider = {
    0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};

constexpr USHORT kEventProcessStart = 1;
constexpr USHORT kEventImageLoad = 5;
constexpr auto kEvaluationDelay = std::chrono::milliseconds(300);

std::string JoinAnomalies(const std::vector<std::string>& anomalies) {
    std::ostringstream result;
    for (std::size_t index = 0; index < anomalies.size(); ++index) {
        if (index != 0) {
            result << ", ";
        }
        result << anomalies[index];
    }
    return result.str();
}

CommandOutcome FromProcessStatus(ProcessControlStatus status) {
    switch (status) {
        case ProcessControlStatus::Ok:
            return CommandOutcome::Ok;
        case ProcessControlStatus::NotFound:
            return CommandOutcome::NotFound;
        case ProcessControlStatus::IdentityMismatch:
            return CommandOutcome::IdentityMismatch;
        case ProcessControlStatus::Protected:
            return CommandOutcome::Protected;
        case ProcessControlStatus::Failed:
        default:
            return CommandOutcome::Failed;
    }
}

}  // namespace

ProcessGuard::~ProcessGuard() {
    Stop();
}

void ProcessGuard::UpdateWhitelist(const std::vector<std::string>& hashes) {
    std::unordered_set<std::string> updated;
    for (const auto& hash : hashes) {
        if (hash.size() != 64) {
            continue;
        }
        std::string normalized;
        normalized.reserve(64);
        bool valid = true;
        for (const char ch : hash) {
            if (ch >= 'A' && ch <= 'F') {
                normalized.push_back(static_cast<char>(ch - 'A' + 'a'));
            } else if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
                normalized.push_back(ch);
            } else {
                valid = false;
                break;
            }
        }
        if (valid) {
            updated.insert(std::move(normalized));
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    whitelistedHashes_ = std::move(updated);
}

bool ProcessGuard::Start(EventCallback eventCallback, DecisionCallback decisionCallback,
                         NetworkQuarantineCallback quarantineCallback) {
    if (running_.load()) {
        return true;
    }
    eventCallback_ = std::move(eventCallback);
    decisionCallback_ = std::move(decisionCallback);
    quarantineCallback_ = std::move(quarantineCallback);
    running_.store(true);

    try {
        worker_ = std::thread(&ProcessGuard::WorkerLoop, this);
    } catch (...) {
        running_.store(false);
        return false;
    }

    const bool started = session_.Start(
        L"SentinelMonitorProcessTrace", kKernelProcessProvider,
        [this](PEVENT_RECORD record) { HandleEvent(record); });
    if (!started) {
        running_.store(false);
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        return false;
    }
    return true;
}

void ProcessGuard::Stop() {
    if (!running_.exchange(false)) {
        return;
    }
    session_.Stop();
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    queue_.clear();
    recent_.clear();
    pendingByApproval_.clear();
    approvalByPid_.clear();
    eventCallback_ = nullptr;
    decisionCallback_ = nullptr;
    quarantineCallback_ = nullptr;
}

void ProcessGuard::HandleEvent(PEVENT_RECORD eventRecord) {
    if (eventRecord == nullptr || !running_.load()) {
        return;
    }
    const USHORT id = eventRecord->EventHeader.EventDescriptor.Id;
    if (id != kEventProcessStart && id != kEventImageLoad) {
        return;
    }

    std::uint32_t pid = 0;
    if (!GetEventPropertyUInt32(eventRecord,
                                {L"ProcessID", L"ProcessId", L"NewProcessId"}, pid)) {
        pid = eventRecord->EventHeader.ProcessId;
    }
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) {
        return;
    }

    WorkItem item;
    item.pid = pid;
    item.readyAt = std::chrono::steady_clock::now() + kEvaluationDelay;

    if (id == kEventImageLoad) {
        item.kind = WorkItem::Kind::ImageLoad;
        item.modulePath = GetEventPropertyString(
            eventRecord, {L"ImageName", L"FileName", L"LoadedModule"});
        if (item.modulePath.empty()) {
            return;
        }
    } else {
        item.kind = WorkItem::Kind::ProcessStart;
        const std::string processName = GetProcessNameFromPid(pid);
        if (processName.empty()) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        recent_.push_back({pid, processName, std::chrono::steady_clock::now()});
        while (recent_.size() > 64) {
            recent_.pop_front();
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(std::move(item));
    }
    cv_.notify_one();
}

void ProcessGuard::WorkerLoop() {
    while (running_.load()) {
        WorkItem item;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return !running_.load() || !queue_.empty(); });
            if (!running_.load()) {
                break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (queue_.front().readyAt > now) {
                cv_.wait_until(lock, queue_.front().readyAt);
                continue;
            }
            item = std::move(queue_.front());
            queue_.pop_front();
        }

        if (item.kind == WorkItem::Kind::ProcessStart) {
            EvaluateProcessStart(item.pid);
        } else {
            EvaluateImageLoad(item.pid, item.modulePath);
        }
    }
}

bool ProcessGuard::BuildExecutionEvent(std::uint32_t pid, const std::wstring& modulePath,
                                       ZeroTrustExecutionEvent& event) {
    std::wstring imagePath;
    if (!GetProcessImagePath(pid, imagePath)) {
        return false;
    }
    if (IsProtectedWindowsPath(imagePath)) {
        return false;
    }

    const std::wstring inspectedPath = modulePath.empty() ? imagePath : modulePath;
    std::string fileHash = Sha256FileHex(inspectedPath);
    if (fileHash.size() == 64) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (whitelistedHashes_.find(fileHash) != whitelistedHashes_.end()) {
            return false;
        }
    }
    const SignatureStatus signatureStatus = VerifyAuthenticode(inspectedPath);
    const bool isSigned = signatureStatus == SignatureStatus::Valid;
    const bool highRiskPath = IsHighRiskExecutablePath(imagePath) ||
                              (!modulePath.empty() && IsHighRiskExecutablePath(modulePath));
    std::vector<std::string> anomalies = InspectPeHeaders(inspectedPath);

    const std::string processName = BaseNameUtf8(imagePath);
    if (processName.empty()) {
        return false;
    }

    std::uint32_t parentPid = 0;
    std::string parentName;
    std::wstring parentPath;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process != nullptr) {
        struct ProcessBasicInformation {
            PVOID Reserved1;
            PVOID PebBaseAddress;
            PVOID Reserved2[2];
            ULONG_PTR UniqueProcessId;
            ULONG_PTR InheritedFromUniqueProcessId;
        } basic{};
        using NtQueryInformationProcessFn = LONG(NTAPI*)(
            HANDLE, ULONG, PVOID, ULONG, PULONG);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll != nullptr) {
            const auto query = reinterpret_cast<NtQueryInformationProcessFn>(
                GetProcAddress(ntdll, "NtQueryInformationProcess"));
            ULONG returned = 0;
            if (query != nullptr &&
                query(process, 0, &basic, sizeof(basic), &returned) == 0) {
                parentPid = static_cast<std::uint32_t>(basic.InheritedFromUniqueProcessId);
            }
        }
        CloseHandle(process);
    }
    if (parentPid != 0) {
        parentName = GetProcessNameFromPid(parentPid);
        if (!GetProcessImagePath(parentPid, parentPath)) {
            parentPath.clear();
        }
    }

    const bool parentHighRisk = !parentPath.empty() && IsHighRiskExecutablePath(parentPath);
    const bool unsignedSuspicious =
        signatureStatus != SignatureStatus::Valid && (highRiskPath || parentHighRisk);
    const bool invalidSignature = signatureStatus == SignatureStatus::Invalid;
    const bool anomalySuspicious =
        !anomalies.empty() && signatureStatus != SignatureStatus::Valid;
    const bool riskyModule = !modulePath.empty() && IsHighRiskExecutablePath(modulePath) &&
                             signatureStatus != SignatureStatus::Valid;

    if (!unsignedSuspicious && !invalidSignature && !anomalySuspicious && !riskyModule) {
        return false;
    }

    std::string reason;
    if (!modulePath.empty()) {
        reason = "untrusted module loaded from high-risk path: " +
                 BaseNameUtf8(modulePath);
    } else if (invalidSignature) {
        reason = "executable has an invalid Authenticode signature";
    } else if (highRiskPath) {
        reason = "unsigned executable launched from a high-risk user-writable path";
    } else if (parentHighRisk) {
        reason = "unsigned executable launched by a high-risk parent process";
    } else if (signatureStatus == SignatureStatus::Unsigned && parentHighRisk) {
        reason = "unsigned executable launched by a high-risk parent process";
    } else {
        reason = "executable has suspicious PE header anomalies";
    }
    if (!anomalies.empty()) {
        reason += " (PE anomalies: " + JoinAnomalies(anomalies) + ")";
    }

    event = ZeroTrustExecutionEvent{};
    event.timestamp = UtcTimestampNow();
    event.approval_id = GenerateApprovalId();
    event.pid = pid;
    event.process_name = processName;
    event.process_path = ToUtf8(inspectedPath);
    event.parent_pid = parentPid;
    event.parent_name = parentName;
    event.sha256 = fileHash.size() == 64 ? std::move(fileHash) : std::string(64, '0');
    event.signature_status = SignatureStatusToString(signatureStatus);
    event.is_signed = isSigned;
    event.high_risk_path = highRiskPath;
    event.pe_anomalies = std::move(anomalies);
    event.reason = reason;
    return true;
}

bool ProcessGuard::SuspendAndEmit(ZeroTrustExecutionEvent& event) {
    const bool suspended =
        SuspendProcessVerified(event.pid, event.process_name) == ProcessControlStatus::Ok ||
        SuspendProcessRaw(event.pid);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        approvalByPid_[event.pid] = event.approval_id;
        pendingByApproval_[event.approval_id] = PendingApproval{
            event.approval_id, event.pid, event.process_name};
    }
    EventCallback callback;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        callback = eventCallback_;
    }
    if (callback) {
        callback(event);
    }
    return suspended;
}

void ProcessGuard::EvaluateProcessStart(std::uint32_t pid) {
    ZeroTrustExecutionEvent event;
    if (!BuildExecutionEvent(pid, L"", event)) {
        return;
    }
    SuspendAndEmit(event);
}

void ProcessGuard::EvaluateImageLoad(std::uint32_t pid, const std::wstring& modulePath) {
    if (modulePath.empty() || IsProtectedWindowsPath(modulePath) ||
        !IsHighRiskExecutablePath(modulePath)) {
        return;
    }
    const SignatureStatus status = VerifyAuthenticode(modulePath);
    if (status == SignatureStatus::Valid) {
        return;
    }
    ZeroTrustExecutionEvent event;
    if (!BuildExecutionEvent(pid, modulePath, event)) {
        return;
    }
    SuspendAndEmit(event);
}

std::string ProcessGuard::GenerateApprovalId() {
    std::random_device device;
    std::mt19937_64 generator(device());
    const std::uint64_t high = generator();
    const std::uint64_t low = generator();
    char buffer[64]{};
    std::snprintf(buffer, sizeof(buffer), "zt-%016llx%016llx",
                  static_cast<unsigned long long>(high),
                  static_cast<unsigned long long>(low));
    return buffer;
}

std::pair<std::uint32_t, std::string> ProcessGuard::NewestRecentProcess(
    std::chrono::milliseconds maxAge) const {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = recent_.rbegin(); it != recent_.rend(); ++it) {
        if (now - it->seen <= maxAge) {
            return {it->pid, it->name};
        }
    }
    return {0, {}};
}

ProcessGuard::PendingApproval* ProcessGuard::FindPendingLocked(
    const ProcessControlCommand& command) {
    if (!command.approval_id.empty()) {
        const auto byApproval = pendingByApproval_.find(command.approval_id);
        if (byApproval != pendingByApproval_.end()) {
            return &byApproval->second;
        }
        return nullptr;
    }
    if (command.pid != 0) {
        const auto byPid = approvalByPid_.find(command.pid);
        if (byPid != approvalByPid_.end()) {
            const auto pending = pendingByApproval_.find(byPid->second);
            if (pending != pendingByApproval_.end()) {
                return &pending->second;
            }
        }
    }
    return nullptr;
}

CommandOutcome ProcessGuard::HandleCommand(const ProcessControlCommand& command) {
    if (command.action.empty()) {
        return CommandOutcome::BadRequest;
    }

    if (command.action == "allow_execution" ||
        command.action == "deny_execution") {
        PendingApproval pending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            PendingApproval* found = FindPendingLocked(command);
            if (found == nullptr) {
                return CommandOutcome::NotFound;
            }
            pending = *found;
            pendingByApproval_.erase(pending.approvalId);
            approvalByPid_.erase(pending.pid);
        }

        const bool allow = command.action == "allow_execution";
        ProcessControlStatus status = ProcessControlStatus::Ok;
        if (allow) {
            status = ResumeProcessVerified(pending.pid, pending.processName);
            if (status == ProcessControlStatus::NotFound) {
                status = ProcessControlStatus::Ok;
            }
        } else {
            status = TerminateProcessVerified(pending.pid, pending.processName);
            if (status == ProcessControlStatus::NotFound) {
                status = ProcessControlStatus::Ok;
            }
        }

        ZeroTrustDecisionEvent decision;
        decision.timestamp = UtcTimestampNow();
        decision.approval_id = pending.approvalId;
        decision.pid = pending.pid;
        decision.process_name = pending.processName;
        decision.decision = allow ? "ALLOWED" : "DENIED";
        decision.action_taken = allow ? "RESUMED" : "TERMINATED";
        DecisionCallback callback;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            callback = decisionCallback_;
        }
        if (callback) {
            callback(decision);
        }
        return FromProcessStatus(status);
    }

    if (command.pid <= 4) {
        return CommandOutcome::BadRequest;
    }

    if (command.action == "suspend") {
        return FromProcessStatus(SuspendProcessVerified(command.pid, command.app_name));
    }
    if (command.action == "resume") {
        return FromProcessStatus(ResumeProcessVerified(command.pid, command.app_name));
    }
    if (command.action == "terminate") {
        return FromProcessStatus(TerminateProcessVerified(command.pid, command.app_name));
    }
    if (command.action == "quarantine") {
        NetworkQuarantineCallback callback;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            callback = quarantineCallback_;
        }
        if (!callback) {
            return CommandOutcome::Failed;
        }
        const bool ok = callback(command.pid, command.app_name);
        if (ok) {
            SuspendProcessRaw(command.pid);
        }
        return ok ? CommandOutcome::Ok : CommandOutcome::Failed;
    }
    return CommandOutcome::BadRequest;
}

}  // namespace monitor

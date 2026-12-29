#include "monitor/honeypot_shield.hpp"

#include "monitor/etw_utils.hpp"
#include "monitor/file_inspection.hpp"
#include "monitor/process_control.hpp"

#include <Windows.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <iomanip>
#include <random>
#include <sstream>
#include <vector>

namespace monitor {
namespace {

const GUID kFolderDesktop = {
    0xb4bfcc3a, 0xdb2c, 0x424c, {0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41}};
const GUID kFolderDocuments = {
    0xfdd39ad0, 0x238f, 0x46af, {0xad, 0xb4, 0x6c, 0x85, 0x48, 0x03, 0x69, 0xc7}};
const GUID kFolderPictures = {
    0x33e28130, 0x4e1e, 0x4676, {0x83, 0x5a, 0x98, 0x39, 0x5c, 0x3b, 0xc3, 0xbb}};

constexpr std::size_t kMassModificationThreshold = 8;
constexpr auto kMassModificationWindow = std::chrono::seconds(5);
constexpr auto kTriggerCooldown = std::chrono::seconds(2);
constexpr double kHighEntropyThreshold = 7.2;
const wchar_t* const kCanaryPrefix = L".sentinel_canary_";

std::wstring LowerPath(std::wstring path) {
    std::replace(path.begin(), path.end(), L'/', L'\\');
    std::transform(path.begin(), path.end(), path.begin(),
                   [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    return path;
}

std::string RandomHex(std::size_t bytes) {
    std::random_device device;
    std::mt19937_64 generator(device());
    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (std::size_t index = 0; index < bytes; ++index) {
        result << std::setw(2) << (generator() & 0xff);
    }
    return result.str();
}

std::wstring KnownFolder(const GUID& folderId) {
    PWSTR rawPath = nullptr;
    if (FAILED(SHGetKnownFolderPath(folderId, 0, nullptr, &rawPath)) || rawPath == nullptr) {
        return {};
    }
    std::wstring path(rawPath);
    CoTaskMemFree(rawPath);
    return path;
}

bool FileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool IsIgnoredMassModificationPath(const std::wstring& loweredFullPath) {
    return loweredFullPath.find(L"\\.git\\") != std::wstring::npos ||
           loweredFullPath.find(L"\\build\\") != std::wstring::npos ||
           loweredFullPath.find(L"\\node_modules\\") != std::wstring::npos;
}

}  // namespace

HoneypotShield::~HoneypotShield() {
    Stop();
}

bool HoneypotShield::Start(RansomwareCallback callback, CulpritResolver culpritResolver) {
    if (running_.load()) {
        return true;
    }
    callback_ = std::move(callback);
    culpritResolver_ = std::move(culpritResolver);
    running_.store(true);

    std::vector<std::wstring> directories;
    for (const GUID* folderId : {&kFolderDesktop, &kFolderDocuments, &kFolderPictures}) {
        const std::wstring path = KnownFolder(*folderId);
        if (path.empty()) {
            continue;
        }
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            continue;
        }
        directories.push_back(path);
    }

    bool createdAny = false;
    for (const auto& directory : directories) {
        createdAny |= CreateCanary(directory, L".docx");
        createdAny |= CreateCanary(directory, L".pdf");
    }

    for (const auto& directory : directories) {
        StartWatching(directory);
    }

    try {
        periodicThread_ = std::thread(&HoneypotShield::PeriodicLoop, this);
    } catch (...) {
        running_.store(false);
        return createdAny;
    }
    return createdAny || !watches_.empty();
}

void HoneypotShield::Stop() {
    if (!running_.exchange(false)) {
        return;
    }
    for (auto& watch : watches_) {
        if (watch->handle != INVALID_HANDLE_VALUE) {
            CancelIoEx(watch->handle, &watch->overlapped);
        }
    }
    for (auto& watch : watches_) {
        if (watch->thread.joinable()) {
            watch->thread.join();
        }
        if (watch->handle != INVALID_HANDLE_VALUE) {
            CloseHandle(watch->handle);
        }
        if (watch->event != nullptr) {
            CloseHandle(watch->event);
        }
    }
    watches_.clear();
    if (periodicThread_.joinable()) {
        periodicThread_.join();
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& entry : canaries_) {
        DeleteFileW(entry.second.path.c_str());
    }
    canaries_.clear();
    modifications_.clear();
    callback_ = nullptr;
    culpritResolver_ = nullptr;
}

bool HoneypotShield::CreateCanary(const std::wstring& directory,
                                  const std::wstring& extension) {
    const std::wstring fileName =
        std::wstring(kCanaryPrefix) + ToWide(RandomHex(8)) + extension;
    const std::wstring fullPath = directory + L"\\" + fileName;
    HANDLE file = CreateFileW(fullPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::string content;
    content.reserve(4096);
    for (int line = 0; line < 64; ++line) {
        content += "Sentinel Monitor canary document. Do not modify or encrypt this file.\r\n";
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(file, content.data(), static_cast<DWORD>(content.size()),
                              &written, nullptr);
    CloseHandle(file);
    if (!ok || written != content.size()) {
        DeleteFileW(fullPath.c_str());
        return false;
    }
    SetFileAttributesW(fullPath.c_str(), FILE_ATTRIBUTE_HIDDEN);

    const double entropy = ComputeFileEntropy(fullPath);
    std::lock_guard<std::mutex> lock(mutex_);
    canaries_[LowerPath(fullPath)] = CanaryInfo{fullPath, entropy};
    return true;
}

void HoneypotShield::StartWatching(const std::wstring& directory) {
    auto watch = std::make_unique<WatchDirectory>();
    watch->path = directory;
    watch->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    watch->handle = CreateFileW(
        directory.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (watch->event == nullptr || watch->handle == INVALID_HANDLE_VALUE) {
        if (watch->event != nullptr) {
            CloseHandle(watch->event);
        }
        if (watch->handle != INVALID_HANDLE_VALUE) {
            CloseHandle(watch->handle);
        }
        return;
    }
    watch->overlapped.hEvent = watch->event;
    WatchDirectory* raw = watch.get();
    try {
        watch->thread = std::thread(&HoneypotShield::WatchLoop, this, raw);
    } catch (...) {
        CloseHandle(watch->handle);
        CloseHandle(watch->event);
        return;
    }
    watches_.push_back(std::move(watch));
}

void HoneypotShield::WatchLoop(WatchDirectory* watch) {
    std::vector<BYTE> buffer(64 * 1024);
    while (running_.load()) {
        ResetEvent(watch->event);
        DWORD returnedBytes = 0;
        const BOOL started = ReadDirectoryChangesW(
            watch->handle, buffer.data(), static_cast<DWORD>(buffer.size()), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE |
                FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_ATTRIBUTES,
            &returnedBytes, &watch->overlapped, nullptr);
        if (!started) {
            const DWORD error = GetLastError();
            if (error == ERROR_OPERATION_ABORTED) {
                break;
            }
            Sleep(250);
            continue;
        }
        const DWORD waitResult = WaitForSingleObject(watch->event, 500);
        if (waitResult == WAIT_TIMEOUT) {
            CancelIoEx(watch->handle, &watch->overlapped);
            WaitForSingleObject(watch->event, 1000);
            if (!running_.load()) {
                break;
            }
            continue;
        }
        if (!GetOverlappedResult(watch->handle, &watch->overlapped, &returnedBytes, FALSE)) {
            if (!running_.load()) {
                break;
            }
            if (GetLastError() == ERROR_OPERATION_ABORTED) {
                break;
            }
            continue;
        }
        if (returnedBytes == 0) {
            continue;
        }

        const BYTE* base = buffer.data();
        const BYTE* current = base;
        while (true) {
            const auto* info = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(current);
            const std::wstring relativePath(
                info->FileName, info->FileNameLength / sizeof(wchar_t));
            HandleNotification(watch->path, relativePath);
            if (info->NextEntryOffset == 0) {
                break;
            }
            current += info->NextEntryOffset;
        }
    }
}

void HoneypotShield::HandleNotification(const std::wstring& directory,
                                        const std::wstring& relativePath) {
    const std::wstring fullPath = directory + L"\\" + relativePath;
    const std::wstring loweredFullPath = LowerPath(fullPath);
    const std::wstring loweredBase = LowerPath(BaseName(fullPath));

    bool isCanary = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        isCanary = canaries_.find(loweredFullPath) != canaries_.end() ||
                   loweredBase.rfind(kCanaryPrefix, 0) == 0;
    }

    if (isCanary) {
        double entropy = 0.0;
        if (FileExists(fullPath)) {
            entropy = ComputeFileEntropy(fullPath);
        }
        const std::string trigger =
            entropy >= kHighEntropyThreshold ? "ENTROPY_SPIKE" : "CANARY_MODIFIED";
        Trigger(trigger, fullPath, {ToUtf8(fullPath)}, entropy);
        return;
    }

    if (IsIgnoredMassModificationPath(loweredFullPath)) {
        return;
    }

    double entropy = 0.0;
    if (FileExists(fullPath)) {
        entropy = ComputeFileEntropy(fullPath);
    }

    const auto now = std::chrono::steady_clock::now();
    std::vector<std::string> affected;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        modifications_.push_back({fullPath, now});
        while (!modifications_.empty() &&
               now - modifications_.front().time > kMassModificationWindow) {
            modifications_.pop_front();
        }
        std::vector<std::wstring> unique;
        for (const auto& record : modifications_) {
            if (std::find(unique.begin(), unique.end(), record.path) == unique.end()) {
                unique.push_back(record.path);
            }
        }
        if (unique.size() >= kMassModificationThreshold) {
            for (const auto& path : unique) {
                affected.push_back(ToUtf8(path));
            }
        }
    }

    if (!affected.empty()) {
        Trigger("MASS_MODIFICATION", fullPath, affected, entropy);
    }
}

void HoneypotShield::PeriodicLoop() {
    while (running_.load()) {
        for (int tick = 0; tick < 10 && running_.load(); ++tick) {
            Sleep(200);
        }
        if (!running_.load()) {
            break;
        }
        CheckCanaries();
    }
}

void HoneypotShield::CheckCanaries() {
    std::vector<std::pair<std::wstring, double>> snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& entry : canaries_) {
            snapshot.emplace_back(entry.second.path, entry.second.baselineEntropy);
        }
    }
    for (const auto& entry : snapshot) {
        if (!FileExists(entry.first)) {
            Trigger("CANARY_MODIFIED", entry.first, {ToUtf8(entry.first)}, 0.0);
            continue;
        }
        const double entropy = ComputeFileEntropy(entry.first);
        bool changed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto found = canaries_.find(LowerPath(entry.first));
            if (found != canaries_.end() && entropy > found->second.baselineEntropy + 1.0) {
                found->second.baselineEntropy = entropy;
                changed = true;
            }
        }
        if (changed && entropy >= kHighEntropyThreshold) {
            Trigger("ENTROPY_SPIKE", entry.first, {ToUtf8(entry.first)}, entropy);
        }
    }
}

void HoneypotShield::Trigger(const std::string& trigger, const std::wstring& targetPath,
                             const std::vector<std::string>& affectedPaths,
                             double entropyScore) {
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (lastTrigger_.time_since_epoch().count() != 0 &&
            now - lastTrigger_ < kTriggerCooldown) {
            return;
        }
        lastTrigger_ = now;
    }

    std::uint32_t pid = 0;
    std::string processName;
    if (culpritResolver_) {
        const auto culprit = culpritResolver_();
        pid = culprit.first;
        processName = culprit.second;
    }
    if (pid > 4) {
        EnableDebugPrivilege();
        SuspendProcessRaw(pid);
    }
    if (processName.empty()) {
        processName = pid > 4 ? GetProcessNameFromPid(pid) : "unknown";
    }
    if (processName.empty()) {
        processName = "unknown";
    }

    RansomwareSuspendedEvent event;
    event.timestamp = UtcTimestampNow();
    event.pid = pid;
    event.process_name = processName;
    event.trigger = trigger;
    event.target_path = ToUtf8(targetPath);
    if (event.target_path.empty()) {
        event.target_path = "unknown";
    }
    event.affected_paths = affectedPaths.empty() ? std::vector<std::string>{event.target_path}
                                                 : affectedPaths;
    event.entropy_score = std::clamp(entropyScore, 0.0, 8.0);

    RansomwareCallback callback;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        callback = callback_;
    }
    if (callback) {
        callback(event);
    }
}

}  // namespace monitor

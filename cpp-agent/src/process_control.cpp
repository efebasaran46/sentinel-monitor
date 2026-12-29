#include "monitor/process_control.hpp"

#include "monitor/file_inspection.hpp"

#include <Windows.h>

#include <array>
#include <string>

namespace monitor {
namespace {

using NtProcessFunction = LONG(NTAPI*)(HANDLE);

NtProcessFunction ResolveNtProcessFunction(const char* name) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<NtProcessFunction>(GetProcAddress(ntdll, name));
}

HANDLE OpenTarget(std::uint32_t pid, DWORD access, ProcessControlStatus& status) {
    if (pid <= 4) {
        status = ProcessControlStatus::Protected;
        return nullptr;
    }
    if (pid == GetCurrentProcessId()) {
        status = ProcessControlStatus::Protected;
        return nullptr;
    }
    HANDLE process = OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr) {
        const DWORD error = GetLastError();
        status = error == ERROR_ACCESS_DENIED ? ProcessControlStatus::Protected
                                              : ProcessControlStatus::NotFound;
        return nullptr;
    }
    return process;
}

ProcessControlStatus VerifyIdentity(HANDLE process, const std::string& expectedName,
                                    std::wstring* imagePathOut = nullptr) {
    std::array<wchar_t, 32768> imagePath{};
    DWORD imagePathLength = static_cast<DWORD>(imagePath.size());
    if (!QueryFullProcessImageNameW(process, 0, imagePath.data(), &imagePathLength)) {
        return ProcessControlStatus::NotFound;
    }
    std::wstring fullPath(imagePath.data(), imagePathLength);
    if (IsProtectedWindowsPath(fullPath)) {
        return ProcessControlStatus::Protected;
    }
    if (imagePathOut != nullptr) {
        *imagePathOut = fullPath;
    }
    if (!expectedName.empty()) {
        const std::wstring expected = ToWide(expectedName);
        if (expected.empty() ||
            _wcsicmp(BaseName(fullPath).c_str(), expected.c_str()) != 0) {
            return ProcessControlStatus::IdentityMismatch;
        }
    }
    return ProcessControlStatus::Ok;
}

ProcessControlStatus InvokeNtProcess(std::uint32_t pid, const std::string& expectedName,
                                     const char* functionName) {
    ProcessControlStatus status = ProcessControlStatus::Ok;
    HANDLE process = OpenTarget(pid, PROCESS_SUSPEND_RESUME, status);
    if (process == nullptr) {
        return status;
    }
    status = VerifyIdentity(process, expectedName);
    if (status == ProcessControlStatus::Ok) {
        const auto function = ResolveNtProcessFunction(functionName);
        if (function == nullptr || function(process) != 0) {
            status = ProcessControlStatus::Failed;
        }
    }
    CloseHandle(process);
    return status;
}

}  // namespace

void EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &token)) {
        return;
    }
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
    }
    CloseHandle(token);
}

bool GetProcessImagePath(std::uint32_t pid, std::wstring& path) {
    path.clear();
    if (pid == 0) {
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr) {
        return false;
    }
    std::array<wchar_t, 32768> buffer{};
    DWORD length = static_cast<DWORD>(buffer.size());
    const bool ok = QueryFullProcessImageNameW(process, 0, buffer.data(), &length) != FALSE;
    CloseHandle(process);
    if (!ok) {
        return false;
    }
    path.assign(buffer.data(), length);
    return true;
}

std::string GetProcessNameFromPid(std::uint32_t pid) {
    std::wstring path;
    if (!GetProcessImagePath(pid, path)) {
        return {};
    }
    return BaseNameUtf8(path);
}

std::string GetProcessImagePathUtf8(std::uint32_t pid) {
    std::wstring path;
    if (!GetProcessImagePath(pid, path)) {
        return {};
    }
    return ToUtf8(path);
}

bool SuspendProcessRaw(std::uint32_t pid) {
    if (pid <= 4 || pid == GetCurrentProcessId()) {
        return false;
    }
    EnableDebugPrivilege();
    HANDLE process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (process == nullptr) {
        return false;
    }
    const auto function = ResolveNtProcessFunction("NtSuspendProcess");
    const bool ok = function != nullptr && function(process) == 0;
    CloseHandle(process);
    return ok;
}

bool ResumeProcessRaw(std::uint32_t pid) {
    if (pid <= 4 || pid == GetCurrentProcessId()) {
        return false;
    }
    EnableDebugPrivilege();
    HANDLE process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (process == nullptr) {
        return false;
    }
    const auto function = ResolveNtProcessFunction("NtResumeProcess");
    const bool ok = function != nullptr && function(process) == 0;
    CloseHandle(process);
    return ok;
}

ProcessControlStatus SuspendProcessVerified(std::uint32_t pid,
                                            const std::string& expectedName) {
    EnableDebugPrivilege();
    return InvokeNtProcess(pid, expectedName, "NtSuspendProcess");
}

ProcessControlStatus ResumeProcessVerified(std::uint32_t pid,
                                           const std::string& expectedName) {
    EnableDebugPrivilege();
    return InvokeNtProcess(pid, expectedName, "NtResumeProcess");
}

ProcessControlStatus TerminateProcessVerified(std::uint32_t pid,
                                              const std::string& expectedName) {
    EnableDebugPrivilege();
    ProcessControlStatus status = ProcessControlStatus::Ok;
    HANDLE process = OpenTarget(pid, PROCESS_TERMINATE, status);
    if (process == nullptr) {
        return status;
    }
    std::wstring fullPath;
    status = VerifyIdentity(process, expectedName, &fullPath);
    if (status != ProcessControlStatus::Ok) {
        CloseHandle(process);
        return status;
    }
    const BOOL terminated = TerminateProcess(process, 1);
    if (terminated) {
        WaitForSingleObject(process, 3000);
    }
    const DWORD error = terminated ? ERROR_SUCCESS : GetLastError();
    CloseHandle(process);
    if (terminated) {
        return ProcessControlStatus::Ok;
    }
    return error == ERROR_ACCESS_DENIED ? ProcessControlStatus::Protected
                                        : ProcessControlStatus::Failed;
}

}  // namespace monitor

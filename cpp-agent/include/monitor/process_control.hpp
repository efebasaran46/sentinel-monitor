#pragma once

#include <cstdint>
#include <string>

namespace monitor {

enum class ProcessControlStatus {
    Ok,
    NotFound,
    IdentityMismatch,
    Protected,
    Failed,
};

ProcessControlStatus SuspendProcessVerified(std::uint32_t pid,
                                            const std::string& expectedName);
ProcessControlStatus ResumeProcessVerified(std::uint32_t pid,
                                           const std::string& expectedName);
ProcessControlStatus TerminateProcessVerified(std::uint32_t pid,
                                              const std::string& expectedName);
bool SuspendProcessRaw(std::uint32_t pid);
bool ResumeProcessRaw(std::uint32_t pid);
bool GetProcessImagePath(std::uint32_t pid, std::wstring& path);
std::string GetProcessNameFromPid(std::uint32_t pid);
std::string GetProcessImagePathUtf8(std::uint32_t pid);
void EnableDebugPrivilege();

}  // namespace monitor

#include "monitor/process_collector.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <tcpmib.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace monitor {
namespace {

std::uint64_t FileTimeValue(const FILETIME& value) {
    ULARGE_INTEGER result{};
    result.LowPart = value.dwLowDateTime;
    result.HighPart = value.dwHighDateTime;
    return result.QuadPart;
}

std::string ToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }

    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                             static_cast<int>(value.size()), nullptr, 0,
                                             nullptr, nullptr);
    if (required <= 0) {
        return {};
    }

    std::string result(static_cast<std::size_t>(required), '\0');
    const int converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                              static_cast<int>(value.size()), result.data(),
                                              required, nullptr, nullptr);
    return converted == required ? result : std::string{};
}

std::string UtcTimestamp() {
    SYSTEMTIME now{};
    GetSystemTime(&now);

    std::ostringstream result;
    result << std::setfill('0') << std::setw(4) << now.wYear << '-'
           << std::setw(2) << now.wMonth << '-' << std::setw(2) << now.wDay << 'T'
           << std::setw(2) << now.wHour << ':' << std::setw(2) << now.wMinute << ':'
           << std::setw(2) << now.wSecond << '.' << std::setw(3) << now.wMilliseconds << 'Z';
    return result.str();
}

using RemoteEndpointsByPid =
    std::map<std::uint32_t, std::set<std::pair<std::string, std::uint16_t>>>;

bool IsLoopbackV4(DWORD address) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(&address);
    return bytes[0] == 127 || address == 0;
}

void AddIpv4Connections(std::map<std::uint32_t, std::set<std::string>>& addresses,
                        RemoteEndpointsByPid& endpoints) {
    ULONG bufferSize = 0;
    DWORD status = GetExtendedTcpTable(nullptr, &bufferSize, FALSE, AF_INET,
                                       TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER || bufferSize == 0) {
        return;
    }

    std::vector<BYTE> buffer(bufferSize);
    status = GetExtendedTcpTable(buffer.data(), &bufferSize, FALSE, AF_INET,
                                 TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != NO_ERROR) {
        return;
    }

    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    for (DWORD index = 0; index < table->dwNumEntries; ++index) {
        const auto& row = table->table[index];
        if (row.dwState != MIB_TCP_STATE_ESTAB || IsLoopbackV4(row.dwRemoteAddr)) {
            continue;
        }

        IN_ADDR remote{};
        remote.S_un.S_addr = row.dwRemoteAddr;
        std::array<char, INET_ADDRSTRLEN> text{};
        if (InetNtopA(AF_INET, &remote, text.data(), static_cast<DWORD>(text.size())) != nullptr) {
            addresses[row.dwOwningPid].insert(text.data());
            const auto port = ntohs(static_cast<u_short>(row.dwRemotePort));
            endpoints[row.dwOwningPid].emplace(text.data(), port);
        }
    }
}

void AddIpv6Connections(std::map<std::uint32_t, std::set<std::string>>& addresses,
                        RemoteEndpointsByPid& endpoints) {
    ULONG bufferSize = 0;
    DWORD status = GetExtendedTcpTable(nullptr, &bufferSize, FALSE, AF_INET6,
                                       TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER || bufferSize == 0) {
        return;
    }

    std::vector<BYTE> buffer(bufferSize);
    status = GetExtendedTcpTable(buffer.data(), &bufferSize, FALSE, AF_INET6,
                                 TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != NO_ERROR) {
        return;
    }

    const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buffer.data());
    for (DWORD index = 0; index < table->dwNumEntries; ++index) {
        const auto& row = table->table[index];
        const auto* address = reinterpret_cast<const IN6_ADDR*>(row.ucRemoteAddr);
        if (row.dwState != MIB_TCP_STATE_ESTAB || IN6_IS_ADDR_LOOPBACK(address) ||
            IN6_IS_ADDR_UNSPECIFIED(address)) {
            continue;
        }

        std::array<char, INET6_ADDRSTRLEN> text{};
        if (InetNtopA(AF_INET6, const_cast<IN6_ADDR*>(address), text.data(),
                      static_cast<DWORD>(text.size())) != nullptr) {
            addresses[row.dwOwningPid].insert(text.data());
            const auto port = ntohs(static_cast<u_short>(row.dwRemotePort));
            endpoints[row.dwOwningPid].emplace(text.data(), port);
        }
    }
}

bool ReadProcessDetails(DWORD pid, std::string& appName, double& ramMb,
                        std::uint64_t& creationTimestamp, std::uint64_t& processTime,
                        std::uint64_t& readBytes, std::uint64_t& writeBytes) {
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (process == nullptr) {
        return false;
    }

    std::array<wchar_t, 32768> path{};
    DWORD pathLength = static_cast<DWORD>(path.size());
    FILETIME creationFileTime{};
    FILETIME exitTime{};
    FILETIME kernelTime{};
    FILETIME userTime{};
    PROCESS_MEMORY_COUNTERS memory{};
    memory.cb = sizeof(memory);
    IO_COUNTERS ioCounters{};

    const bool gotPath = QueryFullProcessImageNameW(process, 0, path.data(), &pathLength) != FALSE;
    const bool gotTimes = GetProcessTimes(process, &creationFileTime, &exitTime,
                                          &kernelTime, &userTime) != FALSE;
    const bool gotMemory = GetProcessMemoryInfo(process, &memory, sizeof(memory)) != FALSE;
    const bool gotIo = GetProcessIoCounters(process, &ioCounters) != FALSE;
    CloseHandle(process);

    if (!gotPath || !gotTimes || !gotMemory) {
        return false;
    }

    std::wstring filename(path.data(), pathLength);
    const auto separator = filename.find_last_of(L"\\/");
    if (separator != std::wstring::npos) {
        filename.erase(0, separator + 1);
    }
    appName = ToUtf8(filename);
    if (appName.empty()) {
        return false;
    }

    ramMb = static_cast<double>(memory.WorkingSetSize) / (1024.0 * 1024.0);
    creationTimestamp = FileTimeValue(creationFileTime);
    processTime = FileTimeValue(kernelTime) + FileTimeValue(userTime);
    readBytes = gotIo ? ioCounters.ReadTransferCount : 0;
    writeBytes = gotIo ? ioCounters.WriteTransferCount : 0;
    return true;
}

double SystemDiskPercent() {
    std::array<wchar_t, MAX_PATH> windowsDirectory{};
    if (GetWindowsDirectoryW(windowsDirectory.data(), static_cast<UINT>(windowsDirectory.size())) < 3) {
        return 0.0;
    }
    std::wstring root{windowsDirectory.data(), 3};
    if (root.size() < 2 || root[1] != L':') {
        return 0.0;
    }
    root += L"\\";

    ULARGE_INTEGER availableToCaller{};
    ULARGE_INTEGER totalBytes{};
    ULARGE_INTEGER totalFreeBytes{};
    if (!GetDiskFreeSpaceExW(root.c_str(), &availableToCaller, &totalBytes, &totalFreeBytes) ||
        totalBytes.QuadPart == 0 || totalFreeBytes.QuadPart > totalBytes.QuadPart) {
        return 0.0;
    }
    const double used = static_cast<double>(totalBytes.QuadPart - totalFreeBytes.QuadPart);
    return std::clamp(used * 100.0 / static_cast<double>(totalBytes.QuadPart), 0.0, 100.0);
}

}  // namespace

std::map<std::uint32_t, ProcessMetrics> ProcessCollector::Collect(
    const std::unordered_map<std::uint32_t, TrafficCounters>& traffic) {
    std::map<std::uint32_t, ProcessMetrics> metrics;
    std::map<std::uint32_t, std::set<std::string>> remoteAddresses;
    RemoteEndpointsByPid remoteEndpoints;
    AddIpv4Connections(remoteAddresses, remoteEndpoints);
    AddIpv6Connections(remoteAddresses, remoteEndpoints);

    FILETIME idleTime{};
    FILETIME kernelTime{};
    FILETIME userTime{};
    const bool haveSystemTimes = GetSystemTimes(&idleTime, &kernelTime, &userTime) != FALSE;
    const std::uint64_t idleTimeValue = haveSystemTimes ? FileTimeValue(idleTime) : 0;
    const std::uint64_t systemTime =
        haveSystemTimes ? FileTimeValue(kernelTime) + FileTimeValue(userTime) : 0;
    double systemCpuPercent = 0;
    if (haveSystemTimes && havePreviousSystemTimes_ &&
        systemTime > previousSystemTotalTime_ && idleTimeValue >= previousSystemIdleTime_) {
        const auto elapsedSystem = systemTime - previousSystemTotalTime_;
        const auto elapsedIdle = idleTimeValue - previousSystemIdleTime_;
        if (elapsedSystem > elapsedIdle) {
            systemCpuPercent = static_cast<double>(elapsedSystem - elapsedIdle) * 100.0 /
                               static_cast<double>(elapsedSystem);
        }
    }
    if (haveSystemTimes) {
        previousSystemIdleTime_ = idleTimeValue;
        previousSystemTotalTime_ = systemTime;
        havePreviousSystemTimes_ = true;
    }

    MEMORYSTATUSEX memoryStatus{};
    memoryStatus.dwLength = sizeof(memoryStatus);
    double systemRamMb = 0;
    if (GlobalMemoryStatusEx(&memoryStatus) != FALSE &&
        memoryStatus.ullTotalPhys >= memoryStatus.ullAvailPhys) {
        systemRamMb = static_cast<double>(memoryStatus.ullTotalPhys - memoryStatus.ullAvailPhys) /
                      (1024.0 * 1024.0);
    }

    const double systemDiskPercent = SystemDiskPercent();
    const auto systemDiskIo = systemDiskIoReader_.Read();
    const auto cpuTemperature = temperatureReader_.ReadCelsius();

    SYSTEM_INFO systemInfo{};
    GetSystemInfo(&systemInfo);
    const DWORD logicalProcessorCount = std::max<DWORD>(1, systemInfo.dwNumberOfProcessors);
    const auto sampleTime = std::chrono::steady_clock::now();

    std::vector<DWORD> processIds(1024);
    DWORD bytesReturned = 0;
    for (;;) {
        if (!EnumProcesses(processIds.data(),
                           static_cast<DWORD>(processIds.size() * sizeof(DWORD)),
                           &bytesReturned)) {
            return metrics;
        }
        if (bytesReturned < processIds.size() * sizeof(DWORD)) {
            break;
        }
        processIds.resize(processIds.size() * 2);
    }

    const auto timestamp = UtcTimestamp();
    const auto activeCount = bytesReturned / sizeof(DWORD);
    std::unordered_map<std::uint32_t, CpuTimes> currentTimes;
    currentTimes.reserve(activeCount);

    for (DWORD index = 0; index < activeCount; ++index) {
        const DWORD pid = processIds[index];
        if (pid == 0) {
            continue;
        }

        std::string appName;
        double ramMb = 0;
        std::uint64_t creationTime = 0;
        std::uint64_t processTime = 0;
        std::uint64_t readBytes = 0;
        std::uint64_t writeBytes = 0;
        if (!ReadProcessDetails(pid, appName, ramMb, creationTime, processTime,
                                readBytes, writeBytes)) {
            continue;
        }

        double cpuPercent = 0;
        double diskReadBytesPerSec = 0;
        double diskWriteBytesPerSec = 0;
        const auto previous = previousTimes_.find(pid);
        if (previous != previousTimes_.end() &&
            creationTime == previous->second.creationTime) {
            const auto elapsedWall = std::chrono::duration<double>(
                sampleTime - previous->second.sampledAt).count();
            constexpr double kFileTimeUnitsPerSecond = 10'000'000.0;
            if (processTime >= previous->second.processTime && elapsedWall > 0) {
                const auto elapsedProcess = processTime - previous->second.processTime;
                cpuPercent = static_cast<double>(elapsedProcess) * 100.0 /
                             (kFileTimeUnitsPerSecond * elapsedWall *
                              static_cast<double>(logicalProcessorCount));
                cpuPercent = std::clamp(cpuPercent, 0.0, 100.0);
            }
            if (elapsedWall > 0) {
                if (readBytes >= previous->second.readBytes) {
                    diskReadBytesPerSec =
                        static_cast<double>(readBytes - previous->second.readBytes) / elapsedWall;
                }
                if (writeBytes >= previous->second.writeBytes) {
                    diskWriteBytesPerSec =
                        static_cast<double>(writeBytes - previous->second.writeBytes) / elapsedWall;
                }
            }
        }
        currentTimes.emplace(pid, CpuTimes{creationTime, processTime, readBytes, writeBytes, sampleTime});

        ProcessMetrics item;
        item.timestamp = timestamp;
        item.pid = pid;
        item.app_name = std::move(appName);
        item.cpu_percent = cpuPercent;
        item.ram_mb = ramMb;
        item.system_cpu_percent = systemCpuPercent;
        item.system_ram_mb = systemRamMb;
        item.system_disk_percent = systemDiskPercent;
        item.system_disk_read_bytes_per_sec = systemDiskIo.readBytesPerSec;
        item.system_disk_write_bytes_per_sec = systemDiskIo.writeBytesPerSec;
        item.cpu_temperature_c = cpuTemperature;
        item.disk_read_bytes_per_sec = diskReadBytesPerSec;
        item.disk_write_bytes_per_sec = diskWriteBytesPerSec;

        const auto addresses = remoteAddresses.find(pid);
        if (addresses != remoteAddresses.end()) {
            item.remote_ips.assign(addresses->second.begin(), addresses->second.end());
        }

        const auto endpoints = remoteEndpoints.find(pid);
        if (endpoints != remoteEndpoints.end()) {
            for (const auto& [ip, port] : endpoints->second) {
                item.remote_endpoints.push_back(RemoteEndpoint{ip, port});
            }
        }

        const auto network = traffic.find(pid);
        if (network != traffic.end()) {
            item.bytes_sent = network->second.bytes_sent;
            item.bytes_recv = network->second.bytes_recv;
        }
        metrics.emplace(pid, std::move(item));
    }

    previousTimes_.swap(currentTimes);
    return metrics;
}

}  // namespace monitor

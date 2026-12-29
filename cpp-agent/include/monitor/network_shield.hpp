#pragma once

#include "monitor/etw_utils.hpp"
#include "monitor/metrics.hpp"

#include <Windows.h>
#include <fwpmu.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace monitor {

class NetworkShield {
public:
    using EventCallback = std::function<void(const BlockedNetworkEvent&)>;

    NetworkShield() = default;
    NetworkShield(const NetworkShield&) = delete;
    NetworkShield& operator=(const NetworkShield&) = delete;
    ~NetworkShield();

    bool Start(EventCallback callback);
    void Stop();
    bool UpdateBlacklist(const BlacklistSync& blacklist);
    bool BlockProcessNetwork(std::uint32_t pid, const std::string& processName);
    void UnblockAllProcesses();
    bool IsActive() const { return engine_ != nullptr; }

private:
    bool AddAddressFilterV4(std::uint32_t hostOrderAddress, std::uint64_t& filterId);
    bool AddAddressFilterV6(const FWP_BYTE_ARRAY16& address, std::uint64_t& filterId);
    bool AddPortFilter(std::uint16_t port, std::uint64_t& filterIdV4,
                       std::uint64_t& filterIdV6);
    bool AddAppFilter(const std::wstring& imagePath, std::vector<std::uint64_t>& ids);
    bool AddFilter(const GUID& layerKey, const std::wstring& name,
                   const std::vector<FWPM_FILTER_CONDITION0>& conditions,
                   std::uint64_t& filterId);
    void RemoveFilters(std::vector<std::uint64_t>& ids);
    bool IsOwnFilter(std::uint64_t filterId) const;
    std::unordered_set<std::uint64_t> SnapshotFilterIds() const;

    static void CALLBACK OnNetEvent(void* context, const FWPM_NET_EVENT1* event);
    void HandleNetEvent(const FWPM_NET_EVENT1* event);
    void HandleDnsEvent(PEVENT_RECORD eventRecord);
    void ResolveAndBlockDomain(const std::string& domain, std::uint32_t pid,
                               const std::string& processName);

    HANDLE engine_{nullptr};
    HANDLE netEventHandle_{nullptr};
    mutable std::mutex mutex_;
    std::vector<std::uint64_t> blacklistFilterIds_;
    std::vector<std::vector<std::uint64_t>> processFilterIds_;
    std::unordered_set<std::string> blockedDomains_;
    std::unordered_set<std::uint32_t> blockedAddressesV4_;
    std::unordered_set<std::uint16_t> blockedPorts_;
    std::unordered_set<std::string> recentlyBlockedDomains_;
    EventCallback callback_;
    RealtimeEtwSession dnsSession_;
};

}  // namespace monitor

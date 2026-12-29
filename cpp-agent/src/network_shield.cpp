#include "monitor/network_shield.hpp"

#include "monitor/file_inspection.hpp"
#include "monitor/process_control.hpp"

#include <Windows.h>
#include <fwpmtypes.h>
#include <fwptypes.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <rpc.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <sstream>

namespace monitor {
namespace {

const GUID kLayerAleAuthConnectV4 = {
    0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0a, 0x83}};
const GUID kLayerAleAuthConnectV6 = {
    0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0x6c, 0x32}};
const GUID kConditionRemoteAddress = {
    0xb235ae27, 0x57f9, 0x487a, {0xab, 0x21, 0x3f, 0x04, 0x64, 0x1b, 0x4c, 0x8d}};
const GUID kConditionRemotePort = {
    0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
const GUID kConditionAleAppId = {
    0xd78e1e87, 0x8644, 0x4ea5, {0x94, 0x37, 0xd8, 0x26, 0x65, 0x33, 0x3c, 0xc7}};
const GUID kNetworkShieldSublayer = {
    0x7f5c1e90, 0xa2b3, 0x4c11, {0x9d, 0x5e, 0x60, 0x11, 0x22, 0x33, 0x44, 0x55}};
const GUID kDnsClientProvider = {
    0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};

constexpr USHORT kDnsQueryEventId = 3008;
constexpr UINT32 kSessionFlagDynamic = 0x00000001;

std::string LowerAscii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::uint32_t FindPidByImagePath(const std::wstring& imagePath) {
    if (imagePath.empty()) {
        return 0;
    }
    std::vector<DWORD> pids(2048);
    DWORD returnedBytes = 0;
    if (!EnumProcesses(pids.data(), static_cast<DWORD>(pids.size() * sizeof(DWORD)),
                       &returnedBytes)) {
        return 0;
    }
    const std::size_t count = returnedBytes / sizeof(DWORD);
    for (std::size_t index = 0; index < count; ++index) {
        const DWORD pid = pids[index];
        if (pid == 0 || pid == 4) {
            continue;
        }
        std::wstring candidate;
        if (!GetProcessImagePath(pid, candidate)) {
            continue;
        }
        if (_wcsicmp(candidate.c_str(), imagePath.c_str()) == 0) {
            return pid;
        }
    }
    return 0;
}

std::wstring WideFromAppId(const FWP_BYTE_BLOB& appId) {
    if (appId.data == nullptr || appId.size < sizeof(wchar_t)) {
        return {};
    }
    const std::size_t maxChars = appId.size / sizeof(wchar_t);
    const auto* text = reinterpret_cast<const wchar_t*>(appId.data);
    const std::size_t length = wcsnlen(text, maxChars);
    return std::wstring(text, length);
}

}  // namespace

NetworkShield::~NetworkShield() {
    Stop();
}

bool NetworkShield::Start(EventCallback callback) {
    if (engine_ != nullptr) {
        return true;
    }
    callback_ = std::move(callback);

    FWPM_SESSION0 session{};
    session.flags = kSessionFlagDynamic;
    const DWORD openStatus = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session,
                                            &engine_);
    if (openStatus != ERROR_SUCCESS) {
        std::cerr << "Could not open WFP engine (error code " << openStatus << ").\n";
        engine_ = nullptr;
        return false;
    }

    FWPM_SUBLAYER0 subLayer{};
    subLayer.subLayerKey = kNetworkShieldSublayer;
    subLayer.displayData.name =
        const_cast<wchar_t*>(L"Sentinel Monitor Network Shield");
    subLayer.displayData.description =
        const_cast<wchar_t*>(L"Blocks blacklisted and quarantined network traffic");
    subLayer.weight = 0x8000;
    const DWORD subLayerStatus = FwpmSubLayerAdd0(engine_, &subLayer, nullptr);
    if (subLayerStatus != ERROR_SUCCESS && subLayerStatus != FWP_E_ALREADY_EXISTS) {
        std::cerr << "Could not add WFP sublayer (error code " << subLayerStatus << ").\n";
        FwpmEngineClose0(engine_);
        engine_ = nullptr;
        return false;
    }

    FWP_VALUE0 collectEvents{};
    collectEvents.type = FWP_UINT32;
    collectEvents.uint32 = 1;
    FwpmEngineSetOption0(engine_, FWPM_ENGINE_COLLECT_NET_EVENTS, &collectEvents);

    FWPM_NET_EVENT_ENUM_TEMPLATE0 enumTemplate{};
    FWPM_NET_EVENT_SUBSCRIPTION0 subscription{};
    subscription.enumTemplate = &enumTemplate;
    const DWORD subscribeStatus = FwpmNetEventSubscribe0(
        engine_, &subscription, &NetworkShield::OnNetEvent, this, &netEventHandle_);
    if (subscribeStatus != ERROR_SUCCESS) {
        std::cerr << "WFP network event subscription failed (error code " << subscribeStatus
                  << ").\n";
        netEventHandle_ = nullptr;
    }

    dnsSession_.Start(L"SentinelMonitorDnsTrace", kDnsClientProvider,
                      [this](PEVENT_RECORD record) { HandleDnsEvent(record); });
    return true;
}

void NetworkShield::Stop() {
    dnsSession_.Stop();
    if (engine_ != nullptr) {
        if (netEventHandle_ != nullptr) {
            FwpmNetEventUnsubscribe0(engine_, netEventHandle_);
            netEventHandle_ = nullptr;
        }
        FwpmEngineClose0(engine_);
        engine_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        blacklistFilterIds_.clear();
        processFilterIds_.clear();
        blockedDomains_.clear();
        blockedAddressesV4_.clear();
        blockedPorts_.clear();
        recentlyBlockedDomains_.clear();
    }
    callback_ = nullptr;
}

bool NetworkShield::AddFilter(const GUID& layerKey, const std::wstring& name,
                              const std::vector<FWPM_FILTER_CONDITION0>& conditions,
                              std::uint64_t& filterId) {
    if (engine_ == nullptr) {
        return false;
    }
    FWPM_FILTER0 filter{};
    filter.layerKey = layerKey;
    filter.subLayerKey = kNetworkShieldSublayer;
    filter.displayData.name = const_cast<wchar_t*>(name.c_str());
    filter.action.type = FWP_ACTION_BLOCK;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = static_cast<UINT32>(conditions.size());
    filter.filterCondition = const_cast<FWPM_FILTER_CONDITION0*>(conditions.data());
    filterId = 0;
    const DWORD status = FwpmFilterAdd0(engine_, &filter, nullptr, &filterId);
    if (status != ERROR_SUCCESS) {
        filterId = 0;
        return false;
    }
    return true;
}

bool NetworkShield::AddAddressFilterV4(std::uint32_t hostOrderAddress,
                                       std::uint64_t& filterId) {
    FWPM_FILTER_CONDITION0 condition{};
    condition.fieldKey = kConditionRemoteAddress;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_UINT32;
    condition.conditionValue.uint32 = hostOrderAddress;
    return AddFilter(kLayerAleAuthConnectV4, L"Sentinel Monitor Blocked IPv4",
                     {condition}, filterId);
}

bool NetworkShield::AddAddressFilterV6(const FWP_BYTE_ARRAY16& address,
                                       std::uint64_t& filterId) {
    FWPM_FILTER_CONDITION0 condition{};
    condition.fieldKey = kConditionRemoteAddress;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
    condition.conditionValue.byteArray16 = const_cast<FWP_BYTE_ARRAY16*>(&address);
    return AddFilter(kLayerAleAuthConnectV6, L"Sentinel Monitor Blocked IPv6",
                     {condition}, filterId);
}

bool NetworkShield::AddPortFilter(std::uint16_t port, std::uint64_t& filterIdV4,
                                  std::uint64_t& filterIdV6) {
    FWPM_FILTER_CONDITION0 condition{};
    condition.fieldKey = kConditionRemotePort;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_UINT16;
    condition.conditionValue.uint16 = port;
    const bool v4 = AddFilter(kLayerAleAuthConnectV4, L"Sentinel Monitor Blocked Port",
                              {condition}, filterIdV4);
    const bool v6 = AddFilter(kLayerAleAuthConnectV6, L"Sentinel Monitor Blocked Port",
                              {condition}, filterIdV6);
    return v4 || v6;
}

bool NetworkShield::AddAppFilter(const std::wstring& imagePath,
                                 std::vector<std::uint64_t>& ids) {
    if (engine_ == nullptr || imagePath.empty()) {
        return false;
    }
    FWP_BYTE_BLOB* appId = nullptr;
    if (FwpmGetAppIdFromFileName0(imagePath.c_str(), &appId) != ERROR_SUCCESS ||
        appId == nullptr) {
        return false;
    }

    FWPM_FILTER_CONDITION0 condition{};
    condition.fieldKey = kConditionAleAppId;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    condition.conditionValue.byteBlob = appId;

    std::uint64_t v4Id = 0;
    std::uint64_t v6Id = 0;
    const bool v4 = AddFilter(kLayerAleAuthConnectV4, L"Sentinel Monitor Quarantined App",
                              {condition}, v4Id);
    const bool v6 = AddFilter(kLayerAleAuthConnectV6, L"Sentinel Monitor Quarantined App",
                              {condition}, v6Id);
    FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    if (v4 && v4Id != 0) {
        ids.push_back(v4Id);
    }
    if (v6 && v6Id != 0) {
        ids.push_back(v6Id);
    }
    return !ids.empty();
}

void NetworkShield::RemoveFilters(std::vector<std::uint64_t>& ids) {
    if (engine_ != nullptr) {
        for (const auto id : ids) {
            if (id != 0) {
                FwpmFilterDeleteById0(engine_, id);
            }
        }
    }
    ids.clear();
}

bool NetworkShield::IsOwnFilter(std::uint64_t filterId) const {
    const auto ids = SnapshotFilterIds();
    return ids.find(filterId) != ids.end();
}

std::unordered_set<std::uint64_t> NetworkShield::SnapshotFilterIds() const {
    std::unordered_set<std::uint64_t> ids;
    std::lock_guard<std::mutex> lock(mutex_);
    ids.insert(blacklistFilterIds_.begin(), blacklistFilterIds_.end());
    for (const auto& group : processFilterIds_) {
        ids.insert(group.begin(), group.end());
    }
    return ids;
}

bool NetworkShield::UpdateBlacklist(const BlacklistSync& blacklist) {
    if (engine_ == nullptr) {
        return false;
    }
    std::vector<std::uint64_t> newFilterIds;
    std::unordered_set<std::string> domains;
    for (auto domain : blacklist.domains) {
        std::transform(domain.begin(), domain.end(), domain.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (!domain.empty()) {
            domains.insert(domain);
        }
    }

    std::vector<std::uint64_t> newAddresses;
    std::unordered_set<std::uint32_t> seenV4;
    for (const auto& ip : blacklist.ips) {
        const std::wstring wideIp = ToWide(ip);
        if (wideIp.empty()) {
            continue;
        }
        in_addr v4{};
        if (InetPtonW(AF_INET, wideIp.c_str(), &v4) == 1) {
            const std::uint32_t hostOrder = ntohl(v4.s_addr);
            if (!seenV4.insert(hostOrder).second) {
                continue;
            }
            std::uint64_t id = 0;
            if (AddAddressFilterV4(hostOrder, id) && id != 0) {
                newFilterIds.push_back(id);
            }
            continue;
        }
        IN6_ADDR v6{};
        if (InetPtonW(AF_INET6, wideIp.c_str(), &v6) == 1) {
            FWP_BYTE_ARRAY16 address{};
            std::memcpy(address.byteArray16, &v6, sizeof(v6));
            std::uint64_t id = 0;
            if (AddAddressFilterV6(address, id) && id != 0) {
                newFilterIds.push_back(id);
            }
        }
    }

    std::unordered_set<std::uint16_t> ports;
    for (const auto port : blacklist.blocked_ports) {
        if (port == 0 || !ports.insert(port).second) {
            continue;
        }
        std::uint64_t v4Id = 0;
        std::uint64_t v6Id = 0;
        if (AddPortFilter(port, v4Id, v6Id)) {
            if (v4Id != 0) {
                newFilterIds.push_back(v4Id);
            }
            if (v6Id != 0) {
                newFilterIds.push_back(v6Id);
            }
        }
    }

    std::vector<std::uint64_t> oldFilterIds;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        oldFilterIds.swap(blacklistFilterIds_);
        blacklistFilterIds_ = std::move(newFilterIds);
        blockedDomains_ = std::move(domains);
        blockedAddressesV4_ = std::move(seenV4);
        blockedPorts_ = std::move(ports);
    }
    RemoveFilters(oldFilterIds);
    return true;
}

bool NetworkShield::BlockProcessNetwork(std::uint32_t pid,
                                        const std::string& processName) {
    if (engine_ == nullptr) {
        return false;
    }
    std::wstring imagePath;
    if (!GetProcessImagePath(pid, imagePath)) {
        imagePath = ToWide(processName);
        if (imagePath.find(L'\\') == std::wstring::npos) {
            return false;
        }
    }
    std::vector<std::uint64_t> ids;
    if (!AddAppFilter(imagePath, ids)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    processFilterIds_.push_back(std::move(ids));
    return true;
}

void NetworkShield::UnblockAllProcesses() {
    std::vector<std::vector<std::uint64_t>> groups;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        groups.swap(processFilterIds_);
    }
    for (auto& ids : groups) {
        RemoveFilters(ids);
    }
}

void CALLBACK NetworkShield::OnNetEvent(void* context, const FWPM_NET_EVENT1* event) {
    if (context == nullptr || event == nullptr) {
        return;
    }
    static_cast<NetworkShield*>(context)->HandleNetEvent(event);
}

void NetworkShield::HandleNetEvent(const FWPM_NET_EVENT1* event) {
    if (event->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || event->classifyDrop == nullptr) {
        return;
    }
    if (!IsOwnFilter(event->classifyDrop->filterId)) {
        return;
    }

    const auto& header = event->header;
    std::string remoteIp;
    if (header.ipVersion == FWP_IP_VERSION_V4) {
        in_addr address{};
        address.s_addr = header.remoteAddrV4;
        std::array<char, INET_ADDRSTRLEN> buffer{};
        if (inet_ntop(AF_INET, &address, buffer.data(), static_cast<socklen_t>(buffer.size())) !=
            nullptr) {
            remoteIp = buffer.data();
        }
    } else if (header.ipVersion == FWP_IP_VERSION_V6) {
        std::array<char, INET6_ADDRSTRLEN> buffer{};
        if (inet_ntop(AF_INET6, header.remoteAddrV6.byteArray16, buffer.data(),
                      static_cast<socklen_t>(buffer.size())) != nullptr) {
            remoteIp = buffer.data();
        }
    }
    if (remoteIp.empty()) {
        return;
    }

    const std::wstring appPath = WideFromAppId(header.appId);
    BlockedNetworkEvent blocked;
    blocked.timestamp = UtcTimestampNow();
    blocked.process_name = appPath.empty() ? "unknown" : BaseNameUtf8(appPath);
    blocked.remote_ip = remoteIp;
    blocked.remote_port = header.remotePort == 0 ? 1 : header.remotePort;
    blocked.pid = FindPidByImagePath(appPath);

    EventCallback callback;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        callback = callback_;
    }
    if (callback) {
        callback(blocked);
    }
}

void NetworkShield::HandleDnsEvent(PEVENT_RECORD eventRecord) {
    const auto& descriptor = eventRecord->EventHeader.EventDescriptor;
    if (descriptor.Id != kDnsQueryEventId) {
        return;
    }
    std::wstring queryName =
        GetEventPropertyString(eventRecord, {L"QueryName", L"Name", L"QueryNameString"});
    if (queryName.empty()) {
        return;
    }
    while (!queryName.empty() && queryName.back() == L'.') {
        queryName.pop_back();
    }
    const std::string domain = LowerAscii(ToUtf8(queryName));
    if (domain.empty()) {
        return;
    }

    bool matched = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& blockedDomain : blockedDomains_) {
            if (domain == blockedDomain ||
                (domain.size() > blockedDomain.size() &&
                 domain.compare(domain.size() - blockedDomain.size(), blockedDomain.size(),
                                blockedDomain) == 0 &&
                 domain[domain.size() - blockedDomain.size() - 1] == '.')) {
                matched = true;
                break;
            }
        }
        if (matched && !recentlyBlockedDomains_.insert(domain).second) {
            return;
        }
    }
    if (!matched) {
        return;
    }

    const std::uint32_t pid = eventRecord->EventHeader.ProcessId;
    const std::string processName = GetProcessNameFromPid(pid);
    ResolveAndBlockDomain(domain, pid, processName);
}

void NetworkShield::ResolveAndBlockDomain(const std::string& domain, std::uint32_t pid,
                                          const std::string& processName) {
    const std::wstring wideDomain = ToWide(domain);
    if (wideDomain.empty()) {
        return;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    PADDRINFOW result = nullptr;
    const int resolveStatus =
        GetAddrInfoW(wideDomain.c_str(), nullptr, &hints, &result);
    std::string firstIp;
    std::vector<std::uint32_t> addresses;
    if (resolveStatus == 0 && result != nullptr) {
        for (auto* entry = result; entry != nullptr; entry = entry->ai_next) {
            if (entry->ai_family != AF_INET || entry->ai_addr == nullptr) {
                continue;
            }
            const auto* inet = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
            const std::uint32_t hostOrder = ntohl(inet->sin_addr.s_addr);
            addresses.push_back(hostOrder);
            if (firstIp.empty()) {
                std::array<char, INET_ADDRSTRLEN> buffer{};
                if (inet_ntop(AF_INET, &inet->sin_addr, buffer.data(),
                              static_cast<socklen_t>(buffer.size())) != nullptr) {
                    firstIp = buffer.data();
                }
            }
        }
        FreeAddrInfoW(result);
    }

    std::vector<std::uint32_t> pendingAddresses;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto address : addresses) {
            if (blockedAddressesV4_.insert(address).second) {
                pendingAddresses.push_back(address);
            }
        }
    }
    std::vector<std::uint64_t> newIds;
    for (const auto address : pendingAddresses) {
        std::uint64_t id = 0;
        if (AddAddressFilterV4(address, id) && id != 0) {
            newIds.push_back(id);
        }
    }
    if (!newIds.empty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        blacklistFilterIds_.insert(blacklistFilterIds_.end(), newIds.begin(), newIds.end());
    }

    BlockedNetworkEvent blocked;
    blocked.timestamp = UtcTimestampNow();
    blocked.pid = pid;
    blocked.process_name = processName.empty() ? "unknown" : processName;
    blocked.target_domain = domain;
    blocked.remote_ip = firstIp.empty() ? "0.0.0.0" : firstIp;
    blocked.remote_port = 53;
    EventCallback callback;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        callback = callback_;
    }
    if (callback) {
        callback(blocked);
    }
}

}  // namespace monitor

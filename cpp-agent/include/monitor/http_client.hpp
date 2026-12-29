#pragma once

#include "monitor/metrics.hpp"

#include <Windows.h>
#include <winhttp.h>

#include <mutex>
#include <string>

namespace monitor {

class HttpMetricsClient {
public:
    HttpMetricsClient();
    HttpMetricsClient(const HttpMetricsClient&) = delete;
    HttpMetricsClient& operator=(const HttpMetricsClient&) = delete;
    ~HttpMetricsClient();

    bool IsReady() const;
    bool Post(const ProcessMetrics& metrics, DWORD* responseStatus = nullptr,
              DWORD* winHttpError = nullptr, std::string* responseBody = nullptr);
    bool PostSecurityEvent(const BlockedNetworkEvent& event, DWORD* responseStatus = nullptr,
                           DWORD* winHttpError = nullptr, std::string* responseBody = nullptr);
    bool PostSecurityEvent(const RansomwareSuspendedEvent& event, DWORD* responseStatus = nullptr,
                           DWORD* winHttpError = nullptr, std::string* responseBody = nullptr);
    bool PostSecurityEvent(const ZeroTrustExecutionEvent& event, DWORD* responseStatus = nullptr,
                           DWORD* winHttpError = nullptr, std::string* responseBody = nullptr);
    bool PostSecurityEvent(const ZeroTrustDecisionEvent& event, DWORD* responseStatus = nullptr,
                           DWORD* winHttpError = nullptr, std::string* responseBody = nullptr);

private:
    bool PostJson(const wchar_t* path, const std::string& body, DWORD* responseStatus,
                  DWORD* winHttpError, std::string* responseBody);

    mutable std::mutex mutex_;
    HINTERNET session_{};
    HINTERNET connection_{};
};

std::string SerializeMetrics(const ProcessMetrics& metrics);
std::string SerializeBlockedNetworkEvent(const BlockedNetworkEvent& event);
std::string SerializeRansomwareSuspendedEvent(const RansomwareSuspendedEvent& event);
std::string SerializeZeroTrustExecutionEvent(const ZeroTrustExecutionEvent& event);
std::string SerializeZeroTrustDecisionEvent(const ZeroTrustDecisionEvent& event);

}  // namespace monitor

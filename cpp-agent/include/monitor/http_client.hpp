#pragma once

#include "monitor/metrics.hpp"

#include <Windows.h>
#include <winhttp.h>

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

private:
    HINTERNET session_{};
    HINTERNET connection_{};
};

std::string SerializeMetrics(const ProcessMetrics& metrics);

}  // namespace monitor

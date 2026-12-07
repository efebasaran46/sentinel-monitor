#include "monitor/http_client.hpp"

#include <algorithm>
#include <array>
#include <iomanip>
#include <locale>
#include <sstream>

namespace monitor {
namespace {

std::string EscapeJson(const std::string& value) {
    std::ostringstream result;
    for (const unsigned char character : value) {
        switch (character) {
            case '"':
                result << "\\\"";
                break;
            case '\\':
                result << "\\\\";
                break;
            case '\b':
                result << "\\b";
                break;
            case '\f':
                result << "\\f";
                break;
            case '\n':
                result << "\\n";
                break;
            case '\r':
                result << "\\r";
                break;
            case '\t':
                result << "\\t";
                break;
            default:
                if (character < 0x20) {
                    constexpr char hex[] = "0123456789abcdef";
                    result << "\\u00" << hex[character >> 4] << hex[character & 0x0f];
                } else {
                    result << static_cast<char>(character);
                }
        }
    }
    return result.str();
}

}  // namespace

HttpMetricsClient::HttpMetricsClient() {
    session_ = WinHttpOpen(L"SupheliAktiviteCppAgent/1.0",
                           WINHTTP_ACCESS_TYPE_NO_PROXY,
                           WINHTTP_NO_PROXY_NAME,
                           WINHTTP_NO_PROXY_BYPASS,
                           0);
    if (session_ == nullptr) {
        return;
    }

    WinHttpSetTimeouts(session_, 1500, 1500, 1500, 1500);
    connection_ = WinHttpConnect(session_, L"127.0.0.1", 8081, 0);
}

HttpMetricsClient::~HttpMetricsClient() {
    if (connection_ != nullptr) {
        WinHttpCloseHandle(connection_);
    }
    if (session_ != nullptr) {
        WinHttpCloseHandle(session_);
    }
}

bool HttpMetricsClient::IsReady() const {
    return connection_ != nullptr;
}

bool HttpMetricsClient::Post(const ProcessMetrics& metrics, DWORD* responseStatus,
                             DWORD* winHttpError, std::string* responseBody) {
    if (responseStatus != nullptr) {
        *responseStatus = 0;
    }
    if (winHttpError != nullptr) {
        *winHttpError = ERROR_SUCCESS;
    }
    if (responseBody != nullptr) {
        responseBody->clear();
    }
    if (connection_ == nullptr) {
        if (winHttpError != nullptr) {
            *winHttpError = ERROR_INVALID_HANDLE;
        }
        return false;
    }

    const std::string body = SerializeMetrics(metrics);
    if (body.size() > MAXDWORD) {
        if (winHttpError != nullptr) {
            *winHttpError = ERROR_FILE_TOO_LARGE;
        }
        return false;
    }

    HINTERNET request = WinHttpOpenRequest(connection_, L"POST", L"/api/metrics",
                                           nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (request == nullptr) {
        if (winHttpError != nullptr) {
            *winHttpError = GetLastError();
        }
        return false;
    }

    constexpr wchar_t headers[] = L"Content-Type: application/json; charset=utf-8\r\n";
    if (!WinHttpSendRequest(
        request, headers, static_cast<DWORD>(-1L),
        const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()), 0)) {
        if (winHttpError != nullptr) {
            *winHttpError = GetLastError();
        }
        WinHttpCloseHandle(request);
        return false;
    }
    if (!WinHttpReceiveResponse(request, nullptr)) {
        if (winHttpError != nullptr) {
            *winHttpError = GetLastError();
        }
        WinHttpCloseHandle(request);
        return false;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
                             WINHTTP_NO_HEADER_INDEX)) {
        if (winHttpError != nullptr) {
            *winHttpError = GetLastError();
        }
        WinHttpCloseHandle(request);
        return false;
    }
    if (responseStatus != nullptr) {
        *responseStatus = statusCode;
    }

    if (responseBody != nullptr && (statusCode < 200 || statusCode >= 300)) {
        constexpr std::size_t kMaxResponseBody = 4096;
        std::array<char, 1024> responseBuffer{};
        while (responseBody->size() < kMaxResponseBody) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request, &available) || available == 0) {
                break;
            }
            const DWORD count = static_cast<DWORD>(std::min<std::size_t>(
                available, std::min(responseBuffer.size(), kMaxResponseBody - responseBody->size())));
            DWORD bytesRead = 0;
            if (!WinHttpReadData(request, responseBuffer.data(), count, &bytesRead) ||
                bytesRead == 0) {
                break;
            }
            responseBody->append(responseBuffer.data(), bytesRead);
        }
    }
    WinHttpCloseHandle(request);
    return statusCode >= 200 && statusCode < 300;
}

std::string SerializeMetrics(const ProcessMetrics& metrics) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << std::setprecision(17)
         << "{\"timestamp\":\"" << EscapeJson(metrics.timestamp)
         << "\",\"pid\":" << metrics.pid
         << ",\"app_name\":\"" << EscapeJson(metrics.app_name)
         << "\",\"cpu_percent\":" << metrics.cpu_percent
         << ",\"ram_mb\":" << metrics.ram_mb
         << ",\"system_cpu_percent\":" << metrics.system_cpu_percent
         << ",\"system_ram_mb\":" << metrics.system_ram_mb
         << ",\"remote_ips\":[";

    for (std::size_t index = 0; index < metrics.remote_ips.size(); ++index) {
        if (index != 0) {
            json << ',';
        }
        json << '"' << EscapeJson(metrics.remote_ips[index]) << '"';
    }

    json << "],\"remote_endpoints\":[";
    for (std::size_t index = 0; index < metrics.remote_endpoints.size(); ++index) {
        if (index != 0) {
            json << ',';
        }
        const auto& endpoint = metrics.remote_endpoints[index];
        json << "{\"ip\":\"" << EscapeJson(endpoint.ip)
             << "\",\"port\":" << endpoint.port << '}';
    }

    json << "],\"bytes_sent\":" << metrics.bytes_sent
         << ",\"bytes_recv\":" << metrics.bytes_recv << '}';
    return json.str();
}

}  // namespace monitor

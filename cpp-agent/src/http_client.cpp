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

void WriteStringArray(std::ostringstream& json, const std::vector<std::string>& values) {
    json << '[';
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0) {
            json << ',';
        }
        json << '"' << EscapeJson(values[index]) << '"';
    }
    json << ']';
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
    return PostJson(L"/api/metrics", SerializeMetrics(metrics), responseStatus,
                    winHttpError, responseBody);
}

bool HttpMetricsClient::PostSecurityEvent(const BlockedNetworkEvent& event,
                                          DWORD* responseStatus, DWORD* winHttpError,
                                          std::string* responseBody) {
    return PostJson(L"/api/security-events", SerializeBlockedNetworkEvent(event),
                    responseStatus, winHttpError, responseBody);
}

bool HttpMetricsClient::PostSecurityEvent(const RansomwareSuspendedEvent& event,
                                          DWORD* responseStatus, DWORD* winHttpError,
                                          std::string* responseBody) {
    return PostJson(L"/api/security-events", SerializeRansomwareSuspendedEvent(event),
                    responseStatus, winHttpError, responseBody);
}

bool HttpMetricsClient::PostSecurityEvent(const ZeroTrustExecutionEvent& event,
                                          DWORD* responseStatus, DWORD* winHttpError,
                                          std::string* responseBody) {
    return PostJson(L"/api/security-events", SerializeZeroTrustExecutionEvent(event),
                    responseStatus, winHttpError, responseBody);
}

bool HttpMetricsClient::PostSecurityEvent(const ZeroTrustDecisionEvent& event,
                                          DWORD* responseStatus, DWORD* winHttpError,
                                          std::string* responseBody) {
    return PostJson(L"/api/security-events", SerializeZeroTrustDecisionEvent(event),
                    responseStatus, winHttpError, responseBody);
}

bool HttpMetricsClient::PostJson(const wchar_t* path, const std::string& body,
                                 DWORD* responseStatus, DWORD* winHttpError,
                                 std::string* responseBody) {
    if (responseStatus != nullptr) {
        *responseStatus = 0;
    }
    if (winHttpError != nullptr) {
        *winHttpError = ERROR_SUCCESS;
    }
    if (responseBody != nullptr) {
        responseBody->clear();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (connection_ == nullptr) {
        if (winHttpError != nullptr) {
            *winHttpError = ERROR_INVALID_HANDLE;
        }
        return false;
    }
    if (body.size() > MAXDWORD) {
        if (winHttpError != nullptr) {
            *winHttpError = ERROR_FILE_TOO_LARGE;
        }
        return false;
    }

    HINTERNET request = WinHttpOpenRequest(connection_, L"POST", path,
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
         << ",\"system_disk_percent\":" << metrics.system_disk_percent
         << ",\"system_disk_read_bytes_per_sec\":" << metrics.system_disk_read_bytes_per_sec
         << ",\"system_disk_write_bytes_per_sec\":" << metrics.system_disk_write_bytes_per_sec
         << ",\"cpu_temperature_c\":";
    if (metrics.cpu_temperature_c.has_value()) {
        json << *metrics.cpu_temperature_c;
    } else {
        json << "null";
    }
    json << ",\"remote_ips\":[";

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
         << ",\"bytes_recv\":" << metrics.bytes_recv
         << ",\"disk_read_bytes_per_sec\":" << metrics.disk_read_bytes_per_sec
         << ",\"disk_write_bytes_per_sec\":" << metrics.disk_write_bytes_per_sec << '}';
    return json.str();
}

std::string SerializeBlockedNetworkEvent(const BlockedNetworkEvent& event) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << "{\"event_type\":\"" << EscapeJson(event.event_type)
         << "\",\"timestamp\":\"" << EscapeJson(event.timestamp)
         << "\",\"pid\":" << event.pid
         << ",\"process_name\":\"" << EscapeJson(event.process_name)
         << "\",\"target_domain\":\"" << EscapeJson(event.target_domain)
         << "\",\"remote_ip\":\"" << EscapeJson(event.remote_ip)
         << "\",\"remote_port\":" << event.remote_port
         << ",\"action_taken\":\"" << EscapeJson(event.action_taken) << "\"}";
    return json.str();
}

std::string SerializeRansomwareSuspendedEvent(const RansomwareSuspendedEvent& event) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << std::setprecision(17)
         << "{\"event_type\":\"" << EscapeJson(event.event_type)
         << "\",\"timestamp\":\"" << EscapeJson(event.timestamp)
         << "\",\"pid\":" << event.pid
         << ",\"process_name\":\"" << EscapeJson(event.process_name)
         << "\",\"trigger\":\"" << EscapeJson(event.trigger)
         << "\",\"target_path\":\"" << EscapeJson(event.target_path)
         << "\",\"affected_paths\":";
    WriteStringArray(json, event.affected_paths);
    json << ",\"entropy_score\":" << event.entropy_score
         << ",\"action_taken\":\"" << EscapeJson(event.action_taken) << "\"}";
    return json.str();
}

std::string SerializeZeroTrustExecutionEvent(const ZeroTrustExecutionEvent& event) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << "{\"event_type\":\"" << EscapeJson(event.event_type)
         << "\",\"timestamp\":\"" << EscapeJson(event.timestamp)
         << "\",\"approval_id\":\"" << EscapeJson(event.approval_id)
         << "\",\"pid\":" << event.pid
         << ",\"process_name\":\"" << EscapeJson(event.process_name)
         << "\",\"process_path\":\"" << EscapeJson(event.process_path)
         << "\",\"parent_pid\":" << event.parent_pid
         << ",\"parent_name\":\"" << EscapeJson(event.parent_name)
         << "\",\"sha256\":\"" << EscapeJson(event.sha256)
         << "\",\"signature_status\":\"" << EscapeJson(event.signature_status)
         << "\",\"is_signed\":" << (event.is_signed ? "true" : "false")
         << ",\"high_risk_path\":" << (event.high_risk_path ? "true" : "false")
         << ",\"pe_anomalies\":";
    WriteStringArray(json, event.pe_anomalies);
    json << ",\"reason\":\"" << EscapeJson(event.reason)
         << "\",\"action_taken\":\"" << EscapeJson(event.action_taken) << "\"}";
    return json.str();
}

std::string SerializeZeroTrustDecisionEvent(const ZeroTrustDecisionEvent& event) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << "{\"event_type\":\"" << EscapeJson(event.event_type)
         << "\",\"timestamp\":\"" << EscapeJson(event.timestamp)
         << "\",\"approval_id\":\"" << EscapeJson(event.approval_id)
         << "\",\"pid\":" << event.pid
         << ",\"process_name\":\"" << EscapeJson(event.process_name)
         << "\",\"decision\":\"" << EscapeJson(event.decision)
         << "\",\"action_taken\":\"" << EscapeJson(event.action_taken) << "\"}";
    return json.str();
}

}  // namespace monitor

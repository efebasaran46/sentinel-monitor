#include "monitor/http_client.hpp"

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
    connection_ = WinHttpConnect(session_, L"localhost", 8080, 0);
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

bool HttpMetricsClient::Post(const ProcessMetrics& metrics) {
    if (connection_ == nullptr) {
        return false;
    }

    const std::string body = SerializeMetrics(metrics);
    if (body.size() > MAXDWORD) {
        return false;
    }

    HINTERNET request = WinHttpOpenRequest(connection_, L"POST", L"/api/metrics",
                                           nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (request == nullptr) {
        return false;
    }

    constexpr wchar_t headers[] = L"Content-Type: application/json; charset=utf-8\r\n";
    const BOOL sent = WinHttpSendRequest(
        request, headers, static_cast<DWORD>(-1L),
        const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()), 0);
    const BOOL received = sent != FALSE && WinHttpReceiveResponse(request, nullptr) != FALSE;

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    const bool gotStatus = received &&
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
                            WINHTTP_NO_HEADER_INDEX) != FALSE;
    WinHttpCloseHandle(request);
    return gotStatus && statusCode >= 200 && statusCode < 300;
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

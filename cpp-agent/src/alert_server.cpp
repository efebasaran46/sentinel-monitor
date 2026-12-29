#include "monitor/alert_server.hpp"
#include "monitor/json.hpp"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace monitor {
namespace {

constexpr std::size_t kMaxRequestBytes = 512 * 1024;
constexpr std::size_t kAgentTokenLength = 64;
constexpr unsigned int kMaxAlertWindows = 8;
std::atomic<unsigned int> g_activeAlertWindows{0};

struct SocketCloser {
    SOCKET socket;
    ~SocketCloser() {
        if (socket != INVALID_SOCKET) {
            closesocket(socket);
        }
    }
};

std::string LowerAscii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

void SkipWhitespace(const std::string& json, std::size_t& position) {
    while (position < json.size() &&
           (json[position] == ' ' || json[position] == '\t' ||
            json[position] == '\r' || json[position] == '\n')) {
        ++position;
    }
}

void AppendUtf8(std::string& output, std::uint32_t codePoint) {
    if (codePoint <= 0x7f) {
        output.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7ff) {
        output.push_back(static_cast<char>(0xc0 | (codePoint >> 6)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    } else if (codePoint <= 0xffff) {
        output.push_back(static_cast<char>(0xe0 | (codePoint >> 12)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    } else {
        output.push_back(static_cast<char>(0xf0 | (codePoint >> 18)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3f)));
    }
}

bool ReadHexCodeUnit(const std::string& json, std::size_t& position,
                     std::uint16_t& codeUnit) {
    if (position + 4 > json.size()) {
        return false;
    }
    codeUnit = 0;
    for (unsigned int index = 0; index < 4; ++index) {
        const char ch = json[position++];
        codeUnit = static_cast<std::uint16_t>(codeUnit << 4);
        if (ch >= '0' && ch <= '9') {
            codeUnit = static_cast<std::uint16_t>(codeUnit | (ch - '0'));
        } else if (ch >= 'a' && ch <= 'f') {
            codeUnit = static_cast<std::uint16_t>(codeUnit | (ch - 'a' + 10));
        } else if (ch >= 'A' && ch <= 'F') {
            codeUnit = static_cast<std::uint16_t>(codeUnit | (ch - 'A' + 10));
        } else {
            return false;
        }
    }
    return true;
}

bool ParseJsonString(const std::string& json, std::size_t& position, std::string& value) {
    if (position >= json.size() || json[position++] != '"') {
        return false;
    }

    value.clear();
    while (position < json.size()) {
        const unsigned char ch = static_cast<unsigned char>(json[position++]);
        if (ch == '"') {
            return true;
        }
        if (ch < 0x20) {
            return false;
        }
        if (ch != '\\') {
            value.push_back(static_cast<char>(ch));
            continue;
        }
        if (position >= json.size()) {
            return false;
        }

        switch (json[position++]) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                std::uint16_t first = 0;
                if (!ReadHexCodeUnit(json, position, first)) {
                    return false;
                }

                std::uint32_t codePoint = first;
                if (first >= 0xd800 && first <= 0xdbff) {
                    if (position + 2 > json.size() || json[position] != '\\' ||
                        json[position + 1] != 'u') {
                        return false;
                    }
                    position += 2;
                    std::uint16_t second = 0;
                    if (!ReadHexCodeUnit(json, position, second) ||
                        second < 0xdc00 || second > 0xdfff) {
                        return false;
                    }
                    codePoint = 0x10000 +
                                ((static_cast<std::uint32_t>(first) - 0xd800) << 10) +
                                (static_cast<std::uint32_t>(second) - 0xdc00);
                } else if (first >= 0xdc00 && first <= 0xdfff) {
                    return false;
                }
                AppendUtf8(value, codePoint);
                break;
            }
            default:
                return false;
        }
    }
    return false;
}

bool SkipJsonValue(const std::string& json, std::size_t& position, unsigned int depth) {
    if (depth > 32) {
        return false;
    }
    SkipWhitespace(json, position);
    if (position >= json.size()) {
        return false;
    }

    if (json[position] == '"') {
        std::string ignored;
        return ParseJsonString(json, position, ignored);
    }
    if (json[position] == '{' || json[position] == '[') {
        const char opening = json[position++];
        const char closing = opening == '{' ? '}' : ']';
        SkipWhitespace(json, position);
        if (position < json.size() && json[position] == closing) {
            ++position;
            return true;
        }

        for (;;) {
            if (opening == '{') {
                std::string ignoredKey;
                if (!ParseJsonString(json, position, ignoredKey)) {
                    return false;
                }
                SkipWhitespace(json, position);
                if (position >= json.size() || json[position++] != ':') {
                    return false;
                }
            }
            if (!SkipJsonValue(json, position, depth + 1)) {
                return false;
            }
            SkipWhitespace(json, position);
            if (position >= json.size()) {
                return false;
            }
            if (json[position] == closing) {
                ++position;
                return true;
            }
            if (json[position++] != ',') {
                return false;
            }
            SkipWhitespace(json, position);
        }
    }

    const std::size_t start = position;
    while (position < json.size() && json[position] != ',' && json[position] != '}' &&
           json[position] != ']' && json[position] != ' ' && json[position] != '\t' &&
           json[position] != '\r' && json[position] != '\n') {
        ++position;
    }
    return position > start;
}

bool ExtractAlertText(const std::string& json, std::string& message, std::string& title) {
    std::size_t position = 0;
    SkipWhitespace(json, position);
    if (position >= json.size() || json[position++] != '{') {
        return false;
    }

    bool hasMessage = false;
    SkipWhitespace(json, position);
    while (position < json.size() && json[position] != '}') {
        std::string key;
        if (!ParseJsonString(json, position, key)) {
            return false;
        }
        SkipWhitespace(json, position);
        if (position >= json.size() || json[position++] != ':') {
            return false;
        }
        SkipWhitespace(json, position);

        if (key == "message" || key == "title") {
            std::string value;
            if (!ParseJsonString(json, position, value)) {
                return false;
            }
            if (key == "message") {
                message = std::move(value);
                hasMessage = true;
            } else {
                title = std::move(value);
            }
        } else if (!SkipJsonValue(json, position, 0)) {
            return false;
        }

        SkipWhitespace(json, position);
        if (position < json.size() && json[position] == ',') {
            ++position;
            SkipWhitespace(json, position);
        } else {
            break;
        }
    }

    if (position >= json.size() || json[position++] != '}') {
        return false;
    }
    SkipWhitespace(json, position);
    return hasMessage && position == json.size() && !message.empty();
}

bool ToWide(const std::string& utf8, std::wstring& wide) {
    if (utf8.empty()) {
        wide.clear();
        return true;
    }
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                           static_cast<int>(utf8.size()), nullptr, 0);
    if (length <= 0) {
        return false;
    }
    wide.resize(static_cast<std::size_t>(length));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                               static_cast<int>(utf8.size()), wide.data(), length) == length;
}

bool ParseContentLength(const std::string& headers, std::size_t& length) {
    std::size_t lineStart = headers.find("\r\n");
    if (lineStart == std::string::npos) {
        return false;
    }
    lineStart += 2;
    while (lineStart < headers.size()) {
        const std::size_t lineEnd = headers.find("\r\n", lineStart);
        const std::size_t effectiveLineEnd =
            lineEnd == std::string::npos ? headers.size() : lineEnd;
        if (effectiveLineEnd == lineStart) {
            break;
        }
        const std::string line = headers.substr(lineStart, effectiveLineEnd - lineStart);
        const std::size_t colon = line.find(':');
        if (colon != std::string::npos &&
            LowerAscii(line.substr(0, colon)) == "content-length") {
            const std::string value = line.substr(colon + 1);
            const auto first = value.find_first_not_of(" \t");
            if (first == std::string::npos) {
                return false;
            }
            const auto last = value.find_last_not_of(" \t");
            const std::string number = value.substr(first, last - first + 1);
            std::size_t parsed = 0;
            const auto result = std::from_chars(number.data(), number.data() + number.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != number.data() + number.size()) {
                return false;
            }
            length = parsed;
            return true;
        }
        if (lineEnd == std::string::npos) {
            break;
        }
        lineStart = lineEnd + 2;
    }
    return false;
}

bool ReadHeader(const std::string& headers, const std::string& name, std::string& value) {
    std::size_t lineStart = headers.find("\r\n");
    if (lineStart == std::string::npos) {
        return false;
    }
    lineStart += 2;
    while (lineStart < headers.size()) {
        const std::size_t lineEnd = headers.find("\r\n", lineStart);
        const std::size_t effectiveLineEnd =
            lineEnd == std::string::npos ? headers.size() : lineEnd;
        if (effectiveLineEnd == lineStart) {
            break;
        }
        const std::string line = headers.substr(lineStart, effectiveLineEnd - lineStart);
        const std::size_t colon = line.find(':');
        if (colon != std::string::npos && LowerAscii(line.substr(0, colon)) == LowerAscii(name)) {
            const auto first = line.find_first_not_of(" \t", colon + 1);
            if (first == std::string::npos) {
                return false;
            }
            const auto last = line.find_last_not_of(" \t");
            value = line.substr(first, last - first + 1);
            return true;
        }
        if (lineEnd == std::string::npos) {
            break;
        }
        lineStart = lineEnd + 2;
    }
    return false;
}

bool IsHexToken(const std::string& token) {
    if (token.size() != kAgentTokenLength) {
        return false;
    }
    return std::all_of(token.begin(), token.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

bool ConstantTimeEquals(const std::string& left, const std::string& right) {
    std::size_t difference = left.size() ^ right.size();
    for (std::size_t index = 0; index < kAgentTokenLength; ++index) {
        const unsigned char a = index < left.size() ? static_cast<unsigned char>(left[index]) : 0;
        const unsigned char b = index < right.size() ? static_cast<unsigned char>(right[index]) : 0;
        difference |= a ^ b;
    }
    return difference == 0;
}

bool IsAuthorizedTermination(const std::string& headers) {
    std::array<char, kAgentTokenLength + 1> configuredToken{};
    const DWORD length = GetEnvironmentVariableA(
        "SENTINEL_AGENT_TOKEN", configuredToken.data(),
        static_cast<DWORD>(configuredToken.size()));
    if (length != kAgentTokenLength) {
        return false;
    }
    const std::string expected(configuredToken.data(), length);
    if (!IsHexToken(expected)) {
        return false;
    }
    std::string supplied;
    return ReadHeader(headers, "X-Agent-Token", supplied) &&
           IsHexToken(supplied) && ConstantTimeEquals(expected, supplied);
}

bool ExtractTerminateTarget(const std::string& json, DWORD& pid, std::string& appName) {
    std::size_t position = 0;
    SkipWhitespace(json, position);
    if (position >= json.size() || json[position++] != '{') {
        return false;
    }

    bool hasPID = false;
    bool hasAppName = false;
    SkipWhitespace(json, position);
    while (position < json.size() && json[position] != '}') {
        std::string key;
        if (!ParseJsonString(json, position, key)) {
            return false;
        }
        SkipWhitespace(json, position);
        if (position >= json.size() || json[position++] != ':') {
            return false;
        }
        SkipWhitespace(json, position);

        if (key == "pid" && !hasPID) {
            const std::size_t start = position;
            while (position < json.size() && json[position] >= '0' && json[position] <= '9') {
                ++position;
            }
            std::uint32_t parsedPID = 0;
            const auto result =
                std::from_chars(json.data() + start, json.data() + position, parsedPID);
            if (start == position || result.ec != std::errc{} ||
                result.ptr != json.data() + position || parsedPID <= 4) {
                return false;
            }
            pid = parsedPID;
            hasPID = true;
        } else if (key == "app_name" && !hasAppName) {
            if (!ParseJsonString(json, position, appName) || appName.empty() ||
                appName.size() > 260 || appName.find_first_of("/\\:") != std::string::npos) {
                return false;
            }
            hasAppName = true;
        } else {
            return false;
        }

        SkipWhitespace(json, position);
        if (position < json.size() && json[position] == ',') {
            ++position;
            SkipWhitespace(json, position);
        } else {
            break;
        }
    }

    if (position >= json.size() || json[position++] != '}') {
        return false;
    }
    SkipWhitespace(json, position);
    return hasPID && hasAppName && position == json.size();
}

bool IsProtectedWindowsPath(const std::wstring& imagePath) {
    std::array<wchar_t, MAX_PATH + 1> windowsDirectory{};
    const UINT length = GetWindowsDirectoryW(
        windowsDirectory.data(), static_cast<UINT>(windowsDirectory.size()));
    if (length == 0 || length >= windowsDirectory.size()) {
        return true;
    }
    std::wstring prefix(windowsDirectory.data(), length);
    if (!prefix.empty() && prefix.back() != L'\\' && prefix.back() != L'/') {
        prefix.push_back(L'\\');
    }
    if (imagePath.size() < prefix.size() ||
        _wcsnicmp(imagePath.c_str(), prefix.c_str(), prefix.size()) != 0) {
        return false;
    }
    return true;
}
// Add this helper function to the anonymous namespace:
bool EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }

    LUID luid{};
    // Use L"SeDebugPrivilege" directly instead of SE_DEBUG_NAME:
    if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        CloseHandle(token);
        return false;
    }

    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    const BOOL adjusted = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
    const DWORD error = GetLastError();
    CloseHandle(token);

    return adjusted != FALSE && error == ERROR_SUCCESS;
}



enum class TerminateResult {
    terminated,
    unavailable,
    mismatch,
    protectedProcess,
    failed,
};

TerminateResult TerminateTarget(DWORD pid, const std::string& requestedName) {
    if (pid <= 4 || pid == GetCurrentProcessId()) {
        return TerminateResult::protectedProcess;
    }
    EnableDebugPrivilege();

    std::wstring expectedName;
    if (!ToWide(requestedName, expectedName)) {
        return TerminateResult::mismatch;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                                 FALSE, pid);
    if (process == nullptr) {
        return GetLastError() == ERROR_ACCESS_DENIED ? TerminateResult::protectedProcess
                                                     : TerminateResult::unavailable;
    }

    std::array<wchar_t, 32768> imagePath{};
    DWORD imagePathLength = static_cast<DWORD>(imagePath.size());
    if (!QueryFullProcessImageNameW(process, 0, imagePath.data(), &imagePathLength)) {
        CloseHandle(process);
        return TerminateResult::unavailable;
    }
    std::wstring fullPath(imagePath.data(), imagePathLength);
    if (IsProtectedWindowsPath(fullPath)) {
        CloseHandle(process);
        return TerminateResult::protectedProcess;
    }

    const auto separator = fullPath.find_last_of(L"\\/");
    const std::wstring actualName = separator == std::wstring::npos
        ? fullPath
        : fullPath.substr(separator + 1);
    if (_wcsicmp(actualName.c_str(), expectedName.c_str()) != 0) {
        CloseHandle(process);
        return TerminateResult::mismatch;
    }

    const BOOL terminated = TerminateProcess(process, 1);
    const DWORD error = terminated ? ERROR_SUCCESS : GetLastError();
    if (terminated) {
        WaitForSingleObject(process, 3000);
    }
    CloseHandle(process);
    if (terminated) {
        return TerminateResult::terminated;
    }
    return error == ERROR_ACCESS_DENIED ? TerminateResult::protectedProcess
                                        : TerminateResult::failed;
}

const char* ReasonPhrase(unsigned int status) {
    switch (status) {
        case 200:
            return "OK";
        case 202:
            return "Accepted";
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 409:
            return "Conflict";
        case 413:
            return "Payload Too Large";
        case 429:
            return "Too Many Requests";
        case 503:
            return "Service Unavailable";
        case 500:
        default:
            return "Internal Server Error";
    }
}

enum class Route {
    Alert,
    Terminate,
    Control,
    Blacklist,
};

bool TryParseRoute(const std::string& firstLine, Route& route) {
    if (firstLine == "POST /alert HTTP/1.1" || firstLine == "POST /alert HTTP/1.0") {
        route = Route::Alert;
        return true;
    }
    if (firstLine == "POST /terminate HTTP/1.1" ||
        firstLine == "POST /terminate HTTP/1.0") {
        route = Route::Terminate;
        return true;
    }
    if (firstLine == "POST /control HTTP/1.1" ||
        firstLine == "POST /control HTTP/1.0") {
        route = Route::Control;
        return true;
    }
    if (firstLine == "POST /blacklist HTTP/1.1" ||
        firstLine == "POST /blacklist HTTP/1.0") {
        route = Route::Blacklist;
        return true;
    }
    return false;
}

bool ReadUInt32(const JsonValue* value, std::uint32_t& output) {
    if (value == nullptr) {
        return false;
    }
    if (!value->IsNumber()) {
        return false;
    }
    const double number = value->number;
    if (number < 0.0 || number > 4294967295.0 || std::floor(number) != number) {
        return false;
    }
    output = static_cast<std::uint32_t>(number);
    return true;
}

bool ParseControlCommand(const std::string& body, ProcessControlCommand& command) {
    JsonValue root;
    if (!ParseJson(body, root) || !root.IsObject()) {
        return false;
    }
    const JsonValue* action = root.Find("action");
    if (action == nullptr || !action->IsString() || action->string.empty() ||
        action->string.size() > 32) {
        return false;
    }
    command.action = action->string;

    const JsonValue* pid = root.Find("pid");
    if (pid != nullptr) {
        if (!pid->IsNumber()) {
            return false;
        }
        if (pid->number != 0.0 && !ReadUInt32(pid, command.pid)) {
            return false;
        }
    }

    if (const JsonValue* appName = root.Find("app_name")) {
        if (!appName->IsString() || appName->string.size() > 260 ||
            appName->string.find_first_of("/\\:") != std::string::npos) {
            return false;
        }
        command.app_name = appName->string;
    }

    if (const JsonValue* approvalId = root.Find("approval_id")) {
        if (!approvalId->IsString() || approvalId->string.size() > 128) {
            return false;
        }
        command.approval_id = approvalId->string;
    }
    return true;
}

bool ParseBlacklistSync(const std::string& body, BlacklistSync& blacklist) {
    JsonValue root;
    if (!ParseJson(body, root) || !root.IsObject()) {
        return false;
    }
    if (const JsonValue* version = root.Find("version")) {
        if (!version->IsString()) {
            return false;
        }
        blacklist.version = version->string;
    }
    if (const JsonValue* updatedAt = root.Find("updated_at")) {
        if (!updatedAt->IsString()) {
            return false;
        }
        blacklist.updated_at = updatedAt->string;
    }
    if (const JsonValue* domains = root.Find("domains")) {
        if (!domains->IsArray()) {
            return false;
        }
        for (const auto& entry : domains->array) {
            if (!entry.IsString() || entry.string.size() > 253) {
                return false;
            }
            blacklist.domains.push_back(entry.string);
        }
    }
    if (const JsonValue* ips = root.Find("ips")) {
        if (!ips->IsArray()) {
            return false;
        }
        for (const auto& entry : ips->array) {
            if (!entry.IsString() || entry.string.size() > 45) {
                return false;
            }
            blacklist.ips.push_back(entry.string);
        }
    }
    if (const JsonValue* ports = root.Find("blocked_ports")) {
        if (!ports->IsArray()) {
            return false;
        }
        for (const auto& entry : ports->array) {
            if (!entry.IsNumber() || entry.number < 0.0 || entry.number > 65535.0 ||
                std::floor(entry.number) != entry.number) {
                return false;
            }
            blacklist.blocked_ports.push_back(static_cast<std::uint16_t>(entry.number));
        }
    }
    if (const JsonValue* hashes = root.Find("whitelisted_hashes")) {
        if (!hashes->IsArray()) {
            return false;
        }
        for (const auto& entry : hashes->array) {
            if (!entry.IsString() || entry.string.size() != 64) {
                return false;
            }
            std::string hash;
            hash.reserve(64);
            for (const char ch : entry.string) {
                if (ch >= 'A' && ch <= 'F') {
                    hash.push_back(static_cast<char>(ch - 'A' + 'a'));
                } else if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
                    hash.push_back(ch);
                } else {
                    return false;
                }
            }
            blacklist.whitelisted_hashes.push_back(std::move(hash));
        }
    }
    return true;
}

void SendResponse(SOCKET client, unsigned int status, const char* reason) {
    const std::string response =
        "HTTP/1.1 " + std::to_string(status) + " " + reason +
        "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    std::size_t sent = 0;
    while (sent < response.size()) {
        const int count = send(client, response.data() + sent,
                               static_cast<int>(response.size() - sent), 0);
        if (count <= 0) {
            return;
        }
        sent += static_cast<std::size_t>(count);
    }
}

bool ShowAlert(const std::string& messageUtf8, const std::string& titleUtf8) {
    unsigned int active = g_activeAlertWindows.load();
    do {
        if (active >= kMaxAlertWindows) {
            return false;
        }
    } while (!g_activeAlertWindows.compare_exchange_weak(active, active + 1));

    try {
        std::thread([messageUtf8, titleUtf8] {
            struct CounterGuard {
                ~CounterGuard() {
                    g_activeAlertWindows.fetch_sub(1);
                }
            } guard;

            std::wstring message;
            std::wstring title;
            if (ToWide(messageUtf8, message) && ToWide(titleUtf8, title)) {
                MessageBoxW(nullptr, message.c_str(),
                            title.empty() ? L"Suspicious Activity Alert" : title.c_str(),
                            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
            }
        }).detach();
    } catch (const std::exception&) {
        g_activeAlertWindows.fetch_sub(1);
        return false;
    }
    return true;
}

}  // namespace

AlertServer::~AlertServer() {
    Stop();
}

bool AlertServer::Start() {
    if (running_) {
        return true;
    }

    listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener_ == INVALID_SOCKET) {
        std::cerr << "Could not create socket for alert listener.\n";
        return false;
    }

    BOOL exclusive = TRUE;
    setsockopt(listener_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(9090);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ==
            SOCKET_ERROR ||
        listen(listener_, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "Could not bind alert listener to 127.0.0.1:9090 (Winsock error code "
                  << WSAGetLastError() << ").\n";
        closesocket(listener_);
        listener_ = INVALID_SOCKET;
        return false;
    }

    running_ = true;
    try {
        serverThread_ = std::thread(&AlertServer::Serve, this);
    } catch (const std::exception& error) {
        running_ = false;
        closesocket(listener_);
        listener_ = INVALID_SOCKET;
        std::cerr << "Could not start alert listener thread: " << error.what() << '\n';
        return false;
    }
    return true;
}

void AlertServer::Stop() {
    running_ = false;
    if (serverThread_.joinable()) {
        serverThread_.join();
    }
    if (listener_ != INVALID_SOCKET) {
        closesocket(listener_);
        listener_ = INVALID_SOCKET;
    }
}

void AlertServer::Serve() {
    const SOCKET server = listener_;
    while (running_) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(server, &readSet);
        timeval timeout{};
        timeout.tv_sec = 1;
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready == 0) {
            continue;
        }
        if (ready == SOCKET_ERROR) {
            if (running_) {
                std::cerr << "Alert listener select failed: " << WSAGetLastError() << '\n';
            }
            break;
        }

        SOCKET client = accept(server, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            if (running_) {
                std::cerr << "Could not accept alert connection: " << WSAGetLastError() << '\n';
            }
            continue;
        }
        HandleClient(client);
    }
}

void AlertServer::HandleClient(SOCKET client) {
    SocketCloser closeClient{client};
    DWORD timeoutMs = 2500;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

    std::string request;
    request.reserve(2048);
    std::size_t bodyStart = std::string::npos;
    std::size_t bodyLength = 0;
    std::array<char, 2048> buffer{};

    while (request.size() <= kMaxRequestBytes) {
        const int received = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
        if (received <= 0) {
            SendResponse(client, 400, "Bad Request");
            return;
        }
        request.append(buffer.data(), static_cast<std::size_t>(received));

        if (bodyStart == std::string::npos) {
            const std::size_t headerEnd = request.find("\r\n\r\n");
            if (headerEnd == std::string::npos) {
                continue;
            }

            const std::string firstLine = request.substr(0, request.find("\r\n"));
            Route route = Route::Alert;
            if (!TryParseRoute(firstLine, route)) {
                SendResponse(client, 404, "Not Found");
                return;
            }
            if (route != Route::Alert &&
                !IsAuthorizedTermination(request.substr(0, headerEnd))) {
                SendResponse(client, 401, "Unauthorized");
                return;
            }
            if (!ParseContentLength(request.substr(0, headerEnd), bodyLength) ||
                bodyLength > kMaxRequestBytes) {
                SendResponse(client, 400, "Bad Request");
                return;
            }
            bodyStart = headerEnd + 4;
        }

        if (request.size() >= bodyStart + bodyLength) {
            break;
        }
    }

    if (bodyStart == std::string::npos || request.size() < bodyStart + bodyLength) {
        SendResponse(client, 413, "Payload Too Large");
        return;
    }

    const std::string body = request.substr(bodyStart, bodyLength);
    const std::string firstLine = request.substr(0, request.find("\r\n"));
    Route route = Route::Alert;
    if (!TryParseRoute(firstLine, route)) {
        SendResponse(client, 404, "Not Found");
        return;
    }
    if (route == Route::Control) {
        ProcessControlCommand command;
        if (!ParseControlCommand(body, command)) {
            SendResponse(client, 400, "Bad Request");
            return;
        }
        if (!controlHandler_) {
            SendResponse(client, 503, "Service Unavailable");
            return;
        }
        unsigned int status = 200;
        controlHandler_(command, status);
        if (status < 100 || status > 599) {
            status = 500;
        }
        SendResponse(client, status, ReasonPhrase(status));
        return;
    }
    if (route == Route::Blacklist) {
        BlacklistSync blacklist;
        if (!ParseBlacklistSync(body, blacklist)) {
            SendResponse(client, 400, "Bad Request");
            return;
        }
        if (!blacklistHandler_ || !blacklistHandler_(blacklist)) {
            SendResponse(client, 500, "Internal Server Error");
            return;
        }
        SendResponse(client, 200, "OK");
        return;
    }
    if (route == Route::Terminate) {
        DWORD pid = 0;
        std::string appName;
        if (!ExtractTerminateTarget(body, pid, appName)) {
            SendResponse(client, 400, "Bad Request");
            return;
        }
        switch (TerminateTarget(pid, appName)) {
            case TerminateResult::terminated:
                SendResponse(client, 200, "OK");
                return;
            case TerminateResult::unavailable:
                SendResponse(client, 404, "Not Found");
                return;
            case TerminateResult::mismatch:
                SendResponse(client, 409, "Conflict");
                return;
            case TerminateResult::failed:
                SendResponse(client, 500, "Internal Server Error");
                return;
            case TerminateResult::protectedProcess:
    std::cerr << "PID " << pid << " korumali (" << GetLastError() << ")\n";
    SendResponse(client, 403, "Forbidden");
    return;
        }
    }

    std::string message;
    std::string title;
    if (!ExtractAlertText(body, message, title)) {
        SendResponse(client, 400, "Bad Request");
        return;
    }
    if (!ShowAlert(message, title)) {
        SendResponse(client, 429, "Too Many Requests");
        return;
    }
    SendResponse(client, 202, "Accepted");
}

void AlertServer::SetControlHandler(ControlHandler handler) {
    controlHandler_ = std::move(handler);
}

void AlertServer::SetBlacklistHandler(BlacklistHandler handler) {
    blacklistHandler_ = std::move(handler);
}

}  // namespace monitor

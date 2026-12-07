#include "monitor/alert_server.hpp"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <utility>

namespace monitor {
namespace {

constexpr std::size_t kMaxRequestBytes = 32 * 1024;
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
        if (lineEnd == std::string::npos || lineEnd == lineStart) {
            break;
        }
        const std::string line = headers.substr(lineStart, lineEnd - lineStart);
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
        lineStart = lineEnd + 2;
    }
    return false;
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
                            title.empty() ? L"Supheli Aktivite Uyarisi" : title.c_str(),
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
        std::cerr << "Uyari dinleyicisi icin socket olusturulamadi.\n";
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
        std::cerr << "Uyari dinleyicisi 127.0.0.1:9090 adresine baglanamadi (Winsock hata kodu "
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
        std::cerr << "Uyari dinleyicisi thread'i baslatilamadi: " << error.what() << '\n';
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
                std::cerr << "Uyari dinleyicisi select hatasi: " << WSAGetLastError() << '\n';
            }
            break;
        }

        SOCKET client = accept(server, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            if (running_) {
                std::cerr << "Uyari baglantisi kabul edilemedi: " << WSAGetLastError() << '\n';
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
            if (firstLine != "POST /alert HTTP/1.1" &&
                firstLine != "POST /alert HTTP/1.0") {
                SendResponse(client, 404, "Not Found");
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

}  // namespace monitor

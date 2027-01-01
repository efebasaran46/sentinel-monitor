#include "monitor/agent_config.hpp"

#include <Windows.h>
#include <wincrypt.h>

#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace monitor {
namespace {

constexpr std::size_t kAgentTokenLength = 64;
constexpr std::size_t kMaxConfigBytes = 64 * 1024;

std::string Base64Decode(const std::string& input) {
    static const signed char kInvalid = -1;
    static const std::array<signed char, 256> table = [] {
        std::array<signed char, 256> values{};
        values.fill(kInvalid);
        const std::string alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (std::size_t index = 0; index < alphabet.size(); ++index) {
            values[static_cast<unsigned char>(alphabet[index])] =
                static_cast<signed char>(index);
        }
        return values;
    }();

    std::string output;
    output.reserve((input.size() * 3) / 4);
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (const unsigned char character : input) {
        if (character == ' ' || character == '\t' || character == '\r' ||
            character == '\n') {
            continue;
        }
        if (character == '=') {
            break;
        }
        const signed char value = table[character];
        if (value == kInvalid) {
            return {};
        }
        accumulator = (accumulator << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            output.push_back(static_cast<char>((accumulator >> bits) & 0xff));
        }
    }
    return output;
}

std::optional<std::string> ParseJsonStringValue(const std::string& json,
                                                const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t position = 0;
    while ((position = json.find(needle, position)) != std::string::npos) {
        position += needle.size();
        while (position < json.size() &&
               (json[position] == ' ' || json[position] == '\t' ||
                json[position] == '\r' || json[position] == '\n')) {
            ++position;
        }
        if (position >= json.size() || json[position] != ':') {
            continue;
        }
        ++position;
        while (position < json.size() &&
               (json[position] == ' ' || json[position] == '\t' ||
                json[position] == '\r' || json[position] == '\n')) {
            ++position;
        }
        if (position >= json.size() || json[position] != '"') {
            continue;
        }
        ++position;
        std::string value;
        while (position < json.size()) {
            const char character = json[position++];
            if (character == '"') {
                return value;
            }
            if (character == '\\' && position < json.size()) {
                const char escaped = json[position++];
                switch (escaped) {
                    case '"':
                    case '\\':
                    case '/':
                        value.push_back(escaped);
                        break;
                    case 'b':
                        value.push_back('\b');
                        break;
                    case 'f':
                        value.push_back('\f');
                        break;
                    case 'n':
                        value.push_back('\n');
                        break;
                    case 'r':
                        value.push_back('\r');
                        break;
                    case 't':
                        value.push_back('\t');
                        break;
                    default:
                        return std::nullopt;
                }
                continue;
            }
            value.push_back(character);
        }
        return std::nullopt;
    }
    return std::nullopt;
}

std::wstring LocalAppDataDirectory() {
    std::array<wchar_t, 32768> buffer{};
    const DWORD length = GetEnvironmentVariableW(
        L"LOCALAPPDATA", buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return {};
    }
    return std::wstring(buffer.data(), length);
}

std::optional<std::string> ReadConfigFile() {
    const std::wstring base = LocalAppDataDirectory();
    if (base.empty()) {
        return std::nullopt;
    }
    const std::wstring path = base + L"\\SentinelEDR\\config.dat";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    std::string contents;
    contents.resize(kMaxConfigBytes);
    DWORD read = 0;
    const BOOL ok = ReadFile(file, contents.data(), static_cast<DWORD>(contents.size()),
                             &read, nullptr);
    CloseHandle(file);
    if (!ok || read == 0) {
        return std::nullopt;
    }
    contents.resize(read);
    return contents;
}

std::optional<std::string> ReadTokenFromDpapiConfig() {
    const auto fileContents = ReadConfigFile();
    if (!fileContents.has_value()) {
        return std::nullopt;
    }
    const std::string decoded = Base64Decode(*fileContents);
    if (decoded.empty()) {
        return std::nullopt;
    }

    DATA_BLOB encrypted{};
    encrypted.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(decoded.data()));
    encrypted.cbData = static_cast<DWORD>(decoded.size());
    DATA_BLOB plain{};
    if (!CryptUnprotectData(&encrypted, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
        return std::nullopt;
    }
    std::string json(reinterpret_cast<const char*>(plain.pbData), plain.cbData);
    if (plain.pbData != nullptr) {
        LocalFree(plain.pbData);
    }

    const auto token = ParseJsonStringValue(json, "agent_token");
    if (!token.has_value() || !IsValidAgentToken(*token)) {
        return std::nullopt;
    }
    return token;
}

std::optional<std::string> ReadEnvironmentToken() {
    std::array<char, 256> buffer{};
    const DWORD length = GetEnvironmentVariableA(
        "SENTINEL_AGENT_TOKEN", buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return std::nullopt;
    }
    std::string token(buffer.data(), length);
    if (!IsValidAgentToken(token)) {
        return std::nullopt;
    }
    return token;
}

const std::string& CachedToken() {
    static std::once_flag once;
    static std::string token;
    std::call_once(once, [] {
        if (auto fromEnvironment = ReadEnvironmentToken()) {
            token = std::move(*fromEnvironment);
            return;
        }
        if (auto fromConfig = ReadTokenFromDpapiConfig()) {
            token = std::move(*fromConfig);
        }
    });
    return token;
}

}  // namespace

bool IsValidAgentToken(const std::string& token) {
    if (token.size() != kAgentTokenLength) {
        return false;
    }
    for (const unsigned char character : token) {
        if (std::isxdigit(character) == 0) {
            return false;
        }
    }
    return true;
}

std::string ResolveAgentToken() {
    if (auto fromEnvironment = ReadEnvironmentToken()) {
        return *fromEnvironment;
    }
    if (auto fromConfig = ReadTokenFromDpapiConfig()) {
        return *fromConfig;
    }
    return {};
}

bool HasAgentToken() {
    return !CachedToken().empty();
}

std::string GetAgentToken() {
    return CachedToken();
}

}  // namespace monitor

#include "monitor/json.hpp"

#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>

namespace monitor {
namespace {

constexpr int kMaxDepth = 64;

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    bool Parse(JsonValue& output, std::string* error) {
        SkipWhitespace();
        if (!ParseValue(output, 0)) {
            if (error != nullptr) {
                *error = error_;
            }
            return false;
        }
        SkipWhitespace();
        if (position_ != text_.size()) {
            Fail("unexpected trailing characters");
            if (error != nullptr) {
                *error = error_;
            }
            return false;
        }
        return true;
    }

private:
    void Fail(const char* message) {
        if (error_.empty()) {
            error_ = message;
        }
    }

    void SkipWhitespace() {
        while (position_ < text_.size() &&
               (text_[position_] == ' ' || text_[position_] == '\t' ||
                text_[position_] == '\r' || text_[position_] == '\n')) {
            ++position_;
        }
    }

    bool ParseValue(JsonValue& output, int depth) {
        if (depth > kMaxDepth) {
            Fail("maximum depth exceeded");
            return false;
        }
        SkipWhitespace();
        if (position_ >= text_.size()) {
            Fail("unexpected end of JSON");
            return false;
        }
        const char ch = text_[position_];
        if (ch == '{') {
            return ParseObject(output, depth);
        }
        if (ch == '[') {
            return ParseArray(output, depth);
        }
        if (ch == '"') {
            output.type = JsonValue::Type::String;
            return ParseString(output.string);
        }
        if (ch == 't' && text_.compare(position_, 4, "true") == 0) {
            position_ += 4;
            output.type = JsonValue::Type::Bool;
            output.boolean = true;
            return true;
        }
        if (ch == 'f' && text_.compare(position_, 5, "false") == 0) {
            position_ += 5;
            output.type = JsonValue::Type::Bool;
            output.boolean = false;
            return true;
        }
        if (ch == 'n' && text_.compare(position_, 4, "null") == 0) {
            position_ += 4;
            output.type = JsonValue::Type::Null;
            return true;
        }
        if (ch == '-' || std::isdigit(static_cast<unsigned char>(ch))) {
            return ParseNumber(output);
        }
        Fail("invalid JSON value");
        return false;
    }

    bool ParseObject(JsonValue& output, int depth) {
        output.type = JsonValue::Type::Object;
        output.object.clear();
        ++position_;
        SkipWhitespace();
        if (position_ < text_.size() && text_[position_] == '}') {
            ++position_;
            return true;
        }
        while (position_ < text_.size()) {
            SkipWhitespace();
            if (position_ >= text_.size() || text_[position_] != '"') {
                Fail("expected object key");
                return false;
            }
            std::string key;
            if (!ParseString(key)) {
                return false;
            }
            SkipWhitespace();
            if (position_ >= text_.size() || text_[position_] != ':') {
                Fail("expected ':' after object key");
                return false;
            }
            ++position_;
            JsonValue value;
            if (!ParseValue(value, depth + 1)) {
                return false;
            }
            output.object[std::move(key)] = std::move(value);
            SkipWhitespace();
            if (position_ >= text_.size()) {
                Fail("unterminated object");
                return false;
            }
            if (text_[position_] == '}') {
                ++position_;
                return true;
            }
            if (text_[position_] != ',') {
                Fail("expected ',' or '}' in object");
                return false;
            }
            ++position_;
        }
        Fail("unterminated object");
        return false;
    }

    bool ParseArray(JsonValue& output, int depth) {
        output.type = JsonValue::Type::Array;
        output.array.clear();
        ++position_;
        SkipWhitespace();
        if (position_ < text_.size() && text_[position_] == ']') {
            ++position_;
            return true;
        }
        while (position_ < text_.size()) {
            JsonValue value;
            if (!ParseValue(value, depth + 1)) {
                return false;
            }
            output.array.push_back(std::move(value));
            SkipWhitespace();
            if (position_ >= text_.size()) {
                Fail("unterminated array");
                return false;
            }
            if (text_[position_] == ']') {
                ++position_;
                return true;
            }
            if (text_[position_] != ',') {
                Fail("expected ',' or ']' in array");
                return false;
            }
            ++position_;
        }
        Fail("unterminated array");
        return false;
    }

    bool ParseNumber(JsonValue& output) {
        const std::size_t start = position_;
        if (text_[position_] == '-') {
            ++position_;
        }
        if (position_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[position_]))) {
            Fail("invalid number");
            return false;
        }
        if (text_[position_] == '0') {
            ++position_;
        } else {
            while (position_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                ++position_;
            }
        }
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            if (position_ >= text_.size() ||
                !std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                Fail("invalid number");
                return false;
            }
            while (position_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                ++position_;
            }
        }
        if (position_ < text_.size() &&
            (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() &&
                (text_[position_] == '+' || text_[position_] == '-')) {
                ++position_;
            }
            if (position_ >= text_.size() ||
                !std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                Fail("invalid number exponent");
                return false;
            }
            while (position_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                ++position_;
            }
        }
        const std::string token = text_.substr(start, position_ - start);
        char* end = nullptr;
        errno = 0;
        const double value = std::strtod(token.c_str(), &end);
        if (errno != 0 || end != token.c_str() + token.size() || !std::isfinite(value)) {
            Fail("number out of range");
            return false;
        }
        output.type = JsonValue::Type::Number;
        output.number = value;
        return true;
    }

    bool ParseString(std::string& output) {
        if (position_ >= text_.size() || text_[position_] != '"') {
            Fail("expected string");
            return false;
        }
        ++position_;
        output.clear();
        while (position_ < text_.size()) {
            const unsigned char ch = static_cast<unsigned char>(text_[position_++]);
            if (ch == '"') {
                return true;
            }
            if (ch < 0x20) {
                Fail("control character in string");
                return false;
            }
            if (ch != '\\') {
                output.push_back(static_cast<char>(ch));
                continue;
            }
            if (position_ >= text_.size()) {
                Fail("unterminated escape sequence");
                return false;
            }
            const char escape = text_[position_++];
            switch (escape) {
                case '"':
                    output.push_back('"');
                    break;
                case '\\':
                    output.push_back('\\');
                    break;
                case '/':
                    output.push_back('/');
                    break;
                case 'b':
                    output.push_back('\b');
                    break;
                case 'f':
                    output.push_back('\f');
                    break;
                case 'n':
                    output.push_back('\n');
                    break;
                case 'r':
                    output.push_back('\r');
                    break;
                case 't':
                    output.push_back('\t');
                    break;
                case 'u': {
                    std::uint32_t codePoint = 0;
                    if (!ParseHex4(codePoint)) {
                        return false;
                    }
                    if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
                        if (position_ + 1 >= text_.size() || text_[position_] != '\\' ||
                            text_[position_ + 1] != 'u') {
                            Fail("unpaired surrogate");
                            return false;
                        }
                        position_ += 2;
                        std::uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xdc00 || low > 0xdfff) {
                            Fail("invalid low surrogate");
                            return false;
                        }
                        codePoint = 0x10000 + ((codePoint - 0xd800) << 10) + (low - 0xdc00);
                    } else if (codePoint >= 0xdc00 && codePoint <= 0xdfff) {
                        Fail("unpaired surrogate");
                        return false;
                    }
                    AppendUtf8(output, codePoint);
                    break;
                }
                default:
                    Fail("invalid escape sequence");
                    return false;
            }
        }
        Fail("unterminated string");
        return false;
    }

    bool ParseHex4(std::uint32_t& value) {
        if (position_ + 4 > text_.size()) {
            Fail("short unicode escape");
            return false;
        }
        value = 0;
        for (int index = 0; index < 4; ++index) {
            const char ch = text_[position_++];
            value <<= 4;
            if (ch >= '0' && ch <= '9') {
                value |= static_cast<std::uint32_t>(ch - '0');
            } else if (ch >= 'a' && ch <= 'f') {
                value |= static_cast<std::uint32_t>(ch - 'a' + 10);
            } else if (ch >= 'A' && ch <= 'F') {
                value |= static_cast<std::uint32_t>(ch - 'A' + 10);
            } else {
                Fail("invalid unicode escape");
                return false;
            }
        }
        return true;
    }

    static void AppendUtf8(std::string& output, std::uint32_t codePoint) {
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

    const std::string& text_;
    std::size_t position_{0};
    std::string error_;
};

}  // namespace

const JsonValue* JsonValue::Find(const std::string& key) const {
    if (type != Type::Object) {
        return nullptr;
    }
    const auto it = object.find(key);
    return it == object.end() ? nullptr : &it->second;
}

bool ParseJson(const std::string& text, JsonValue& result, std::string* error) {
    result = JsonValue{};
    Parser parser(text);
    return parser.Parse(result, error);
}

}  // namespace monitor

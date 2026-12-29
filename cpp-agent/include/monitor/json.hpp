#pragma once

#include <map>
#include <string>
#include <vector>

namespace monitor {

class JsonValue {
public:
    enum class Type {
        Null,
        Bool,
        Number,
        String,
        Array,
        Object,
    };

    Type type{Type::Null};
    bool boolean{};
    double number{};
    std::string string;
    std::vector<JsonValue> array;
    std::map<std::string, JsonValue> object;

    bool IsObject() const { return type == Type::Object; }
    bool IsArray() const { return type == Type::Array; }
    bool IsString() const { return type == Type::String; }
    bool IsNumber() const { return type == Type::Number; }
    bool IsBool() const { return type == Type::Bool; }
    const JsonValue* Find(const std::string& key) const;
};

bool ParseJson(const std::string& text, JsonValue& result, std::string* error = nullptr);

}  // namespace monitor

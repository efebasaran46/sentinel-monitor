#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace monitor {

enum class SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    Untrusted,
    VerificationError,
};

std::string SignatureStatusToString(SignatureStatus status);
SignatureStatus VerifyAuthenticode(const std::wstring& path);
std::string Sha256FileHex(const std::wstring& path);
std::vector<std::string> InspectPeHeaders(const std::wstring& path);
double ComputeShannonEntropy(const std::vector<unsigned char>& data);
double ComputeFileEntropy(const std::wstring& path, std::size_t maxBytes = 64 * 1024);
bool IsHighRiskExecutablePath(const std::wstring& path);
bool IsProtectedWindowsPath(const std::wstring& path);
std::string ToUtf8(const std::wstring& value);
std::wstring ToWide(const std::string& value);
std::string BaseNameUtf8(const std::wstring& path);
std::wstring BaseName(const std::wstring& path);

}  // namespace monitor

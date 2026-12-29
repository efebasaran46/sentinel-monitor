#include "monitor/file_inspection.hpp"

#include <Windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <winnt.h>
#include <wintrust.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace monitor {
namespace {

std::wstring ExpandEnvironment(const wchar_t* variable) {
    std::array<wchar_t, 32768> buffer{};
    const DWORD length = GetEnvironmentVariableW(variable, buffer.data(),
                                                 static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return {};
    }
    return std::wstring(buffer.data(), length);
}

std::wstring LowerPath(std::wstring path) {
    std::replace(path.begin(), path.end(), L'/', L'\\');
    while (!path.empty() && path.back() == L'\\') {
        path.pop_back();
    }
    std::transform(path.begin(), path.end(), path.begin(),
                   [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    return path;
}

bool HasPathPrefix(const std::wstring& path, const std::wstring& prefix) {
    if (prefix.empty() || path.size() < prefix.size()) {
        return false;
    }
    if (_wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0) {
        return false;
    }
    return path.size() == prefix.size() || path[prefix.size()] == L'\\';
}

struct FileHandle {
    HANDLE handle{INVALID_HANDLE_VALUE};
    ~FileHandle() {
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
    }
};

bool ReadFileAt(HANDLE file, std::uint64_t offset, void* buffer, std::size_t size,
                std::size_t& bytesRead) {
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        return false;
    }
    DWORD read = 0;
    if (!ReadFile(file, buffer, static_cast<DWORD>(size), &read, nullptr)) {
        return false;
    }
    bytesRead = static_cast<std::size_t>(read);
    return true;
}

std::string SectionName(const IMAGE_SECTION_HEADER& section) {
    const char* name = reinterpret_cast<const char*>(section.Name);
    std::size_t length = 0;
    while (length < IMAGE_SIZEOF_SHORT_NAME && name[length] != '\0') {
        ++length;
    }
    return std::string(name, length);
}

}  // namespace

std::string ToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                             static_cast<int>(value.size()), nullptr, 0,
                                             nullptr, nullptr);
    if (required <= 0) {
        return {};
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    const int converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                              static_cast<int>(value.size()), result.data(),
                                              required, nullptr, nullptr);
    return converted == required ? result : std::string{};
}

std::wstring ToWide(const std::string& value) {
    if (value.empty()) {
        return {};
    }
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                             static_cast<int>(value.size()), nullptr, 0);
    if (required <= 0) {
        return {};
    }
    std::wstring result(static_cast<std::size_t>(required), L'\0');
    const int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                              static_cast<int>(value.size()), result.data(),
                                              required);
    return converted == required ? result : std::wstring{};
}

std::wstring BaseName(const std::wstring& path) {
    const auto separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos ? path : path.substr(separator + 1);
}

std::string BaseNameUtf8(const std::wstring& path) {
    return ToUtf8(BaseName(path));
}

std::string SignatureStatusToString(SignatureStatus status) {
    switch (status) {
        case SignatureStatus::Valid:
            return "VALID";
        case SignatureStatus::Unsigned:
            return "UNSIGNED";
        case SignatureStatus::Invalid:
            return "INVALID";
        case SignatureStatus::Untrusted:
            return "UNTRUSTED";
        case SignatureStatus::VerificationError:
        default:
            return "VERIFICATION_ERROR";
    }
}

SignatureStatus VerifyAuthenticode(const std::wstring& path) {
    if (path.empty()) {
        return SignatureStatus::VerificationError;
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fileInfo;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &action, &data);

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &data);

    if (status == ERROR_SUCCESS) {
        return SignatureStatus::Valid;
    }
    if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN ||
        status == TRUST_E_PROVIDER_UNKNOWN) {
        return SignatureStatus::Unsigned;
    }
    if (status == TRUST_E_BAD_DIGEST || status == TRUST_E_EXPLICIT_DISTRUST) {
        return SignatureStatus::Invalid;
    }
    if (status == CERT_E_UNTRUSTEDROOT || status == CERT_E_CHAINING ||
        status == CERT_E_EXPIRED || status == CERT_E_REVOKED ||
        status == CERT_E_WRONG_USAGE) {
        return SignatureStatus::Untrusted;
    }
    return SignatureStatus::VerificationError;
}

std::string Sha256FileHex(const std::wstring& path) {
    FileHandle file;
    file.handle = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.handle == INVALID_HANDLE_VALUE) {
        return {};
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return {};
    }

    DWORD objectLength = 0;
    DWORD resultLength = 0;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength),
                          &resultLength, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return {};
    }

    std::vector<UCHAR> hashObject(objectLength);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(algorithm, &hash, hashObject.data(), objectLength, nullptr, 0, 0) !=
        0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return {};
    }

    std::array<unsigned char, 64 * 1024> buffer{};
    bool ok = true;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file.handle, buffer.data(), static_cast<DWORD>(buffer.size()), &read,
                      nullptr)) {
            ok = false;
            break;
        }
        if (read == 0) {
            break;
        }
        if (BCryptHashData(hash, buffer.data(), read, 0) != 0) {
            ok = false;
            break;
        }
    }

    std::array<UCHAR, 32> digest{};
    if (ok && BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        ok = false;
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) {
        return {};
    }

    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (const unsigned char byte : digest) {
        hex << std::setw(2) << static_cast<unsigned int>(byte);
    }
    return hex.str();
}

std::vector<std::string> InspectPeHeaders(const std::wstring& path) {
    std::vector<std::string> anomalies;
    FileHandle file;
    file.handle = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.handle == INVALID_HANDLE_VALUE) {
        return anomalies;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(file.handle, &fileSize) || fileSize.QuadPart <= 0) {
        anomalies.emplace_back("empty_or_unreadable_file");
        return anomalies;
    }

    IMAGE_DOS_HEADER dos{};
    std::size_t read = 0;
    if (!ReadFileAt(file.handle, 0, &dos, sizeof(dos), read) || read < sizeof(dos) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        anomalies.emplace_back("invalid_dos_header");
        return anomalies;
    }
    if (dos.e_lfanew <= 0 || static_cast<std::uint64_t>(dos.e_lfanew) + sizeof(DWORD) >=
                                 static_cast<std::uint64_t>(fileSize.QuadPart)) {
        anomalies.emplace_back("invalid_pe_offset");
        return anomalies;
    }

    const std::uint64_t ntOffset = static_cast<std::uint64_t>(dos.e_lfanew);
    DWORD signature = 0;
    if (!ReadFileAt(file.handle, ntOffset, &signature, sizeof(signature), read) ||
        read < sizeof(signature) || signature != IMAGE_NT_SIGNATURE) {
        anomalies.emplace_back("invalid_pe_signature");
        return anomalies;
    }

    IMAGE_FILE_HEADER fileHeader{};
    if (!ReadFileAt(file.handle, ntOffset + sizeof(DWORD), &fileHeader, sizeof(fileHeader),
                    read) ||
        read < sizeof(fileHeader)) {
        anomalies.emplace_back("truncated_pe_file_header");
        return anomalies;
    }
    if (fileHeader.NumberOfSections == 0 || fileHeader.NumberOfSections > 96) {
        anomalies.emplace_back("invalid_section_count");
    }
    if (fileHeader.SizeOfOptionalHeader < sizeof(WORD) ||
        fileHeader.SizeOfOptionalHeader > 4096) {
        anomalies.emplace_back("invalid_optional_header_size");
        return anomalies;
    }

    const std::uint64_t optionalOffset = ntOffset + sizeof(DWORD) + sizeof(fileHeader);
    WORD optionalMagic = 0;
    if (!ReadFileAt(file.handle, optionalOffset, &optionalMagic, sizeof(optionalMagic), read) ||
        read < sizeof(optionalMagic)) {
        anomalies.emplace_back("truncated_optional_header");
        return anomalies;
    }

    const bool is64 = optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    if (!is64 && optionalMagic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        anomalies.emplace_back("invalid_optional_header_magic");
        return anomalies;
    }

    std::uint32_t addressOfEntryPoint = 0;
    std::uint32_t sizeOfImage = 0;
    if (is64) {
        if (fileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
            anomalies.emplace_back("truncated_optional_header");
            return anomalies;
        }
        IMAGE_OPTIONAL_HEADER64 optional{};
        if (!ReadFileAt(file.handle, optionalOffset, &optional, sizeof(optional), read) ||
            read < sizeof(optional)) {
            anomalies.emplace_back("truncated_optional_header");
            return anomalies;
        }
        addressOfEntryPoint = optional.AddressOfEntryPoint;
        sizeOfImage = optional.SizeOfImage;
    } else {
        if (fileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
            anomalies.emplace_back("truncated_optional_header");
            return anomalies;
        }
        IMAGE_OPTIONAL_HEADER32 optional{};
        if (!ReadFileAt(file.handle, optionalOffset, &optional, sizeof(optional), read) ||
            read < sizeof(optional)) {
            anomalies.emplace_back("truncated_optional_header");
            return anomalies;
        }
        addressOfEntryPoint = optional.AddressOfEntryPoint;
        sizeOfImage = optional.SizeOfImage;
    }

    if (sizeOfImage == 0) {
        anomalies.emplace_back("zero_size_of_image");
    }
    if (addressOfEntryPoint == 0) {
        anomalies.emplace_back("zero_entry_point");
    }

    const std::uint64_t sectionsOffset =
        optionalOffset + static_cast<std::uint64_t>(fileHeader.SizeOfOptionalHeader);
    bool entryInsideSection = false;
    std::vector<IMAGE_SECTION_HEADER> sections(fileHeader.NumberOfSections);
    for (std::size_t index = 0; index < sections.size(); ++index) {
        const std::uint64_t sectionOffset =
            sectionsOffset + index * sizeof(IMAGE_SECTION_HEADER);
        if (!ReadFileAt(file.handle, sectionOffset, &sections[index],
                        sizeof(IMAGE_SECTION_HEADER), read) ||
            read < sizeof(IMAGE_SECTION_HEADER)) {
            anomalies.emplace_back("truncated_section_table");
            sections.resize(index);
            break;
        }
    }

    for (const auto& section : sections) {
        const std::string name = SectionName(section);
        const std::uint32_t virtualSize =
            section.Misc.VirtualSize != 0 ? section.Misc.VirtualSize : section.SizeOfRawData;
        if (addressOfEntryPoint >= section.VirtualAddress &&
            addressOfEntryPoint < section.VirtualAddress + virtualSize) {
            entryInsideSection = true;
        }
        if ((section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
            (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            anomalies.emplace_back("writable_executable_section:" + name);
        }
        if (name.rfind("UPX", 0) == 0 || name == ".packed" || name == "MPRESS1" ||
            name == "MPRESS2") {
            anomalies.emplace_back("packed_section:" + name);
        }
        if (section.SizeOfRawData != 0 && section.PointerToRawData != 0 &&
            static_cast<std::uint64_t>(section.PointerToRawData) + section.SizeOfRawData >
                static_cast<std::uint64_t>(fileSize.QuadPart)) {
            anomalies.emplace_back("section_exceeds_file_size:" + name);
        }
    }

    if (addressOfEntryPoint != 0 && !sections.empty() && !entryInsideSection) {
        anomalies.emplace_back("entry_point_outside_sections");
    }
    return anomalies;
}

double ComputeShannonEntropy(const std::vector<unsigned char>& data) {
    if (data.empty()) {
        return 0.0;
    }
    std::array<std::uint64_t, 256> counts{};
    for (const unsigned char byte : data) {
        ++counts[byte];
    }
    const double total = static_cast<double>(data.size());
    double entropy = 0.0;
    for (const auto count : counts) {
        if (count == 0) {
            continue;
        }
        const double probability = static_cast<double>(count) / total;
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

double ComputeFileEntropy(const std::wstring& path, std::size_t maxBytes) {
    FileHandle file;
    file.handle = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.handle == INVALID_HANDLE_VALUE) {
        return 0.0;
    }
    std::vector<unsigned char> data(maxBytes);
    DWORD read = 0;
    if (!ReadFile(file.handle, data.data(), static_cast<DWORD>(data.size()), &read, nullptr) ||
        read == 0) {
        return 0.0;
    }
    data.resize(read);
    return ComputeShannonEntropy(data);
}

bool IsProtectedWindowsPath(const std::wstring& path) {
    std::array<wchar_t, MAX_PATH + 1> windowsDirectory{};
    const UINT length = GetWindowsDirectoryW(windowsDirectory.data(),
                                             static_cast<UINT>(windowsDirectory.size()));
    if (length == 0 || length >= windowsDirectory.size()) {
        return true;
    }
    std::wstring prefix(windowsDirectory.data(), length);
    return HasPathPrefix(LowerPath(path), LowerPath(prefix));
}

bool IsHighRiskExecutablePath(const std::wstring& path) {
    const std::wstring lowered = LowerPath(path);
    std::vector<std::wstring> prefixes;
    for (const wchar_t* variable : {L"TEMP", L"TMP"}) {
        const std::wstring value = ExpandEnvironment(variable);
        if (!value.empty()) {
            prefixes.push_back(LowerPath(value));
        }
    }
    const std::wstring localAppData = ExpandEnvironment(L"LOCALAPPDATA");
    if (!localAppData.empty()) {
        prefixes.push_back(LowerPath(localAppData + L"\\Temp"));
    }
    const std::wstring appData = ExpandEnvironment(L"APPDATA");
    if (!appData.empty()) {
        prefixes.push_back(LowerPath(appData + L"\\Local\\Temp"));
    }
    const std::wstring userProfile = ExpandEnvironment(L"USERPROFILE");
    if (!userProfile.empty()) {
        prefixes.push_back(LowerPath(userProfile + L"\\Downloads"));
    }
    for (const auto& prefix : prefixes) {
        if (HasPathPrefix(lowered, prefix)) {
            return true;
        }
    }
    return false;
}

}  // namespace monitor

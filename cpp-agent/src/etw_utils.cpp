#include "monitor/etw_utils.hpp"

#include "monitor/file_inspection.hpp"

#include <evntrace.h>
#include <objbase.h>
#include <tdh.h>

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

namespace monitor {
namespace {

constexpr USHORT kInTypeUnicodeString = 1;
constexpr USHORT kInTypeAnsiString = 2;

bool EqualsIgnoreCase(const std::wstring& left, const std::wstring& right) {
    return left.size() == right.size() && _wcsicmp(left.c_str(), right.c_str()) == 0;
}

std::wstring PropertyName(const TRACE_EVENT_INFO* info, const EVENT_PROPERTY_INFO& property) {
    return std::wstring(reinterpret_cast<const wchar_t*>(
        reinterpret_cast<const BYTE*>(info) + property.NameOffset));
}

struct EventInfoBuffer {
    std::vector<BYTE> bytes;
    PTRACE_EVENT_INFO info{};
};

bool LoadEventInfo(PEVENT_RECORD eventRecord, EventInfoBuffer& output) {
    ULONG size = 0;
    if (TdhGetEventInformation(eventRecord, 0, nullptr, nullptr, &size) != ERROR_INSUFFICIENT_BUFFER ||
        size == 0) {
        return false;
    }
    output.bytes.assign(size, 0);
    output.info = reinterpret_cast<PTRACE_EVENT_INFO>(output.bytes.data());
    return TdhGetEventInformation(eventRecord, 0, nullptr, output.info, &size) == ERROR_SUCCESS;
}

const EVENT_PROPERTY_INFO* FindProperty(const TRACE_EVENT_INFO* info,
                                        const std::vector<std::wstring>& candidateNames) {
    if (info == nullptr) {
        return nullptr;
    }
    for (ULONG index = 0; index < info->PropertyCount; ++index) {
        const auto& property = info->EventPropertyInfoArray[index];
        const std::wstring name = PropertyName(info, property);
        for (const auto& candidate : candidateNames) {
            if (EqualsIgnoreCase(name, candidate)) {
                return &property;
            }
        }
    }
    return nullptr;
}

}  // namespace

std::wstring GetEventPropertyString(PEVENT_RECORD eventRecord,
                                    const std::vector<std::wstring>& candidateNames) {
    EventInfoBuffer info;
    if (!LoadEventInfo(eventRecord, info)) {
        return {};
    }
    const EVENT_PROPERTY_INFO* property = FindProperty(info.info, candidateNames);
    if (property == nullptr) {
        return {};
    }
    const std::wstring name = PropertyName(info.info, *property);
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name.c_str());
    descriptor.ArrayIndex = 0;

    ULONG size = 0;
    if (TdhGetPropertySize(eventRecord, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
        size == 0) {
        return {};
    }
    std::vector<BYTE> buffer(size + 2, 0);
    if (TdhGetProperty(eventRecord, 0, nullptr, 1, &descriptor, size, buffer.data()) !=
        ERROR_SUCCESS) {
        return {};
    }

    const USHORT inType = property->nonStructType.InType;
    if (inType == kInTypeUnicodeString) {
        const auto* text = reinterpret_cast<const wchar_t*>(buffer.data());
        const std::size_t length = wcsnlen(text, size / sizeof(wchar_t));
        return std::wstring(text, length);
    }
    if (inType == kInTypeAnsiString) {
        const auto* text = reinterpret_cast<const char*>(buffer.data());
        const std::size_t length = strnlen(text, size);
        return ToWide(std::string(text, length));
    }

    if (size >= sizeof(wchar_t) && size % sizeof(wchar_t) == 0) {
        const auto* text = reinterpret_cast<const wchar_t*>(buffer.data());
        const std::size_t length = wcsnlen(text, size / sizeof(wchar_t));
        if (length > 0) {
            return std::wstring(text, length);
        }
    }
    const char* text = reinterpret_cast<const char*>(buffer.data());
    const std::size_t length = strnlen(text, size);
    return ToWide(std::string(text, length));
}

bool GetEventPropertyUInt32(PEVENT_RECORD eventRecord,
                            const std::vector<std::wstring>& candidateNames,
                            std::uint32_t& value) {
    EventInfoBuffer info;
    if (!LoadEventInfo(eventRecord, info)) {
        return false;
    }
    const EVENT_PROPERTY_INFO* property = FindProperty(info.info, candidateNames);
    if (property == nullptr) {
        return false;
    }
    const std::wstring name = PropertyName(info.info, *property);
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name.c_str());
    descriptor.ArrayIndex = 0;

    ULONG size = 0;
    if (TdhGetPropertySize(eventRecord, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
        size < sizeof(std::uint32_t)) {
        return false;
    }
    std::vector<BYTE> buffer(size, 0);
    if (TdhGetProperty(eventRecord, 0, nullptr, 1, &descriptor, size, buffer.data()) !=
        ERROR_SUCCESS) {
        return false;
    }
    std::memcpy(&value, buffer.data(), sizeof(value));
    return true;
}

std::string UtcTimestampNow() {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    std::ostringstream result;
    result << std::setfill('0') << std::setw(4) << now.wYear << '-'
           << std::setw(2) << now.wMonth << '-' << std::setw(2) << now.wDay << 'T'
           << std::setw(2) << now.wHour << ':' << std::setw(2) << now.wMinute << ':'
           << std::setw(2) << now.wSecond << '.' << std::setw(3) << now.wMilliseconds << 'Z';
    return result.str();
}

RealtimeEtwSession::~RealtimeEtwSession() {
    Stop();
}

bool RealtimeEtwSession::Start(const std::wstring& sessionName, const GUID& providerGuid,
                               EventCallback callback) {
    if (sessionStarted_.load()) {
        return true;
    }
    sessionName_ = sessionName;
    callback_ = std::move(callback);
    stopping_.store(false);

    const ULONG propertiesSize = static_cast<ULONG>(
        sizeof(EVENT_TRACE_PROPERTIES) + (sessionName_.size() + 1) * sizeof(wchar_t));
    std::vector<BYTE> propertiesBuffer(propertiesSize, 0);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuffer.data());
    properties->Wnode.BufferSize = propertiesSize;
    properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties->Wnode.ClientContext = 1;
    GUID sessionGuid{};
    if (CoCreateGuid(&sessionGuid) != S_OK) {
        sessionGuid = providerGuid;
    }
    properties->Wnode.Guid = sessionGuid;
    properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    properties->BufferSize = 64;
    properties->MinimumBuffers = 2;
    properties->MaximumBuffers = 32;
    properties->FlushTimer = 1;
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    std::memcpy(propertiesBuffer.data() + properties->LoggerNameOffset, sessionName_.c_str(),
                (sessionName_.size() + 1) * sizeof(wchar_t));

    ULONG status = StartTraceW(&sessionHandle_, sessionName_.c_str(), properties);
    if (status == ERROR_ALREADY_EXISTS) {
        EVENT_TRACE_PROPERTIES stopProperties{};
        stopProperties.Wnode.BufferSize = sizeof(stopProperties);
        ControlTraceW(0, sessionName_.c_str(), &stopProperties, EVENT_TRACE_CONTROL_STOP);
        status = StartTraceW(&sessionHandle_, sessionName_.c_str(), properties);
    }
    if (status != ERROR_SUCCESS) {
        std::wcerr << L"Could not start ETW session (" << sessionName_
                   << L", Windows error code " << status << L").\n";
        sessionHandle_ = 0;
        return false;
    }
    sessionStarted_.store(true);

    EnableTraceEx2(sessionHandle_, &providerGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0xFFFFFFFFFFFFFFFFULL, 0, 0, nullptr);

    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName = sessionName_.data();
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = &RealtimeEtwSession::OnEvent;
    logfile.Context = this;
    consumerHandle_ = OpenTraceW(&logfile);
    if (consumerHandle_ == INVALID_PROCESSTRACE_HANDLE) {
        std::wcerr << L"Could not open ETW stream (" << sessionName_ << L", Windows error code "
                   << GetLastError() << L").\n";
        Stop();
        return false;
    }

    consumerThread_ = std::thread([this] {
        const ULONG processStatus = ProcessTrace(&consumerHandle_, 1, nullptr, nullptr);
        if (processStatus != ERROR_SUCCESS && processStatus != ERROR_CANCELLED &&
            !stopping_.load()) {
            std::cerr << "ETW event stream stopped (Windows error code " << processStatus
                      << ").\n";
        }
    });
    return true;
}

void RealtimeEtwSession::Stop() {
    stopping_.store(true);
    if (sessionStarted_.load()) {
        EVENT_TRACE_PROPERTIES properties{};
        properties.Wnode.BufferSize = sizeof(properties);
        ControlTraceW(sessionHandle_, sessionName_.c_str(), &properties,
                      EVENT_TRACE_CONTROL_STOP);
        sessionStarted_.store(false);
    }
    if (consumerThread_.joinable()) {
        consumerThread_.join();
    }
    if (consumerHandle_ != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(consumerHandle_);
        consumerHandle_ = INVALID_PROCESSTRACE_HANDLE;
    }
    sessionHandle_ = 0;
    callback_ = nullptr;
}

void WINAPI RealtimeEtwSession::OnEvent(PEVENT_RECORD eventRecord) {
    if (eventRecord == nullptr || eventRecord->UserContext == nullptr) {
        return;
    }
    static_cast<RealtimeEtwSession*>(eventRecord->UserContext)->HandleEvent(eventRecord);
}

void RealtimeEtwSession::HandleEvent(PEVENT_RECORD eventRecord) {
    if (stopping_.load() || !callback_) {
        return;
    }
    callback_(eventRecord);
}

}  // namespace monitor

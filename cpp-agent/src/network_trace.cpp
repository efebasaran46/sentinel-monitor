#include "monitor/network_trace.hpp"

#include <evntcons.h>

#include <cstring>
#include <iostream>
#include <limits>
#include <vector>

namespace monitor {
namespace {

const GUID kSystemTraceControlGuid = {
    0x9e814aad, 0x3204, 0x11d2, {0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39}};

bool IsSendEvent(USHORT id) {
    return id == 10 || id == 26;
}

bool IsReceiveEvent(USHORT id) {
    return id == 11 || id == 27;
}

}  // namespace

NetworkTrace::~NetworkTrace() {
    Stop();
}

bool NetworkTrace::Start() {
    if (sessionStarted_) {
        return true;
    }

    sessionName_ = L"NT Kernel Logger";
    const ULONG propertiesSize =
        static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) +
                           (sessionName_.size() + 1) * sizeof(wchar_t));
    std::vector<BYTE> propertiesBuffer(propertiesSize, 0);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuffer.data());
    properties->Wnode.BufferSize = propertiesSize;
    properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties->Wnode.ClientContext = 1;
    properties->Wnode.Guid = kSystemTraceControlGuid;
    properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    properties->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
    properties->BufferSize = 64;
    properties->MinimumBuffers = 2;
    properties->MaximumBuffers = 16;
    properties->FlushTimer = 1;
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    std::memcpy(propertiesBuffer.data() + properties->LoggerNameOffset,
                sessionName_.c_str(), (sessionName_.size() + 1) * sizeof(wchar_t));

    ULONG status = StartTraceW(&sessionHandle_, sessionName_.c_str(), properties);
    if (status != ERROR_SUCCESS) {
        std::wcerr << L"Could not start ETW session (Windows error code " << status << L").\n";
        sessionHandle_ = 0;
        return false;
    }
    sessionStarted_ = true;

    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName = sessionName_.data();
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = &NetworkTrace::OnEvent;
    logfile.Context = this;
    consumerHandle_ = OpenTraceW(&logfile);
    if (consumerHandle_ == INVALID_PROCESSTRACE_HANDLE) {
        std::wcerr << L"Could not open ETW stream (Windows error code " << GetLastError() << L").\n";
        Stop();
        return false;
    }

    consumerThread_ = std::thread([this] {
        const ULONG processStatus = ProcessTrace(&consumerHandle_, 1, nullptr, nullptr);
        if (processStatus != ERROR_SUCCESS && processStatus != ERROR_CANCELLED) {
            std::cerr << "ETW event stream stopped (Windows error code " << processStatus << ").\n";
        }
    });
    return true;
}

void NetworkTrace::Stop() {
    if (sessionStarted_) {
        EVENT_TRACE_PROPERTIES properties{};
        properties.Wnode.BufferSize = sizeof(properties);
        ControlTraceW(sessionHandle_, sessionName_.c_str(), &properties, EVENT_TRACE_CONTROL_STOP);
        sessionStarted_ = false;
    }

    if (consumerThread_.joinable()) {
        consumerThread_.join();
    }
    if (consumerHandle_ != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(consumerHandle_);
        consumerHandle_ = INVALID_PROCESSTRACE_HANDLE;
    }
    sessionHandle_ = 0;
}

std::unordered_map<std::uint32_t, TrafficCounters> NetworkTrace::Drain() {
    std::unordered_map<std::uint32_t, TrafficCounters> drained;
    std::lock_guard<std::mutex> lock(countersMutex_);
    drained.swap(counters_);
    return drained;
}

void WINAPI NetworkTrace::OnEvent(PEVENT_RECORD eventRecord) {
    if (eventRecord == nullptr || eventRecord->UserContext == nullptr) {
        return;
    }
    static_cast<NetworkTrace*>(eventRecord->UserContext)->HandleEvent(eventRecord);
}

void NetworkTrace::HandleEvent(PEVENT_RECORD eventRecord) {
    const auto& descriptor = eventRecord->EventHeader.EventDescriptor;
    const bool sent = IsSendEvent(descriptor.Id) || IsSendEvent(descriptor.Opcode);
    const bool received = IsReceiveEvent(descriptor.Id) || IsReceiveEvent(descriptor.Opcode);
    if (!sent && !received) {
        return;
    }

    if (eventRecord->UserData == nullptr || eventRecord->UserDataLength < 2 * sizeof(ULONG)) {
        return;
    }

    ULONG pid = 0;
    ULONG byteCount = 0;
    const auto* payload = static_cast<const BYTE*>(eventRecord->UserData);
    std::memcpy(&pid, payload, sizeof(pid));
    std::memcpy(&byteCount, payload + sizeof(pid), sizeof(byteCount));
    if (pid == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(countersMutex_);
    auto& counters = counters_[pid];
    auto& total = sent ? counters.bytes_sent : counters.bytes_recv;
    if (std::numeric_limits<std::uint64_t>::max() - total < byteCount) {
        total = std::numeric_limits<std::uint64_t>::max();
    } else {
        total += byteCount;
    }
}

}  // namespace monitor

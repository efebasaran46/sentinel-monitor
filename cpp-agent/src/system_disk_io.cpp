#include "monitor/system_disk_io.hpp"

#include <PdhMsg.h>

#include <cmath>

namespace monitor {
namespace {

bool CounterValue(PDH_HCOUNTER counter, double& value) {
    if (counter == nullptr) {
        return false;
    }
    PDH_FMT_COUNTERVALUE formatted{};
    DWORD counterType = 0;
    const PDH_STATUS status =
        PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, &counterType, &formatted);
    if (status != ERROR_SUCCESS || (status != PDH_CSTATUS_VALID_DATA &&
                                    status != PDH_CSTATUS_NEW_DATA)) {
        return false;
    }
    if (formatted.CStatus != PDH_CSTATUS_VALID_DATA &&
        formatted.CStatus != PDH_CSTATUS_NEW_DATA) {
        return false;
    }
    if (!std::isfinite(formatted.doubleValue) || formatted.doubleValue < 0.0) {
        return false;
    }
    value = formatted.doubleValue;
    return true;
}

}  // namespace

SystemDiskIoReader::SystemDiskIoReader() {
    if (PdhOpenQueryW(nullptr, 0, &query_) != ERROR_SUCCESS) {
        query_ = nullptr;
        return;
    }

    const PDH_STATUS readStatus = PdhAddEnglishCounterW(
        query_, L"\\PhysicalDisk(_Total)\\Disk Read Bytes/sec", 0, &readCounter_);
    const PDH_STATUS writeStatus = PdhAddEnglishCounterW(
        query_, L"\\PhysicalDisk(_Total)\\Disk Write Bytes/sec", 0, &writeCounter_);
    if (readStatus != ERROR_SUCCESS || writeStatus != ERROR_SUCCESS) {
        Close();
        return;
    }

    PdhCollectQueryData(query_);
}

SystemDiskIoReader::~SystemDiskIoReader() {
    Close();
}

void SystemDiskIoReader::Close() {
    if (query_ != nullptr) {
        PdhCloseQuery(query_);
    }
    query_ = nullptr;
    readCounter_ = nullptr;
    writeCounter_ = nullptr;
}

SystemDiskIoReader::Rates SystemDiskIoReader::Read() {
    Rates rates;
    if (query_ == nullptr) {
        return rates;
    }
    if (PdhCollectQueryData(query_) != ERROR_SUCCESS) {
        Close();
        return rates;
    }

    double readValue = 0.0;
    if (CounterValue(readCounter_, readValue)) {
        rates.readBytesPerSec = readValue;
    }
    double writeValue = 0.0;
    if (CounterValue(writeCounter_, writeValue)) {
        rates.writeBytesPerSec = writeValue;
    }
    return rates;
}

}  // namespace monitor

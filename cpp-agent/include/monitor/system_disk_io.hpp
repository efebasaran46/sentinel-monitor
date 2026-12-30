#pragma once

#include <Windows.h>
#include <Pdh.h>

namespace monitor {

class SystemDiskIoReader {
public:
    struct Rates {
        double readBytesPerSec{};
        double writeBytesPerSec{};
    };

    SystemDiskIoReader();
    ~SystemDiskIoReader();
    SystemDiskIoReader(const SystemDiskIoReader&) = delete;
    SystemDiskIoReader& operator=(const SystemDiskIoReader&) = delete;

    Rates Read();

private:
    void Close();

    PDH_HQUERY query_{};
    PDH_HCOUNTER readCounter_{};
    PDH_HCOUNTER writeCounter_{};
};

}  // namespace monitor

#pragma once

#include <optional>

struct IWbemServices;

namespace monitor {

class CpuTemperatureReader {
public:
    CpuTemperatureReader();
    ~CpuTemperatureReader();
    CpuTemperatureReader(const CpuTemperatureReader&) = delete;
    CpuTemperatureReader& operator=(const CpuTemperatureReader&) = delete;

    std::optional<double> ReadCelsius();

private:
    IWbemServices* services_{};
    bool comInitialized_{};
};

}  // namespace monitor

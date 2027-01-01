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
    std::optional<double> ReadSensorNamespace(IWbemServices* services) const;
    std::optional<double> ReadThermalZoneInformation() const;
    std::optional<double> ReadAcpiThermalZones() const;

    IWbemServices* acpiServices_{};
    IWbemServices* cimv2Services_{};
    IWbemServices* libreHardwareServices_{};
    IWbemServices* openHardwareServices_{};
    std::optional<double> smoothedCelsius_;
    bool comInitialized_{};
};

}  // namespace monitor

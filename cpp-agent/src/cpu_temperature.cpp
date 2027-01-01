#include "monitor/cpu_temperature.hpp"

#include <Windows.h>
#include <oleauto.h>
#include <wbemidl.h>

#include <algorithm>
#include <cwctype>
#include <numeric>
#include <string>
#include <vector>

namespace monitor {
namespace {

constexpr double kKelvinOffset = 273.15;
constexpr double kMinimumCelsius = -20.0;
constexpr double kMaximumCelsius = 150.0;

void ReleaseObject(IUnknown* object) {
    if (object != nullptr) {
        object->Release();
    }
}

std::wstring UpperCase(std::wstring value) {
    for (auto& character : value) {
        character = static_cast<wchar_t>(towupper(character));
    }
    return value;
}

bool VariantToDouble(VARIANT& value, double& result) {
    switch (value.vt) {
        case VT_R4:
            result = static_cast<double>(value.fltVal);
            return true;
        case VT_R8:
            result = value.dblVal;
            return true;
        case VT_I1:
            result = static_cast<double>(value.cVal);
            return true;
        case VT_I2:
            result = static_cast<double>(value.iVal);
            return true;
        case VT_I4:
            result = static_cast<double>(value.lVal);
            return true;
        case VT_INT:
            result = static_cast<double>(value.intVal);
            return true;
        case VT_UI1:
            result = static_cast<double>(value.bVal);
            return true;
        case VT_UI2:
            result = static_cast<double>(value.uiVal);
            return true;
        case VT_UI4:
            result = static_cast<double>(value.ulVal);
            return true;
        case VT_UINT:
            result = static_cast<double>(value.uintVal);
            return true;
        default:
            return false;
    }
}

std::optional<double> ReadNumberProperty(IWbemClassObject* object, const wchar_t* name) {
    VARIANT value;
    VariantInit(&value);
    double result = 0.0;
    const bool ok = SUCCEEDED(object->Get(name, 0, &value, nullptr, nullptr)) &&
                    VariantToDouble(value, result);
    VariantClear(&value);
    if (!ok) {
        return std::nullopt;
    }
    return result;
}

std::optional<std::wstring> ReadStringProperty(IWbemClassObject* object, const wchar_t* name) {
    VARIANT value;
    VariantInit(&value);
    std::optional<std::wstring> result;
    if (SUCCEEDED(object->Get(name, 0, &value, nullptr, nullptr)) && value.vt == VT_BSTR &&
        value.bstrVal != nullptr) {
        result = std::wstring(value.bstrVal, SysStringLen(value.bstrVal));
    }
    VariantClear(&value);
    return result;
}

IWbemServices* ConnectNamespace(IWbemLocator* locator, const wchar_t* path) {
    if (locator == nullptr) {
        return nullptr;
    }
    BSTR namespacePath = SysAllocString(path);
    IWbemServices* services = nullptr;
    const HRESULT connectResult = locator->ConnectServer(
        namespacePath, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(namespacePath);
    if (FAILED(connectResult) || services == nullptr) {
        return nullptr;
    }
    CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                      nullptr, EOAC_NONE);
    return services;
}

IEnumWbemClassObject* RunQuery(IWbemServices* services, const wchar_t* queryText) {
    if (services == nullptr) {
        return nullptr;
    }
    BSTR queryLanguage = SysAllocString(L"WQL");
    BSTR text = SysAllocString(queryText);
    IEnumWbemClassObject* enumerator = nullptr;
    const HRESULT queryResult = services->ExecQuery(
        queryLanguage, text, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &enumerator);
    SysFreeString(queryLanguage);
    SysFreeString(text);
    if (FAILED(queryResult) || enumerator == nullptr) {
        return nullptr;
    }
    return enumerator;
}

bool IsPlausibleCelsius(double value) {
    return value >= kMinimumCelsius && value <= kMaximumCelsius;
}

}  // namespace

CpuTemperatureReader::CpuTemperatureReader() {
    const HRESULT initializeResult = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    comInitialized_ = SUCCEEDED(initializeResult);
    if (FAILED(initializeResult) && initializeResult != RPC_E_CHANGED_MODE) {
        return;
    }

    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                         RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);

    IWbemLocator* locator = nullptr;
    const HRESULT createResult = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
        reinterpret_cast<void**>(&locator));
    if (FAILED(createResult) || locator == nullptr) {
        return;
    }

    acpiServices_ = ConnectNamespace(locator, L"ROOT\\WMI");
    cimv2Services_ = ConnectNamespace(locator, L"ROOT\\CIMV2");
    libreHardwareServices_ = ConnectNamespace(locator, L"ROOT\\LibreHardwareMonitor");
    openHardwareServices_ = ConnectNamespace(locator, L"ROOT\\OpenHardwareMonitor");
    locator->Release();
}

CpuTemperatureReader::~CpuTemperatureReader() {
    ReleaseObject(openHardwareServices_);
    ReleaseObject(libreHardwareServices_);
    ReleaseObject(cimv2Services_);
    ReleaseObject(acpiServices_);
    if (comInitialized_) {
        CoUninitialize();
    }
}

std::optional<double> CpuTemperatureReader::ReadSensorNamespace(IWbemServices* services) const {
    IEnumWbemClassObject* enumerator = RunQuery(
        services,
        L"SELECT Name, SensorType, Value FROM Sensor WHERE SensorType='Temperature'");
    if (enumerator == nullptr) {
        return std::nullopt;
    }

    std::vector<double> packageReadings;
    std::vector<double> cpuReadings;
    for (;;) {
        IWbemClassObject* object = nullptr;
        ULONG returned = 0;
        const HRESULT nextResult = enumerator->Next(500, 1, &object, &returned);
        if (FAILED(nextResult) || returned == 0 || object == nullptr) {
            ReleaseObject(object);
            break;
        }

        const auto sensorType = ReadStringProperty(object, L"SensorType");
        if (sensorType.has_value() && UpperCase(*sensorType) != L"TEMPERATURE") {
            object->Release();
            continue;
        }
        const auto name = ReadStringProperty(object, L"Name");
        const auto value = ReadNumberProperty(object, L"Value");
        object->Release();
        if (!name.has_value() || !value.has_value() || !IsPlausibleCelsius(*value)) {
            continue;
        }

        const std::wstring upperName = UpperCase(*name);
        const bool packageSensor = upperName.find(L"PACKAGE") != std::wstring::npos ||
                                   upperName.find(L"TCTL") != std::wstring::npos ||
                                   upperName.find(L"TDIE") != std::wstring::npos;
        if (packageSensor) {
            packageReadings.push_back(*value);
        } else if (upperName.find(L"CPU") != std::wstring::npos) {
            cpuReadings.push_back(*value);
        }
    }
    enumerator->Release();

    if (!packageReadings.empty()) {
        return *std::max_element(packageReadings.begin(), packageReadings.end());
    }
    if (!cpuReadings.empty()) {
        return *std::max_element(cpuReadings.begin(), cpuReadings.end());
    }
    return std::nullopt;
}

std::optional<double> CpuTemperatureReader::ReadThermalZoneInformation() const {
    IEnumWbemClassObject* enumerator = RunQuery(
        cimv2Services_,
        L"SELECT Name, Temperature, HighPrecisionTemperature "
        L"FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation");
    if (enumerator == nullptr) {
        return std::nullopt;
    }

    std::vector<double> readings;
    for (;;) {
        IWbemClassObject* object = nullptr;
        ULONG returned = 0;
        const HRESULT nextResult = enumerator->Next(500, 1, &object, &returned);
        if (FAILED(nextResult) || returned == 0 || object == nullptr) {
            ReleaseObject(object);
            break;
        }

        const auto highPrecision = ReadNumberProperty(object, L"HighPrecisionTemperature");
        const auto kelvin = ReadNumberProperty(object, L"Temperature");
        object->Release();

        std::optional<double> celsius;
        if (highPrecision.has_value() && *highPrecision > 0.0) {
            const double candidate = *highPrecision / 10.0 - kKelvinOffset;
            if (IsPlausibleCelsius(candidate)) {
                celsius = candidate;
            }
        }
        if (!celsius.has_value() && kelvin.has_value() && *kelvin > 0.0) {
            const double candidate = *kelvin - kKelvinOffset;
            if (IsPlausibleCelsius(candidate)) {
                celsius = candidate;
            }
        }
        if (celsius.has_value()) {
            readings.push_back(*celsius);
        }
    }
    enumerator->Release();

    if (readings.empty()) {
        return std::nullopt;
    }
    return *std::max_element(readings.begin(), readings.end());
}

std::optional<double> CpuTemperatureReader::ReadAcpiThermalZones() const {
    IEnumWbemClassObject* enumerator = RunQuery(
        acpiServices_,
        L"SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
    if (enumerator == nullptr) {
        return std::nullopt;
    }

    std::vector<double> readings;
    for (;;) {
        IWbemClassObject* object = nullptr;
        ULONG returned = 0;
        const HRESULT nextResult = enumerator->Next(500, 1, &object, &returned);
        if (FAILED(nextResult) || returned == 0 || object == nullptr) {
            ReleaseObject(object);
            break;
        }

        const auto tenthsKelvin = ReadNumberProperty(object, L"CurrentTemperature");
        object->Release();
        if (tenthsKelvin.has_value()) {
            const double celsius = *tenthsKelvin / 10.0 - kKelvinOffset;
            if (IsPlausibleCelsius(celsius)) {
                readings.push_back(celsius);
            }
        }
    }
    enumerator->Release();

    if (readings.empty()) {
        return std::nullopt;
    }
    const double total = std::accumulate(readings.begin(), readings.end(), 0.0);
    return total / static_cast<double>(readings.size());
}

std::optional<double> CpuTemperatureReader::ReadCelsius() {
    constexpr double kSmoothingAlpha = 0.25;
    std::optional<double> raw;
    if (auto reading = ReadSensorNamespace(libreHardwareServices_)) {
        raw = reading;
    } else if (auto reading = ReadSensorNamespace(openHardwareServices_)) {
        raw = reading;
    } else if (auto reading = ReadThermalZoneInformation()) {
        raw = reading;
    } else {
        raw = ReadAcpiThermalZones();
    }
    if (!raw.has_value()) {
        return std::nullopt;
    }
    if (!smoothedCelsius_.has_value()) {
        smoothedCelsius_ = *raw;
    } else {
        smoothedCelsius_ = kSmoothingAlpha * (*raw) +
                           (1.0 - kSmoothingAlpha) * (*smoothedCelsius_);
    }
    return smoothedCelsius_;
}

}  // namespace monitor

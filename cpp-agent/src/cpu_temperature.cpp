#include "monitor/cpu_temperature.hpp"

#include <Windows.h>
#include <oleauto.h>
#include <wbemidl.h>

#include <numeric>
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

    BSTR namespacePath = SysAllocString(L"ROOT\\WMI");
    const HRESULT connectResult = locator->ConnectServer(
        namespacePath, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services_);
    SysFreeString(namespacePath);
    locator->Release();
    if (FAILED(connectResult)) {
        services_ = nullptr;
        return;
    }

    CoSetProxyBlanket(services_, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                      nullptr, EOAC_NONE);
}

CpuTemperatureReader::~CpuTemperatureReader() {
    ReleaseObject(services_);
    if (comInitialized_) {
        CoUninitialize();
    }
}

std::optional<double> CpuTemperatureReader::ReadCelsius() {
    if (services_ == nullptr) {
        return std::nullopt;
    }

    BSTR queryLanguage = SysAllocString(L"WQL");
    BSTR queryText = SysAllocString(L"SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
    IEnumWbemClassObject* enumerator = nullptr;
    const HRESULT queryResult = services_->ExecQuery(
        queryLanguage, queryText, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &enumerator);
    SysFreeString(queryLanguage);
    SysFreeString(queryText);
    if (FAILED(queryResult) || enumerator == nullptr) {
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

        VARIANT value;
        VariantInit(&value);
        if (SUCCEEDED(object->Get(L"CurrentTemperature", 0, &value, nullptr, nullptr)) &&
            (value.vt == VT_I4 || value.vt == VT_UI4 || value.vt == VT_INT ||
             value.vt == VT_UINT)) {
            const double tenthsKelvin = value.vt == VT_UI4 || value.vt == VT_UINT
                                            ? static_cast<double>(value.uintVal)
                                            : static_cast<double>(value.intVal);
            const double celsius = tenthsKelvin / 10.0 - kKelvinOffset;
            if (celsius >= kMinimumCelsius && celsius <= kMaximumCelsius) {
                readings.push_back(celsius);
            }
        }
        VariantClear(&value);
        object->Release();
    }
    enumerator->Release();

    if (readings.empty()) {
        return std::nullopt;
    }
    const double total = std::accumulate(readings.begin(), readings.end(), 0.0);
    return total / static_cast<double>(readings.size());
}

}  // namespace monitor

#include "monitor/alert_server.hpp"
#include "monitor/http_client.hpp"
#include "monitor/network_trace.hpp"
#include "monitor/process_collector.hpp"

#include <Windows.h>
#include <winsock2.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

namespace {

std::atomic<bool> g_running{true};

bool IsElevatedAdministrator() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        std::cerr << "Yonetici yetkisi kontrol edilemedi (Windows hata kodu "
                  << GetLastError() << ").\n";
        return false;
    }

    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    const BOOL success = GetTokenInformation(token, TokenElevation, &elevation,
                                             sizeof(elevation), &returned);
    const DWORD error = success ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (!success) {
        std::cerr << "Yonetici yetkisi kontrol edilemedi (Windows hata kodu "
                  << error << ").\n";
        return false;
    }
    if (elevation.TokenIsElevated == 0) {
        std::cerr << "Bu ajan icin Yonetici (Administrator) yetkisi gereklidir. "
                     "Uygulamayi yonetici olarak yeniden baslatin.\n";
        return false;
    }
    return true;
}

BOOL WINAPI HandleConsoleControl(DWORD controlType) {
    if (controlType == CTRL_C_EVENT || controlType == CTRL_BREAK_EVENT ||
        controlType == CTRL_CLOSE_EVENT || controlType == CTRL_SHUTDOWN_EVENT) {
        g_running.store(false);
        return TRUE;
    }
    return FALSE;
}

class WinsockLifetime {
public:
    WinsockLifetime() : initialized_(WSAStartup(MAKEWORD(2, 2), &data_) == 0) {}
    ~WinsockLifetime() {
        if (initialized_) {
            WSACleanup();
        }
    }
    bool IsInitialized() const { return initialized_; }

private:
    WSADATA data_{};
    bool initialized_{};
};

}  // namespace

int main() {
    if (!IsElevatedAdministrator()) {
        return 1;
    }

    WinsockLifetime winsock;
    if (!winsock.IsInitialized()) {
        std::cerr << "Winsock baslatilamadi.\n";
        return 1;
    }

    SetConsoleCtrlHandler(HandleConsoleControl, TRUE);

    monitor::AlertServer alertServer;
    if (!alertServer.Start()) {
        return 1;
    }

    monitor::NetworkTrace networkTrace;
    if (!networkTrace.Start()) {
        alertServer.Stop();
        return 1;
    }

    monitor::HttpMetricsClient httpClient;
    if (!httpClient.IsReady()) {
        std::cerr << "WinHTTP istemcisi baslatilamadi.\n";
        networkTrace.Stop();
        alertServer.Stop();
        return 1;
    }

    std::cout << "C++ ajan calisiyor. Uyari dinleyicisi: 127.0.0.1:9090\n"
              << "Metrikler Go servisine 127.0.0.1:8081/api/metrics adresine gonderiliyor. "
                 "Cikmak icin Ctrl+C.\n";
    if (std::getenv("SENTINEL_AGENT_TOKEN") == nullptr) {
        std::cerr << "Surec kapatma devre disi: SENTINEL_AGENT_TOKEN ayarlanmamis.\n";
    }

    monitor::ProcessCollector processCollector;
    bool previousPostSucceeded = true;
    auto nextSample = std::chrono::steady_clock::now();

    while (g_running.load()) {
        nextSample += std::chrono::seconds(1);

        const auto traffic = networkTrace.Drain();
        const auto metrics = processCollector.Collect(traffic);

        for (const auto& entry : metrics) {
            DWORD responseStatus = 0;
            DWORD winHttpError = ERROR_SUCCESS;
            std::string responseBody;
            const bool posted = httpClient.Post(
                entry.second, &responseStatus, &winHttpError, &responseBody);
            if (posted != previousPostSucceeded) {
                if (posted) {
                    std::cerr << "Go servisine metrik iletimi yeniden basarili.\n";
                } else if (responseStatus != 0) {
                    std::cerr << "Go servisi 127.0.0.1:8081/api/metrics istegini HTTP "
                              << responseStatus << " koduyla reddetti: " << responseBody << '\n';
                } else {
                    std::cerr << "Go servisine metrik iletilemiyor; 127.0.0.1:8081 icin "
                                 "WinHTTP hata kodu "
                              << winHttpError << ".\n";
                }
                previousPostSucceeded = posted;
            }
            if (!posted) {
                break;
            }
        }

        std::this_thread::sleep_until(nextSample);
        if (std::chrono::steady_clock::now() - nextSample > std::chrono::seconds(1)) {
            nextSample = std::chrono::steady_clock::now();
        }
    }

    networkTrace.Stop();
    alertServer.Stop();
    SetConsoleCtrlHandler(HandleConsoleControl, FALSE);
    return 0;
}

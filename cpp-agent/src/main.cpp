#include "monitor/agent_config.hpp"
#include "monitor/alert_server.hpp"
#include "monitor/honeypot_shield.hpp"
#include "monitor/http_client.hpp"
#include "monitor/network_shield.hpp"
#include "monitor/network_trace.hpp"
#include "monitor/notifications.hpp"
#include "monitor/process_collector.hpp"
#include "monitor/process_guard.hpp"

#include <Windows.h>
#include <winsock2.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_running{true};

bool IsElevatedAdministrator() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        std::cerr << "Administrator privilege check failed (Windows error code "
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
        std::cerr << "Administrator privilege check failed (Windows error code "
                  << error << ").\n";
        return false;
    }
    if (elevation.TokenIsElevated == 0) {
        std::cerr << "Administrator privileges are required for this agent. "
                     "Restart the application as administrator.\n";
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
        std::cerr << "Winsock initialization failed.\n";
        return 1;
    }

    SetConsoleCtrlHandler(HandleConsoleControl, TRUE);

    monitor::AlertServer alertServer;

    monitor::NetworkTrace networkTrace;
    if (!networkTrace.Start()) {
        return 1;
    }

    monitor::HttpMetricsClient httpClient;
    if (!httpClient.IsReady()) {
        std::cerr << "WinHTTP client initialization failed.\n";
        networkTrace.Stop();
        return 1;
    }

    auto postSecurityEvent = [&httpClient](const auto& event) {
        DWORD responseStatus = 0;
        DWORD winHttpError = ERROR_SUCCESS;
        std::string responseBody;
        if (!httpClient.PostSecurityEvent(event, &responseStatus, &winHttpError,
                                           &responseBody)) {
            if (responseStatus != 0) {
                std::cerr << "Go service rejected security event with HTTP "
                          << responseStatus << ": " << responseBody << '\n';
            } else {
                std::cerr << "Failed to post security event (WinHTTP error code "
                          << winHttpError << ").\n";
            }
        }
    };

    monitor::NetworkShield networkShield;
    const bool networkShieldStarted = networkShield.Start(
        [&postSecurityEvent](const monitor::BlockedNetworkEvent& event) {
            postSecurityEvent(event);
            const std::string target = event.target_domain.empty()
                                           ? event.remote_ip
                                           : event.target_domain;
            monitor::ShowDesktopNotification(
                "Network Traffic Blocked",
                event.process_name + " -> " + target + " (" +
                    std::to_string(event.remote_port) + ") was blocked.");
        });
    if (!networkShieldStarted) {
        std::cerr << "Warning: network shield could not be started.\n";
    }

    monitor::ProcessGuard processGuard;
    const bool processGuardStarted = processGuard.Start(
        [&postSecurityEvent](const monitor::ZeroTrustExecutionEvent& event) {
            postSecurityEvent(event);
            monitor::ShowDesktopNotification(
                "Suspicious Process Suspended",
                event.process_name + " was suspended pending approval: " + event.reason);
        },
        [&postSecurityEvent](const monitor::ZeroTrustDecisionEvent& event) {
            postSecurityEvent(event);
        },
        [&networkShield](std::uint32_t pid, const std::string& appName) {
            return networkShield.IsActive() && networkShield.BlockProcessNetwork(pid, appName);
        });
    if (!processGuardStarted) {
        std::cerr << "Warning: process guard could not be started.\n";
    }

    monitor::HoneypotShield honeypot;
    const bool honeypotStarted = honeypot.Start(
        [&postSecurityEvent, &networkShield](const monitor::RansomwareSuspendedEvent& event) {
            postSecurityEvent(event);
            if (networkShield.IsActive() && event.pid > 4) {
                networkShield.BlockProcessNetwork(event.pid, event.process_name);
            }
            monitor::ShowDesktopNotification(
                "Ransomware Activity Blocked",
                event.process_name + " was suspended (" + event.trigger +
                    "): " + event.target_path);
        },
        [&processGuard]() {
            return processGuard.NewestRecentProcess(std::chrono::seconds(10));
        });
    if (!honeypotStarted) {
        std::cerr << "Warning: honeypot shield could not be started.\n";
    }

    alertServer.SetControlHandler([&processGuard](
                                      const monitor::ProcessControlCommand& command,
                                      unsigned int& status) {
        switch (processGuard.HandleCommand(command)) {
            case monitor::CommandOutcome::Ok:
                status = 200;
                break;
            case monitor::CommandOutcome::NotFound:
                status = 404;
                break;
            case monitor::CommandOutcome::IdentityMismatch:
                status = 409;
                break;
            case monitor::CommandOutcome::Protected:
                status = 403;
                break;
            case monitor::CommandOutcome::BadRequest:
                status = 400;
                break;
            case monitor::CommandOutcome::Failed:
            default:
                status = 500;
                break;
        }
    });
    alertServer.SetBlacklistHandler([&networkShield, &processGuard](
                                        const monitor::BlacklistSync& blacklist) {
        processGuard.UpdateWhitelist(blacklist.whitelisted_hashes);
        const bool blacklistApplied = networkShield.UpdateBlacklist(blacklist);
        return blacklistApplied || !blacklist.whitelisted_hashes.empty();
    });

    if (!alertServer.Start()) {
        honeypot.Stop();
        processGuard.Stop();
        networkShield.Stop();
        networkTrace.Stop();
        return 1;
    }

    std::cout << "C++ agent is running. Alert listener: 127.0.0.1:9090\n"
              << "Metrics are sent to the Go service at 127.0.0.1:8081/api/metrics. "
                 "Press Ctrl+C to exit.\n";
    if (!monitor::HasAgentToken()) {
        std::cerr << "Process control is disabled: SENTINEL_AGENT_TOKEN is not set and the DPAPI configuration could not be read.\n";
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
                    std::cerr << "Metric delivery to the Go service recovered.\n";
                } else if (responseStatus != 0) {
                    std::cerr << "Go service rejected /api/metrics with HTTP "
                              << responseStatus << ": " << responseBody << '\n';
                } else {
                    std::cerr << "Cannot deliver metrics to 127.0.0.1:8081 (WinHTTP error code "
                              << winHttpError << ").\n";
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

    alertServer.Stop();
    honeypot.Stop();
    processGuard.Stop();
    networkShield.Stop();
    networkTrace.Stop();
    SetConsoleCtrlHandler(HandleConsoleControl, FALSE);
    return 0;
}

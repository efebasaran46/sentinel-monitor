#pragma once

#include "monitor/metrics.hpp"

#include <winsock2.h>

#include <atomic>
#include <functional>
#include <string>
#include <thread>

namespace monitor {

class AlertServer {
public:
    using ControlHandler =
        std::function<void(const ProcessControlCommand&, unsigned int& httpStatus)>;
    using BlacklistHandler = std::function<bool(const BlacklistSync&)>;

    AlertServer() = default;
    AlertServer(const AlertServer&) = delete;
    AlertServer& operator=(const AlertServer&) = delete;
    ~AlertServer();

    bool Start();
    void Stop();
    void SetControlHandler(ControlHandler handler);
    void SetBlacklistHandler(BlacklistHandler handler);

private:
    void Serve();
    void HandleClient(SOCKET client);

    std::atomic<bool> running_{false};
    SOCKET listener_{INVALID_SOCKET};
    std::thread serverThread_;
    ControlHandler controlHandler_;
    BlacklistHandler blacklistHandler_;
};

}  // namespace monitor

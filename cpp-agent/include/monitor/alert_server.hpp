#pragma once

#include <winsock2.h>

#include <atomic>
#include <string>
#include <thread>

namespace monitor {

class AlertServer {
public:
    AlertServer() = default;
    AlertServer(const AlertServer&) = delete;
    AlertServer& operator=(const AlertServer&) = delete;
    ~AlertServer();

    bool Start();
    void Stop();

private:
    void Serve();
    void HandleClient(SOCKET client);

    std::atomic<bool> running_{false};
    SOCKET listener_{INVALID_SOCKET};
    std::thread serverThread_;
};

}  // namespace monitor

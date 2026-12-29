#include "monitor/notifications.hpp"

#include "monitor/file_inspection.hpp"

#include <Windows.h>

#include <atomic>
#include <thread>

namespace monitor {
namespace {

constexpr unsigned int kMaxNotificationWindows = 4;
std::atomic<unsigned int> g_activeNotifications{0};

}  // namespace

bool ShowDesktopNotification(const std::string& title, const std::string& message) {
    unsigned int active = g_activeNotifications.load();
    do {
        if (active >= kMaxNotificationWindows) {
            return false;
        }
    } while (!g_activeNotifications.compare_exchange_weak(active, active + 1));

    try {
        std::thread([title, message] {
            struct CounterGuard {
                ~CounterGuard() { g_activeNotifications.fetch_sub(1); }
            } guard;
            const std::wstring wideTitle = ToWide(title);
            const std::wstring wideMessage = ToWide(message);
            if (!wideMessage.empty()) {
                MessageBoxW(nullptr, wideMessage.c_str(),
                            wideTitle.empty() ? L"Sentinel Monitor" : wideTitle.c_str(),
                            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
            }
        }).detach();
    } catch (...) {
        g_activeNotifications.fetch_sub(1);
        return false;
    }
    return true;
}

}  // namespace monitor

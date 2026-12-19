#include "hook_libturingxq.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <string.h>
#include <sys/socket.h>

namespace hook_libturingxq {

/**
 * libturingxq.so 高度混淆，仅导出 JNI_OnLoad。
 * 策略：拦截网络发送函数，阻止风控数据上报。
 */

struct Keyword {
    const char* text;
    size_t len;
};

static constexpr Keyword kRiskKeywords[] = {
    { "riskCheckWup", 12 },
    { "DeviceTokenV3", 13 },
    { "turingRiskDetect", 16 },
};

static bool contains_risk(const void* buf, size_t len) {
    if (!buf || len < 12) return false;
    for (const auto& kw : kRiskKeywords) {
        if (len >= kw.len && memmem(buf, len, kw.text, kw.len) != nullptr) {
            LOGI("Blocked risk report: %s", kw.text);
            native_stats_bump("risk");
            return true;
        }
    }
    return false;
}

// send 代理
static ssize_t fake_send(int sockfd, const void* buf, size_t len, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (contains_risk(buf, len)) {
        return static_cast<ssize_t>(len); // 假装发送成功
    }
    return BYTEHOOK_CALL_PREV(fake_send, sockfd, buf, len, flags);
}

// sendto 代理
static ssize_t fake_sendto(int sockfd, const void* buf, size_t len, int flags,
                           const struct sockaddr* dest_addr, socklen_t addrlen) {
    BYTEHOOK_STACK_SCOPE();

    if (contains_risk(buf, len)) {
        return static_cast<ssize_t>(len);
    }
    return BYTEHOOK_CALL_PREV(fake_sendto, sockfd, buf, len, flags, dest_addr, addrlen);
}

void install_hooks() {
    LOGI("Installing libturingxq hooks (ByteHook)...");

    bytehook_hook_all(nullptr, "send", reinterpret_cast<void*>(fake_send), nullptr, nullptr);
    bytehook_hook_all(nullptr, "sendto", reinterpret_cast<void*>(fake_sendto), nullptr, nullptr);

    LOGI("libturingxq hooks installed");
}

} // namespace hook_libturingxq

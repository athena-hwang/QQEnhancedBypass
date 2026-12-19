#include "hook_libturingmfa.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

namespace {

// 风控命令名只出现在包头前部；与 libturingxq 保持一致，限制扫描窗口，
// 避免对数十 KB~数 MB 的媒体上传载荷做全量 memmem 扫描。
static constexpr size_t kMaxRiskHeaderScan = 8192;

static bool is_turingmfa_risk_payload(const void* buf, size_t len) {
    if (!buf || len < 9) return false;
    const size_t scan_len = (len > kMaxRiskHeaderScan) ? kMaxRiskHeaderScan : len;
    if (memmem(buf, scan_len, "turingmfa", 9) != nullptr) return true;
    if (scan_len >= 11 && memmem(buf, scan_len, "risk_report", 11) != nullptr) return true;
    return false;
}

/**
 * Hook send - 拦截 turingmfa 的网络上报
 */
static ssize_t hooked_send(int sockfd, const void* buf, size_t len, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(is_turingmfa_risk_payload(buf, len), 0)) {
        LOGI("Blocked turingmfa send (%zu bytes)", len);
        native_stats_bump("risk");
        return static_cast<ssize_t>(len); // 假装发送成功
    }

    return BYTEHOOK_CALL_PREV(hooked_send, sockfd, buf, len, flags);
}

/**
 * Hook sendto - 拦截 UDP 风控上报
 */
static ssize_t hooked_sendto(int sockfd, const void* buf, size_t len, int flags,
                             const struct sockaddr* dest_addr, socklen_t addrlen) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(is_turingmfa_risk_payload(buf, len), 0)) {
        LOGI("Blocked turingmfa sendto (%zu bytes)", len);
        native_stats_bump("risk");
        return static_cast<ssize_t>(len);
    }

    return BYTEHOOK_CALL_PREV(hooked_sendto, sockfd, buf, len, flags, dest_addr, addrlen);
}

} // namespace

/**
 * 安装 libturingmfa 的 hook
 */
void install_turingmfa_hooks() {
    LOGI("Installing libturingmfa hooks (ByteHook)...");

    // Hook send (AUTOMATIC mode uses BYTEHOOK_STACK_SCOPE + BYTEHOOK_CALL_PREV)
    bytehook_stub_t stub = bytehook_hook_single(
        "libturingmfa.so",
        nullptr,
        "send",
        reinterpret_cast<void*>(hooked_send),
        nullptr,
        nullptr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libturingmfa send");
    }

    // Hook sendto
    stub = bytehook_hook_single(
        "libturingmfa.so",
        nullptr,
        "sendto",
        reinterpret_cast<void*>(hooked_sendto),
        nullptr,
        nullptr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libturingmfa sendto");
    }

    LOGI("libturingmfa hooks installed");
}

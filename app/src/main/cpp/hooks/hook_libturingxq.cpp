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
 *
 * 性能优化：send/sendto 为全局 PLT hook，大文件/图片/语音上传时单次 buf
 * 可达数十 KB~数 MB。风控 RPC/WUP 命令名始终出现在包头前部，将扫描窗口
 * 限定在前 8192 字节内可避免对大块媒体载荷做无意义的 3 轮全量 memmem。
 */

struct Keyword {
    const char* text;
    size_t len;
};

// 与 Java 层 NetworkReportHook 保持一致：DeviceTokenV3 属于登录关键链路，
// 不拦截(否则可能阻断设备注册/登录)。此处只拦截纯风控上报命令。
static constexpr Keyword kRiskKeywords[] = {
    { "riskCheckWup", 12 },
    { "turingRiskDetect", 16 },
};

static constexpr size_t kMaxRiskHeaderScan = 8192;

static inline bool contains_risk(const void* buf, size_t len) {
    if (!buf || len < 12) return false;
    const size_t scan_len = (len > kMaxRiskHeaderScan) ? kMaxRiskHeaderScan : len;
    for (const auto& kw : kRiskKeywords) {
        if (scan_len >= kw.len && memmem(buf, scan_len, kw.text, kw.len) != nullptr) {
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

    if (__builtin_expect(contains_risk(buf, len), 0)) {
        return static_cast<ssize_t>(len); // 假装发送成功
    }
    return BYTEHOOK_CALL_PREV(fake_send, sockfd, buf, len, flags);
}

// sendto 代理
static ssize_t fake_sendto(int sockfd, const void* buf, size_t len, int flags,
                           const struct sockaddr* dest_addr, socklen_t addrlen) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(contains_risk(buf, len), 0)) {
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

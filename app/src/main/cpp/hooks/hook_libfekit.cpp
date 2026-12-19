#include "hook_libfekit.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

namespace hook_libfekit {

/**
 * libfekit.so 的检测函数符号被剥离，无法直接 hook。
 * 策略：拦截它依赖的 libc 系统调用（命令执行、字符串匹配）。
 */

static bool is_token_sep(char c) {
    return c == '\0' || isspace(static_cast<unsigned char>(c)) ||
           c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' || c == '/';
}

// Match standalone "su" token (avoids false positives on "dumpsys", "result", "issue", etc.).
static bool contains_su_token(const char* cmd) {
    if (!cmd) return false;
    for (const char* p = cmd; *p; ++p) {
        if ((p[0] == 's' || p[0] == 'S') &&
            (p[1] == 'u' || p[1] == 'U')) {
            bool left_ok = (p == cmd) || is_token_sep(p[-1]);
            bool right_ok = is_token_sep(p[2]);
            if (left_ok && right_ok) {
                return true;
            }
        }
    }
    return false;
}

static bool is_root_command(const char* command) {
    if (!command || !*command) return false;
    if (strstr(command, "magisk") ||
        strstr(command, "supersu") ||
        strstr(command, "superuser") ||
        strstr(command, "ksud") ||
        strstr(command, "/proc/mounts") ||
        strstr(command, "/system/bin/su") ||
        strstr(command, "/system/xbin/su") ||
        strstr(command, "/sbin/su") ||
        strstr(command, "/su/bin/su") ||
        (strstr(command, "mount") && strstr(command, "grep"))) {
        return true;
    }
    return contains_su_token(command);
}

// system 代理：阻止 root 检测命令（返回非零退出码表示命令失败/未找到，而非 0）
static int fake_system(const char* command) {
    BYTEHOOK_STACK_SCOPE();

    if (is_root_command(command)) {
        LOGI("Blocked system command: %s", command);
        native_stats_bump("system");
        return 1 << 8; // WIFEXITED with WEXITSTATUS == 1
    }
    return BYTEHOOK_CALL_PREV(fake_system, command);
}

// popen 代理：阻止管道命令检测（通过真实 popen 返回合法管道，兼容 pclose 且输出为空、退出码为 1）
static FILE* fake_popen(const char* command, const char* type) {
    BYTEHOOK_STACK_SCOPE();

    if (is_root_command(command)) {
        LOGI("Blocked popen command: %s", command);
        native_stats_bump("system");
        return BYTEHOOK_CALL_PREV(fake_popen, "/system/bin/sh -c 'exit 1'", type);
    }
    return BYTEHOOK_CALL_PREV(fake_popen, command, type);
}

// strstr 代理：仅拦截 libfekit.so 对敏感关键字的匹配
static char* fake_strstr(const char* haystack, const char* needle) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_strstr, haystack, needle);
    if (result && needle) {
        // Fast length + first-char reject: all sensitive markers are 3..13 chars.
        size_t nlen = strlen(needle);
        if (nlen >= 3 && nlen <= 13) {
            static constexpr const char* kSensitive[] = {
                "lsposed", "xposed", "riru", "zygisk", "magisk", "frida",
                "ksu", "kernelsu", "bytehook", "native-bypass", "xalsace",
                nullptr
            };
            for (int i = 0; kSensitive[i]; ++i) {
                if (__builtin_expect(strcasecmp(needle, kSensitive[i]) == 0, 0)) {
                    LOGD("Blocked strstr match: %s", needle);
                    return nullptr;
                }
            }
        }
    }
    return result;
}

void install_hooks() {
    LOGI("Installing libfekit hooks (ByteHook)...");

    // 命令执行类：全局拦截（调用频率低，安全）
    bytehook_hook_all(nullptr, "system", reinterpret_cast<void*>(fake_system), nullptr, nullptr);
    bytehook_hook_all(nullptr, "popen", reinterpret_cast<void*>(fake_popen), nullptr, nullptr);

    // 字符串匹配：仅对 libfekit.so 作为调用方拦截，避免全局性能损耗
    bytehook_hook_single("libfekit.so", nullptr, "strstr",
                         reinterpret_cast<void*>(fake_strstr), nullptr, nullptr);

    LOGI("libfekit hooks installed");
}

} // namespace hook_libfekit

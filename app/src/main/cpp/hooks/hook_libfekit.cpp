#include "hook_libfekit.h"
#include "../utils/log.h"
#include <bytehook.h>
#include <stdio.h>
#include <string.h>

namespace hook_libfekit {

/**
 * libfekit.so 的检测函数符号被剥离，无法直接 hook。
 * 策略：拦截它依赖的 libc 系统调用（命令执行、字符串匹配、符号解析）。
 */

// `su` 作为独立词或路径组件出现（匹配 `su`、`which su`、`/system/xbin/su`、
// `su -c`，但不匹配 `sushi`/`status`/`issue` 这类含 "su" 子串的无关命令）。
static bool mentions_su(const char* cmd) {
    const char* p = cmd;
    while ((p = strstr(p, "su")) != nullptr) {
        char before = (p == cmd) ? '\0' : p[-1];
        char after = p[2];
        bool left_boundary = (before == '\0' || before == ' ' || before == '/'
                              || before == '\t' || before == ';' || before == '-');
        bool right_boundary = (after == '\0' || after == ' ' || after == '\t'
                              || after == '\n' || after == ';');
        if (left_boundary && right_boundary) return true;
        p += 2;
    }
    return false;
}

// 是否为 root 检测相关命令（magisk / mount 相关 / su）
static bool is_root_command(const char* cmd) {
    return strstr(cmd, "magisk") || strstr(cmd, "/proc/mounts")
        || strstr(cmd, "mount") || mentions_su(cmd);
}

// system 代理：阻止 root 检测命令
static int fake_system(const char* command) {
    BYTEHOOK_STACK_SCOPE();

    if (command && is_root_command(command)) {
        LOGI("Blocked system command: %s", command);
        return 0;
    }
    return BYTEHOOK_CALL_PREV(fake_system, command);
}

// popen 代理：阻止管道命令检测
static FILE* fake_popen(const char* command, const char* type) {
    BYTEHOOK_STACK_SCOPE();

    if (command && is_root_command(command)) {
        LOGI("Blocked popen command: %s", command);
        // Empty in-memory stream: reads hit EOF immediately (no su/mount output),
        // and fmemopen(NULL,...) frees its own buffer on the caller's pclose/fclose.
        return fmemopen(nullptr, 1, "w+");
    }
    return BYTEHOOK_CALL_PREV(fake_popen, command, type);
}

// strstr 代理：仅拦截 libfekit.so 对敏感关键字的匹配
static char* fake_strstr(const char* haystack, const char* needle) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_strstr, haystack, needle);
    if (result && needle) {
        const char* sensitive[] = {
            "lsposed", "xposed", "riru", "zygisk", "magisk", "frida", "KSU", nullptr
        };
        for (int i = 0; sensitive[i]; i++) {
            if (strcmp(needle, sensitive[i]) == 0) {
                LOGD("Blocked strstr match: %s", needle);
                return nullptr;
            }
        }
    }
    return result;
}

void install_hooks() {
    LOGI("Installing libfekit hooks (ByteHook)...");

    // 命令执行类：全局拦截（调用频率低，安全）
    bytehook_hook_all(nullptr, "system", (void*)fake_system, nullptr, nullptr);
    bytehook_hook_all(nullptr, "popen", (void*)fake_popen, nullptr, nullptr);

    // 字符串匹配：仅对 libfekit.so 作为调用方拦截，避免全局性能损耗
    bytehook_hook_single("libfekit.so", nullptr, "strstr", (void*)fake_strstr, nullptr, nullptr);

    LOGI("libfekit hooks installed");
}

} // namespace hook_libfekit

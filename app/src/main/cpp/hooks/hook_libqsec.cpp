#include "hook_libqsec.h"
#include "../utils/log.h"
#include <bytehook.h>
#include <ctype.h>
#include <dlfcn.h>
#include <string.h>

namespace {

#if defined(__LP64__)
static constexpr const char* kFakeLibcPath = "/system/lib64/libc.so";
#else
static constexpr const char* kFakeLibcPath = "/system/lib/libc.so";
#endif

static bool contains_icase(const char* haystack, const char* needle) {
    if (!haystack || !needle || !*needle) return false;
    const unsigned char first = static_cast<unsigned char>(tolower(static_cast<unsigned char>(*needle)));
    for (const char* p = haystack; *p; ++p) {
        if (static_cast<unsigned char>(tolower(static_cast<unsigned char>(*p))) == first) {
            const char* h = p + 1;
            const char* n = needle + 1;
            while (*h && *n &&
                   tolower(static_cast<unsigned char>(*h)) ==
                   tolower(static_cast<unsigned char>(*n))) {
                ++h;
                ++n;
            }
            if (!*n) return true;
        }
    }
    return false;
}

static bool is_hook_lib_name(const char* name) {
    if (!name) return false;
    static constexpr const char* kMarkers[] = {
        "bytehook", "xposed", "lsposed", "substrate", "frida",
        "riru", "zygisk", "native-bypass", "libdexkit", "xalsace",
        nullptr
    };
    for (int i = 0; kMarkers[i]; ++i) {
        if (contains_icase(name, kMarkers[i])) return true;
    }
    return false;
}

static bool is_hook_symbol_name(const char* symbol) {
    if (!symbol) return false;
    static constexpr const char* kMarkers[] = {
        "bytehook", "xposed", "lsposed", "substrate", "frida",
        "inlinehook", "xhook", "sandhook", "native_bypass",
        nullptr
    };
    for (int i = 0; kMarkers[i]; ++i) {
        if (contains_icase(symbol, kMarkers[i])) return true;
    }
    return false;
}

/**
 * Hook dlopen - 防止 QSec 检测 ByteHook 等 hook 框架
 */
static void* hooked_dlopen(const char* filename, int flag) {
    BYTEHOOK_STACK_SCOPE();

    if (filename && is_hook_lib_name(filename)) {
        LOGI("QSec dlopen blocked: %s", filename);
        return nullptr;
    }
    return BYTEHOOK_CALL_PREV(hooked_dlopen, filename, flag);
}

/**
 * Hook dlsym - 防止符号表扫描检测
 */
static void* hooked_dlsym(void* handle, const char* symbol) {
    BYTEHOOK_STACK_SCOPE();

    if (symbol && is_hook_symbol_name(symbol)) {
        LOGI("QSec dlsym blocked: %s", symbol);
        return nullptr;
    }
    return BYTEHOOK_CALL_PREV(hooked_dlsym, handle, symbol);
}

/**
 * Hook dladdr - 防止地址反查检测 hook 框架
 */
static int hooked_dladdr(const void* addr, Dl_info* info) {
    BYTEHOOK_STACK_SCOPE();

    int ret = BYTEHOOK_CALL_PREV(hooked_dladdr, addr, info);
    if (ret != 0 && info && info->dli_fname && is_hook_lib_name(info->dli_fname)) {
        LOGI("QSec dladdr spoofed: %s -> %s", info->dli_fname, kFakeLibcPath);
        info->dli_fname = kFakeLibcPath;
        info->dli_fbase = nullptr;
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
    }
    return ret;
}

} // namespace

/**
 * 安装 libQSec 的 hook
 */
void install_qsec_hooks() {
    LOGI("Installing libQSec hooks (ByteHook)...");

    // Hook dlopen (AUTOMATIC mode uses BYTEHOOK_STACK_SCOPE + BYTEHOOK_CALL_PREV)
    bytehook_stub_t stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dlopen",
        reinterpret_cast<void*>(hooked_dlopen),
        nullptr,
        nullptr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dlopen");
    }

    // Hook dlsym
    stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dlsym",
        reinterpret_cast<void*>(hooked_dlsym),
        nullptr,
        nullptr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dlsym");
    }

    // Hook dladdr
    stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dladdr",
        reinterpret_cast<void*>(hooked_dladdr),
        nullptr,
        nullptr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dladdr");
    }

    LOGI("libQSec hooks installed");
}

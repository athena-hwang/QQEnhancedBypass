#include "hook_libqsec.h"
#include "../utils/log.h"
#include <bytehook.h>
#include <dlfcn.h>
#include <string.h>

namespace {

#if defined(__LP64__)
static constexpr const char* kFakeLibcPath = "/system/lib64/libc.so";
#else
static constexpr const char* kFakeLibcPath = "/system/lib/libc.so";
#endif

// Single-pass stack-buffer lowercasing + Bionic SIMD strstr (zero heap allocation).
static void to_lower_stack(const char* src, char* dst, size_t dst_size) {
    size_t i = 0;
    for (; src[i] && i < dst_size - 1; ++i) {
        unsigned char c = static_cast<unsigned char>(src[i]);
        dst[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
    }
    dst[i] = '\0';
}

static bool is_hook_lib_name(const char* name) {
    if (!name) return false;
    static constexpr const char* kMarkers[] = {
        "bytehook", "xposed", "lsposed", "substrate", "frida",
        "riru", "zygisk", "native-bypass", "libdexkit", "xalsace",
        nullptr
    };
    char lower[256];
    to_lower_stack(name, lower, sizeof(lower));
    for (int i = 0; kMarkers[i]; ++i) {
        if (strstr(lower, kMarkers[i]) != nullptr) return true;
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
    char lower[256];
    to_lower_stack(symbol, lower, sizeof(lower));
    for (int i = 0; kMarkers[i]; ++i) {
        if (strstr(lower, kMarkers[i]) != nullptr) return true;
    }
    return false;
}

/**
 * Hook dlopen - 防止 QSec 检测 ByteHook 等 hook 框架
 */
static void* hooked_dlopen(const char* filename, int flag) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(filename != nullptr && is_hook_lib_name(filename), 0)) {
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

    if (__builtin_expect(symbol != nullptr && is_hook_symbol_name(symbol), 0)) {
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
    if (__builtin_expect(ret != 0 && info != nullptr && info->dli_fname != nullptr &&
                         is_hook_lib_name(info->dli_fname), 0)) {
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

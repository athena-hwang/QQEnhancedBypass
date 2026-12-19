#include "hook_libmsf.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <string.h>

/**
 * libMSFKernel.so / libmsfbootV2.so signature verification (experimental).
 *
 * The verification functions live inside the libraries with stripped symbols,
 * so they cannot be hooked by name. What CAN be hooked at PLT level is the
 * digest comparison itself: an MD5 signature check compares two 16-byte
 * digests via memcmp. We scope memcmp hooks to the two verifying libraries
 * and spoof a mismatch (non-zero) into a match (0) ONLY for 16-byte compares,
 * which are digest-sized. Other compare sizes pass through untouched.
 *
 * Caveat: a legitimate 16-byte mismatch inside these libraries (e.g. two
 * different fingerprints) would also be forced equal. That is why the whole
 * module is Java-toggleable (enable.msfsignaturehooks in qqbypass.conf,
 * default on) - disable it without recompiling if it misbehaves.
 */

namespace hook_libmsf {

// 注意：下面两个函数体几乎相同，但【不能】合并成一个。ByteHook 以代理函数地址
// 作为 stub 身份，BYTEHOOK_CALL_PREV 依赖每个 hook 点有独立的代理函数指针；
// 合并会导致两个库共用一个代理、CALL_PREV 解析错乱。

static int hooked_memcmp_msfkernel(const void* a, const void* b, size_t n) {
    BYTEHOOK_STACK_SCOPE();

    int r = BYTEHOOK_CALL_PREV(hooked_memcmp_msfkernel, a, b, n);
    if (__builtin_expect(n == 16 && r != 0, 0)) {
        LOGI("Signature digest mismatch spoofed to match (libMSFKernel 16-byte compare)");
        native_stats_bump("signature");
        return 0;
    }
    return r;
}

static int hooked_memcmp_msfboot(const void* a, const void* b, size_t n) {
    BYTEHOOK_STACK_SCOPE();

    int r = BYTEHOOK_CALL_PREV(hooked_memcmp_msfboot, a, b, n);
    if (__builtin_expect(n == 16 && r != 0, 0)) {
        LOGI("Signature digest mismatch spoofed to match (libmsfbootV2 16-byte compare)");
        native_stats_bump("signature");
        return 0;
    }
    return r;
}

void install_hooks() {
    LOGI("Installing libMSF signature hooks (experimental)...");

    // PLT-scope memcmp inside the two verifying libraries (AUTOMATIC mode uses
    // BYTEHOOK_STACK_SCOPE + BYTEHOOK_CALL_PREV; 6th arg is callback user data).
    bytehook_stub_t stub_kernel = bytehook_hook_single(
        "libMSFKernel.so",
        nullptr,
        "memcmp",
        reinterpret_cast<void*>(hooked_memcmp_msfkernel),
        nullptr,
        nullptr
    );
    if (stub_kernel == nullptr) {
        LOGW("libMSFKernel memcmp hook registration failed");
    }

    bytehook_stub_t stub_boot = bytehook_hook_single(
        "libmsfbootV2.so",
        nullptr,
        "memcmp",
        reinterpret_cast<void*>(hooked_memcmp_msfboot),
        nullptr,
        nullptr
    );
    if (stub_boot == nullptr) {
        LOGW("libmsfbootV2 memcmp hook registration failed");
    }

    if (stub_kernel != nullptr || stub_boot != nullptr) {
        LOGI("libMSF signature hooks registered (16-byte digest compare spoof)");
    } else {
        LOGW("libMSF signature hooks failed to register");
    }
}

} // namespace hook_libmsf

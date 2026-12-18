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

static int (*original_memcmp_msfkernel)(const void*, const void*, size_t) = nullptr;
static int (*original_memcmp_msfboot)(const void*, const void*, size_t) = nullptr;

static int spoof_digest_mismatch(const void* a, const void* b, size_t n,
                                 int (*orig)(const void*, const void*, size_t)) {
    if (!orig) return 0;
    int r = orig(a, b, n);
    if (r != 0 && n == 16) {
        LOGI("Signature digest mismatch spoofed to match (16-byte compare)");
        native_stats_bump("signature");
        return 0;
    }
    return r;
}

static int hooked_memcmp_msfkernel(const void* a, const void* b, size_t n) {
    return spoof_digest_mismatch(a, b, n, original_memcmp_msfkernel);
}

static int hooked_memcmp_msfboot(const void* a, const void* b, size_t n) {
    return spoof_digest_mismatch(a, b, n, original_memcmp_msfboot);
}

void install_hooks() {
    LOGI("Installing libMSF signature hooks (experimental)...");

    // PLT-scope memcmp inside the two verifying libraries.
    bytehook_stub_t stub = bytehook_hook_single(
        "libMSFKernel.so",
        nullptr,
        "memcmp",
        (void*)hooked_memcmp_msfkernel,
        nullptr,
        (void**)&original_memcmp_msfkernel
    );
    if (stub == nullptr) {
        LOGW("libMSFKernel memcmp hook not installed (library not loaded yet?)");
        original_memcmp_msfkernel = nullptr;
    }

    stub = bytehook_hook_single(
        "libmsfbootV2.so",
        nullptr,
        "memcmp",
        (void*)hooked_memcmp_msfboot,
        nullptr,
        (void**)&original_memcmp_msfboot
    );
    if (stub == nullptr) {
        LOGW("libmsfbootV2 memcmp hook not installed (library not loaded yet?)");
        original_memcmp_msfboot = nullptr;
    }

    if (original_memcmp_msfkernel || original_memcmp_msfboot) {
        LOGI("libMSF signature hooks active (16-byte digest compare spoof)");
    } else {
        LOGI("libMSF signature hooks deferred: neither library resolved yet");
    }
}

} // namespace hook_libmsf

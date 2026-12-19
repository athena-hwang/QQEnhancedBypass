#include "hook_libc.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <mutex>
#include <stdio.h>
#include <string>
#include <string.h>
#include <unistd.h>

namespace hook_libc {

// 直接从 libc 取到的真实函数指针（绕过 PLT，避免在辅助函数里再次触发 hook 造成递归）
static FILE* (*real_fopen)(const char*, const char*) = nullptr;
static char* (*real_fgets)(char*, int, FILE*) = nullptr;
static std::once_flag g_real_funcs_once;

static void ensure_real_funcs() {
    std::call_once(g_real_funcs_once, []() {
        real_fopen = reinterpret_cast<FILE* (*)(const char*, const char*)>(
            dlsym(RTLD_NEXT, "fopen"));
        real_fgets = reinterpret_cast<char* (*)(char*, int, FILE*)>(
            dlsym(RTLD_NEXT, "fgets"));
    });
}

// Case-insensitive substring search (no heap allocation, portable across all Bionic API levels).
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

// Match /proc/self/maps, /proc/thread-self/maps, and /proc/<pid>/maps.
static bool is_maps_path(const char* path) {
    if (!path) return false;
    if (strcmp(path, "/proc/self/maps") == 0 || strcmp(path, "/proc/thread-self/maps") == 0) {
        return true;
    }
    if (strncmp(path, "/proc/", 6) != 0) return false;
    const char* p = path + 6;
    if (!isdigit(static_cast<unsigned char>(*p))) return false;
    while (isdigit(static_cast<unsigned char>(*p))) ++p;
    return strcmp(p, "/maps") == 0;
}

// 构造过滤掉 hook 特征库的 maps 内存流（优先 fmemopen，规避 Android 沙盒下 tmpfile() 因 /tmp 无写权限失败）
static FILE* build_filtered_maps(const char* path) {
    ensure_real_funcs();
    if (!real_fopen || !real_fgets) return nullptr;

    FILE* real = real_fopen(path, "r");
    if (!real) return nullptr;

    static constexpr const char* kBlacklist[] = {
        // Third-party hook/root frameworks
        "lsposed", "xposed", "riru", "zygisk", "edxposed",
        "frida", "substrate", "libdalvikloader", "libandroidcydia",
        "magisk", "ksu", "kernelsu", "supersu", "superuser",
        // Our own injection footprint (including ByteHook and DexKit native libs)
        "libnative-bypass", "libbytehook", "libdexkit", "xalsace", "qq_hook",
        nullptr
    };

    std::string filtered;
    filtered.reserve(64 * 1024);

    char line[1024];
    while (real_fgets(line, sizeof(line), real)) {
        bool drop = false;
        for (int i = 0; kBlacklist[i]; ++i) {
            if (contains_icase(line, kBlacklist[i])) {
                drop = true;
                break;
            }
        }
        if (!drop) {
            filtered.append(line);
        }
    }
    fclose(real);

    // fmemopen(nullptr, size, "w+") allocates an in-memory buffer owned by stdio
    // and automatically frees it on fclose() (supported on Android Bionic API 23+).
    FILE* fake = fmemopen(nullptr, filtered.size() + 1, "w+");
    if (!fake) {
        fake = tmpfile();
        if (!fake) return nullptr;
    }

    if (!filtered.empty()) {
        if (fwrite(filtered.data(), 1, filtered.size(), fake) != filtered.size()) {
            fclose(fake);
            return nullptr;
        }
    }
    fflush(fake);
    rewind(fake);
    return fake;
}

// fopen 代理：重定向 /proc/self/maps 及 /proc/<pid>/maps
static FILE* fake_fopen(const char* path, const char* mode) {
    BYTEHOOK_STACK_SCOPE();

    if (path && (!mode || mode[0] == 'r') && is_maps_path(path)) {
        LOGI("Intercepted fopen: %s", path);
        FILE* fake = build_filtered_maps(path);
        if (fake) {
            native_stats_bump("fopen");
            native_notify_java("maps_filtered", path);
            return fake;
        }
    }
    return BYTEHOOK_CALL_PREV(fake_fopen, path, mode);
}

// fgets 代理：伪造 TracerPid 为 0
static char* fake_fgets(char* s, int size, FILE* stream) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_fgets, s, size, stream);
    if (result && s && size > 0 && strncmp(s, "TracerPid:", 10) == 0) {
        snprintf(s, static_cast<size_t>(size), "TracerPid:\t0\n");
        native_stats_bump("fgets");
    }
    return result;
}

// readlink 代理：隐藏进程真实路径
static ssize_t fake_readlink(const char* path, char* buf, size_t bufsiz) {
    BYTEHOOK_STACK_SCOPE();

    if (path && buf && bufsiz > 0 && strcmp(path, "/proc/self/exe") == 0) {
#if defined(__LP64__)
        static constexpr const char* kFakePath = "/system/bin/app_process64";
#else
        static constexpr const char* kFakePath = "/system/bin/app_process32";
#endif
        size_t len = strlen(kFakePath);
        if (len > bufsiz) len = bufsiz;
        memcpy(buf, kFakePath, len);
        return static_cast<ssize_t>(len);
    }
    return BYTEHOOK_CALL_PREV(fake_readlink, path, buf, bufsiz);
}

// access 代理：隐藏可疑文件（必须设置 errno = ENOENT，否则 EACCES 会暴露文件存在）
static int fake_access(const char* pathname, int mode) {
    BYTEHOOK_STACK_SCOPE();

    if (pathname) {
        static constexpr const char* kHidden[] = {
            "/data/local/tmp/frida",
            "re.frida.server",
            "/system/xposed",
            "/data/adb/lsposed",
            "/data/adb/modules/lsposed",
            "/data/adb/magisk",
            "/sbin/.magisk",
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            nullptr
        };
        for (int i = 0; kHidden[i]; ++i) {
            if (strstr(pathname, kHidden[i])) {
                LOGD("Hidden path access: %s", pathname);
                native_stats_bump("access");
                errno = ENOENT;
                return -1;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_access, pathname, mode);
}

void install_hooks() {
    LOGI("Installing libc hooks (ByteHook)...");
    ensure_real_funcs();

    bytehook_hook_all(nullptr, "fopen", reinterpret_cast<void*>(fake_fopen), nullptr, nullptr);
    bytehook_hook_all(nullptr, "fgets", reinterpret_cast<void*>(fake_fgets), nullptr, nullptr);
    bytehook_hook_all(nullptr, "readlink", reinterpret_cast<void*>(fake_readlink), nullptr, nullptr);
    bytehook_hook_all(nullptr, "access", reinterpret_cast<void*>(fake_access), nullptr, nullptr);

    LOGI("libc hooks installed");
}

} // namespace hook_libc

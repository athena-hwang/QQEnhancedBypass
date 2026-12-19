#include "hook_libc.h"
#include "../utils/log.h"
#include "../utils/stats.h"
#include <bytehook.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace hook_libc {

// 直接从 libc 取到的真实函数指针（绕过 PLT，避免在辅助函数里再次触发 hook 造成递归）
static FILE* (*real_fopen)(const char*, const char*) = nullptr;
static char* (*real_fgets)(char*, int, FILE*) = nullptr;
static pthread_once_t g_real_funcs_once = PTHREAD_ONCE_INIT;

static void init_real_funcs() {
    real_fopen = reinterpret_cast<FILE* (*)(const char*, const char*)>(
        dlsym(RTLD_NEXT, "fopen"));
    real_fgets = reinterpret_cast<char* (*)(char*, int, FILE*)>(
        dlsym(RTLD_NEXT, "fgets"));
}

static inline void ensure_real_funcs() {
    pthread_once(&g_real_funcs_once, init_real_funcs);
}

// Match /proc/self/maps, /proc/thread-self/maps, and /proc/<pid>/maps.
// Caller has already verified path[0] == '/' && path[1] == 'p'.
static bool is_maps_path(const char* path) {
    if (strcmp(path, "/proc/self/maps") == 0 || strcmp(path, "/proc/thread-self/maps") == 0) {
        return true;
    }
    if (strncmp(path, "/proc/", 6) != 0) return false;
    const char* p = path + 6;
    if (!isdigit(static_cast<unsigned char>(*p))) return false;
    while (isdigit(static_cast<unsigned char>(*p))) ++p;
    return strcmp(p, "/maps") == 0;
}

// Find the start of the pathname/tag column in a /proc/self/maps line (first '/' or '[').
// Anonymous mappings without a path or tag return nullptr and are kept immediately.
static inline const char* find_maps_path_column(const char* line) {
    for (const char* p = line; *p; ++p) {
        if (*p == '/' || *p == '[') return p;
    }
    return nullptr;
}

static bool is_blacklisted_maps_tail(const char* tail) {
    static constexpr const char* kBlacklist[] = {
        "lsposed", "xposed", "riru", "zygisk", "edxposed",
        "frida", "substrate", "libdalvikloader", "libandroidcydia",
        "magisk", "ksu", "kernelsu", "supersu", "superuser",
        "libnative-bypass", "libbytehook", "libdexkit", "xalsace", "qq_hook",
        nullptr
    };

    // Lowercase the path tail ONCE into a stack buffer, then use Bionic's
    // SIMD-accelerated strstr() instead of 19 scalar case-insensitive scans.
    char lower[512];
    size_t i = 0;
    for (; tail[i] && i < sizeof(lower) - 1; ++i) {
        unsigned char c = static_cast<unsigned char>(tail[i]);
        lower[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
    }
    lower[i] = '\0';

    for (int k = 0; kBlacklist[k]; ++k) {
        if (strstr(lower, kBlacklist[k]) != nullptr) {
            return true;
        }
    }
    return false;
}

// O(1) streaming /proc/*/maps filter backed by Bionic funopen():
// Uses ~1 KB total heap instead of buffering the entire 200-500 KB maps file twice
// (std::string + fmemopen), and avoids reading past whatever the caller actually consumes.
struct MapsStream {
    FILE* real_fp;
    char line[1024];
    size_t line_pos;
    size_t line_len;
};

static int maps_stream_read(void* cookie, char* out, int out_size) {
    if (!cookie || !out || out_size <= 0) return 0;
    auto* st = static_cast<MapsStream*>(cookie);
    int written = 0;

    while (written < out_size) {
        if (st->line_pos < st->line_len) {
            size_t avail = st->line_len - st->line_pos;
            size_t need = static_cast<size_t>(out_size - written);
            size_t n = avail < need ? avail : need;
            memcpy(out + written, st->line + st->line_pos, n);
            st->line_pos += n;
            written += static_cast<int>(n);
            continue;
        }

        if (!real_fgets(st->line, sizeof(st->line), st->real_fp)) {
            break; // EOF
        }

        size_t len = strlen(st->line);
        const char* tail = find_maps_path_column(st->line);
        if (tail != nullptr && is_blacklisted_maps_tail(tail)) {
            // If this blacklisted line exceeded sizeof(st->line) - 1, drain the remainder
            // up to the trailing '\n' so no tail fragment leaks through.
            while (len > 0 && st->line[len - 1] != '\n') {
                if (!real_fgets(st->line, sizeof(st->line), st->real_fp)) {
                    break;
                }
                len = strlen(st->line);
            }
            continue;
        }

        st->line_pos = 0;
        st->line_len = len;
    }

    return written;
}

static int maps_stream_close(void* cookie) {
    auto* st = static_cast<MapsStream*>(cookie);
    if (st) {
        if (st->real_fp) {
            fclose(st->real_fp);
        }
        free(st);
    }
    return 0;
}

// 构造流式过滤 /proc/*/maps 的 FILE*（恒定 ~1 KB 内存占用，零 C++ STL 依赖）
// 透传调用方原始 mode，保留 "re"(O_CLOEXEC) 等修饰符，避免过滤后的 fd 泄漏到子进程。
static FILE* build_filtered_maps(const char* path, const char* mode) {
    ensure_real_funcs();
    if (!real_fopen || !real_fgets) return nullptr;

    FILE* real = real_fopen(path, mode ? mode : "re");
    if (!real) return nullptr;

    auto* st = static_cast<MapsStream*>(malloc(sizeof(MapsStream)));
    if (!st) {
        fclose(real);
        return nullptr;
    }
    st->real_fp = real;
    st->line_pos = 0;
    st->line_len = 0;

    FILE* fake = funopen(st, maps_stream_read, nullptr, nullptr, maps_stream_close);
    if (!fake) {
        fclose(real);
        free(st);
        return nullptr;
    }
    return fake;
}

// fopen 代理：2 字节快速拒绝对非 /proc 路径零函数调用开销
static FILE* fake_fopen(const char* path, const char* mode) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(path != nullptr && path[0] == '/' && path[1] == 'p' &&
                         (!mode || (mode[0] == 'r' && strchr(mode, '+') == nullptr)) &&
                         is_maps_path(path), 0)) {
        LOGI("Intercepted fopen: %s", path);
        FILE* fake = build_filtered_maps(path, mode);
        if (fake) {
            native_stats_bump("fopen");
            native_notify_java("maps_filtered", path);
            return fake;
        }
    }
    return BYTEHOOK_CALL_PREV(fake_fopen, path, mode);
}

// fgets 代理：1 字节首字符快速拒绝，99.99% 非 TracerPid 行零额外开销
static char* fake_fgets(char* s, int size, FILE* stream) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_fgets, s, size, stream);
    if (__builtin_expect(result != nullptr && s != nullptr && s[0] == 'T' &&
                         size > 10 && memcmp(s, "TracerPid:", 10) == 0, 0)) {
        snprintf(s, static_cast<size_t>(size), "TracerPid:\t0\n");
        native_stats_bump("fgets");
    }
    return result;
}

// readlink 代理：2 字节首前缀快速拒绝
static ssize_t fake_readlink(const char* path, char* buf, size_t bufsiz) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(path != nullptr && path[0] == '/' && path[1] == 'p' &&
                         buf != nullptr && bufsiz > 0 &&
                         strcmp(path, "/proc/self/exe") == 0, 0)) {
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

static bool is_hidden_access_path(const char* p) {
    if (p[0] == '/') {
        const char c1 = p[1];
        if (c1 == 'd') {
            // Ultra-fast reject for QQ's own app data directory (>90% of /data/ access calls).
            if (strncmp(p, "/data/user/0/com.tencent.mobileqq", 33) == 0 ||
                strncmp(p, "/data/data/com.tencent.mobileqq", 31) == 0) {
                return false;
            }
            if (strncmp(p, "/data/adb/", 10) == 0) {
                const char* sub = p + 10;
                return strstr(sub, "lsposed") != nullptr ||
                       strstr(sub, "magisk") != nullptr ||
                       strncmp(sub, "ksu", 3) == 0;
            }
            return strstr(p, "/data/local/tmp/frida") != nullptr;
        }
        if (c1 == 's') {
            if (strncmp(p, "/storage/", 9) == 0 || strncmp(p, "/sdcard/", 8) == 0) {
                return false;
            }
            return strstr(p, "/system/bin/su") != nullptr ||
                   strstr(p, "/system/xbin/su") != nullptr ||
                   strstr(p, "/system/xposed") != nullptr ||
                   strstr(p, "/sbin/su") != nullptr ||
                   strstr(p, "/sbin/.magisk") != nullptr ||
                   strstr(p, "/su/bin/su") != nullptr;
        }
        return false;
    }
    return strstr(p, "re.frida.server") != nullptr;
}

// access 代理：前缀分桶 + 快速拒绝，并正确设置 errno = ENOENT
static int fake_access(const char* pathname, int mode) {
    BYTEHOOK_STACK_SCOPE();

    if (__builtin_expect(pathname != nullptr && is_hidden_access_path(pathname), 0)) {
        LOGD("Hidden path access: %s", pathname);
        native_stats_bump("access");
        errno = ENOENT;
        return -1;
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

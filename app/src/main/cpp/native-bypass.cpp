#include <jni.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <atomic>
#include <bytehook.h>
#include "utils/log.h"
#include "utils/stats.h"
#include "hooks/hook_libc.h"
#include "hooks/hook_libfekit.h"
#include "hooks/hook_libturingxq.h"
#include "hooks/hook_libmsf.h"
#include "hooks/hook_libqsec.h"
#include "hooks/hook_libmsfkernel.h"
#include "hooks/hook_libturingmfa.h"

/**
 * Native Bypass Module for QQ Enhanced Bypass
 *
 * This module provides native-level hooks to bypass detection mechanisms
 * that cannot be handled by Java-layer Xposed hooks.
 *
 * Key targets:
 * - libc: File I/O interception (/proc/self/maps, /proc/self/status)
 * - libfekit.so: Root/Xposed detection
 * - libturingxq.so: ART integrity checks and risk reporting
 * - libMSFKernel.so: qimei36 fingerprint injection (QQ 9.3.50+)
 * - libQSec.so: Anti-hook detection (dlopen/dlsym/dladdr)
 * - libturingmfa.so: Risk reporting channel
 * - libMSF/libmsfbootV2: Signature verification (experimental, toggleable)
 *
 * Java <-> Native channels (both directions are live):
 * - Java -> Native: NativeBypass.notifyDetection / initNativeHooks
 * - Native -> Java: registerNativeCallbackNative caches
 *   UnifiedHookCoordinator.onNativeDetection and hook threads report events.
 */

static std::atomic<bool> g_hooks_installed{false};
static std::atomic<bool> g_init_started{false};
static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;

// ---- Java <-> Native callback channel (Native -> Java) ----
static JavaVM* g_javaVm = nullptr;
static pthread_mutex_t g_callback_mutex = PTHREAD_MUTEX_INITIALIZER;
static jclass g_coordinator_cls = nullptr;      // global ref, guarded by g_callback_mutex
static jmethodID g_onNativeDetection_mid = nullptr;
static std::atomic<bool> g_callbacks_enabled{false};

// ---- Feature flags (set from Java before install thread starts) ----
static std::atomic<bool> g_signature_hooks_enabled{false};

// ---- Shared interception counters (lock-free atomics bumped by hook modules) ----
static std::atomic<int> g_fopen_intercepts{0};
static std::atomic<int> g_fgets_intercepts{0};
static std::atomic<int> g_system_blocks{0};
static std::atomic<int> g_access_blocks{0};
static std::atomic<int> g_signature_spoofs{0};
static std::atomic<int> g_risk_blocks{0};

/**
 * Install all hooks in a background thread
 */
static void* install_hooks_thread(void* arg) {
    (void)arg;
    LOGI("=== Native Bypass Module Starting ===");
    LOGI("Process: %d", getpid());

    // Wait a bit for QQ libraries to load
    sleep(2);

    pthread_mutex_lock(&g_init_mutex);

    if (g_hooks_installed.load(std::memory_order_acquire)) {
        pthread_mutex_unlock(&g_init_mutex);
        return nullptr;
    }

    // 初始化 ByteHook（AUTOMATIC 模式：自动 hook 后续加载的库）
    int bh_ret = bytehook_init(BYTEHOOK_MODE_AUTOMATIC, false);
    if (bh_ret != 0) {
        LOGE("bytehook_init failed: %d", bh_ret);
        g_init_started.store(false, std::memory_order_release);
        pthread_mutex_unlock(&g_init_mutex);
        return nullptr;
    }
    LOGI("ByteHook initialized (AUTOMATIC mode)");

    // Install hooks in order of importance
    LOGI("Installing hooks...");

    // 1. libc hooks (highest priority - intercept file I/O)
    hook_libc::install_hooks();

    // 2. libfekit.so hooks (root/xposed detection)
    hook_libfekit::install_hooks();

    // 3. libturingxq.so hooks (ART integrity and risk reporting)
    hook_libturingxq::install_hooks();

    // 4. QQ 9.3.50+ extended hooks
    install_qsec_hooks();        // Anti-hook detection
    install_msfkernel_hooks();   // qimei36 fingerprint injection
    install_turingmfa_hooks();   // Risk reporting channel

    // 5. libMSF/libmsfbootV2 signature verification (experimental, Java-toggleable)
    if (g_signature_hooks_enabled.load(std::memory_order_acquire)) {
        hook_libmsf::install_hooks();
    } else {
        LOGI("libMSF signature hooks disabled by config");
    }

    g_hooks_installed.store(true, std::memory_order_release);
    LOGI("=== All Native Hooks Installed Successfully (Protection Level: Full 80%%) ===");

    pthread_mutex_unlock(&g_init_mutex);

    // Event-driven notification back to Java (eliminates the Java polling thread).
    native_notify_java("native_ready", "Full (80%)");

    return nullptr;
}

/**
 * Initialize native hooks
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_initNativeHooksNative(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    LOGI("initNativeHooks called");

    if (g_hooks_installed.load(std::memory_order_acquire)) {
        LOGW("Native hooks already installed");
        return;
    }

    if (g_init_started.exchange(true, std::memory_order_acq_rel)) {
        LOGW("Native hook installation already in progress");
        return;
    }

    // Use a compact 256 KB stack (vs 1-8 MB default; still plenty for ART AttachCurrentThread).
    pthread_attr_t attr;
    bool attr_ok = (pthread_attr_init(&attr) == 0);
    if (attr_ok) {
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, 256 * 1024);
    }

    pthread_t thread;
    int rc = pthread_create(&thread, attr_ok ? &attr : nullptr, install_hooks_thread, nullptr);
    if (attr_ok) {
        pthread_attr_destroy(&attr);
    }

    if (rc == 0) {
        if (!attr_ok) {
            pthread_detach(thread);
        }
        LOGI("Hook installation thread started (256KB stack)");
    } else {
        g_init_started.store(false, std::memory_order_release);
        LOGE("Failed to create hook installation thread");
    }
}

/**
 * Cache the Java callback target so native hook threads can report events.
 * Called from Java (UnifiedHookCoordinator.registerNativeCallbacks) via
 * NativeBypass.registerNativeCallback().
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_registerNativeCallbackNative(JNIEnv* env, jclass clazz) {
    (void)clazz;
    jclass local = env->FindClass("io/github/xalsace/qqbypass/hooks/UnifiedHookCoordinator");
    if (local == nullptr) {
        env->ExceptionClear();
        LOGE("Coordinator class not found; callback channel not registered");
        return;
    }

    jclass global_cls = (jclass) env->NewGlobalRef(local);
    env->DeleteLocalRef(local);
    if (global_cls == nullptr) {
        env->ExceptionClear();
        LOGE("Failed to allocate global ref for UnifiedHookCoordinator");
        return;
    }

    jmethodID mid = env->GetStaticMethodID(
        global_cls, "onNativeDetection", "(Ljava/lang/String;Ljava/lang/String;)V");
    if (mid == nullptr) {
        env->ExceptionClear();
        LOGE("onNativeDetection(String,String)V not found; callback channel not registered");
        env->DeleteGlobalRef(global_cls);
        return;
    }

    jclass old_cls = nullptr;
    pthread_mutex_lock(&g_callback_mutex);
    old_cls = g_coordinator_cls;
    g_coordinator_cls = global_cls;
    g_onNativeDetection_mid = mid;
    g_callbacks_enabled.store(true, std::memory_order_release);
    pthread_mutex_unlock(&g_callback_mutex);

    if (old_cls != nullptr) {
        env->DeleteGlobalRef(old_cls);
    }

    LOGI("Native->Java callback channel armed (UnifiedHookCoordinator.onNativeDetection)");
}

/**
 * Set the experimental signature-hook feature flag (called from Java before
 * initNativeHooks).
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_setSignatureHookEnabledNative(
    JNIEnv* env, jclass clazz, jboolean enabled) {
    (void)env;
    (void)clazz;
    bool flag = (enabled == JNI_TRUE);
    g_signature_hooks_enabled.store(flag, std::memory_order_release);
    LOGI("Signature hook flag set to %s", flag ? "true" : "false");
}

/**
 * Check if hooks are installed
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_isHooksInstalledNative(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    return g_hooks_installed.load(std::memory_order_acquire) ? JNI_TRUE : JNI_FALSE;
}

/**
 * Get hook status message
 */
extern "C" JNIEXPORT jstring JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_getHookStatusNative(JNIEnv* env, jclass clazz) {
    (void)clazz;
    if (g_hooks_installed.load(std::memory_order_acquire)) {
        return env->NewStringUTF("Native hooks installed successfully");
    } else {
        return env->NewStringUTF("Native hooks not installed yet");
    }
}

/**
 * Notify Native layer about Java detection event (Java -> Native communication)
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_notifyDetectionNative(
    JNIEnv* env, jclass clazz, jstring event, jstring data) {
    (void)clazz;
    if (event == nullptr) {
        return;
    }

    const char* event_str = env->GetStringUTFChars(event, nullptr);
    if (event_str == nullptr) {
        // OOM: GetStringUTFChars left a pending exception. Clear it before
        // returning to Java so later JNI calls on this thread are not poisoned.
        env->ExceptionClear();
        return;
    }
    const char* data_str = (data != nullptr) ? env->GetStringUTFChars(data, nullptr) : nullptr;
    if (data != nullptr && data_str == nullptr) {
        env->ExceptionClear();
    }

    // event_str is non-null here (we returned early above on OOM).
    const char* safe_data = data_str ? data_str : "";
    LOGI("[Java->Native] Detection event: %s, data: %s", event_str, safe_data);

    if (strcmp(event_str, "file_blocked") == 0) {
        LOGD("Java layer blocked file access: %s", safe_data);
    } else if (strcmp(event_str, "package_hidden") == 0) {
        LOGD("Java layer hid package: %s", safe_data);
    }

    env->ReleaseStringUTFChars(event, event_str);
    if (data != nullptr && data_str != nullptr) {
        env->ReleaseStringUTFChars(data, data_str);
    }
}

/**
 * Check if specific hook is active
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_isHookActiveNative(
    JNIEnv* env, jclass clazz, jstring hookName) {
    (void)clazz;
    if (hookName == nullptr) {
        return JNI_FALSE;
    }

    const char* hook_name = env->GetStringUTFChars(hookName, nullptr);
    if (hook_name == nullptr) {
        return JNI_FALSE;
    }

    bool installed = g_hooks_installed.load(std::memory_order_acquire);
    bool is_active = false;

    if (installed) {
        if (strcmp(hook_name, "fopen") == 0 ||
            strcmp(hook_name, "fgets") == 0 ||
            strcmp(hook_name, "readlink") == 0 ||
            strcmp(hook_name, "access") == 0 ||
            strcmp(hook_name, "system") == 0 ||
            strcmp(hook_name, "popen") == 0 ||
            strcmp(hook_name, "strstr") == 0 ||
            strcmp(hook_name, "send") == 0 ||
            strcmp(hook_name, "sendto") == 0 ||
            strcmp(hook_name, "dlopen") == 0 ||
            strcmp(hook_name, "dlsym") == 0 ||
            strcmp(hook_name, "dladdr") == 0) {
            is_active = true;
        } else if (strcmp(hook_name, "memcmp") == 0) {
            is_active = g_signature_hooks_enabled.load(std::memory_order_acquire);
        }
    }

    env->ReleaseStringUTFChars(hookName, hook_name);
    return is_active ? JNI_TRUE : JNI_FALSE;
}

/**
 * Get detailed hook statistics
 */
extern "C" JNIEXPORT jstring JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_getHookStatisticsNative(
    JNIEnv* env, jclass clazz) {
    (void)clazz;
    bool installed = g_hooks_installed.load(std::memory_order_acquire);
    bool callbacks = g_callbacks_enabled.load(std::memory_order_acquire);

    char stats[768];
    snprintf(stats, sizeof(stats),
        "Native Hook Statistics:\n"
        "- Hooks Installed: %s\n"
        "- Java callback channel: %s\n"
        "- fopen intercepts: %d\n"
        "- fgets (TracerPid) spoofs: %d\n"
        "- access() hides: %d\n"
        "- signature spoofs: %d\n"
        "- system()/popen() blocks: %d\n"
        "- risk network blocks: %d\n"
        "- Protection Level: %s",
        installed ? "Yes" : "No",
        callbacks ? "registered" : "not registered",
        g_fopen_intercepts.load(std::memory_order_relaxed),
        g_fgets_intercepts.load(std::memory_order_relaxed),
        g_access_blocks.load(std::memory_order_relaxed),
        g_signature_spoofs.load(std::memory_order_relaxed),
        g_system_blocks.load(std::memory_order_relaxed),
        g_risk_blocks.load(std::memory_order_relaxed),
        installed ? "Full (80%)" : "Partial (30%)");

    return env->NewStringUTF(stats);
}

// =====================================================================
// Service functions used by the hook modules (utils/stats.h)
// =====================================================================

/**
 * Bump a shared interception counter. kind is one of:
 * "fopen", "fgets", "system", "access", "signature", "risk".
 */
void native_stats_bump(const char* kind) {
    if (!kind) return;
    if (strcmp(kind, "fopen") == 0) g_fopen_intercepts.fetch_add(1, std::memory_order_relaxed);
    else if (strcmp(kind, "fgets") == 0) g_fgets_intercepts.fetch_add(1, std::memory_order_relaxed);
    else if (strcmp(kind, "system") == 0) g_system_blocks.fetch_add(1, std::memory_order_relaxed);
    else if (strcmp(kind, "access") == 0) g_access_blocks.fetch_add(1, std::memory_order_relaxed);
    else if (strcmp(kind, "signature") == 0) g_signature_spoofs.fetch_add(1, std::memory_order_relaxed);
    else if (strcmp(kind, "risk") == 0) g_risk_blocks.fetch_add(1, std::memory_order_relaxed);
}

/**
 * Fire the Native -> Java event channel (no-op until registered).
 * Attaches the current thread when called from a non-Java thread.
 */
void native_notify_java(const char* event, const char* data) {
    if (!g_callbacks_enabled.load(std::memory_order_acquire) || g_javaVm == nullptr) {
        return;
    }

    JNIEnv* env = nullptr;
    bool attached = false;
    jint getEnvRet = g_javaVm->GetEnv((void**)&env, JNI_VERSION_1_6);
    if (getEnvRet == JNI_EDETACHED) {
        if (g_javaVm->AttachCurrentThread(&env, nullptr) != JNI_OK || env == nullptr) {
            return;
        }
        attached = true;
    } else if (getEnvRet != JNI_OK || env == nullptr) {
        return;
    }

    // Snapshot global ref into a local ref under lock so re-registration cannot
    // race and free g_coordinator_cls while we invoke into Java.
    jclass local_cls = nullptr;
    jmethodID mid = nullptr;
    pthread_mutex_lock(&g_callback_mutex);
    if (g_callbacks_enabled.load(std::memory_order_relaxed) &&
        g_coordinator_cls != nullptr &&
        g_onNativeDetection_mid != nullptr) {
        local_cls = (jclass) env->NewLocalRef(g_coordinator_cls);
        mid = g_onNativeDetection_mid;
    }
    pthread_mutex_unlock(&g_callback_mutex);

    if (local_cls != nullptr && mid != nullptr) {
        jstring je = env->NewStringUTF(event ? event : "");
        jstring jd = env->NewStringUTF(data ? data : "");
        if (je && jd) {
            env->CallStaticVoidMethod(local_cls, mid, je, jd);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        }
        if (je) env->DeleteLocalRef(je);
        if (jd) env->DeleteLocalRef(jd);
        env->DeleteLocalRef(local_cls);
    }

    if (attached) {
        g_javaVm->DetachCurrentThread();
    }
}

/**
 * JNI_OnLoad - called when library is loaded.
 *
 * MUST have C linkage: ART resolves the exact unmangled symbol "JNI_OnLoad"
 * via dlsym. Without extern "C", C++ name-mangling prevents JNI_OnLoad from
 * running and leaves g_javaVm null.
 */
extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    LOGI("=== Native Bypass Library Loaded ===");

    // Cache the JVM so native hook threads can call back into Java later.
    g_javaVm = vm;

    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("Failed to get JNI environment");
        return JNI_ERR;
    }

    LOGI("JNI_OnLoad complete, waiting for initNativeHooks() call");
    return JNI_VERSION_1_6;
}

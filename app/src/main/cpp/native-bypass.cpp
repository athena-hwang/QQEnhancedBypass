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

// Read from several threads (JNI callers) while the install thread flips it,
// so keep it atomic rather than a plain bool read outside the mutex.
static std::atomic<bool> g_hooks_installed{false};
static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;

// ---- Java <-> Native callback channel (Native -> Java) ----
static JavaVM* g_javaVm = nullptr;
static jclass g_coordinator_cls = nullptr;      // global ref, cached
static jmethodID g_onNativeDetection_mid = nullptr;
static volatile bool g_callbacks_enabled = false;

// ---- Feature flags (set from Java before install thread starts) ----
static volatile bool g_signature_hooks_enabled = true;

// ---- Shared interception counters (bumped by hook_libc / hook_libmsf) ----
// Bumped from hook threads and read from a JNI thread, so use atomics.
static std::atomic<int> g_fopen_intercepts{0};
static std::atomic<int> g_fgets_intercepts{0};
static std::atomic<int> g_system_blocks{0};
static std::atomic<int> g_access_blocks{0};
static std::atomic<int> g_signature_spoofs{0};

/**
 * Install all hooks in a background thread
 */
static void* install_hooks_thread(void* arg) {
    LOGI("=== Native Bypass Module Starting ===");
    LOGI("Process: %d", getpid());

    // Wait a bit for QQ libraries to load
    sleep(2);

    pthread_mutex_lock(&g_init_mutex);

    if (g_hooks_installed) {
        pthread_mutex_unlock(&g_init_mutex);
        return nullptr;
    }

    // 初始化 ByteHook（AUTOMATIC 模式：自动 hook 后续加载的库）
    int bh_ret = bytehook_init(BYTEHOOK_MODE_AUTOMATIC, false);
    if (bh_ret != 0) {
        LOGE("bytehook_init failed: %d", bh_ret);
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
    if (g_signature_hooks_enabled) {
        hook_libmsf::install_hooks();
    } else {
        LOGI("libMSF signature hooks disabled by config");
    }

    g_hooks_installed = true;
    LOGI("=== All Native Hooks Installed Successfully ===");

    pthread_mutex_unlock(&g_init_mutex);

    return nullptr;
}

/**
 * Initialize native hooks
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_initNativeHooksNative(JNIEnv* env, jclass clazz) {
    LOGI("initNativeHooks called");

    if (g_hooks_installed) {
        LOGW("Native hooks already installed");
        return;
    }

    // Install hooks in background thread to avoid blocking
    pthread_t thread;
    if (pthread_create(&thread, nullptr, install_hooks_thread, nullptr) == 0) {
        pthread_detach(thread);
        LOGI("Hook installation thread started");
    } else {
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
    if (g_coordinator_cls != nullptr) {
        // Re-register: drop the old global ref first
        env->DeleteGlobalRef(g_coordinator_cls);
        g_coordinator_cls = nullptr;
        g_callbacks_enabled = false;
    }

    jclass local = env->FindClass("io/github/xalsace/qqbypass/hooks/UnifiedHookCoordinator");
    if (local == nullptr) {
        env->ExceptionClear();
        LOGE("Coordinator class not found; callback channel not registered");
        return;
    }

    g_coordinator_cls = (jclass) env->NewGlobalRef(local);
    env->DeleteLocalRef(local);

    g_onNativeDetection_mid = env->GetStaticMethodID(
        g_coordinator_cls, "onNativeDetection", "(Ljava/lang/String;Ljava/lang/String;)V");
    if (g_onNativeDetection_mid == nullptr) {
        env->ExceptionClear();
        LOGE("onNativeDetection(String,String)V not found; callback channel not registered");
        env->DeleteGlobalRef(g_coordinator_cls);
        g_coordinator_cls = nullptr;
        return;
    }

    g_callbacks_enabled = true;
    LOGI("Native->Java callback channel armed (UnifiedHookCoordinator.onNativeDetection)");
}

/**
 * Set the experimental signature-hook feature flag (called from Java before
 * initNativeHooks).
 */
extern "C" JNIEXPORT void JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_setSignatureHookEnabledNative(
    JNIEnv* env, jclass clazz, jboolean enabled) {
    g_signature_hooks_enabled = (enabled == JNI_TRUE);
    LOGI("Signature hook flag set to %s", g_signature_hooks_enabled ? "true" : "false");
}

/**
 * Check if hooks are installed
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_isHooksInstalledNative(JNIEnv* env, jclass clazz) {
    return g_hooks_installed;
}

/**
 * Get hook status message
 */
extern "C" JNIEXPORT jstring JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_getHookStatusNative(JNIEnv* env, jclass clazz) {
    if (g_hooks_installed) {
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

    const char* event_str = event ? env->GetStringUTFChars(event, nullptr) : nullptr;
    const char* data_str = data ? env->GetStringUTFChars(data, nullptr) : nullptr;

    // GetStringUTFChars can return null on OOM; guard before any strcmp/printf.
    if (event_str) {
        LOGI("[Java->Native] Detection event: %s, data: %s",
             event_str, data_str ? data_str : "(null)");

        if (strcmp(event_str, "file_blocked") == 0) {
            LOGD("Java layer blocked file access: %s", data_str ? data_str : "(null)");
        } else if (strcmp(event_str, "package_hidden") == 0) {
            LOGD("Java layer hid package: %s", data_str ? data_str : "(null)");
        }
    }

    if (event_str) env->ReleaseStringUTFChars(event, event_str);
    if (data_str) env->ReleaseStringUTFChars(data, data_str);
}

/**
 * Check if specific hook is active
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_isHookActiveNative(
    JNIEnv* env, jclass clazz, jstring hookName) {

    const char* hook_name = env->GetStringUTFChars(hookName, nullptr);
    bool is_active = false;

    // Check specific hooks
    if (strcmp(hook_name, "fopen") == 0 ||
        strcmp(hook_name, "fgets") == 0 ||
        strcmp(hook_name, "system") == 0 ||
        strcmp(hook_name, "access") == 0) {
        is_active = g_hooks_installed;
    }

    env->ReleaseStringUTFChars(hookName, hook_name);
    return is_active;
}

/**
 * Get detailed hook statistics
 */
extern "C" JNIEXPORT jstring JNICALL
Java_io_github_xalsace_qqbypass_NativeBypass_getHookStatisticsNative(
    JNIEnv* env, jclass clazz) {

    char stats[768];
    snprintf(stats, sizeof(stats),
        "Native Hook Statistics:\n"
        "- Hooks Installed: %s\n"
        "- Java callback channel: %s\n"
        "- fopen intercepts: %d\n"
        "- fgets (TracerPid) spoofs: %d\n"
        "- access() hides: %d\n"
        "- signature spoofs: %d\n"
        "- system() blocks: %d\n"
        "- Protection Level: %s",
        g_hooks_installed ? "Yes" : "No",
        g_callbacks_enabled ? "registered" : "not registered",
        g_fopen_intercepts.load(),
        g_fgets_intercepts.load(),
        g_access_blocks.load(),
        g_signature_spoofs.load(),
        g_system_blocks.load(),
        g_hooks_installed ? "Full (80%)" : "Partial (30%)");

    return env->NewStringUTF(stats);
}

// =====================================================================
// Service functions used by the hook modules (utils/stats.h)
// =====================================================================

/**
 * Bump a shared interception counter. kind is one of:
 * "fopen", "fgets", "system", "access", "signature".
 */
void native_stats_bump(const char* kind) {
    if (!kind) return;
    if (strcmp(kind, "fopen") == 0) g_fopen_intercepts++;
    else if (strcmp(kind, "fgets") == 0) g_fgets_intercepts++;
    else if (strcmp(kind, "system") == 0) g_system_blocks++;
    else if (strcmp(kind, "access") == 0) g_access_blocks++;
    else if (strcmp(kind, "signature") == 0) g_signature_spoofs++;
}

/**
 * Fire the Native -> Java event channel (no-op until registered).
 * Attaches the current thread when called from a non-Java thread.
 */
void native_notify_java(const char* event, const char* data) {
    if (!g_callbacks_enabled || g_coordinator_cls == nullptr || g_onNativeDetection_mid == nullptr
            || g_javaVm == nullptr) {
        return;
    }

    JNIEnv* env = nullptr;
    bool attached = false;
    jint getEnvRet = g_javaVm->GetEnv((void**)&env, JNI_VERSION_1_6);
    if (getEnvRet == JNI_EDETACHED) {
        if (g_javaVm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
            return;
        }
        attached = true;
    } else if (getEnvRet != JNI_OK || env == nullptr) {
        return;
    }

    jstring je = env->NewStringUTF(event ? event : "");
    jstring jd = env->NewStringUTF(data ? data : "");
    if (je && jd) {
        env->CallStaticVoidMethod(g_coordinator_cls, g_onNativeDetection_mid, je, jd);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }
    if (je) env->DeleteLocalRef(je);
    if (jd) env->DeleteLocalRef(jd);

    if (attached) {
        g_javaVm->DetachCurrentThread();
    }
}

/**
 * JNI_OnLoad - called when library is loaded.
 *
 * MUST have C linkage: the runtime resolves it by the exact symbol name
 * "JNI_OnLoad" via dlsym. Compiled as C++ without extern "C" the symbol is
 * name-mangled, so the runtime never finds it, g_javaVm is never cached, and
 * the whole Native -> Java callback channel silently dies.
 */
extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    LOGI("=== Native Bypass Library Loaded ===");

    // Cache the JVM so native hook threads can call back into Java later.
    g_javaVm = vm;

    JNIEnv* env;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("Failed to get JNI environment");
        return JNI_ERR;
    }

    LOGI("JNI_OnLoad complete, waiting for initNativeHooks() call");
    return JNI_VERSION_1_6;
}

#include "hook_libmsfkernel.h"
#include "../utils/log.h"
#include <bytehook.h>
#include <jni.h>

/**
 * Hook MSFKernelBridge.native_setQimei36
 *
 * 这个函数将 qimei36 设备指纹注入到 MSF 协议层，是风控的核心数据源。
 * 拦截它可以观察/记录指纹上报行为。
 */
static void hooked_setQimei36(JNIEnv* env, jobject thiz, jstring qimei36) {
    BYTEHOOK_STACK_SCOPE();

    const char* qimei_str = (env != nullptr && qimei36 != nullptr)
        ? env->GetStringUTFChars(qimei36, nullptr)
        : nullptr;

    // GetStringUTFChars 失败(OOM)会挂起异常，清掉以免污染后续 JNI 调用；
    // 仍然放行原函数，保证登录/设备注册链路不受影响。
    if (env != nullptr && qimei36 != nullptr && qimei_str == nullptr) {
        env->ExceptionClear();
    }

    LOGI("MSFKernel setQimei36 intercepted: %s", qimei_str ? qimei_str : "(null)");

    if (qimei_str != nullptr) {
        env->ReleaseStringUTFChars(qimei36, qimei_str);
    }

    // 当前策略：放行但记录，通过 BYTEHOOK_CALL_PREV 正确调用原函数
    BYTEHOOK_CALL_PREV(hooked_setQimei36, env, thiz, qimei36);
}

/**
 * 安装 libMSFKernel 的 hook
 */
void install_msfkernel_hooks() {
    LOGI("Installing libMSFKernel hooks (ByteHook)...");

    // Verified real export symbol (QQ 9.3.50, via llvm-nm on libMSFKernel.so):
    //   Java_com_tencent_mobileqq_msfcore_MSFKernelBridge_00024CppProxy_native_1setQimei36
    bytehook_stub_t stub = bytehook_hook_single(
        "libMSFKernel.so",
        nullptr,
        "Java_com_tencent_mobileqq_msfcore_MSFKernelBridge_00024CppProxy_native_1setQimei36",
        reinterpret_cast<void*>(hooked_setQimei36),
        nullptr,
        nullptr
    );

    if (stub == nullptr) {
        LOGE("Failed to hook MSFKernel setQimei36 (symbol not found in libMSFKernel.so)");
    } else {
        LOGI("libMSFKernel setQimei36 hook installed (real CppProxy symbol)");
    }
}

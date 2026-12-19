package io.github.xalsace.qqbypass.hooks;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Debug & Emulator Detection Bypass (modern libxposed API).
 *
 * Handles {@code Debug.isDebuggerConnected} and TuringFD TracerPid helpers.
 *
 * NOTE: Shared framework hot-paths ({@code BufferedReader.readLine()},
 * {@code SystemProperties.get/getInt/getBoolean}, and
 * {@code ApplicationPackageManager.getApplicationInfo}) are consolidated in
 * {@link FrameworkHotPathHook}.
 */
public class DebugDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_DEBUG_BYPASS) return;

        XposedEntry.log("Initializing Debug Detection Bypass");

        hookDebuggerConnected();
        hookTuringTracerPidChecks();
    }

    private static void hookDebuggerConnected() {
        HookUtils.hookMethod(android.os.Debug.class, "isDebuggerConnected", chain -> false);
    }

    private static void hookTuringTracerPidChecks() {
        String[] turingClasses = {
            "com.tencent.tfd.sdk.wxa.Blueberry",
            "com.tencent.turingcam.oqKCa",
            "com.tencent.turingfd.sdk.xq.Pomegranate"
        };
        for (String className : turingClasses) {
            HookUtils.hookAllMethods(className, "b", chain -> {
                Class<?> returnType = HookUtils.getReturnType(chain);
                if (returnType == int.class || returnType == Integer.class) {
                    return 0;
                }
                if (returnType == boolean.class || returnType == Boolean.class) {
                    return false;
                }
                return chain.proceed();
            });
        }
    }
}

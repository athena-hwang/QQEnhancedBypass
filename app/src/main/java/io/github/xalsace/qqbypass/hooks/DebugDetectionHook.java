package io.github.xalsace.qqbypass.hooks;

import java.io.BufferedReader;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Debug & Emulator Detection Bypass (modern libxposed API).
 *
 * TracerPid, ro.debuggable/ro.secure, FLAG_DEBUGGABLE and emulator props.
 */
public class DebugDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_DEBUG_BYPASS) return;

        XposedEntry.log("Initializing Debug Detection Bypass");

        hookDebuggerConnected();
        hookTracerPidChecks();
        hookSystemProperties();
        hookApplicationInfo();
    }

    private static void hookDebuggerConnected() {
        // Universal framework check (version-independent): Debug.isDebuggerConnected().
        // Static layer so it is active in EVERY QQ process, not just the one
        // where the DexKit dynamic layer runs.
        HookUtils.hookMethod(android.os.Debug.class, "isDebuggerConnected", chain -> false);
    }

    private static void hookTracerPidChecks() {
        // Hook BufferedReader.readLine for /proc/self/status TracerPid
        HookUtils.hookMethod(BufferedReader.class, "readLine", new Class<?>[0], chain -> {
            String line = (String) chain.proceed();
            if (line != null && line.startsWith("TracerPid:")) {
                // Always report not-being-traced
                XposedEntry.logVerbose("Spoofed TracerPid to 0");
                return "TracerPid:\t0";
            }
            return line;
        });

        // TuringFD specific TracerPid checks (return-type guarded to avoid ClassCastException)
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

    private static void hookSystemProperties() {
        // Unified SystemProperties.get hook for both debug and emulator properties
        // (avoids stacking duplicate hooks on hot SystemProperties.get calls).
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return "0";
                if ("ro.secure".equals(key)) return "1";
                if ("ro.kernel.qemu".equals(key)) return "0";
                if ("ro.product.device".equals(key)) {
                    Object result = chain.proceed();
                    if ("goldfish".equals(result) || "vbox86".equals(result)) {
                        return "unknown";
                    }
                    return result;
                }
            }
            return chain.proceed();
        });

        HookUtils.hookAllMethods("android.os.SystemProperties", "getInt", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return 0;
                if ("ro.secure".equals(key)) return 1;
                if ("ro.kernel.qemu".equals(key)) return 0;
            }
            return chain.proceed();
        });

        HookUtils.hookAllMethods("android.os.SystemProperties", "getBoolean", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return false;
                if ("ro.secure".equals(key)) return true;
                if ("ro.kernel.qemu".equals(key)) return false;
            }
            return chain.proceed();
        });
    }

    private static void hookApplicationInfo() {
        // Remove FLAG_DEBUGGABLE from ApplicationInfo
        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getApplicationInfo", chain -> {
            Object appInfo = chain.proceed();
            if (appInfo instanceof android.content.pm.ApplicationInfo) {
                android.content.pm.ApplicationInfo info = (android.content.pm.ApplicationInfo) appInfo;
                info.flags &= ~android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE;
            }
            return appInfo;
        });
    }
}

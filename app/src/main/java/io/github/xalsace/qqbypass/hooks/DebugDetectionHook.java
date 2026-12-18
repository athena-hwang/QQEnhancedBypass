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
        hookDebugProperties();
        hookApplicationInfo();
        hookEmulatorDetection();
        hookTuringDebugChecks();
    }

    private static void hookDebuggerConnected() {
        // Universal framework check (version-independent): Debug.isDebuggerConnected().
        // Static layer so it is active in EVERY QQ process, not just the one
        // where the DexKit dynamic layer runs.
        HookUtils.hookMethod(android.os.Debug.class, "isDebuggerConnected", chain -> false);
    }

    private static void hookTracerPidChecks() {
        // Hook BufferedReader.readLine for /proc/self/status TracerPid
        HookUtils.hookMethod(BufferedReader.class, "readLine", chain -> {
            String line = (String) chain.proceed();
            if (line != null && line.startsWith("TracerPid:")) {
                // Always report not-being-traced
                XposedEntry.log("Spoofed TracerPid to 0");
                return "TracerPid:\t0";
            }
            return line;
        });

        // TuringFD specific TracerPid checks
        String[] turingClasses = {
            "com.tencent.tfd.sdk.wxa.Blueberry",
            "com.tencent.turingcam.oqKCa",
            "com.tencent.turingfd.sdk.xq.Pomegranate"
        };
        for (String className : turingClasses) {
            HookUtils.hookAllMethods(className, "b", chain -> {
                // These methods check TracerPid -> return 0 (not debugging)
                return 0;
            });
        }
    }

    private static void hookDebugProperties() {
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return "0";
                else if ("ro.secure".equals(key)) return "1";
            }
            return result;
        });

        HookUtils.hookAllMethods("android.os.SystemProperties", "getInt", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return 0;
                else if ("ro.secure".equals(key)) return 1;
            }
            return result;
        });

        HookUtils.hookAllMethods("android.os.SystemProperties", "getBoolean", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.debuggable".equals(key)) return false;
                else if ("ro.secure".equals(key)) return true;
            }
            return result;
        });
    }

    private static void hookApplicationInfo() {
        // Remove FLAG_DEBUGGABLE from ApplicationInfo
        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getApplicationInfo", chain -> {
            Object appInfo = chain.proceed();
            if (appInfo != null) {
                android.content.pm.ApplicationInfo info = (android.content.pm.ApplicationInfo) appInfo;
                info.flags &= ~android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE;
            }
            return appInfo;
        });
    }

    private static void hookEmulatorDetection() {
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if ("ro.kernel.qemu".equals(key)) return "0";
                else if ("ro.product.device".equals(key)) {
                    String r = (String) result;
                    if ("goldfish".equals(r) || "vbox86".equals(r)) return "unknown";
                }
            }
            return result;
        });
    }

    private static void hookTuringDebugChecks() {
        // TuringFD checks are primarily in native code (libfekit.so, libturingxq.so)
        // and are handled by the native bypass layer
    }
}

package io.github.xalsace.qqbypass.hooks;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.List;
import java.util.Locale;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Debug/Emulator Detection Bypass (modern libxposed API).
 *
 * Dynamically locates and neutralizes obfuscated debug/emulator checkers.
 *
 * NOTE: the universal framework hooks (Debug.isDebuggerConnected,
 * TracerPid via BufferedReader, debug system properties) live in the static
 * {@link DebugDetectionHook} and are intentionally not duplicated here.
 */
public class DynamicDebugDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_DEBUG_BYPASS) return;

        new Thread(() -> {
            if (!DexKitDetector.awaitReady(30000)) {
                XposedEntry.log("DynamicDebug: DexKit not available, skipping");
                return;
            }
            installNow();
        }, "QQBypass-DynamicDebug").start();
    }

    /** Install dynamic debug/emulator hooks immediately (caller guarantees DexKitDetector is ready). */
    public static void installNow() {
        if (!HookConfig.ENABLE_DEBUG_BYPASS || !DexKitDetector.isReady()) return;

        XposedEntry.log("Initializing DexKit-based Debug Detection Bypass");
        try {
            hookDebugCheckers();
            hookEmulatorCheckers();
        } catch (Throwable e) {
            XposedEntry.log("Dynamic debug detection hook failed: " + e.getMessage());
        }
    }

    private static void hookDebugCheckers() {
        try {
            List<MethodData> debugCheckers = DexKitDetector.findDebugCheckers();
            List<MethodData> tracerPidReaders = DexKitDetector.findTracerPidReaders();

            XposedEntry.log("DynamicDebug: Found " + debugCheckers.size() + " debug checkers");
            XposedEntry.log("DynamicDebug: Found " + tracerPidReaders.size() + " TracerPid readers");

            hookCheckerList(debugCheckers, "Debug");
            hookCheckerList(tracerPidReaders, "TracerPid");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook debug checkers: "
                + e.getClass().getName() + ": " + e.getMessage());
        }
    }

    private static void hookEmulatorCheckers() {
        try {
            List<MethodData> emulatorCheckers = DexKitDetector.findEmulatorCheckers();
            XposedEntry.log("DynamicDebug: Found " + emulatorCheckers.size() + " emulator checkers");

            hookCheckerList(emulatorCheckers, "Emulator");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook emulator checkers: " + e.getMessage());
        }
    }

    private static void hookCheckerList(List<MethodData> checkers, String type) {
        for (MethodData methodData : checkers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                // legacy afterHookedMethod neutralization -> proceed, then
                // rewrite the returned value.
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();

                    // Neutralize positive detection results
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.log(type + " checker neutralized: " + className);
                        return false;
                    }

                    // Neutralize non-zero detection codes
                    if (result instanceof Integer && (Integer) result != 0) {
                        XposedEntry.log(type + " detection code zeroed: " + className);
                        return 0;
                    }

                    // Clear detection result strings
                    if (result instanceof String) {
                        String str = (String) result;
                        if (isSuspiciousString(str)) {
                            XposedEntry.log(type + " result string cleared: " + className);
                            return "";
                        }
                    }

                    return result;
                });

                XposedEntry.log("Hooked " + type + " checker: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook " + type + " checker: " + e.getMessage());
            }
        }
    }

    private static boolean isSuspiciousString(String str) {
        if (str == null || str.isEmpty()) return false;
        String lower = str.toLowerCase(Locale.ROOT);

        return lower.contains("debug") || lower.contains("tracer")
            || lower.contains("goldfish") || lower.contains("qemu")
            || lower.contains("emulator") || lower.contains("genymotion");
    }
}

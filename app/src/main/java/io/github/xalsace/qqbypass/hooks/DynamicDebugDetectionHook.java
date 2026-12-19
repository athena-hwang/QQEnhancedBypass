package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.detector.DexMethodRef;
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
            List<DexMethodRef> debugCheckers = DexKitDetector.getMethodRefs(DexKitDetector.KEY_DEBUG_CHECKERS);
            List<DexMethodRef> tracerPidReaders = DexKitDetector.getMethodRefs(DexKitDetector.KEY_TRACER_PID);

            XposedEntry.log("DynamicDebug: Found " + debugCheckers.size() + " debug checkers, "
                + tracerPidReaders.size() + " TracerPid readers");

            hookCheckerList(debugCheckers, "Debug");
            hookCheckerList(tracerPidReaders, "TracerPid");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook debug checkers: "
                + e.getClass().getName() + ": " + e.getMessage());
        }
    }

    private static void hookEmulatorCheckers() {
        try {
            List<DexMethodRef> emulatorCheckers = DexKitDetector.getMethodRefs(DexKitDetector.KEY_EMULATOR_CHECKERS);
            XposedEntry.log("DynamicDebug: Found " + emulatorCheckers.size() + " emulator checkers");

            hookCheckerList(emulatorCheckers, "Emulator");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook emulator checkers: " + e.getMessage());
        }
    }

    private static void hookCheckerList(List<DexMethodRef> checkers, String type) {
        if (checkers.isEmpty()) return;
        ClassLoader cl = HookConfig.getClassLoader();
        for (DexMethodRef ref : checkers) {
            try {
                Member method = ref.resolve(cl);
                if (method == null) continue;

                final String className = ref.className;
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.logVerbose(type + " checker neutralized: " + className);
                        return false;
                    }
                    if (result instanceof Integer && (Integer) result != 0) {
                        XposedEntry.logVerbose(type + " detection code zeroed: " + className);
                        return 0;
                    }
                    if (result instanceof String) {
                        String str = (String) result;
                        if (isSuspiciousString(str)) {
                            XposedEntry.logVerbose(type + " result string cleared: " + className);
                            return "";
                        }
                    }
                    return result;
                });

                XposedEntry.logVerbose("Hooked " + type + " checker: " + className + "." + ref.methodName);
            } catch (Exception e) {
                XposedEntry.log("Failed to hook " + type + " checker: " + e.getMessage());
            }
        }
    }

    private static boolean isSuspiciousString(String str) {
        if (str == null || str.length() < 4) return false;
        return HookUtils.containsIgnoreCase(str, "debug")
            || HookUtils.containsIgnoreCase(str, "tracer")
            || HookUtils.containsIgnoreCase(str, "goldfish")
            || HookUtils.containsIgnoreCase(str, "qemu")
            || HookUtils.containsIgnoreCase(str, "emulator")
            || HookUtils.containsIgnoreCase(str, "genymotion");
    }
}

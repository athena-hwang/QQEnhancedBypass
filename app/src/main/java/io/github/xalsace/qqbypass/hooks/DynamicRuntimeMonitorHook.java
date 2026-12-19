package io.github.xalsace.qqbypass.hooks;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Runtime Monitor Bypass (modern libxposed API).
 *
 * Dynamically locates obfuscated Runtime.exec / ProcessBuilder.start call
 * sites and observes the commands they run.
 *
 * NOTE: the universal {@code ProcessBuilder.start()} root-probe neutralizer
 * lives in the static {@link RuntimeMonitorHook} (always active, all
 * processes) and is intentionally not duplicated here.
 */
public class DynamicRuntimeMonitorHook {

    private static final String[] MONITORED_COMMANDS = {
        "ip", "pm", "getprop", "sh", "/system/bin/sh",
        "ps", "cat", "mount", "which", "su"
    };

    public static void hook() {
        if (!HookConfig.ENABLE_RUNTIME_BYPASS) return;

        new Thread(() -> {
            if (!DexKitDetector.awaitReady(30000)) {
                XposedEntry.log("DynamicRuntime: DexKit not available, skipping dynamic hooks");
                return;
            }
            installNow();
        }, "QQBypass-DynamicRuntime").start();
    }

    /** Install dynamic runtime hooks immediately (caller guarantees DexKitDetector is ready). */
    public static void installNow() {
        if (!HookConfig.ENABLE_RUNTIME_BYPASS || !DexKitDetector.isReady()) return;

        XposedEntry.log("Initializing DexKit-based Runtime Monitor Bypass");
        try {
            hookRuntimeExecCallers();
            hookProcessBuilderCallers();
        } catch (Throwable e) {
            XposedEntry.log("Dynamic runtime hook setup failed: " + e.getMessage());
        }
    }

    private static void hookRuntimeExecCallers() {
        List<MethodData> execCallers = DexKitDetector.findRuntimeExecCallers();
        if (execCallers.isEmpty()) {
            XposedEntry.log("DynamicRuntime: No Runtime.exec callers found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRuntime: Hooking " + execCallers.size() + " Runtime.exec callers");

        for (MethodData methodData : execCallers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                // Resolve the exact method (correct overload) from the full DEX descriptor
                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                HookUtils.hookMember(method, chain -> {
                    logCommandArgs("Runtime.exec caller: " + className, chain.getArgs());
                    return chain.proceed();
                });

                XposedEntry.logVerbose("Hooked Runtime.exec caller: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook Runtime.exec caller: " + e.getMessage());
            }
        }
    }

    private static void hookProcessBuilderCallers() {
        List<MethodData> pbCallers = DexKitDetector.findProcessBuilderCallers();
        if (pbCallers.isEmpty()) {
            XposedEntry.log("DynamicRuntime: No ProcessBuilder callers found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRuntime: Hooking " + pbCallers.size() + " ProcessBuilder callers");

        for (MethodData methodData : pbCallers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                HookUtils.hookMember(method, chain -> {
                    logCommandArgs("ProcessBuilder caller: " + className, chain.getArgs());
                    return chain.proceed();
                });

                XposedEntry.logVerbose("Hooked ProcessBuilder caller: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook ProcessBuilder caller: " + e.getMessage());
            }
        }
    }

    private static void logCommandArgs(String tag, List<Object> args) {
        if (args == null || args.isEmpty()) return;
        for (Object arg : args) {
            if (arg == null) continue;
            String s = HookUtils.extractCommandString(arg);
            if (isMonitoredCommand(s)) {
                XposedEntry.logVerbose(tag + " observed monitored command: " + s);
            }
        }
    }

    private static boolean isMonitoredCommand(String command) {
        if (command == null) return false;
        for (String monitored : MONITORED_COMMANDS) {
            if (command.contains(monitored)) {
                return true;
            }
        }
        return false;
    }
}

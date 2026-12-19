package io.github.xalsace.qqbypass.hooks;

import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Root Detection Bypass Hook (modern libxposed API).
 *
 * Bypasses Java-layer root detection: Wlogin SDK, LightDeviceUtils,
 * ChargeV2Utils, and Runtime.exec.
 *
 * NOTE: Shared framework hot-paths ({@code File.exists()} and
 * {@code ApplicationPackageManager.*}) are consolidated in
 * {@link FrameworkHotPathHook} to avoid stacking duplicate hooks.
 */
public class RootDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_ROOT_BYPASS) return;

        XposedEntry.log("Initializing Root Detection Bypass");

        hookWloginRoot();
        hookLightDeviceRoot();
        hookTenpayRoot();
        hookRuntimeExec();
    }

    private static void hookWloginRoot() {
        HookUtils.hookAllMethods("oicq.wlogin_sdk.request.w", "h", chain -> {
            Object result = chain.proceed();
            XposedEntry.logVerbose("Wlogin root check intercepted");
            return result;
        });
    }

    private static void hookLightDeviceRoot() {
        HookUtils.hookMethod("org.light.device.LightDeviceUtils", "isRooted", chain -> {
            XposedEntry.logVerbose("LightDevice isRooted: false");
            return false;
        });
    }

    private static void hookTenpayRoot() {
        HookUtils.hookMethod("com.tenpay.charge.v2.util.ChargeV2Utils", "isDeviceRooted", chain -> {
            XposedEntry.logVerbose("Tenpay isDeviceRooted: false");
            return false;
        });
    }

    private static void hookRuntimeExec() {
        // Hook Runtime.exec overloads (String and String[]) to neutralize root probes.
        HookUtils.hookAllMethods("java.lang.Runtime", "exec", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty()) {
                String command = HookUtils.extractCommandString(args.get(0));
                if (HookUtils.isRootProbeCommand(command)) {
                    XposedEntry.log("Blocked Runtime.exec: " + command);
                    return new ProcessBuilder("/system/bin/sh", "-c", "exit 1").start();
                }
            }
            return chain.proceed();
        });
    }
}

package io.github.xalsace.qqbypass.hooks;

import android.content.pm.PackageManager;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.List;

import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Root Detection Bypass (modern libxposed API).
 *
 * Universally locates obfuscated su-path checkers and suspicious package
 * queries through DexKit, so the bypass survives QQ version updates without
 * hardcoded class names.
 *
 * NOTE: the universal {@code File.exists()} choke point is installed by the
 * static {@link RootDetectionHook} (always active, all processes), so it is
 * intentionally NOT duplicated here.
 */
public class DynamicRootDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_ROOT_BYPASS) return;

        XposedEntry.log("Initializing DexKit-based Root Detection Bypass");

        // Dynamic hooks: DexKit-discovered su path checkers
        new Thread(() -> {
            try {
                // Wait for the shared scan instead of a fixed sleep (the old
                // sleep(5000) raced the scan and read an empty cache).
                if (!DexKitDetector.awaitReady(30000)) {
                    XposedEntry.log("DynamicRoot: DexKit not available, skipping dynamic hooks");
                    return;
                }
                hookSuPathCheckers();
                hookPackageQueries();

            } catch (Exception e) {
                XposedEntry.log("Dynamic root detection hook failed: " + e.getMessage());
            }
        }, "QQBypass-DynamicRoot").start();
    }

    private static void hookSuPathCheckers() {
        List<MethodData> suCheckers = DexKitDetector.findSuPathCheckers();
        if (suCheckers.isEmpty()) {
            XposedEntry.log("DynamicRoot: No su path checkers found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + suCheckers.size() + " su path checkers");

        for (MethodData methodData : suCheckers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                // legacy afterHookedMethod + setResult(false) -> proceed, then
                // override the result in the returned value.
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();

                    // If method returns boolean (isRooted check), force false
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.log("Su path checker neutralized: " + className);
                        return false;
                    }
                    return result;
                });

                XposedEntry.log("Hooked su path checker: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook su checker: " + e.getMessage());
            }
        }
    }

    private static void hookPackageQueries() {
        List<MethodData> packageQueries = DexKitDetector.findSuspiciousPackageQueries();
        if (packageQueries.isEmpty()) {
            XposedEntry.log("DynamicRoot: No package queries found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + packageQueries.size() + " package queries");

        for (MethodData methodData : packageQueries) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                // legacy beforeHookedMethod + throw -> PASSTHROUGH hooker that
                // throws before proceeding (default PROTECTIVE would swallow it).
                HookUtils.hookMember(method, ExceptionMode.PASSTHROUGH, chain -> {
                    for (Object arg : chain.getArgs()) {
                        if (arg instanceof String && isSuspiciousPackage((String) arg)) {
                            throw new PackageManager.NameNotFoundException(
                                "Package not found: " + arg);
                        }
                    }
                    return chain.proceed();
                });

                XposedEntry.log("Hooked package query: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook package query: " + e.getMessage());
            }
        }
    }

    private static boolean isSuspiciousPackage(String pkg) {
        if (pkg == null) return false;
        String lower = pkg.toLowerCase();

        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("xposed")
            || lower.contains("lsposed") || lower.contains("edxposed")
            || lower.contains("kernelsu");
    }
}

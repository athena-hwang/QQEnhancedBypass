package io.github.xalsace.qqbypass.hooks;

import android.content.pm.PackageManager;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Locale;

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

        new Thread(() -> {
            if (!DexKitDetector.awaitReady(30000)) {
                XposedEntry.log("DynamicRoot: DexKit not available, skipping dynamic hooks");
                return;
            }
            installNow();
        }, "QQBypass-DynamicRoot").start();
    }

    /** Install dynamic root hooks immediately (caller guarantees DexKitDetector is ready). */
    public static void installNow() {
        if (!HookConfig.ENABLE_ROOT_BYPASS || !DexKitDetector.isReady()) return;

        XposedEntry.log("Initializing DexKit-based Root Detection Bypass");
        try {
            hookSuPathCheckers();
            hookPackageQueries();
        } catch (Throwable e) {
            XposedEntry.log("Dynamic root detection hook failed: " + e.getMessage());
        }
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

                // Only throw NameNotFoundException if the target method actually declares it;
                // otherwise an undeclared checked exception can crash callers. For wrapper
                // methods that catch NameNotFoundException internally and return boolean,
                // let the framework-level PackageManager hook hide the package and neutralize
                // any Boolean.TRUE return value.
                if (declaresException(method, PackageManager.NameNotFoundException.class)) {
                    HookUtils.hookMember(method, ExceptionMode.PASSTHROUGH, chain -> {
                        for (Object arg : chain.getArgs()) {
                            if (arg instanceof String && isSuspiciousPackage((String) arg)) {
                                throw new PackageManager.NameNotFoundException(
                                    "Package not found: " + arg);
                            }
                        }
                        return chain.proceed();
                    });
                } else {
                    HookUtils.hookMember(method, chain -> {
                        Object result = chain.proceed();
                        if (result instanceof Boolean && (Boolean) result) {
                            XposedEntry.logVerbose("Package query neutralized: " + className);
                            return false;
                        }
                        return result;
                    });
                }

                XposedEntry.logVerbose("Hooked package query: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook package query: " + e.getMessage());
            }
        }
    }

    private static boolean declaresException(Member member, Class<? extends Throwable> exType) {
        if (!(member instanceof Method)) return false;
        for (Class<?> declared : ((Method) member).getExceptionTypes()) {
            if (declared.isAssignableFrom(exType)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isSuspiciousPackage(String pkg) {
        if (pkg == null) return false;
        if (HookConfig.isRootPackage(pkg)) return true;
        String lower = pkg.toLowerCase(Locale.ROOT);
        return lower.contains("xposed") || lower.contains("lsposed") || lower.contains("edxposed");
    }
}

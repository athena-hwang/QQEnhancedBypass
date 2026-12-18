package io.github.xalsace.qqbypass.hooks;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;

import io.github.libxposed.api.XposedInterface.ExceptionMode;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Xposed/LSPosed/Hook Framework Detection Bypass (modern libxposed API).
 *
 * Mitigates detection of the installer package, framework artifacts,
 * /proc/self/maps scanning, and ClassLoader/stack-trace leakage.
 */
public class XposedDetectionHook {

    private static final String[] XPOSED_PACKAGES = {
        "de.robv.android.xposed.installer",
        "org.meowcat.edxposed.manager",
        "io.github.lsposed.manager",
        "com.topjohnwu.magisk"
    };

    private static final String[] HOOK_LIBRARY_PATTERNS = {
        "lsposed",
        "xposed",
        "libriru",
        "zygisk",
        "edxposed",
        "libsubstrate",
        "libAndroidCydia",
        "libDalvikLoader"
    };

    public static void hook() {
        if (!HookConfig.ENABLE_XPOSED_BYPASS) return;

        XposedEntry.log("Initializing Xposed Detection Bypass");

        hookPackageManagerForXposed();
        hookProcMapsReading();
        hookStackTrace();
        hookClassLoaderCheck();
    }

    private static void hookPackageManagerForXposed() {
        // These two hooks THROW NameNotFoundException for Xposed packages. They use
        // PASSTHROUGH so the exception propagates to the caller (matching the legacy
        // beforeHookedMethod throw semantics; under the default PROTECTIVE mode a
        // pre-proceed throw would be swallowed and the package would leak).
        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getPackageInfo",
            ExceptionMode.PASSTHROUGH, chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof String) {
                    String packageName = (String) args.get(0);
                    if (isXposedPackage(packageName)) {
                        XposedEntry.log("Blocked PackageManager query for: " + packageName);
                        throw new android.content.pm.PackageManager.NameNotFoundException();
                    }
                }
                return chain.proceed();
            });

        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getApplicationInfo",
            ExceptionMode.PASSTHROUGH, chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof String) {
                    String packageName = (String) args.get(0);
                    if (isXposedPackage(packageName)) {
                        throw new android.content.pm.PackageManager.NameNotFoundException();
                    }
                }
                return chain.proceed();
            });

        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getInstalledPackages",
            chain -> {
                Object result = chain.proceed();
                if (result != null) {
                    @SuppressWarnings("unchecked")
                    List<Object> packages = (List<Object>) result;
                    List<Object> filtered = new ArrayList<>();

                    for (Object pkg : packages) {
                        String pkgName = (String) HookUtils.getObjectField(pkg, "packageName");
                        if (!isXposedPackage(pkgName)) {
                            filtered.add(pkg);
                        }
                    }
                    return filtered;
                }
                return result;
            });
    }

    private static void hookProcMapsReading() {
        // FileReader.read(char[]) - observe only (content filtering needs file-path context)
        HookUtils.hookMethod(FileReader.class, "read", new Class<?>[]{ char[].class }, chain -> {
            Object result = chain.proceed();
            return result;
        });

        // BufferedReader.readLine for /proc/self/maps
        HookUtils.hookMethod(BufferedReader.class, "readLine", chain -> {
            String line = (String) chain.proceed();
            if (line != null && containsHookLibrary(line)) {
                Object reader = chain.getThisObject();
                try {
                    Object lock = HookUtils.getObjectField(reader, "lock");
                    if (lock instanceof FileReader) {
                        // Skip this line (limited: we cannot always resolve the source path)
                        XposedEntry.log("Filtered hook library from maps: "
                            + line.substring(0, Math.min(50, line.length())));
                        return null;
                    }
                } catch (Throwable ignored) {
                }
            }
            return line;
        });

        // File.exists for LSPosed artifacts
        HookUtils.hookMethod(File.class, "exists", chain -> {
            File file = (File) chain.getThisObject();
            String path = file.getAbsolutePath();

            if (isXposedArtifact(path)) {
                XposedEntry.log("Hidden Xposed artifact: " + path);
                return false;
            }
            return chain.proceed();
        });
    }

    private static void hookStackTrace() {
        // Filter Xposed from stack traces
        HookUtils.hookMethod(Throwable.class, "getStackTrace", chain -> {
            StackTraceElement[] original = (StackTraceElement[]) chain.proceed();
            if (original == null) return null;

            List<StackTraceElement> filtered = new ArrayList<>();
            for (StackTraceElement element : original) {
                String className = element.getClassName();
                if (!className.contains("xposed") &&
                    !className.contains("lsposed") &&
                    !className.contains("edxposed")) {
                    filtered.add(element);
                }
            }

            if (filtered.size() != original.length) {
                return filtered.toArray(new StackTraceElement[0]);
            }
            return original;
        });
    }

    private static void hookClassLoaderCheck() {
        // Some apps check the ClassLoader chain for Xposed
        HookUtils.hookMethod(ClassLoader.class, "toString", chain -> {
            String result = (String) chain.proceed();
            if (result != null && (result.contains("xposed") || result.contains("lsposed"))) {
                result = result.replaceAll("(?i)xposed", "dalvik")
                               .replaceAll("(?i)lsposed", "dalvik");
            }
            return result;
        });
    }

    private static boolean isXposedPackage(String packageName) {
        if (packageName == null) return false;
        for (String xposedPkg : XPOSED_PACKAGES) {
            if (packageName.equals(xposedPkg)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsHookLibrary(String line) {
        if (line == null) return false;
        String lowerLine = line.toLowerCase();
        for (String pattern : HOOK_LIBRARY_PATTERNS) {
            if (lowerLine.contains(pattern.toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isXposedArtifact(String path) {
        return path != null && (
            path.contains("/data/user_de/0/org.lsposed.manager") ||
            path.contains("/data/user/0/org.lsposed.manager") ||
            path.contains("/data/data/de.robv.android.xposed.installer") ||
            path.contains("XposedBridge") ||
            path.contains("/system/framework/XposedBridge")
        );
    }
}

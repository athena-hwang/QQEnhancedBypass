package io.github.xalsace.qqbypass.hooks;

import java.io.File;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;

import io.github.libxposed.api.XposedInterface.ExceptionMode;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Root Detection Bypass Hook (modern libxposed API).
 *
 * Bypasses Java-layer root detection: Wlogin SDK, LightDeviceUtils,
 * ChargeV2Utils, File.exists su paths, Runtime.exec and PackageManager.
 */
public class RootDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_ROOT_BYPASS) return;

        XposedEntry.log("Initializing Root Detection Bypass");

        hookWloginRoot();
        hookLightDeviceRoot();
        hookTenpayRoot();
        hookFileExists();
        hookRuntimeExec();
        hookPackageManager();
    }

    private static void hookWloginRoot() {
        HookUtils.hookAllMethods("oicq.wlogin_sdk.request.w", "h", chain -> {
            // This method collects device info including root status.
            // We let it run but block the network report elsewhere.
            Object result = chain.proceed();
            XposedEntry.log("Wlogin root check intercepted");
            return result;
        });
    }

    private static void hookLightDeviceRoot() {
        HookUtils.hookMethod("org.light.device.LightDeviceUtils", "isRooted", chain -> {
            XposedEntry.log("LightDevice isRooted: false");
            return false;
        });
    }

    private static void hookTenpayRoot() {
        HookUtils.hookMethod("com.tenpay.charge.v2.util.ChargeV2Utils", "isDeviceRooted", chain -> {
            XposedEntry.log("Tenpay isDeviceRooted: false");
            return false;
        });
    }

    private static void hookFileExists() {
        // Hook File.exists() to hide su binaries and root manager apps
        HookUtils.hookMethod(File.class, "exists", chain -> {
            File file = (File) chain.getThisObject();
            String path = file.getAbsolutePath();

            if (isSuspiciousPath(path)) {
                return false;
            }
            return chain.proceed();
        });
    }

    private static void hookRuntimeExec() {
        // Hook Runtime.exec to prevent command-based detection
        HookUtils.hookAllMethods("java.lang.Runtime", "exec", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty()) {
                String command = args.get(0).toString();

                if (command.contains("su") ||
                    command.contains("magisk") ||
                    command.contains("/system/xbin/which") ||
                    (command.contains("mount") && command.contains("grep"))) {

                    XposedEntry.log("Blocked Runtime.exec: " + command);
                    // Return a dummy process that exits immediately
                    return new ProcessBuilder("echo").start();
                }
            }
            return chain.proceed();
        });
    }

    private static void hookPackageManager() {
        // Hide root-management apps from PackageManager queries.
        // Single-package lookups: throw NameNotFoundException with PASSTHROUGH so
        // the checked exception propagates (legacy beforeHookedMethod throw
        // semantics; default PROTECTATIVE mode would swallow it).
        // List lookups: filter the returned list in place.
        for (String method : new String[]{"getPackageInfo", "getApplicationInfo"}) {
            HookUtils.hookAllMethods("android.app.ApplicationPackageManager", method,
                ExceptionMode.PASSTHROUGH, chain -> {
                    List<Object> args = chain.getArgs();
                    if (!args.isEmpty() && args.get(0) instanceof String
                            && HookConfig.isRootPackage((String) args.get(0))) {
                        XposedEntry.log("Hidden root package: " + args.get(0));
                        throw new android.content.pm.PackageManager.NameNotFoundException(
                            "Package not found: " + args.get(0));
                    }
                    return chain.proceed();
                });
        }

        for (String method : new String[]{"getInstalledPackages", "getInstalledApplications"}) {
            HookUtils.hookAllMethods("android.app.ApplicationPackageManager", method, chain -> {
                Object result = chain.proceed();
                if (!(result instanceof List)) return result;

                @SuppressWarnings("unchecked")
                List<Object> source = (List<Object>) result;
                List<Object> filtered = new ArrayList<>();
                boolean changed = false;

                for (Object item : source) {
                    String pkg = publicStringField(item, "packageName");
                    if (pkg != null && HookConfig.isRootPackage(pkg)) {
                        changed = true;
                        continue;
                    }
                    filtered.add(item);
                }

                if (changed) {
                    XposedEntry.log("Filtered " + (source.size() - filtered.size())
                        + " root package(s) from " + method);
                    return filtered;
                }
                return result;
            });
        }
    }

    /** Read a public String field (PackageInfo.packageName / ApplicationInfo.packageName). */
    private static String publicStringField(Object obj, String fieldName) {
        try {
            Field f = obj.getClass().getField(fieldName);
            Object v = f.get(obj);
            return v instanceof String ? (String) v : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean isSuspiciousPath(String path) {
        String[] suspiciousPaths = {
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/system/bin/su",
            "/system/bin/.ext/.su",
            "/system/sd/xbin/su",
            "/system/usr/we-need-root/su",
            "/system/xbin/su",
            "/system/app/Superuser.apk",
            "/system/app/SuperSU.apk",
            "/system/etc/init.d/99SuperSUDaemon",
            "/dev/com.koushikdutta.superuser.daemon/",
            "/system/xbin/daemonsu",
            // Magisk
            "/data/adb/magisk",
            "/sbin/.magisk",
            "/cache/magisk.log",
            "/data/magisk.img",
            "/data/adb/magisk.img",
            // KernelSU
            "/data/adb/ksu",
            "/data/adb/ksud"
        };

        for (String suspicious : suspiciousPaths) {
            if (path.contains(suspicious)) {
                return true;
            }
        }
        return false;
    }
}

package io.github.xalsace.qqbypass.hooks;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.Reader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;

import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Unified, ultra-low-footprint hot-path dispatcher for shared Android framework hooks.
 *
 * <p>Zero eager static collections (no HashSet/HashMap tables allocated at class load):
 * exact path matching compiles to bytecode {@code lookupswitch}, and WeakHashMap
 * reader trackers are allocated lazily only if a Java {@code FileReader} actually opens
 * {@code /proc/*&#47;maps}.</p>
 */
public final class FrameworkHotPathHook {

    // Lazily allocated WeakHashMap trackers: 0 bytes allocated unless /proc/*/maps is opened via Java.
    private static volatile Set<Object> mapsFileReaders;
    private static volatile Set<Object> mapsBufferedReaders;

    private static volatile boolean anyMapsFileReader = false;
    private static volatile boolean anyMapsBufferedReader = false;

    private FrameworkHotPathHook() {}

    private static Set<Object> getOrCreateMapsFileReaders() {
        Set<Object> set = mapsFileReaders;
        if (set == null) {
            synchronized (FrameworkHotPathHook.class) {
                set = mapsFileReaders;
                if (set == null) {
                    set = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>(4)));
                    mapsFileReaders = set;
                }
            }
        }
        return set;
    }

    private static Set<Object> getOrCreateMapsBufferedReaders() {
        Set<Object> set = mapsBufferedReaders;
        if (set == null) {
            synchronized (FrameworkHotPathHook.class) {
                set = mapsBufferedReaders;
                if (set == null) {
                    set = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>(4)));
                    mapsBufferedReaders = set;
                }
            }
        }
        return set;
    }

    public static void hook() {
        hookFileExistsUnified();
        hookBufferedAndFileReadersUnified();
        hookPackageManagerUnified();
        hookSystemPropertiesUnified();
    }

    // ------------------------------------------------------------------
    // 1. Unified File.exists() (0 static heap objects, O(1) switch + prefix reject)
    // ------------------------------------------------------------------

    private static void hookFileExistsUnified() {
        final boolean hideRoot = HookConfig.ENABLE_ROOT_BYPASS;
        final boolean hideXposed = HookConfig.ENABLE_XPOSED_BYPASS;
        if (!hideRoot && !hideXposed) return;

        HookUtils.hookMethod(File.class, "exists", chain -> {
            Object self = chain.getThisObject();
            if (self instanceof File) {
                File file = (File) self;
                String path = file.getPath();
                if (!path.isEmpty() && path.charAt(0) != '/') {
                    path = file.getAbsolutePath();
                }

                if (shouldHidePath(path, hideRoot, hideXposed)) {
                    XposedEntry.logVerbose("[Java] Blocked file check: " + path);
                    UnifiedHookCoordinator.notifyNativeLayer("file_blocked", path);
                    return false;
                }
            }
            return chain.proceed();
        });
    }

    /**
     * Zero-allocation, zero-static-table file path filter (pure Java, unit-testable).
     * Rejects >95% of QQ's own paths in a single prefix check; exact root paths compile
     * to a bytecode {@code lookupswitch} with 0 heap objects.
     */
    public static boolean shouldHidePath(String path, boolean hideRoot, boolean hideXposed) {
        if (path == null || path.length() < 8) return false;

        // Ultra-fast reject for the overwhelming majority of QQ's own file checks.
        if (path.startsWith("/data/user/0/com.tencent.mobileqq")
                || path.startsWith("/data/data/com.tencent.mobileqq")
                || path.startsWith("/data/user_de/0/com.tencent.mobileqq")
                || path.startsWith("/storage/")
                || path.startsWith("/sdcard/")
                || path.startsWith("/proc/")) {
            return false;
        }

        if (hideRoot && isExactRootPath(path)) {
            return true;
        }

        char c1 = path.charAt(0) == '/' ? path.charAt(1) : 0;

        if (hideXposed) {
            if (c1 == 'd' && (path.contains("/data/adb/lsposed")
                    || path.contains("/data/user_de/0/org.lsposed.manager")
                    || path.contains("/data/user/0/org.lsposed.manager")
                    || path.contains("/data/data/de.robv.android.xposed.installer"))) {
                return true;
            }
            if (path.indexOf("XposedBridge") >= 0) {
                return true;
            }
        }

        if (hideRoot) {
            if (c1 == 'd') {
                return path.contains("/data/adb/magisk")
                    || path.contains("/data/adb/ksu")
                    || path.contains("/data/local/su")
                    || path.contains("/data/local/bin/su")
                    || path.contains("/data/local/xbin/su")
                    || path.contains("/data/magisk.img")
                    || path.contains("/dev/com.koushikdutta.superuser.daemon/");
            }
            if (c1 == 's') {
                return path.contains("/system/bin/su")
                    || path.contains("/system/xbin/su")
                    || path.contains("/sbin/su")
                    || path.contains("/sbin/.magisk")
                    || path.contains("/su/bin/su")
                    || path.contains("/system/bin/.ext/.su")
                    || path.contains("/system/sd/xbin/su")
                    || path.contains("/system/usr/we-need-root/su")
                    || path.contains("/system/app/Superuser.apk")
                    || path.contains("/system/app/SuperSU.apk")
                    || path.contains("/system/etc/init.d/99SuperSUDaemon")
                    || path.contains("/system/xbin/daemonsu");
            }
            if (c1 == 'c') {
                return path.contains("/cache/magisk.log");
            }
        }
        return false;
    }

    private static boolean isExactRootPath(String path) {
        switch (path) {
            case "/data/local/su":
            case "/data/local/bin/su":
            case "/data/local/xbin/su":
            case "/sbin/su":
            case "/su/bin/su":
            case "/system/bin/su":
            case "/system/bin/.ext/.su":
            case "/system/sd/xbin/su":
            case "/system/usr/we-need-root/su":
            case "/system/xbin/su":
            case "/system/app/Superuser.apk":
            case "/system/app/SuperSU.apk":
            case "/system/etc/init.d/99SuperSUDaemon":
            case "/system/xbin/daemonsu":
            case "/data/adb/magisk":
            case "/sbin/.magisk":
            case "/cache/magisk.log":
            case "/data/magisk.img":
            case "/data/adb/magisk.img":
            case "/data/adb/ksu":
            case "/data/adb/ksud":
                return true;
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------
    // 2. Unified FileReader + BufferedReader.readLine() (zero reflection, lazy sets)
    // ------------------------------------------------------------------

    private static void hookBufferedAndFileReadersUnified() {
        final boolean filterMaps = HookConfig.ENABLE_XPOSED_BYPASS;
        final boolean spoofTracer = HookConfig.ENABLE_DEBUG_BYPASS;
        if (!filterMaps && !spoofTracer) return;

        if (filterMaps) {
            HookUtils.hookConstructor("java.io.FileReader", new Class<?>[]{ String.class }, chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof String && isMapsPath((String) args.get(0))) {
                    getOrCreateMapsFileReaders().add(chain.getThisObject());
                    anyMapsFileReader = true;
                }
                chain.proceed();
                return null;
            });

            HookUtils.hookConstructor("java.io.FileReader", new Class<?>[]{ File.class }, chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof File && isMapsPath(((File) args.get(0)).getPath())) {
                    getOrCreateMapsFileReaders().add(chain.getThisObject());
                    anyMapsFileReader = true;
                }
                chain.proceed();
                return null;
            });

            HookUtils.hookConstructor("java.io.BufferedReader",
                new Class<?>[]{ Reader.class, int.class }, chain -> {
                    if (anyMapsFileReader) {
                        Set<Object> fileReaders = mapsFileReaders;
                        List<Object> args = chain.getArgs();
                        if (fileReaders != null && !args.isEmpty() && args.get(0) != null
                                && fileReaders.contains(args.get(0))) {
                            getOrCreateMapsBufferedReaders().add(chain.getThisObject());
                            anyMapsBufferedReader = true;
                        }
                    }
                    chain.proceed();
                    return null;
                });

            HookUtils.hookMethod(FileReader.class, "read", new Class<?>[]{ char[].class }, chain -> {
                Object result = chain.proceed();
                if (anyMapsFileReader) {
                    Set<Object> fileReaders = mapsFileReaders;
                    if (fileReaders != null && fileReaders.contains(chain.getThisObject())) {
                        XposedDetectionHook.blankMapsBuffer(chain, result, 0);
                    }
                }
                return result;
            });

            HookUtils.hookMethod(FileReader.class, "read",
                new Class<?>[]{ char[].class, int.class, int.class }, chain -> {
                    Object result = chain.proceed();
                    if (anyMapsFileReader) {
                        Set<Object> fileReaders = mapsFileReaders;
                        if (fileReaders != null && fileReaders.contains(chain.getThisObject())) {
                            XposedDetectionHook.blankMapsBuffer(chain, result, -1);
                        }
                    }
                    return result;
                });
        }

        // Single unified BufferedReader.readLine() hook.
        HookUtils.hookMethod(BufferedReader.class, "readLine", new Class<?>[0], chain -> {
            String line = (String) chain.proceed();
            if (line == null) return null;

            if (spoofTracer && line.length() >= 10 && line.charAt(0) == 'T'
                    && line.startsWith("TracerPid:")) {
                XposedEntry.logVerbose("Spoofed TracerPid to 0");
                return "TracerPid:\t0";
            }

            if (filterMaps && anyMapsBufferedReader) {
                Set<Object> bufReaders = mapsBufferedReaders;
                if (bufReaders != null && bufReaders.contains(chain.getThisObject())) {
                    int skipped = 0;
                    while (line != null && XposedDetectionHook.containsHookLibrary(line) && skipped < 4096) {
                        XposedEntry.logVerbose("Filtered hook library from buffered maps");
                        skipped++;
                        line = (String) chain.proceed();
                    }
                }
            }
            return line;
        });
    }

    public static boolean isMapsPath(String path) {
        if (path == null || path.length() < 11 || path.charAt(0) != '/' || path.charAt(1) != 'p') {
            return false;
        }
        return path.contains("/proc/self/maps") || path.contains("/proc/self/task")
            || (path.endsWith("/maps") && path.startsWith("/proc/"));
    }

    // ------------------------------------------------------------------
    // 3. Unified ApplicationPackageManager hooks (zero reflection!)
    // ------------------------------------------------------------------

    private static void hookPackageManagerUnified() {
        final boolean hideRoot = HookConfig.ENABLE_ROOT_BYPASS;
        final boolean hideXposed = HookConfig.ENABLE_XPOSED_BYPASS;
        final boolean stripDebug = HookConfig.ENABLE_DEBUG_BYPASS;
        if (!hideRoot && !hideXposed && !stripDebug) return;

        if (hideRoot || hideXposed) {
            HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getPackageInfo",
                ExceptionMode.PASSTHROUGH, chain -> {
                    List<Object> args = chain.getArgs();
                    if (!args.isEmpty() && args.get(0) instanceof String) {
                        String pkg = (String) args.get(0);
                        if (shouldHidePackage(pkg, hideRoot, hideXposed)) {
                            XposedEntry.logVerbose("Hidden package (getPackageInfo): " + pkg);
                            UnifiedHookCoordinator.notifyNativeLayer("package_hidden", pkg);
                            throw new PackageManager.NameNotFoundException("Package not found: " + pkg);
                        }
                    }
                    return chain.proceed();
                });
        }

        HookUtils.hookAllMethods("android.app.ApplicationPackageManager", "getApplicationInfo",
            ExceptionMode.PASSTHROUGH, chain -> {
                if (hideRoot || hideXposed) {
                    List<Object> args = chain.getArgs();
                    if (!args.isEmpty() && args.get(0) instanceof String) {
                        String pkg = (String) args.get(0);
                        if (shouldHidePackage(pkg, hideRoot, hideXposed)) {
                            XposedEntry.logVerbose("Hidden package (getApplicationInfo): " + pkg);
                            UnifiedHookCoordinator.notifyNativeLayer("package_hidden", pkg);
                            throw new PackageManager.NameNotFoundException("Package not found: " + pkg);
                        }
                    }
                }
                Object appInfo = chain.proceed();
                if (stripDebug && appInfo instanceof ApplicationInfo) {
                    ((ApplicationInfo) appInfo).flags &= ~ApplicationInfo.FLAG_DEBUGGABLE;
                }
                return appInfo;
            });

        if (hideRoot || hideXposed) {
            for (String method : new String[]{"getInstalledPackages", "getInstalledApplications"}) {
                HookUtils.hookAllMethods("android.app.ApplicationPackageManager", method, chain -> {
                    Object result = chain.proceed();
                    if (!(result instanceof List)) return result;

                    @SuppressWarnings("unchecked")
                    List<Object> source = (List<Object>) result;
                    List<Object> filtered = null;

                    for (int i = 0, n = source.size(); i < n; i++) {
                        Object item = source.get(i);
                        String pkg = extractPackageName(item);
                        if (pkg != null && shouldHidePackage(pkg, hideRoot, hideXposed)) {
                            if (filtered == null) {
                                filtered = new ArrayList<>(n - 1);
                                for (int j = 0; j < i; j++) {
                                    filtered.add(source.get(j));
                                }
                            }
                            continue;
                        }
                        if (filtered != null) {
                            filtered.add(item);
                        }
                    }

                    if (filtered != null) {
                        XposedEntry.logVerbose("Filtered " + (source.size() - filtered.size())
                            + " package(s) from " + method);
                        return filtered;
                    }
                    return result;
                });
            }
        }
    }

    private static boolean shouldHidePackage(String pkg, boolean hideRoot, boolean hideXposed) {
        return (hideRoot && HookConfig.isRootPackage(pkg))
            || (hideXposed && XposedDetectionHook.isXposedPackage(pkg));
    }

    private static String extractPackageName(Object item) {
        if (item instanceof PackageInfo) {
            return ((PackageInfo) item).packageName;
        }
        if (item instanceof ApplicationInfo) {
            return ((ApplicationInfo) item).packageName;
        }
        return null;
    }

    // ------------------------------------------------------------------
    // 4. Unified SystemProperties hooks (O(1) switch dispatch)
    // ------------------------------------------------------------------

    private static void hookSystemPropertiesUnified() {
        final boolean debugBypass = HookConfig.ENABLE_DEBUG_BYPASS;
        final String fakeSerial = HookConfig.ENABLE_DEVICE_SPOOF ? HookConfig.FAKE_SERIAL : null;
        if (!debugBypass && fakeSerial == null) return;

        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                switch (key) {
                    case "ro.debuggable":
                        if (debugBypass) return "0";
                        break;
                    case "ro.secure":
                        if (debugBypass) return "1";
                        break;
                    case "ro.kernel.qemu":
                        if (debugBypass) return "0";
                        break;
                    case "ro.product.device":
                        if (debugBypass) {
                            Object result = chain.proceed();
                            if ("goldfish".equals(result) || "vbox86".equals(result)) {
                                return "unknown";
                            }
                            return result;
                        }
                        break;
                    case "ro.boot.serialno":
                    case "gsm.serial":
                        if (fakeSerial != null) return fakeSerial;
                        break;
                    default:
                        break;
                }
            }
            return chain.proceed();
        });

        if (debugBypass) {
            HookUtils.hookAllMethods("android.os.SystemProperties", "getInt", chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof String) {
                    switch ((String) args.get(0)) {
                        case "ro.debuggable":
                        case "ro.kernel.qemu":
                            return 0;
                        case "ro.secure":
                            return 1;
                        default:
                            break;
                    }
                }
                return chain.proceed();
            });

            HookUtils.hookAllMethods("android.os.SystemProperties", "getBoolean", chain -> {
                List<Object> args = chain.getArgs();
                if (!args.isEmpty() && args.get(0) instanceof String) {
                    switch ((String) args.get(0)) {
                        case "ro.debuggable":
                        case "ro.kernel.qemu":
                            return false;
                        case "ro.secure":
                            return true;
                        default:
                            break;
                    }
                }
                return chain.proceed();
            });
        }
    }
}

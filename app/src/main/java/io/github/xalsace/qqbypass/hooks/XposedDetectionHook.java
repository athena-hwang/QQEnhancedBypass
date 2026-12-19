package io.github.xalsace.qqbypass.hooks;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.regex.Pattern;

import io.github.libxposed.api.XposedInterface.Chain;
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

    // Pre-lowercased patterns for fast matching without per-call toLowerCase() allocations.
    private static final String[] HOOK_LIBRARY_PATTERNS = {
        "lsposed",
        "xposed",
        "libriru",
        "zygisk",
        "edxposed",
        "libsubstrate",
        "libandroidcydia",
        "libdalvikloader",
        "libnative-bypass",
        "libbytehook",
        "libdexkit",
        "xalsace"
    };

    private static final Pattern XPOSED_CLASSLOADER_PATTERN =
        Pattern.compile("(?i)(lsposed|xposed)");

    /**
     * FileReader instances constructed for a maps file.
     * Uses WeakHashMap (FileReader inherits Object identity equals/hashCode)
     * so closed readers are garbage-collected instead of leaking forever.
     */
    private static final Set<Object> MAPS_READERS =
        Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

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

        for (String method : new String[]{"getInstalledPackages", "getInstalledApplications"}) {
            HookUtils.hookAllMethods("android.app.ApplicationPackageManager", method,
                chain -> {
                    Object result = chain.proceed();
                    if (!(result instanceof List)) return result;

                    @SuppressWarnings("unchecked")
                    List<Object> packages = (List<Object>) result;
                    List<Object> filtered = new ArrayList<>(packages.size());
                    boolean changed = false;

                    for (Object pkg : packages) {
                        String pkgName = readPublicPackageName(pkg);
                        if (pkgName != null && isXposedPackage(pkgName)) {
                            changed = true;
                            continue;
                        }
                        filtered.add(pkg);
                    }
                    return changed ? filtered : result;
                });
        }
    }

    private static String readPublicPackageName(Object obj) {
        if (obj == null) return null;
        try {
            Field f = obj.getClass().getField("packageName");
            Object v = f.get(obj);
            return v instanceof String ? (String) v : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static void hookProcMapsReading() {
        // ---- Track which FileReader instances read maps ----
        // Constructor hooks record instances whose source path is a maps file.
        HookUtils.hookConstructor("java.io.FileReader", new Class<?>[]{ String.class }, chain -> {
            markMapsReaderIfMaps(chain);
            chain.proceed();
            return null;
        });
        HookUtils.hookConstructor("java.io.FileReader", new Class<?>[]{ File.class }, chain -> {
            markMapsReaderIfMaps(chain);
            chain.proceed();
            return null;
        });

        // ---- FileReader.read(char[]): blank suspicious lines in the buffer ----
        HookUtils.hookMethod(FileReader.class, "read", new Class<?>[]{ char[].class }, chain -> {
            Object result = chain.proceed();
            blankMapsBufferIfSuspicious(chain, result, 0);
            return result;
        });

        // ---- FileReader.read(char[], int, int): same, honouring offsets ----
        HookUtils.hookMethod(FileReader.class, "read",
            new Class<?>[]{ char[].class, int.class, int.class }, chain -> {
                Object result = chain.proceed();
                blankMapsBufferIfSuspicious(chain, result, -1); // -1 = offsets come from args
                return result;
            });

        // ---- BufferedReader.readLine over a maps FileReader ----
        // Loop past matching lines rather than returning null (which signals EOF
        // and prematurely truncates reading of /proc/self/maps).
        HookUtils.hookMethod(BufferedReader.class, "readLine", new Class<?>[0], chain -> {
            String line = (String) chain.proceed();
            if (line == null || !isBufferedMapsReader(chain.getThisObject())) {
                return line;
            }
            int skipped = 0;
            while (line != null && containsHookLibrary(line) && skipped < 4096) {
                XposedEntry.logVerbose("Filtered hook library from buffered maps: "
                    + line.substring(0, Math.min(50, line.length())));
                skipped++;
                line = (String) chain.proceed();
            }
            return line;
        });

        // File.exists for LSPosed/Xposed artifacts
        HookUtils.hookMethod(File.class, "exists", chain -> {
            Object self = chain.getThisObject();
            if (self instanceof File) {
                File file = (File) self;
                String path = file.getPath();
                if (!path.startsWith("/")) {
                    path = file.getAbsolutePath();
                }

                if (isXposedArtifact(path)) {
                    XposedEntry.logVerbose("Hidden Xposed artifact: " + path);
                    UnifiedHookCoordinator.notifyNativeLayer("file_blocked", path);
                    return false;
                }
            }
            return chain.proceed();
        });
    }

    /** Mark the FileReader under construction when its source path is maps. */
    private static void markMapsReaderIfMaps(Chain chain) {
        try {
            List<Object> args = chain.getArgs();
            if (args.isEmpty()) return;
            Object arg = args.get(0);
            String path = null;
            if (arg instanceof String) path = (String) arg;
            else if (arg instanceof File) path = ((File) arg).getPath();
            if (path != null && isMapsPath(path)) {
                MAPS_READERS.add(chain.getThisObject());
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isMapsPath(String path) {
        if (path == null) return false;
        return path.contains("/proc/self/maps") || path.contains("/proc/self/task")
            || (path.endsWith("/maps") && path.contains("/proc/"));
    }

    private static boolean isMapsReader(Object reader) {
        if (reader == null) return false;
        if (MAPS_READERS.contains(reader)) return true;
        // Fallback: some runtimes keep the source path in a field.
        String path = readStringField(reader, "path");
        if (path == null) path = readStringField(reader, "mPath");
        return path != null && isMapsPath(path);
    }

    /** True when a BufferedReader wraps a tracked maps FileReader. */
    private static boolean isBufferedMapsReader(Object reader) {
        if (reader == null) return false;
        try {
            // Standard OpenJDK / Android ART BufferedReader stores wrapped Reader in field `in`.
            Object in = HookUtils.getObjectField(reader, "in");
            if (in != null && isMapsReader(in)) return true;
        } catch (Throwable ignored) {
        }
        try {
            Object lock = HookUtils.getObjectField(reader, "lock");
            if (lock == null) return false;
            if (isMapsReader(lock)) return true;
            Object underlying = HookUtils.getObjectField(lock, "lock");
            return underlying != null && isMapsReader(underlying);
        } catch (Throwable t) {
            return false;
        }
    }

    private static String readStringField(Object obj, String fieldName) {
        try {
            Object v = HookUtils.getObjectField(obj, fieldName);
            return v instanceof String ? (String) v : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * If the completed read came from a maps file, blank out suspicious lines
     * inside the char buffer. Line structure (number of '\n') is preserved;
     * matched lines become empty lines.
     *
     * @param result       int returned by read() (chars read, or 0/-1 at EOF)
     * @param offArgOffset when >= 0, the buffer offset for the 1-arg read(char[])
     *                     overload; when < 0, offset/length come from args[1..2].
     */
    private static void blankMapsBufferIfSuspicious(
            io.github.libxposed.api.XposedInterface.Chain chain, Object result, int offArgOffset) {
        try {
            if (!isMapsReader(chain.getThisObject())) return;
            if (!(result instanceof Integer)) return;
            int count = (Integer) result;
            if (count <= 0) return;

            List<Object> args = chain.getArgs();
            if (args.isEmpty() || !(args.get(0) instanceof char[])) return;
            char[] buf = (char[]) args.get(0);

            int off = 0;
            if (offArgOffset >= 0) {
                off = offArgOffset;
            } else if (args.size() >= 3 && args.get(1) instanceof Integer && args.get(2) instanceof Integer) {
                off = (Integer) args.get(1);
                count = Math.min(count, (Integer) args.get(2));
            }
            if (off < 0 || count <= 0 || off + count > buf.length) return;

            boolean any = false;
            int i = off;
            int end = off + count;
            while (i < end) {
                int lineStart = i;
                while (i < end && buf[i] != '\n') i++;
                int lineEnd = i; // exclusive

                String line = new String(buf, lineStart, lineEnd - lineStart);
                if (containsHookLibrary(line)) {
                    for (int j = lineStart; j < lineEnd; j++) buf[j] = ' ';
                    any = true;
                }
                i++; // step over the '\n'
            }

            if (any && HookConfig.VERBOSE_LOGGING) {
                XposedEntry.log("Blanked suspicious lines in maps read buffer");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookStackTrace() {
        // Filter Xposed from stack traces
        HookUtils.hookMethod(Throwable.class, "getStackTrace", chain -> {
            StackTraceElement[] original = (StackTraceElement[]) chain.proceed();
            if (original == null) return null;

            List<StackTraceElement> filtered = new ArrayList<>(original.length);
            for (StackTraceElement element : original) {
                String className = element.getClassName().toLowerCase(Locale.ROOT);
                if (!className.contains("xposed") &&
                    !className.contains("lsposed") &&
                    !className.contains("edxposed") &&
                    !className.contains("xalsace") &&
                    !className.contains("qqbypass")) {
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
            if (result != null) {
                String lower = result.toLowerCase(Locale.ROOT);
                if (lower.contains("xposed") || lower.contains("lsposed")) {
                    result = XPOSED_CLASSLOADER_PATTERN.matcher(result).replaceAll("dalvik");
                }
            }
            return result;
        });
    }

    private static boolean isXposedPackage(String packageName) {
        if (packageName == null) return false;
        for (String xposedPkg : XPOSED_PACKAGES) {
            if (packageName.equalsIgnoreCase(xposedPkg)) {
                return true;
            }
        }
        return false;
    }

    static boolean containsHookLibrary(String line) {
        if (line == null) return false;
        String lowerLine = line.toLowerCase(Locale.ROOT);
        for (String pattern : HOOK_LIBRARY_PATTERNS) {
            if (lowerLine.contains(pattern)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isXposedArtifact(String path) {
        return path != null && (
            path.contains("/data/adb/lsposed") ||
            path.contains("/data/user_de/0/org.lsposed.manager") ||
            path.contains("/data/user/0/org.lsposed.manager") ||
            path.contains("/data/data/de.robv.android.xposed.installer") ||
            path.contains("XposedBridge") ||
            path.contains("/system/framework/XposedBridge")
        );
    }
}

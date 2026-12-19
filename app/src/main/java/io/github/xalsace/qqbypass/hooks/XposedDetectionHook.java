package io.github.xalsace.qqbypass.hooks;

import java.util.List;

import io.github.libxposed.api.XposedInterface.Chain;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Xposed/LSPosed/Hook Framework Detection Bypass (modern libxposed API).
 *
 * Zero eager static collections or regex engines: uses inline case-insensitive
 * matching and two-pass zero-allocation stack-trace filtering.
 */
public class XposedDetectionHook {

    // Pre-lowercased patterns for zero-allocation containsIgnoreCase matching.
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

    public static void hook() {
        if (!HookConfig.ENABLE_XPOSED_BYPASS) return;

        XposedEntry.log("Initializing Xposed Detection Bypass");

        hookStackTrace();
        hookClassLoaderCheck();
    }

    private static void hookStackTrace() {
        HookUtils.hookMethod(Throwable.class, "getStackTrace", chain -> {
            StackTraceElement[] original = (StackTraceElement[]) chain.proceed();
            return filterStackTrace(original);
        });
    }

    /**
     * Pure-Java two-pass stack trace filter (unit-testable). Returns the exact
     * {@code original} array reference with zero allocations when clean.
     */
    public static StackTraceElement[] filterStackTrace(StackTraceElement[] original) {
        if (original == null || original.length == 0) return original;

        int keepCount = 0;
        for (int i = 0; i < original.length; i++) {
            StackTraceElement el = original[i];
            if (el == null || !isHookStackFrame(el.getClassName())) {
                keepCount++;
            }
        }
        if (keepCount == original.length) {
            return original;
        }

        StackTraceElement[] filtered = new StackTraceElement[keepCount];
        int idx = 0;
        for (int i = 0; i < original.length; i++) {
            StackTraceElement el = original[i];
            if (el == null || !isHookStackFrame(el.getClassName())) {
                filtered[idx++] = el;
            }
        }
        return filtered;
    }

    private static boolean isHookStackFrame(String className) {
        if (className == null) return false;
        return HookUtils.containsIgnoreCase(className, "xposed")
            || HookUtils.containsIgnoreCase(className, "lsposed")
            || HookUtils.containsIgnoreCase(className, "edxposed")
            || HookUtils.containsIgnoreCase(className, "xalsace")
            || HookUtils.containsIgnoreCase(className, "qqbypass");
    }

    private static void hookClassLoaderCheck() {
        // Zero-allocation check on clean ClassLoader.toString() results, and
        // zero-regex replacement if a match occurs (no Pattern NFA memory).
        HookUtils.hookMethod(ClassLoader.class, "toString", chain -> {
            String result = (String) chain.proceed();
            return sanitizeClassLoaderString(result);
        });
    }

    /** Replace "lsposed"/"xposed" case-insensitively without compiling a regex Pattern. */
    public static String sanitizeClassLoaderString(String s) {
        if (s == null || (!HookUtils.containsIgnoreCase(s, "xposed")
                && !HookUtils.containsIgnoreCase(s, "lsposed"))) {
            return s;
        }
        int len = s.length();
        StringBuilder sb = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (i + 7 <= len && s.regionMatches(true, i, "lsposed", 0, 7)) {
                sb.append("dalvik");
                i += 7;
            } else if (i + 6 <= len && s.regionMatches(true, i, "xposed", 0, 6)) {
                sb.append("dalvik");
                i += 6;
            } else {
                sb.append(s.charAt(i++));
            }
        }
        return sb.toString();
    }

    /** Zero-allocation case-insensitive check against known Xposed/LSPosed manager packages. */
    public static boolean isXposedPackage(String packageName) {
        if (packageName == null) return false;
        switch (packageName.length()) {
            case 20:
                return packageName.equalsIgnoreCase("com.topjohnwu.magisk");
            case 25:
                return packageName.equalsIgnoreCase("io.github.lsposed.manager");
            case 28:
                return packageName.equalsIgnoreCase("org.meowcat.edxposed.manager");
            case 32:
                return packageName.equalsIgnoreCase("de.robv.android.xposed.installer");
            default:
                return false;
        }
    }

    /** Zero-allocation case-insensitive check for hook/module library names in maps lines. */
    public static boolean containsHookLibrary(String line) {
        if (line == null || line.length() < 6) return false;
        for (String pattern : HOOK_LIBRARY_PATTERNS) {
            if (HookUtils.containsIgnoreCase(line, pattern)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Blank suspicious lines inside a maps FileReader char buffer while preserving
     * newline positions. Called from {@link FrameworkHotPathHook}.
     *
     * <p>Best-effort: a maps line split across two read() buffers, or longer
     * than the caller's buffer, is only partially scanned here. The
     * authoritative, line-oriented filtering is the native fopen funopen stream
     * and the BufferedReader.readLine path; this char[] path is a redundant
     * extra, not the primary guarantee.
     */
    static void blankMapsBuffer(Chain chain, Object result, int offArgOffset) {
        try {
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
                int lineEnd = i;

                if (lineEnd - lineStart >= 6) {
                    String line = new String(buf, lineStart, lineEnd - lineStart);
                    if (containsHookLibrary(line)) {
                        for (int j = lineStart; j < lineEnd; j++) buf[j] = ' ';
                        any = true;
                    }
                }
                i++;
            }

            if (any) {
                XposedEntry.logVerbose("Blanked suspicious lines in maps read buffer");
            }
        } catch (Throwable ignored) {
        }
    }
}

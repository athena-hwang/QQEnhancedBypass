package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Member;
import java.util.ArrayList;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.detector.DexMethodRef;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Xposed/LSPosed Detection Bypass (modern libxposed API).
 *
 * Dynamically locates and hooks obfuscated framework detection methods
 * (ArtMethod integrity checks, /proc/self/maps readers, QSec detectors)
 * so the bypass survives QQ version updates.
 */
public class DynamicXposedDetectionHook {

    public static void hook() {
        if (!HookConfig.ENABLE_XPOSED_BYPASS) return;

        new Thread(() -> {
            if (!DexKitDetector.awaitReady(30000)) {
                XposedEntry.log("DynamicXposed: DexKit not available, skipping dynamic hooks");
                return;
            }
            installNow();
        }, "QQBypass-DynamicXposed").start();
    }

    /** Install dynamic Xposed hooks immediately (caller guarantees DexKitDetector is ready). */
    public static void installNow() {
        if (!HookConfig.ENABLE_XPOSED_BYPASS || !DexKitDetector.isReady()) return;

        XposedEntry.log("Initializing DexKit-based Xposed Detection Bypass");
        try {
            hookArtMethodDetectors();
            hookMapsReaders();
            hookQSecDetectors();
        } catch (Throwable e) {
            XposedEntry.log("Dynamic Xposed detection hook failed: " + e.getMessage());
        }
    }

    private static void hookArtMethodDetectors() {
        List<DexMethodRef> artDetectors = DexKitDetector.getMethodRefs(DexKitDetector.KEY_ART_HOOK);
        if (artDetectors.isEmpty()) {
            XposedEntry.logVerbose("DynamicXposed: No ArtMethod detectors found");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + artDetectors.size() + " ArtMethod detectors");
        ClassLoader cl = HookConfig.getClassLoader();

        for (DexMethodRef ref : artDetectors) {
            try {
                Member method = ref.resolve(cl);
                if (method == null) continue;

                final String className = ref.className;
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.logVerbose("ArtMethod detector neutralized: " + className);
                        return false;
                    }
                    if (result instanceof Integer && (Integer) result > 0) {
                        XposedEntry.logVerbose("ArtMethod hook count zeroed: " + className);
                        return 0;
                    }
                    if (result instanceof List && !((List<?>) result).isEmpty()) {
                        XposedEntry.logVerbose("ArtMethod hook list cleared: " + className);
                        return new ArrayList<>();
                    }
                    return result;
                });

                XposedEntry.logVerbose("Hooked ArtMethod detector: " + className + "." + ref.methodName);
            } catch (Exception e) {
                XposedEntry.log("Failed to hook ArtMethod detector: " + e.getMessage());
            }
        }
    }

    private static void hookMapsReaders() {
        List<DexMethodRef> mapsReaders = DexKitDetector.getMethodRefs(DexKitDetector.KEY_MAPS_READER);
        if (mapsReaders.isEmpty()) {
            XposedEntry.logVerbose("DynamicXposed: No maps readers found");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + mapsReaders.size() + " /proc/self/maps readers");
        ClassLoader cl = HookConfig.getClassLoader();

        for (DexMethodRef ref : mapsReaders) {
            try {
                Member method = ref.resolve(cl);
                if (method == null) continue;

                final String className = ref.className;
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    if (result instanceof String) {
                        String filtered = filterMapsContent((String) result);
                        if (filtered != result) {
                            XposedEntry.logVerbose("Maps reader output filtered: " + className);
                            return filtered;
                        }
                    }
                    if (result instanceof List) {
                        List<?> list = (List<?>) result;
                        if (!list.isEmpty() && list.get(0) instanceof String) {
                            @SuppressWarnings("unchecked")
                            List<String> lines = (List<String>) list;
                            List<String> filtered = filterMapsList(lines);
                            if (filtered != lines) {
                                XposedEntry.logVerbose("Maps reader list filtered: " + className);
                                return filtered;
                            }
                        }
                    }
                    return result;
                });

                XposedEntry.logVerbose("Hooked maps reader: " + className + "." + ref.methodName);
            } catch (Exception e) {
                XposedEntry.log("Failed to hook maps reader: " + e.getMessage());
            }
        }
    }

    private static void hookQSecDetectors() {
        List<DexMethodRef> qsecDetectors = DexKitDetector.getMethodRefs(DexKitDetector.KEY_QSEC_HOOK);
        if (qsecDetectors.isEmpty()) {
            XposedEntry.logVerbose("DynamicXposed: No QSec detectors found");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + qsecDetectors.size() + " QSec hook detectors");
        ClassLoader cl = HookConfig.getClassLoader();

        for (DexMethodRef ref : qsecDetectors) {
            try {
                Member method = ref.resolve(cl);
                if (method == null) continue;

                final String className = ref.className;
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.logVerbose("QSec detector neutralized: " + className);
                        return false;
                    }
                    if (result instanceof Integer && (Integer) result != 0) {
                        XposedEntry.logVerbose("QSec detection code zeroed: " + className);
                        return 0;
                    }
                    return result;
                });

                XposedEntry.logVerbose("Hooked QSec detector: " + className + "." + ref.methodName);
            } catch (Exception e) {
                XposedEntry.log("Failed to hook QSec detector: " + e.getMessage());
            }
        }
    }

    /**
     * Two-pass zero-allocation maps content filter: scans without calling
     * {@code String.split()} so clean maps allocate 0 bytes and return the
     * exact original {@code content} reference.
     */
    public static String filterMapsContent(String content) {
        if (content == null || content.isEmpty()) return content;

        // Fast first pass: check if ANY suspicious marker appears anywhere in content.
        if (!isSuspiciousMapLine(content)) {
            return content;
        }

        int len = content.length();
        StringBuilder filtered = new StringBuilder(len);
        int start = 0;
        boolean removed = false;

        while (start < len) {
            int nl = content.indexOf('\n', start);
            int lineEnd = (nl >= 0) ? nl : len;
            boolean hasNl = (nl >= 0);

            String line = content.substring(start, lineEnd);
            if (isSuspiciousMapLine(line)) {
                removed = true;
            } else {
                filtered.append(content, start, lineEnd);
                if (hasNl) filtered.append('\n');
            }
            start = hasNl ? (nl + 1) : len;
        }
        return removed ? filtered.toString() : content;
    }

    private static List<String> filterMapsList(List<String> lines) {
        // Two-pass zero-allocation fast path when no line is suspicious.
        boolean any = false;
        for (int i = 0, n = lines.size(); i < n; i++) {
            if (isSuspiciousMapLine(lines.get(i))) {
                any = true;
                break;
            }
        }
        if (!any) return lines;

        List<String> filtered = new ArrayList<>(lines.size());
        for (String line : lines) {
            if (!isSuspiciousMapLine(line)) {
                filtered.add(line);
            }
        }
        return filtered;
    }

    public static boolean isSuspiciousMapLine(String line) {
        if (line == null || line.length() < 4) return false;
        return HookUtils.containsIgnoreCase(line, "xposed")
            || HookUtils.containsIgnoreCase(line, "lsposed")
            || HookUtils.containsIgnoreCase(line, "edxposed")
            || HookUtils.containsIgnoreCase(line, "magisk")
            || HookUtils.containsIgnoreCase(line, "zygisk")
            || HookUtils.containsIgnoreCase(line, "riru")
            || HookUtils.containsIgnoreCase(line, "frida")
            || HookUtils.containsIgnoreCase(line, "substrate")
            || HookUtils.containsIgnoreCase(line, "/data/adb")
            || HookUtils.containsIgnoreCase(line, "shamiko")
            || HookUtils.containsIgnoreCase(line, "xalsace")
            || HookUtils.containsIgnoreCase(line, "libnative-bypass")
            || HookUtils.containsIgnoreCase(line, "libbytehook")
            || HookUtils.containsIgnoreCase(line, "libdexkit");
    }
}

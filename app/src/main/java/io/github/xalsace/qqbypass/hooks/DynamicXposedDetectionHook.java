package io.github.xalsace.qqbypass.hooks;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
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
        List<MethodData> artDetectors = DexKitDetector.findArtHookDetectors();
        if (artDetectors.isEmpty()) {
            XposedEntry.log("DynamicXposed: No ArtMethod detectors found by DexKit");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + artDetectors.size() + " ArtMethod detectors");

        for (MethodData methodData : artDetectors) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                // legacy afterHookedMethod neutralization -> proceed, then
                // rewrite the returned value.
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();

                    // If returns boolean (isHooked check), force false
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.log("ArtMethod detector neutralized: " + className);
                        return false;
                    }

                    // If returns int (hook count), force 0
                    if (result instanceof Integer && (Integer) result > 0) {
                        XposedEntry.log("ArtMethod hook count zeroed: " + className);
                        return 0;
                    }

                    // If returns List (hooked methods list), force empty
                    if (result instanceof List && !((List<?>) result).isEmpty()) {
                        XposedEntry.log("ArtMethod hook list cleared: " + className);
                        return new ArrayList<>();
                    }

                    return result;
                });

                XposedEntry.log("Hooked ArtMethod detector: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook ArtMethod detector: " + e.getMessage());
            }
        }
    }

    private static void hookMapsReaders() {
        List<MethodData> mapsReaders = DexKitDetector.findMapsReaders();
        if (mapsReaders.isEmpty()) {
            XposedEntry.log("DynamicXposed: No maps readers found by DexKit");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + mapsReaders.size() + " /proc/self/maps readers");

        for (MethodData methodData : mapsReaders) {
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
                    Object result = chain.proceed();

                    // If returns String (maps content), filter suspicious lines
                    if (result instanceof String) {
                        String filtered = filterMapsContent((String) result);
                        if (!filtered.equals(result)) {
                            XposedEntry.log("Maps reader output filtered: " + className);
                            return filtered;
                        }
                    }

                    // If returns List<String> (maps lines), filter
                    if (result instanceof List) {
                        List<?> list = (List<?>) result;
                        if (!list.isEmpty() && list.get(0) instanceof String) {
                            @SuppressWarnings("unchecked")
                            List<String> lines = (List<String>) list;
                            List<String> filtered = filterMapsList(lines);
                            if (filtered.size() != lines.size()) {
                                XposedEntry.log("Maps reader list filtered: " + className);
                                return filtered;
                            }
                        }
                    }

                    return result;
                });

                XposedEntry.log("Hooked maps reader: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook maps reader: " + e.getMessage());
            }
        }
    }

    private static void hookQSecDetectors() {
        List<MethodData> qsecDetectors = DexKitDetector.findQSecHookDetectors();
        if (qsecDetectors.isEmpty()) {
            XposedEntry.log("DynamicXposed: No QSec detectors found by DexKit");
            return;
        }

        XposedEntry.log("DynamicXposed: Hooking " + qsecDetectors.size() + " QSec hook detectors");

        for (MethodData methodData : qsecDetectors) {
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
                    Object result = chain.proceed();

                    // Neutralize positive detection results
                    if (result instanceof Boolean && (Boolean) result) {
                        XposedEntry.log("QSec detector neutralized: " + className);
                        return false;
                    }

                    if (result instanceof Integer && (Integer) result != 0) {
                        XposedEntry.log("QSec detection code zeroed: " + className);
                        return 0;
                    }

                    return result;
                });

                XposedEntry.log("Hooked QSec detector: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook QSec detector: " + e.getMessage());
            }
        }
    }

    public static String filterMapsContent(String content) {
        if (content == null || content.isEmpty()) return content;

        boolean trailingNewline = content.endsWith("\n");
        String[] lines = content.split("\n", -1);
        int limit = trailingNewline ? lines.length - 1 : lines.length;
        StringBuilder filtered = new StringBuilder(content.length());
        boolean removed = false;

        for (int i = 0; i < limit; i++) {
            String line = lines[i];
            if (isSuspiciousMapLine(line)) {
                removed = true;
            } else {
                if (filtered.length() > 0) filtered.append('\n');
                filtered.append(line);
            }
        }
        if (!removed) return content;
        if (trailingNewline && filtered.length() > 0) {
            filtered.append('\n');
        }
        return filtered.toString();
    }

    private static List<String> filterMapsList(List<String> lines) {
        List<String> filtered = new ArrayList<>(lines.size());
        for (String line : lines) {
            if (!isSuspiciousMapLine(line)) {
                filtered.add(line);
            }
        }
        return filtered;
    }

    public static boolean isSuspiciousMapLine(String line) {
        if (line == null) return false;
        String lower = line.toLowerCase(Locale.ROOT);

        return lower.contains("xposed") || lower.contains("lsposed")
            || lower.contains("edxposed") || lower.contains("magisk")
            || lower.contains("zygisk") || lower.contains("riru")
            || lower.contains("frida") || lower.contains("substrate")
            || lower.contains("/data/adb") || lower.contains("shamiko")
            // Filter our own module + native dependencies
            || lower.contains("xalsace") || lower.contains("libnative-bypass")
            || lower.contains("libbytehook") || lower.contains("libdexkit");
    }
}

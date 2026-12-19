package io.github.xalsace.qqbypass.detector;

import android.content.Context;
import android.content.pm.ApplicationInfo;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindMethod;
import org.luckypray.dexkit.query.matchers.MethodMatcher;
import org.luckypray.dexkit.result.MethodData;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import io.github.xalsace.qqbypass.XposedEntry;

/**
 * DexKit-based detector for dynamically locating obfuscated detection points in QQ.
 * Eliminates hardcoded class/method names to survive version updates.
 *
 * Single shared bridge: DexKitBridge.create() parses the whole APK, so this class
 * owns ONE bridge; all hooks reuse it via cached queries after awaitReady().
 *
 * Process gate: only the process that calls setEnabled(true) (the main QQ process)
 * builds a bridge; subprocesses skip DexKit entirely.
 */
public class DexKitDetector {
    private static final String TAG = "DexKitDetector";
    private static volatile DexKitBridge dexKitBridge;
    private static volatile boolean enabled = false;
    private static volatile boolean ready = false;
    private static final Object initLock = new Object();
    private static final CountDownLatch readyLatch = new CountDownLatch(1);
    private static final Map<String, List<MethodData>> detectionCache = new ConcurrentHashMap<>();

    private static void log(String message) {
        XposedEntry.log("[" + TAG + "] " + message);
    }

    /** Enable DexKit for this process. Call only in the main process. */
    public static void setEnabled(boolean value) { enabled = value; }
    public static boolean isEnabled() { return enabled; }
    public static boolean isReady() { return ready; }
    public static DexKitBridge getBridge() { return dexKitBridge; }

    /**
     * Release any threads blocked on {@link #awaitReady(long)}. Safe to call
     * multiple times (e.g. from a finally block if init was skipped).
     */
    public static void finishInit() {
        readyLatch.countDown();
    }

    /**
     * Block until the shared bridge is ready, up to timeoutMs.
     * Returns false immediately in a non-enabled (sub)process so callers skip
     * DexKit work instead of blocking for the full timeout.
     */
    public static boolean awaitReady(long timeoutMs) {
        if (ready) return true;
        if (!enabled) return false;
        try {
            readyLatch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        return ready;
    }

    /**
     * Initialize the single shared DexKit bridge (idempotent). Only the first
     * caller creates it; the readyLatch is always released so awaitReady() waiters
     * wake even if creation fails.
     */
    public static void init(Context context) {
        if (ready) return;
        synchronized (initLock) {
            if (ready) return;
            try {
                ApplicationInfo appInfo = context.getApplicationInfo();
                String apkPath = appInfo.sourceDir;

                log("Initializing DexKit with APK: " + apkPath);
                loadDexKitNativeLib();
                dexKitBridge = DexKitBridge.create(apkPath);
                ready = true;
                log("DexKit initialized successfully");
            } catch (Throwable e) {
                log("Failed to initialize DexKit: "
                    + e.getClass().getName() + ": " + e.getMessage());
            } finally {
                readyLatch.countDown();
            }
        }
    }

    private static void loadDexKitNativeLib() {
        System.loadLibrary("dexkit");
        log("loadLibrary(dexkit) OK");
    }

    // ------------------------------------------------------------------
    // Cached detection queries (deduplicated via computeIfAbsent)
    // ------------------------------------------------------------------

    public static List<MethodData> findArtHookDetectors() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("art_hook", k -> {
            try {
                log("Searching for ArtMethod hook detectors...");
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "ArtMethod", "art_quick", "entry_point", "jni_code",
                    "instrumentationExit", "quick_to_interpreter");
                log("Found " + results.size() + " ArtMethod hook detectors");
                return results;
            } catch (Exception e) {
                log("Error finding ArtMethod detectors: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findMapsReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("maps_reader", k -> {
            try {
                log("Searching for /proc/self/maps readers...");
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "/proc/self/maps", "/proc/self/task", "/proc/%d/maps");
                log("Found " + results.size() + " maps readers");
                return results;
            } catch (Exception e) {
                log("Error finding maps readers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findWtloginErrorHandlers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("wtlogin_error", k -> {
            try {
                log("Searching for wtlogin error handlers...");
                Map<String, MethodData> unique = new HashMap<>();

                for (MethodData m : bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .declaredClass("com.tencent.mobileqq.msf.core.wtlogin.*")
                            .usingStrings("error", "code", "msg"))
                )) {
                    unique.put(m.getDescriptor(), m);
                }

                for (MethodData m : bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .paramTypes("oicq.wlogin_sdk.tools.ErrMsg"))
                )) {
                    unique.put(m.getDescriptor(), m);
                }

                List<MethodData> results = new ArrayList<>(unique.values());
                log("Found " + results.size() + " wtlogin error handlers");
                return results;
            } catch (Exception e) {
                log("Error finding wtlogin handlers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findQSecHookDetectors() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("qsec_hook", k -> {
            try {
                log("Searching for QSec hook detectors...");
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "registerHookSo", "nativeFileHook", "isHookedSoLoad", "QSecConfig",
                    "all_so_hook", "ArtTiHookTask");
                log("Found " + results.size() + " QSec hook detectors");
                return results;
            } catch (Exception e) {
                log("Error finding QSec detectors: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findRuntimeExecCallers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("runtime_exec", k -> {
            try {
                log("Searching for Runtime.exec callers...");
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("java.lang.Runtime")
                                .name("exec"))
                            .usingStrings("su"))
                );
                log("Found " + results.size() + " Runtime.exec callers");
                return results;
            } catch (Exception e) {
                log("Error finding Runtime.exec callers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findProcessBuilderCallers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("process_builder", k -> {
            try {
                log("Searching for ProcessBuilder callers...");
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("java.lang.ProcessBuilder")
                                .name("start")))
                );
                log("Found " + results.size() + " ProcessBuilder callers");
                return results;
            } catch (Exception e) {
                log("Error finding ProcessBuilder callers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findSuPathCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("su_path", k -> {
            try {
                log("Searching for su path checkers...");
                String[] suPaths = {
                    "/system/bin/su", "/system/xbin/su", "/sbin/su",
                    "/su/bin/su", "/system/sd/xbin/su", "/system/bin/failsafe/su",
                    "/data/local/su", "/data/local/xbin/su", "/data/local/bin/su",
                    "/data/adb/magisk"
                };
                Map<String, MethodData> unique = new HashMap<>();
                for (String p : suPaths) {
                    try {
                        List<MethodData> found = bridge.findMethod(
                            FindMethod.create()
                                .matcher(MethodMatcher.create()
                                    .addInvoke(MethodMatcher.create()
                                        .declaredClass("java.io.File")
                                        .name("exists"))
                                    .usingStrings(p))
                        );
                        for (MethodData m : found) unique.put(m.getDescriptor(), m);
                    } catch (Exception e) {
                        log("su-path query failed for '" + p + "': " + e.getMessage());
                    }
                }
                List<MethodData> results = new ArrayList<>(unique.values());
                log("Found " + results.size() + " su path checkers");
                return results;
            } catch (Exception e) {
                log("Error finding su path checkers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findSuspiciousPackageQueries() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("package_query", k -> {
            try {
                log("Searching for suspicious package queries...");
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.content.pm.PackageManager")
                                .name("getPackageInfo"))
                            .usingStrings("magisk"))
                );
                log("Found " + results.size() + " package query methods");
                return results;
            } catch (Exception e) {
                log("Error finding package queries: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findDebugCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("debug_checkers", k -> {
            try {
                return bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.os.Debug")
                                .name("isDebuggerConnected")))
                );
            } catch (Exception e) {
                log("Error finding debug checkers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findTracerPidReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("tracer_pid", k -> {
            try {
                return bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .usingStrings("TracerPid"))
                );
            } catch (Exception e) {
                log("Error finding TracerPid readers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    /**
     * Find emulator checkers using OR-semantics across known emulator markers
     * (previous multi-arg usingStrings used AND-semantics and missed single-marker methods).
     */
    public static List<MethodData> findEmulatorCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("emulator_checkers", k -> {
            try {
                return findMethodsUsingAnyString(bridge,
                    "goldfish", "ranchu", "ro.kernel.qemu", "vbox86", "genymotion");
            } catch (Exception e) {
                log("Error finding emulator checkers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findImeiReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("imei_readers", k -> {
            try {
                return bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.telephony.TelephonyManager")
                                .name("getDeviceId")))
                );
            } catch (Exception e) {
                log("Error finding IMEI readers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findAndroidIdReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("android_id_readers", k -> {
            try {
                return bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.provider.Settings$Secure")
                                .name("getString"))
                            .usingStrings("android_id"))
                );
            } catch (Exception e) {
                log("Error finding Android ID readers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findSerialReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("serial_readers", k -> {
            try {
                return bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.os.Build")
                                .name("getSerial")))
                );
            } catch (Exception e) {
                log("Error finding Serial readers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    /**
     * Run one findMethod query per string (OR-semantics) and union the results,
     * de-duplicating by DEX descriptor.
     */
    private static List<MethodData> findMethodsUsingAnyString(DexKitBridge bridge, String... markers) {
        Map<String, MethodData> unique = new HashMap<>();
        for (String marker : markers) {
            try {
                List<MethodData> found = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create().usingStrings(marker))
                );
                for (MethodData m : found) {
                    unique.put(m.getDescriptor(), m);
                }
            } catch (Exception e) {
                log("query failed for '" + marker + "': " + e.getMessage());
            }
        }
        return new ArrayList<>(unique.values());
    }

    public static Map<String, List<MethodData>> getAllDetectionResults() {
        return new HashMap<>(detectionCache);
    }

    public static void release() {
        synchronized (initLock) {
            ready = false;
            if (dexKitBridge != null) {
                try {
                    dexKitBridge.close();
                    log("DexKit released");
                } catch (Exception e) {
                    log("Error releasing DexKit: " + e.getMessage());
                } finally {
                    dexKitBridge = null;
                }
            }
        }
    }
}

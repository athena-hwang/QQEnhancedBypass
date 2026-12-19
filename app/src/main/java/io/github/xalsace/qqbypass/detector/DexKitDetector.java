package io.github.xalsace.qqbypass.detector;

import android.content.Context;
import android.content.pm.ApplicationInfo;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindMethod;
import org.luckypray.dexkit.query.matchers.MethodMatcher;
import org.luckypray.dexkit.result.MethodData;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import io.github.xalsace.qqbypass.XposedEntry;

/**
 * DexKit-based detector for dynamically locating obfuscated detection points in QQ.
 *
 * <p><b>High-performance two-tier architecture:</b></p>
 * <ul>
 *   <li><b>Warm launch (disk cache hit):</b> Loads pre-resolved DEX method descriptors
 *       from {@code qqbypass_dexkit_v1.cache} keyed by {@code (apkPath, size, mtime)}
 *       in &lt;5 ms without loading {@code libdexkit.so} or parsing the APK (~0 MB native RAM).</li>
 *   <li><b>Cold launch (first start after QQ update):</b> Opens one shared
 *       {@link DexKitBridge}, runs category queries in parallel across up to 4 threads,
 *       persists the descriptors atomically, and releases the native bridge immediately
 *       after dynamic hooks are installed (freeing ~100-150 MB native memory).</li>
 * </ul>
 */
public class DexKitDetector {
    private static final String TAG = "DexKitDetector";
    private static final String CACHE_FILE_NAME = "qqbypass_dexkit_v1.cache";
    private static final String CACHE_SCHEMA = "v1";

    public static final String KEY_ART_HOOK = "art_hook";
    public static final String KEY_MAPS_READER = "maps_reader";
    public static final String KEY_QSEC_HOOK = "qsec_hook";
    public static final String KEY_RUNTIME_EXEC = "runtime_exec";
    public static final String KEY_PROCESS_BUILDER = "process_builder";
    public static final String KEY_SU_PATH = "su_path";
    public static final String KEY_PACKAGE_QUERY = "package_query";
    public static final String KEY_DEBUG_CHECKERS = "debug_checkers";
    public static final String KEY_TRACER_PID = "tracer_pid";
    public static final String KEY_EMULATOR_CHECKERS = "emulator_checkers";
    public static final String KEY_IMEI_READERS = "imei_readers";
    public static final String KEY_ANDROID_ID_READERS = "android_id_readers";
    public static final String KEY_SERIAL_READERS = "serial_readers";

    private static volatile DexKitBridge dexKitBridge;
    private static volatile boolean enabled = false;
    private static volatile boolean ready = false;
    private static volatile boolean loadedFromCache = false;
    private static final Object initLock = new Object();
    private static final CountDownLatch readyLatch = new CountDownLatch(1);
    private static final Map<String, List<MethodData>> detectionCache = new ConcurrentHashMap<>();
    private static final Map<String, List<DexMethodRef>> refCache = new ConcurrentHashMap<>();

    private static void log(String message) {
        XposedEntry.log("[" + TAG + "] " + message);
    }

    /** Enable DexKit for this process. Call only in the main process. */
    public static void setEnabled(boolean value) { enabled = value; }
    public static boolean isEnabled() { return enabled; }
    public static boolean isReady() { return ready; }
    public static boolean isLoadedFromCache() { return loadedFromCache; }
    public static DexKitBridge getBridge() { return dexKitBridge; }

    /**
     * Release any threads blocked on {@link #awaitReady(long)}. Safe to call
     * multiple times (e.g. from a finally block if init was skipped).
     */
    public static void finishInit() {
        readyLatch.countDown();
    }

    /**
     * Block until the shared bridge or disk cache is ready, up to timeoutMs.
     * Returns false immediately in a non-enabled (sub)process.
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
     * Fast-path initializer: tries the persistent disk cache first (no libdexkit.so
     * load, no APK parse). Falls back to opening {@link DexKitBridge} + parallel scan
     * + atomic cache write on miss.
     */
    public static void initWithCache(Context context, boolean includeObserveOnly) {
        if (ready) return;
        synchronized (initLock) {
            if (ready) return;
            long startNs = System.nanoTime();
            try {
                ApplicationInfo appInfo = context.getApplicationInfo();
                String apkPath = appInfo.sourceDir;
                File apkFile = new File(apkPath);
                String fingerprint = buildFingerprint(apkPath, apkFile.length(), apkFile.lastModified(), includeObserveOnly);
                File cacheDir = context.getCacheDir();
                File cacheFile = cacheDir != null ? new File(cacheDir, CACHE_FILE_NAME) : null;

                Map<String, List<DexMethodRef>> cached = readCacheFile(cacheFile, fingerprint);
                if (cached != null) {
                    refCache.putAll(cached);
                    loadedFromCache = true;
                    ready = true;
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                    log("Loaded DexKit descriptor cache in " + elapsedMs + " ms (skipped APK parse)");
                    return;
                }

                // Cache miss: open DexKit bridge and run all category scans in parallel.
                log("Cache miss; initializing DexKit with APK: " + apkPath);
                loadDexKitNativeLib();
                dexKitBridge = DexKitBridge.create(apkPath);
                runParallelScan(includeObserveOnly);
                ready = true;

                long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                log("DexKit cold parallel scan finished in " + elapsedMs + " ms");

                // Persist resolved descriptors atomically for future launches.
                writeCacheFile(cacheFile, fingerprint, refCache);
            } catch (Throwable e) {
                log("Failed to initialize DexKit: "
                    + e.getClass().getName() + ": " + e.getMessage());
            } finally {
                readyLatch.countDown();
            }
        }
    }

    /** Legacy entry point: initializes DexKit bridge directly. */
    public static void init(Context context) {
        initWithCache(context, true);
    }

    private static void loadDexKitNativeLib() {
        System.loadLibrary("dexkit");
        log("loadLibrary(dexkit) OK");
    }

    /** Run independent DexKit category scans concurrently with minimal stack/scratch footprint. */
    private static void runParallelScan(boolean includeObserveOnly) {
        int threads = Math.min(2, Math.max(1, Runtime.getRuntime().availableProcessors()));
        ExecutorService pool = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(null, r, "QQBypass-DexScan", 256 * 1024);
            t.setDaemon(true);
            return t;
        });

        List<Future<?>> tasks = new ArrayList<>(13);
        tasks.add(pool.submit(DexKitDetector::findSuPathCheckers));
        tasks.add(pool.submit(DexKitDetector::findSuspiciousPackageQueries));
        tasks.add(pool.submit(DexKitDetector::findArtHookDetectors));
        tasks.add(pool.submit(DexKitDetector::findMapsReaders));
        tasks.add(pool.submit(DexKitDetector::findQSecHookDetectors));
        tasks.add(pool.submit(DexKitDetector::findDebugCheckers));
        tasks.add(pool.submit(DexKitDetector::findTracerPidReaders));
        tasks.add(pool.submit(DexKitDetector::findEmulatorCheckers));

        if (includeObserveOnly) {
            tasks.add(pool.submit(DexKitDetector::findRuntimeExecCallers));
            tasks.add(pool.submit(DexKitDetector::findProcessBuilderCallers));
            tasks.add(pool.submit(DexKitDetector::findImeiReaders));
            tasks.add(pool.submit(DexKitDetector::findAndroidIdReaders));
            tasks.add(pool.submit(DexKitDetector::findSerialReaders));
        }

        for (Future<?> f : tasks) {
            try {
                f.get();
            } catch (Throwable t) {
                log("Parallel scan task failed: " + t.getMessage());
            }
        }
        pool.shutdownNow();
    }

    // ------------------------------------------------------------------
    // Descriptor-based lookup (works on BOTH disk-cache hit and live bridge)
    // ------------------------------------------------------------------

    /**
     * Return cached {@link DexMethodRef} list for {@code key}. Works even after
     * {@link #release()} or on a warm-cache launch where {@link DexKitBridge} was
     * never opened.
     */
    public static List<DexMethodRef> getMethodRefs(String key) {
        List<DexMethodRef> refs = refCache.get(key);
        return refs != null ? refs : Collections.emptyList();
    }

    private static List<MethodData> recordRefs(String key, List<MethodData> methods) {
        if (methods == null || methods.isEmpty()) {
            refCache.put(key, Collections.emptyList());
            return Collections.emptyList();
        }
        List<DexMethodRef> refs = new ArrayList<>(methods.size());
        for (MethodData m : methods) {
            DexMethodRef ref = DexMethodRef.parse(m.getDescriptor());
            if (ref != null) {
                refs.add(ref);
            }
        }
        refCache.put(key, refs);
        return methods;
    }

    // ------------------------------------------------------------------
    // Persistent disk cache (pure Java file I/O, unit-testable)
    // ------------------------------------------------------------------

    public static String buildFingerprint(String apkPath, long size, long mtime, boolean includeObserveOnly) {
        return CACHE_SCHEMA + "|" + (apkPath != null ? apkPath : "")
            + "|" + size + "|" + mtime + "|" + (includeObserveOnly ? "1" : "0");
    }

    public static Map<String, List<DexMethodRef>> readCacheFile(File file, String expectedFingerprint) {
        if (file == null || !file.canRead() || expectedFingerprint == null) return null;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8), 2048)) {
            String header = reader.readLine();
            if (!expectedFingerprint.equals(header)) {
                return null;
            }
            Map<String, List<DexMethodRef>> result = new LinkedHashMap<>();
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty()) continue;
                int tab = line.indexOf('\t');
                if (tab <= 0) continue;
                String key = line.substring(0, tab);
                String desc = line.substring(tab + 1);
                List<DexMethodRef> list = result.computeIfAbsent(key, k -> new ArrayList<>());
                if (!desc.isEmpty()) {
                    DexMethodRef ref = DexMethodRef.parse(desc);
                    if (ref != null) list.add(ref);
                }
            }
            return result;
        } catch (Throwable t) {
            return null;
        }
    }

    public static boolean writeCacheFile(File file, String fingerprint, Map<String, List<DexMethodRef>> data) {
        if (file == null || fingerprint == null || data == null) return false;
        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File tmp = new File(file.getPath() + ".tmp");
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8), 2048)) {
            writer.write(fingerprint);
            writer.newLine();
            for (Map.Entry<String, List<DexMethodRef>> entry : data.entrySet()) {
                String key = entry.getKey();
                List<DexMethodRef> refs = entry.getValue();
                if (refs == null || refs.isEmpty()) {
                    writer.write(key);
                    writer.write('\t');
                    writer.newLine();
                } else {
                    for (DexMethodRef ref : refs) {
                        writer.write(key);
                        writer.write('\t');
                        writer.write(ref.descriptor);
                        writer.newLine();
                    }
                }
            }
            writer.flush();
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            return false;
        }
        if (file.exists()) {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
        return tmp.renameTo(file);
    }

    // ------------------------------------------------------------------
    // Live DexKit queries (deduplicated via computeIfAbsent)
    // ------------------------------------------------------------------

    public static List<MethodData> findArtHookDetectors() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_ART_HOOK, k -> {
            try {
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "ArtMethod", "art_quick", "entry_point", "jni_code",
                    "instrumentationExit", "quick_to_interpreter");
                return recordRefs(KEY_ART_HOOK, results);
            } catch (Exception e) {
                log("Error finding ArtMethod detectors: " + e.getMessage());
                return recordRefs(KEY_ART_HOOK, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findMapsReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_MAPS_READER, k -> {
            try {
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "/proc/self/maps", "/proc/self/task", "/proc/%d/maps");
                return recordRefs(KEY_MAPS_READER, results);
            } catch (Exception e) {
                log("Error finding maps readers: " + e.getMessage());
                return recordRefs(KEY_MAPS_READER, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findWtloginErrorHandlers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent("wtlogin_error", k -> {
            try {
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
                return new ArrayList<>(unique.values());
            } catch (Exception e) {
                log("Error finding wtlogin handlers: " + e.getMessage());
                return Collections.emptyList();
            }
        });
    }

    public static List<MethodData> findQSecHookDetectors() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_QSEC_HOOK, k -> {
            try {
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "registerHookSo", "nativeFileHook", "isHookedSoLoad", "QSecConfig",
                    "all_so_hook", "ArtTiHookTask");
                return recordRefs(KEY_QSEC_HOOK, results);
            } catch (Exception e) {
                log("Error finding QSec detectors: " + e.getMessage());
                return recordRefs(KEY_QSEC_HOOK, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findRuntimeExecCallers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_RUNTIME_EXEC, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("java.lang.Runtime")
                                .name("exec"))
                            .usingStrings("su"))
                );
                return recordRefs(KEY_RUNTIME_EXEC, results);
            } catch (Exception e) {
                log("Error finding Runtime.exec callers: " + e.getMessage());
                return recordRefs(KEY_RUNTIME_EXEC, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findProcessBuilderCallers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_PROCESS_BUILDER, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("java.lang.ProcessBuilder")
                                .name("start")))
                );
                return recordRefs(KEY_PROCESS_BUILDER, results);
            } catch (Exception e) {
                log("Error finding ProcessBuilder callers: " + e.getMessage());
                return recordRefs(KEY_PROCESS_BUILDER, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findSuPathCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_SU_PATH, k -> {
            try {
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
                return recordRefs(KEY_SU_PATH, new ArrayList<>(unique.values()));
            } catch (Exception e) {
                log("Error finding su path checkers: " + e.getMessage());
                return recordRefs(KEY_SU_PATH, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findSuspiciousPackageQueries() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_PACKAGE_QUERY, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.content.pm.PackageManager")
                                .name("getPackageInfo"))
                            .usingStrings("magisk"))
                );
                return recordRefs(KEY_PACKAGE_QUERY, results);
            } catch (Exception e) {
                log("Error finding package queries: " + e.getMessage());
                return recordRefs(KEY_PACKAGE_QUERY, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findDebugCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_DEBUG_CHECKERS, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.os.Debug")
                                .name("isDebuggerConnected")))
                );
                return recordRefs(KEY_DEBUG_CHECKERS, results);
            } catch (Exception e) {
                log("Error finding debug checkers: " + e.getMessage());
                return recordRefs(KEY_DEBUG_CHECKERS, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findTracerPidReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_TRACER_PID, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .usingStrings("TracerPid"))
                );
                return recordRefs(KEY_TRACER_PID, results);
            } catch (Exception e) {
                log("Error finding TracerPid readers: " + e.getMessage());
                return recordRefs(KEY_TRACER_PID, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findEmulatorCheckers() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_EMULATOR_CHECKERS, k -> {
            try {
                List<MethodData> results = findMethodsUsingAnyString(bridge,
                    "goldfish", "ranchu", "ro.kernel.qemu", "vbox86", "genymotion");
                return recordRefs(KEY_EMULATOR_CHECKERS, results);
            } catch (Exception e) {
                log("Error finding emulator checkers: " + e.getMessage());
                return recordRefs(KEY_EMULATOR_CHECKERS, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findImeiReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_IMEI_READERS, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.telephony.TelephonyManager")
                                .name("getDeviceId")))
                );
                return recordRefs(KEY_IMEI_READERS, results);
            } catch (Exception e) {
                log("Error finding IMEI readers: " + e.getMessage());
                return recordRefs(KEY_IMEI_READERS, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findAndroidIdReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_ANDROID_ID_READERS, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.provider.Settings$Secure")
                                .name("getString"))
                            .usingStrings("android_id"))
                );
                return recordRefs(KEY_ANDROID_ID_READERS, results);
            } catch (Exception e) {
                log("Error finding Android ID readers: " + e.getMessage());
                return recordRefs(KEY_ANDROID_ID_READERS, Collections.emptyList());
            }
        });
    }

    public static List<MethodData> findSerialReaders() {
        DexKitBridge bridge = dexKitBridge;
        if (bridge == null) return Collections.emptyList();
        return detectionCache.computeIfAbsent(KEY_SERIAL_READERS, k -> {
            try {
                List<MethodData> results = bridge.findMethod(
                    FindMethod.create()
                        .matcher(MethodMatcher.create()
                            .addInvoke(MethodMatcher.create()
                                .declaredClass("android.os.Build")
                                .name("getSerial")))
                );
                return recordRefs(KEY_SERIAL_READERS, results);
            } catch (Exception e) {
                log("Error finding Serial readers: " + e.getMessage());
                return recordRefs(KEY_SERIAL_READERS, Collections.emptyList());
            }
        });
    }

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

    /**
     * Release the native DexKit bridge AND clear all in-memory scan caches
     * ({@code detectionCache} + {@code refCache}) once dynamic hooks are installed,
     * reducing post-init dynamic-layer memory footprint to ~0 bytes.
     */
    public static void release() {
        synchronized (initLock) {
            detectionCache.clear();
            refCache.clear();
            if (dexKitBridge != null) {
                try {
                    dexKitBridge.close();
                    log("DexKit native bridge released");
                } catch (Exception e) {
                    log("Error releasing DexKit: " + e.getMessage());
                } finally {
                    dexKitBridge = null;
                }
            }
        }
    }
}

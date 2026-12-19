package io.github.xalsace.qqbypass;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.util.Log;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam;
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.hooks.*;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * QQ Enhanced Bypass - Comprehensive Detection Bypass Module
 *
 * Migrated to the modern libxposed (LSPosed) API: the entry extends
 * {@link XposedModule} and is declared in META-INF/xposed/java_init.list.
 * Hooks are installed in {@link #onPackageReady(PackageReadyParam)}, once the
 * target app's ClassLoader is available, for every QQ process.
 *
 * <b>Universal (version-agnostic) architecture</b> - no hardcoded QQ version:
 * <ul>
 *   <li><b>Static layer</b> (all processes): framework-level hooks on stable
 *       Android/QQ SDK classes (File.exists, ProcessBuilder.start,
 *       PackageManager, TelephonyManager, SystemProperties, ...) plus the
 *       classExists()-gated QQ 9.3.50 detection-point patches. Targets that
 *       no longer exist on a newer QQ simply skip with a log line.</li>
 *   <li><b>Dynamic layer</b> (main process only, config-toggleable): DexKit
 *       scans the QQ APK for obfuscated detection points (su-path checkers,
 *       maps readers, ArtMethod checks, device-id readers, exec callers) so
 *       version updates that only rename/reshuffle classes keep working.</li>
 *   <li><b>Native layer</b>: libc/libfekit/libturingxq/libMSFKernel/libQSec/
 *       libturingmfa hooks via JNI + ByteHook, with a bidirectional
 *       Java &lt;-&gt; Native event channel.</li>
 * </ul>
 *
 * Runtime tuning without recompiling: push {@code qqbypass.conf} (see
 * {@code config/qqbypass.conf.example}) to /data/local/tmp/.
 */
public class XposedEntry extends XposedModule {

    private static final String TAG = "QQEnhancedBypass";
    private static final String TARGET_PACKAGE = "com.tencent.mobileqq";

    // The process name is only exposed on ModuleLoadedParam, so capture it there
    // and reuse it for diagnostics in onPackageReady.
    private static volatile String processName = "?";

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        processName = param.getProcessName();
        log("=== QQ Enhanced Bypass v3.0 (libxposed API " + getApiVersion() + ") ===");
        log("Framework: " + getFrameworkName() + " " + getFrameworkVersion());
        log("Process: " + processName);
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        if (!TARGET_PACKAGE.equals(param.getPackageName())) {
            return;
        }

        log("Package: " + param.getPackageName());
        log("Process: " + processName);

        // Capture this module's XposedInterface + the app ClassLoader for the hook utils.
        HookConfig.init(this, param.getClassLoader());

        // Runtime-tunable config (no recompile). Missing file = defaults.
        try {
            HookConfig.loadExternalConfig();
        } catch (Throwable t) {
            log("External config load failed: " + t.getMessage());
        }

        // Process gate: DexKitBridge.create() parses the whole APK. QQ runs
        // several processes (main, :MSF, ...); parsing in every one caused a
        // memory/CPU spike that could get the process killed on cold start.
        // Only the main process runs DexKit; subprocesses keep the cheap
        // universal static hooks. Main process: processName == packageName.
        boolean isMainProcess = TARGET_PACKAGE.equals(processName);
        HookConfig.isMainProcess = isMainProcess;
        log("Main process: " + isMainProcess);

        // Version diagnostics (best effort, never fatal).
        detectQQVersion();

        try {
            // === Initialize Unified Hook Coordinator (Java + Native) ===
            UnifiedHookCoordinator.initialize();

            // === Static Layer: consolidated framework hot-paths + module hooks ===
            FrameworkHotPathHook.hook();    // Consolidated File/BufferedReader/PackageManager/SystemProperties
            NetworkReportHook.hook();       // Layer 1: network reporting interception
            RootDetectionHook.hook();       // Layer 2: root detection bypass
            XposedDetectionHook.hook();     // Layer 3: xposed/hook framework detection
            DeviceInfoHook.hook();          // Layer 4: device info consistency
            DebugDetectionHook.hook();      // Layer 5: debug/emulator detection
            RuntimeMonitorHook.hook();      // Layer 6: runtime monitoring bypass
            QQ950PatchHook.hook();          // Layer 7: QQ 9.3.50 detection points (classExists-gated)

            // === Dynamic Layer: DexKit-obfuscated detection points (main proc only) ===
            if (HookConfig.ENABLE_DYNAMIC_HOOKS) {
                DexKitDetector.setEnabled(isMainProcess);
                if (isMainProcess) {
                    startDexKitScan();
                } else {
                    log("Dynamic layer: skipped in subprocess (static hooks only)");
                }
            } else {
                DexKitDetector.setEnabled(false);
                log("Dynamic layer: disabled by config");
            }

            log("=== Java Hooks Initialized ===");
            log("Initial Protection Level: " + UnifiedHookCoordinator.getProtectionLevel());
            // Native layer installs asynchronously; report the final level when ready.
            UnifiedHookCoordinator.reportFinalProtectionLevelAsync();

        } catch (Throwable t) {
            logError("Error during hook initialization", t);
        }
    }

    /**
     * Best-effort QQ version probe for diagnostics/log triage. Purely
     * informational - hook selection stays signature/classExistence based so
     * the module does not need a per-version release.
     */
    @SuppressWarnings("deprecation") // PackageInfo.versionCode: still the simplest on minSdk 26
    private static void detectQQVersion() {
        try {
            Context context = currentApplication();
            if (context == null) {
                log("QQ version: unknown (no app context yet)");
                return;
            }
            PackageInfo info = context.getPackageManager().getPackageInfo(TARGET_PACKAGE, 0);
            HookConfig.qqVersionName = info.versionName;
            HookConfig.qqVersionCode = info.versionCode;
            log("QQ version: " + info.versionName + " (code " + info.versionCode + ")");
        } catch (Throwable t) {
            log("QQ version detection failed: " + t.getMessage());
        }
    }

    /**
     * Resolve Application context via ActivityThread.currentApplication().
     * Returns null when not yet available.
     */
    static Context currentApplication() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Object app = HookUtils.callStaticMethod(activityThread, "currentApplication");
            return app instanceof Context ? (Context) app : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Single background DexKit bootstrap thread: polls rapidly for Application context,
     * loads the persistent descriptor cache (<5 ms on warm launches; skips loading
     * libdexkit.so and parsing the APK) or runs a parallel cold scan, installs all
     * Dynamic* hooks, and immediately releases the native DexKit bridge to free RAM.
     */
    private static void startDexKitScan() {
        new Thread(null, () -> {
            try {
                log("=== DexKit: Starting dynamic layer ===");
                Context context = awaitApplicationContext(10000);
                if (context == null) {
                    log("DexKit: no app context available after 10s, skipping dynamic layer");
                    return;
                }

                boolean includeObserveOnly = HookConfig.VERBOSE_LOGGING;
                DexKitDetector.initWithCache(context, includeObserveOnly);
                if (!DexKitDetector.isReady()) {
                    log("DexKit: failed to initialize, skipping dynamic layer");
                    return;
                }

                log("=== DexKit Ready (" + (DexKitDetector.isLoadedFromCache() ? "cache hit" : "fresh scan") + ") ===");
                logVerbose("  Su path checkers: " + DexKitDetector.getMethodRefs(DexKitDetector.KEY_SU_PATH).size());
                logVerbose("  Package queries: " + DexKitDetector.getMethodRefs(DexKitDetector.KEY_PACKAGE_QUERY).size());
                logVerbose("  ArtMethod detectors: " + DexKitDetector.getMethodRefs(DexKitDetector.KEY_ART_HOOK).size());
                logVerbose("  Maps readers: " + DexKitDetector.getMethodRefs(DexKitDetector.KEY_MAPS_READER).size());
                logVerbose("  QSec detectors: " + DexKitDetector.getMethodRefs(DexKitDetector.KEY_QSEC_HOOK).size());

                // Install all dynamic hooks synchronously on this worker thread.
                DynamicRootDetectionHook.installNow();
                DynamicXposedDetectionHook.installNow();
                DynamicDebugDetectionHook.installNow();
                if (includeObserveOnly) {
                    DynamicDeviceInfoHook.installNow();
                    DynamicRuntimeMonitorHook.installNow();
                }
            } catch (Throwable e) {
                logError("DexKit scan failed", e);
            } finally {
                // Free ~100-150 MB native DexKit index + all in-memory descriptor caches immediately.
                DexKitDetector.release();
                DexKitDetector.finishInit();
            }
        }, "QQBypass-DexKit", 256 * 1024).start();
    }

    private static Context awaitApplicationContext(int maxWaitMs) {
        int waited = 0;
        final int stepMs = 100;
        try {
            while (waited <= maxWaitMs) {
                Context ctx = currentApplication();
                if (ctx != null) return ctx;
                Thread.sleep(stepMs);
                waited += stepMs;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return currentApplication();
    }

    public static void log(String message) {
        Log.i(TAG, message);
    }

    /** Log only when {@link HookConfig#VERBOSE_LOGGING} is enabled. */
    public static void logVerbose(String message) {
        if (HookConfig.VERBOSE_LOGGING) {
            Log.i(TAG, message);
        }
    }

    public static void logError(String message, Throwable t) {
        Log.e(TAG, message, t);
    }
}

package io.github.xalsace.qqbypass;

import android.util.Log;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam;
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.hooks.*;

/**
 * QQ Enhanced Bypass - Comprehensive Detection Bypass Module
 *
 * Migrated to the modern libxposed (LSPosed) API: the entry extends
 * {@link XposedModule} and is declared in META-INF/xposed/java_init.list.
 * Hooks are installed in {@link #onPackageReady(PackageReadyParam)}, once the
 * target app's ClassLoader is available, for every QQ process.
 *
 * Layers:
 * - Java Layer: Root/Xposed/Debug detection bypass
 * - Native Layer: libc/libfekit/libturingxq hooks (JNI + ByteHook)
 * - Network reporting interception
 * - Device info spoofing with cross-validation protection
 */
public class XposedEntry extends XposedModule {

    private static final String TAG = "QQEnhancedBypass";
    private static final String TARGET_PACKAGE = "com.tencent.mobileqq";

    // The process name is only exposed on ModuleLoadedParam, so capture it there
    // and reuse it for diagnostics in onPackageReady.
    private static String processName = "?";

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

        try {
            // === Initialize Unified Hook Coordinator (Java + Native) ===
            UnifiedHookCoordinator.initialize();

            // === Java Layer Hooks ===
            NetworkReportHook.hook();       // Layer 1: network reporting interception
            RootDetectionHook.hook();       // Layer 2: root detection bypass
            XposedDetectionHook.hook();     // Layer 3: xposed/hook framework detection
            DeviceInfoHook.hook();          // Layer 4: device info consistency
            DebugDetectionHook.hook();      // Layer 5: debug/emulator detection
            RuntimeMonitorHook.hook();      // Layer 6: runtime monitoring bypass
            QQ950PatchHook.hook();          // Layer 7: QQ 9.3.50 detection points

            log("=== Java Hooks Initialized ===");
            log("Initial Protection Level: " + UnifiedHookCoordinator.getProtectionLevel());
            // Native layer installs asynchronously; report the final level when ready.
            UnifiedHookCoordinator.reportFinalProtectionLevelAsync();

        } catch (Throwable t) {
            log("Error during hook initialization: " + t.getMessage());
            t.printStackTrace();
        }
    }

    public static void log(String message) {
        Log.i(TAG, message);
    }

    public static void logError(String message, Throwable t) {
        Log.e(TAG, message, t);
    }
}

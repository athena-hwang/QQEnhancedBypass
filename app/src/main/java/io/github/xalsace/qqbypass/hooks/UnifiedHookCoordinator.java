package io.github.xalsace.qqbypass.hooks;


import io.github.xalsace.qqbypass.NativeBypass;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Unified Hook Coordinator
 *
 * Coordinates between Java and Native hooks to provide seamless protection
 * across both layers (migrated to the modern libxposed API).
 *
 * Java Hook -> If failed -> Try Native Hook
 * Native Hook -> Notify Java layer
 */
public class UnifiedHookCoordinator {

    private static boolean nativeLayerAvailable = false;

    /** True once the Native -> Java JNI callback channel was registered. */
    private static volatile boolean nativeCallbacksRegistered = false;

    /** Count of events the Native layer reported to Java. */
    private static final java.util.concurrent.atomic.AtomicInteger nativeEventCount =
        new java.util.concurrent.atomic.AtomicInteger();

    public static void initialize() {
        XposedEntry.log("=== Initializing Unified Hook Coordinator ===");

        // Check Native layer availability
        nativeLayerAvailable = NativeBypass.isLibraryLoaded();

        if (nativeLayerAvailable) {
            XposedEntry.log("Native layer available - Full protection (80%)");
            initNativeIntegration();
        } else {
            XposedEntry.log("Native layer unavailable - Java only (30%)");
        }

        // Install coordinated hooks
        installCoordinatedHooks();
    }

    /**
     * Initialize Native integration
     */
    private static void initNativeIntegration() {
        // Feature flags must be set BEFORE init: the native layer reads them
        // while spawning its install thread.
        NativeBypass.setSignatureHookEnabled(HookConfig.ENABLE_MSF_SIGNATURE_HOOKS);

        // Initialize Native hooks
        NativeBypass.initNativeHooks();

        // Register callback from Native layer
        registerNativeCallbacks();
    }

    /**
     * Register callbacks for Native -> Java communication
     */
    private static void registerNativeCallbacks() {
        // Real Native -> Java channel: the native side caches the
        // UnifiedHookCoordinator.onNativeDetection(String, String) method id and
        // calls it from its hook threads (e.g. when /proc/self/maps got filtered
        // at the fopen level or a suspicious access() was hidden).
        if (!HookConfig.ENABLE_NATIVE_CALLBACKS) {
            XposedEntry.log("[Coordinator] Native->Java callbacks disabled by config");
            return;
        }

        try {
            NativeBypass.registerNativeCallback();
            nativeCallbacksRegistered = true;
            XposedEntry.log("[Coordinator] Native->Java callback channel registered");
        } catch (Throwable t) {
            XposedEntry.log("[Coordinator] Native callback registration failed: " + t.getMessage());
        }
    }

    /** True when the Native -> Java event channel is live. */
    public static boolean isNativeCallbackRegistered() {
        return nativeCallbacksRegistered;
    }

    /** How many Native -> Java events arrived so far. */
    public static int getNativeEventCount() {
        return nativeEventCount.get();
    }

    /**
     * JNI callback target: invoked from native code as
     * {@code UnifiedHookCoordinator.onNativeDetection(String event, String data)}.
     * Must stay public static with this exact signature - the native side
     * resolves it by name.
     */
    public static void onNativeDetection(String event, String data) {
        int n = nativeEventCount.incrementAndGet();
        XposedEntry.log("[Native->Java #" + n + "] " + event + ": " + data);
    }

    /**
     * Install hooks with Java/Native coordination
     */
    private static void installCoordinatedHooks() {
        // Hook critical detection points with fallback
        hookWithFallback();

        // Setup bidirectional communication
        setupCommunicationChannel();
    }

    /**
     * Hook with Java -> Native fallback
     */
    private static void hookWithFallback() {
        // Example: File existence check
        // Java layer hooks File.exists()
        // If it fails, Native layer hooks access()

        HookUtils.hookMethod(java.io.File.class, "exists",
            chain -> {
                java.io.File file = (java.io.File) chain.getThisObject();
                String path = file.getAbsolutePath();

                // Check if this is a sensitive path
                if (isSensitivePath(path)) {
                    XposedEntry.log("[Java] Blocked file check: " + path);

                    // Notify Native layer (if available)
                    if (nativeLayerAvailable) {
                        notifyNativeLayer("file_blocked", path);
                    }
                    return false;
                }
                return chain.proceed();
            });
    }

    /**
     * Setup bidirectional communication
     */
    private static void setupCommunicationChannel() {
        // Java can query Native status
        // Native can notify Java about detections

        if (nativeLayerAvailable) {
            // Check Native hook status periodically
            new Thread(() -> {
                try {
                    Thread.sleep(3000);
                    String status = NativeBypass.getHookStatus();
                    XposedEntry.log("[Coordinator] Native status: " + status);
                } catch (Exception e) {
                    XposedEntry.logError("[Coordinator] Status check failed", e);
                }
            }).start();
        }
    }

    /**
     * Notify Native layer about Java detections
     */
    private static void notifyNativeLayer(String event, String data) {
        if (!nativeLayerAvailable) return;

        try {
            // JNI call to Native layer
            NativeBypass.notifyDetection(event, data);
        } catch (Throwable t) {
            // Silent fail
        }
    }

    /**
     * Check if path is sensitive
     */
    private static boolean isSensitivePath(String path) {
        if (path == null) return false;

        String[] sensitivePaths = {
            "/system/bin/su",
            "/system/xbin/su",
            "/data/adb/magisk",
            "/data/adb/lsposed"
        };

        for (String sensitive : sensitivePaths) {
            if (path.contains(sensitive)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get protection level
     */
    public static String getProtectionLevel() {
        if (nativeLayerAvailable && NativeBypass.isHooksInstalled()) {
            return "Full (80%)";
        } else if (nativeLayerAvailable) {
            return "Native loading (60%)";
        } else {
            return "Java only (30%)";
        }
    }

    /**
     * Asynchronously wait for the Native layer to finish installing, then report
     * the final protection level.
     *
     * Native hooks are installed on a background thread with a delay (~2-3s), so
     * reading synchronously would yield the intermediate "Native loading (60%)"
     * state. This polls until installation completes or times out.
     */
    public static void reportFinalProtectionLevelAsync() {
        if (!nativeLayerAvailable) {
            // No native layer; current state is the final state
            XposedEntry.log("=== Final Protection Level: " + getProtectionLevel() + " ===");
            return;
        }

        new Thread(() -> {
            final int maxWaitMs = 10000;   // wait at most 10 seconds
            final int intervalMs = 300;
            int waited = 0;

            while (waited < maxWaitMs) {
                if (NativeBypass.isHooksInstalled()) {
                    XposedEntry.log("=== Final Protection Level: Full (80%) ===");
                    XposedEntry.log("Native hook statistics:\n" + NativeBypass.getHookStatistics());
                    return;
                }
                try {
                    Thread.sleep(intervalMs);
                    waited += intervalMs;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }

            // Timed out without completing
            XposedEntry.log("=== Final Protection Level: " + getProtectionLevel()
                    + " (native install timed out) ===");
        }, "QQBypass-StatusReporter").start();
    }
}


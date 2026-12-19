package io.github.xalsace.qqbypass.hooks;

import java.util.concurrent.atomic.AtomicInteger;

import io.github.xalsace.qqbypass.NativeBypass;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * Unified Hook Coordinator.
 *
 * Coordinates between Java and Native hooks:
 * - Respects {@link HookConfig#ENABLE_NATIVE_HOOKS} before loading native libraries.
 * - Manages the bidirectional Java <-> Native event channel.
 * - Reports final protection level once asynchronous native installation settles.
 */
public class UnifiedHookCoordinator {

    private static volatile boolean nativeLayerAvailable = false;

    /** True once the Native -> Java JNI callback channel was registered. */
    private static volatile boolean nativeCallbacksRegistered = false;

    /** Count of events the Native layer reported to Java. */
    private static final AtomicInteger nativeEventCount = new AtomicInteger();

    public static void initialize() {
        XposedEntry.log("=== Initializing Unified Hook Coordinator ===");

        if (!HookConfig.ENABLE_NATIVE_HOOKS) {
            nativeLayerAvailable = false;
            XposedEntry.log("Native layer disabled by config - Java only (30%)");
            return;
        }

        // Check Native layer availability (triggers NativeBypass static init only when enabled).
        nativeLayerAvailable = NativeBypass.isLibraryLoaded();

        if (nativeLayerAvailable) {
            XposedEntry.log("Native layer available - Full protection (80%)");
            initNativeIntegration();
        } else {
            XposedEntry.log("Native layer unavailable - Java only (30%)");
        }
    }

    private static void initNativeIntegration() {
        // Feature flags must be set BEFORE init: the native layer reads them
        // while spawning its install thread.
        NativeBypass.setSignatureHookEnabled(HookConfig.ENABLE_MSF_SIGNATURE_HOOKS);

        // Register callback channel before starting native hooks so early events are captured.
        registerNativeCallbacks();

        // Initialize Native hooks asynchronously.
        NativeBypass.initNativeHooks();
    }

    private static void registerNativeCallbacks() {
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
        XposedEntry.logVerbose("[Native->Java #" + n + "] " + event + ": " + data);
    }

    /**
     * Notify Native layer about a Java detection event (no-op if native layer is inactive).
     */
    public static void notifyNativeLayer(String event, String data) {
        if (!nativeLayerAvailable || event == null) return;

        try {
            NativeBypass.notifyDetection(event, data);
        } catch (Throwable ignored) {
        }
    }

    /** Get current protection level string. */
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
     * the final protection level and native hook statistics.
     */
    public static void reportFinalProtectionLevelAsync() {
        if (!nativeLayerAvailable) {
            XposedEntry.log("=== Final Protection Level: " + getProtectionLevel() + " ===");
            return;
        }

        new Thread(() -> {
            final int maxWaitMs = 10000;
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

            XposedEntry.log("=== Final Protection Level: " + getProtectionLevel()
                    + " (native install timed out) ===");
        }, "QQBypass-StatusReporter").start();
    }
}

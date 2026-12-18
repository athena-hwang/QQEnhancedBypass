package io.github.xalsace.qqbypass.config;

import io.github.libxposed.api.XposedInterface;

/**
 * Central configuration for hook modules (modern libxposed / LSPosed API).
 *
 * Holds the XposedInterface of the running module entry and the target
 * app's ClassLoader, both captured in {@code XposedEntry.onPackageReady}.
 */
public class HookConfig {

    private static XposedInterface xposed;
    public static ClassLoader classLoader;

    // Feature toggles
    public static boolean ENABLE_NATIVE_HOOKS = true;        // Native layer hooks (70% coverage)
    public static boolean ENABLE_ROOT_BYPASS = true;
    public static boolean ENABLE_XPOSED_BYPASS = true;
    public static boolean ENABLE_DEBUG_BYPASS = true;
    public static boolean ENABLE_DEVICE_SPOOF = true;
    public static boolean ENABLE_NETWORK_INTERCEPT = true;
    public static boolean ENABLE_RUNTIME_BYPASS = true;
    public static boolean ENABLE_QQ950_PATCH = true;        // QQ 9.3.50 detection-point completion
    public static boolean ENABLE_QQ950_RISK_BLOCK = true;   // Tier 2: object-return risk blocks (NPE-caveat; disable if NPE appears)

    // Verbose logging
    public static boolean VERBOSE_LOGGING = true;

    // Fake device info (used when spoofing is enabled)
    public static String FAKE_IMEI = null; // null = use real device info
    public static String FAKE_ANDROID_ID = null;
    public static String FAKE_SERIAL = null;

    public static void init(XposedInterface xposed, ClassLoader cl) {
        HookConfig.xposed = xposed;
        HookConfig.classLoader = cl;
    }

    public static XposedInterface getXposed() {
        return xposed;
    }

    public static ClassLoader getClassLoader() {
        return classLoader;
    }
}

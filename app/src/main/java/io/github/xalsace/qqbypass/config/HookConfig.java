package io.github.xalsace.qqbypass.config;

import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;

import io.github.libxposed.api.XposedInterface;
import io.github.xalsace.qqbypass.XposedEntry;

/**
 * Central configuration for hook modules (modern libxposed / LSPosed API).
 *
 * Holds the XposedInterface of the running module entry and the target
 * app's ClassLoader, both captured in {@code XposedEntry.onPackageReady}.
 *
 * <p>Every toggle/fake value below can ALSO be changed at runtime without
 * recompiling, via an external properties file. {@link #loadExternalConfig()}
 * probes the candidate paths (in order, first readable wins):</p>
 * <ol>
 *   <li>/data/local/tmp/qqbypass.conf  (adb push, shell-writable)</li>
 *   <li>/sdcard/Android/data/io.github.xalsace.qqbypass/files/qqbypass.conf</li>
 *   <li>/storage/emulated/0/Android/data/io.github.xalsace.qqbypass/files/qqbypass.conf</li>
 * </ol>
 *
 * <p>See {@code config/qqbypass.conf.example} in the repo for the full key
 * list. {@link #applyProperty(String, String)} is pure (no Android classes)
 * and unit-tested.</p>
 */
public class HookConfig {

    private static volatile XposedInterface xposed;
    public static volatile ClassLoader classLoader;

    // Feature toggles
    public static volatile boolean ENABLE_NATIVE_HOOKS = true;        // Native layer hooks (70% coverage)
    public static volatile boolean ENABLE_ROOT_BYPASS = true;
    public static volatile boolean ENABLE_XPOSED_BYPASS = true;
    public static volatile boolean ENABLE_DEBUG_BYPASS = true;
    public static volatile boolean ENABLE_DEVICE_SPOOF = true;
    public static volatile boolean ENABLE_NETWORK_INTERCEPT = true;
    public static volatile boolean ENABLE_RUNTIME_BYPASS = true;
    public static volatile boolean ENABLE_QQ950_PATCH = true;         // QQ 9.3.50 detection-point completion
    public static volatile boolean ENABLE_QQ950_RISK_BLOCK = true;    // Tier 2: object-return risk blocks (NPE-caveat; disable if NPE appears)
    public static volatile boolean ENABLE_DYNAMIC_HOOKS = true;       // DexKit dynamic detection layer (main process)
    // Experimental native 16-byte memcmp spoof inside libMSFKernel/libmsfbootV2.
    // Default OFF: on arm64 devices libMSFKernel calls memcmp(..., 16) hundreds of
    // times per minute for legitimate keys/UUIDs/IPv6 comparisons. Opt in via
    // enable.msfsignaturehooks=true in qqbypass.conf only when testing signature bypass.
    public static volatile boolean ENABLE_MSF_SIGNATURE_HOOKS = false;
    public static volatile boolean ENABLE_NATIVE_CALLBACKS = true;    // Native -> Java event channel

    // Verbose logging
    public static volatile boolean VERBOSE_LOGGING = true;

    // Fake device info (used when spoofing is enabled)
    public static volatile String FAKE_IMEI = null; // null = use real device info
    public static volatile String FAKE_ANDROID_ID = null;
    public static volatile String FAKE_SERIAL = null;
    public static volatile String FAKE_DEVICE_ID = null; // null = fall back to FAKE_IMEI for consistency

    // Root-manager packages hidden from PackageManager queries.
    // Matching = exact (case-insensitive) OR the contains-heuristics in isRootPackage.
    // Extra entries can be added at runtime via the root.packages config key.
    public static final List<String> ROOT_PACKAGES = new ArrayList<>(Arrays.asList(
        "com.topjohnwu.magisk",
        "com.topjohnwu.magisk.delta",
        "io.github.vvb2060.magisk",
        "me.topjohnwu.magisk.canary",
        "eu.chainfire.supersu",
        "eu.chainfire.supersu.pro",
        "com.koushikdutta.superuser",
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "com.stericson.RootTools",
        "com.stericson.RootShell"
    ));

    // ---- Runtime diagnostics (filled in onPackageReady) ----
    public static volatile String qqVersionName = "unknown";
    public static volatile int qqVersionCode = 0;
    public static volatile boolean isMainProcess = false;
    public static volatile String loadedConfigPath = null;

    /** Candidate external-config paths, probed in order by loadExternalConfig(). */
    public static final String[] CONFIG_PATHS = {
        "/data/local/tmp/qqbypass.conf",
        "/sdcard/Android/data/io.github.xalsace.qqbypass/files/qqbypass.conf",
        "/storage/emulated/0/Android/data/io.github.xalsace.qqbypass/files/qqbypass.conf",
    };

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

    // Lazily built lock-free O(1) lowercase lookup snapshot (0 bytes until first query).
    private static volatile Set<String> rootPackagesLower;

    private static Set<String> buildLowerSet(List<String> list) {
        Set<String> set = new HashSet<>(list.size() * 2);
        for (String p : list) {
            if (p != null) set.add(p.toLowerCase(Locale.ROOT));
        }
        return Collections.unmodifiableSet(set);
    }

    private static Set<String> getRootPackagesLower() {
        Set<String> snapshot = rootPackagesLower;
        if (snapshot == null) {
            synchronized (ROOT_PACKAGES) {
                snapshot = rootPackagesLower;
                if (snapshot == null) {
                    snapshot = buildLowerSet(ROOT_PACKAGES);
                    rootPackagesLower = snapshot;
                }
            }
        }
        return snapshot;
    }

    /** Rebuild the lock-free O(1) lookup set after external mutation of ROOT_PACKAGES. */
    public static void refreshRootPackagesCache() {
        synchronized (ROOT_PACKAGES) {
            rootPackagesLower = buildLowerSet(ROOT_PACKAGES);
        }
    }

    // ------------------------------------------------------------------
    // Root package filtering
    // ------------------------------------------------------------------

    /** True when {@code pkg} names a root manager / root-framework package (lock-free O(1)). */
    public static boolean isRootPackage(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;

        // Zero-allocation fast reject for system/vendor/QQ packages (~85% of installed apps).
        if (pkg.startsWith("com.tencent.") || pkg.startsWith("com.android.")
                || pkg.startsWith("com.google.") || pkg.equals("android")) {
            return false;
        }

        String lower = pkg.toLowerCase(Locale.ROOT);
        if (getRootPackagesLower().contains(lower)) return true;

        // Contains-heuristics catch manager variants/forks not in the list.
        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("roottools")
            || lower.contains("kernelsu") || lower.contains("topjohnwu")
            || lower.contains("rootshell");
    }

    // ------------------------------------------------------------------
    // External config file (no-recompile tuning)
    // ------------------------------------------------------------------

    /**
     * Probe {@link #CONFIG_PATHS} for a readable properties file and apply it.
     * First readable file wins. Missing file = compiled-in defaults, no error.
     */
    public static void loadExternalConfig() {
        for (String path : CONFIG_PATHS) {
            File f = new File(path);
            if (!f.canRead()) continue;
            try {
                Properties props = new Properties();
                try (FileInputStream in = new FileInputStream(f)) {
                    props.load(in);
                }

                int applied = 0;
                int ignored = 0;
                for (String name : props.stringPropertyNames()) {
                    if (applyProperty(name, props.getProperty(name))) applied++;
                    else ignored++;
                }
                loadedConfigPath = path;
                XposedEntry.log("Loaded external config " + path
                    + " (" + applied + " keys applied"
                    + (ignored > 0 ? ", " + ignored + " ignored" : "") + ")");
                return;
            } catch (Throwable t) {
                XposedEntry.log("External config " + path + " unreadable: " + t.getMessage());
            }
        }
        XposedEntry.log("No external config found; using compiled-in defaults "
            + "(push config/qqbypass.conf to /data/local/tmp/qqbypass.conf to tune)");
    }

    /**
     * Apply one config key. Pure Java (no Android classes) so it is directly
     * unit-testable. Returns true when the key was recognized.
     *
     * <p>Keys: enable.{nativehooks,rootbypass,xposedbypass,debugbypass,
     * devicespoof,networkintercept,runtimebypass,qq950patch,qq950riskblock,
     * dynamichooks,msfsignaturehooks,nativecallbacks}, verbose,
     * fake.{imei,androidid,serial,deviceid}, root.packages (comma-separated).</p>
     */
    public static boolean applyProperty(String key, String value) {
        if (key == null) return false;
        String k = key.trim().toLowerCase(Locale.ROOT);
        String v = value == null ? "" : value.trim();

        switch (k) {
            case "enable.nativehooks":       ENABLE_NATIVE_HOOKS = parseBool(v, ENABLE_NATIVE_HOOKS); return true;
            case "enable.rootbypass":        ENABLE_ROOT_BYPASS = parseBool(v, ENABLE_ROOT_BYPASS); return true;
            case "enable.xposedbypass":      ENABLE_XPOSED_BYPASS = parseBool(v, ENABLE_XPOSED_BYPASS); return true;
            case "enable.debugbypass":       ENABLE_DEBUG_BYPASS = parseBool(v, ENABLE_DEBUG_BYPASS); return true;
            case "enable.devicespoof":       ENABLE_DEVICE_SPOOF = parseBool(v, ENABLE_DEVICE_SPOOF); return true;
            case "enable.networkintercept":  ENABLE_NETWORK_INTERCEPT = parseBool(v, ENABLE_NETWORK_INTERCEPT); return true;
            case "enable.runtimebypass":     ENABLE_RUNTIME_BYPASS = parseBool(v, ENABLE_RUNTIME_BYPASS); return true;
            case "enable.qq950patch":        ENABLE_QQ950_PATCH = parseBool(v, ENABLE_QQ950_PATCH); return true;
            case "enable.qq950riskblock":    ENABLE_QQ950_RISK_BLOCK = parseBool(v, ENABLE_QQ950_RISK_BLOCK); return true;
            case "enable.dynamichooks":      ENABLE_DYNAMIC_HOOKS = parseBool(v, ENABLE_DYNAMIC_HOOKS); return true;
            case "enable.msfsignaturehooks": ENABLE_MSF_SIGNATURE_HOOKS = parseBool(v, ENABLE_MSF_SIGNATURE_HOOKS); return true;
            case "enable.nativecallbacks":   ENABLE_NATIVE_CALLBACKS = parseBool(v, ENABLE_NATIVE_CALLBACKS); return true;

            case "verbose":
            case "verbose.logging":          VERBOSE_LOGGING = parseBool(v, VERBOSE_LOGGING); return true;

            case "fake.imei":                FAKE_IMEI = emptyToNull(v); return true;
            case "fake.androidid":           FAKE_ANDROID_ID = emptyToNull(v); return true;
            case "fake.serial":              FAKE_SERIAL = emptyToNull(v); return true;
            case "fake.deviceid":            FAKE_DEVICE_ID = emptyToNull(v); return true;

            case "root.packages":
                if (!v.isEmpty()) {
                    synchronized (ROOT_PACKAGES) {
                        boolean added = false;
                        for (String p : v.split(",")) {
                            String t = p.trim();
                            if (!t.isEmpty() && !containsIgnoreCase(ROOT_PACKAGES, t)) {
                                ROOT_PACKAGES.add(t);
                                added = true;
                            }
                        }
                        if (added) {
                            refreshRootPackagesCache();
                        }
                    }
                }
                return true;

            default:
                return false;
        }
    }

    private static boolean containsIgnoreCase(List<String> list, String candidate) {
        for (String existing : list) {
            if (existing != null && existing.equalsIgnoreCase(candidate)) {
                return true;
            }
        }
        return false;
    }

    private static boolean parseBool(String v, boolean def) {
        if (v.isEmpty()) return def;
        if ("true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v)
                || "on".equalsIgnoreCase(v)) return true;
        if ("false".equalsIgnoreCase(v) || "0".equals(v) || "no".equalsIgnoreCase(v)
                || "off".equalsIgnoreCase(v)) return false;
        return def;
    }

    private static String emptyToNull(String v) {
        return v.isEmpty() ? null : v;
    }
}

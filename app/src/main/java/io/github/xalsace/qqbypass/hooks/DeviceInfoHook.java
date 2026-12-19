package io.github.xalsace.qqbypass.hooks;

import android.os.Build;

import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Device Info Hook - Consistency Protection (modern libxposed API).
 *
 * Ensures consistent values across multi-path device-id APIs to defeat
 * Pandora's cross-validation.
 */
public class DeviceInfoHook {

    private static String cachedImei = null;
    private static String cachedDeviceId = null;
    private static String cachedSerial = null;
    private static String cachedAndroidId = null;

    public static void hook() {
        if (!HookConfig.ENABLE_DEVICE_SPOOF) return;

        XposedEntry.log("Initializing Device Info Hook");

        initCachedValues();

        hookTelephonyManager();
        hookBuildSerial();
        hookSystemProperties();
        hookAndroidId();

        hookPandoraMonitor();
    }

    private static void initCachedValues() {
        cachedImei = HookConfig.FAKE_IMEI;
        // deviceId falls back to imei for cross-path consistency unless a
        // dedicated fake.deviceid is configured.
        cachedDeviceId = HookConfig.FAKE_DEVICE_ID != null
            ? HookConfig.FAKE_DEVICE_ID
            : HookConfig.FAKE_IMEI;
        cachedSerial = HookConfig.FAKE_SERIAL;
        cachedAndroidId = HookConfig.FAKE_ANDROID_ID;
    }

    private static void hookTelephonyManager() {
        // IMEI-family lookups share the imei cache.
        for (String method : new String[]{"getImei", "getMeid"}) {
            HookUtils.hookAllMethods("android.telephony.TelephonyManager", method, chain -> {
                Object result = chain.proceed();
                if (cachedImei != null) {
                    return cachedImei;
                }
                // If null, let the real value pass through for consistency
                return result;
            });
        }

        // getDeviceId is the legacy alias; it uses the dedicated cache which
        // falls back to cachedImei (see initCachedValues), so a separately
        // configured fake.deviceid stays consistent across all paths.
        HookUtils.hookAllMethods("android.telephony.TelephonyManager", "getDeviceId", chain -> {
            Object result = chain.proceed();
            if (cachedDeviceId != null) {
                return cachedDeviceId;
            }
            return result;
        });

        HookUtils.hookAllMethods("android.telephony.TelephonyManager", "getSimSerialNumber", chain -> {
            Object result = chain.proceed();
            if (cachedSerial != null) {
                return cachedSerial;
            }
            return result;
        });
    }

    private static void hookBuildSerial() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            HookUtils.hookMethod(Build.class, "getSerial", chain -> {
                Object result = chain.proceed();
                if (cachedSerial != null) {
                    return cachedSerial;
                }
                return result;
            });
        }
    }

    private static void hookSystemProperties() {
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                if (("ro.boot.serialno".equals(key) || "gsm.serial".equals(key)) && cachedSerial != null) {
                    return cachedSerial;
                }
            }
            return result;
        });
    }

    private static void hookAndroidId() {
        // Nested class: the binary name uses '$' (Settings$Secure). The dotted
        // form "android.provider.Settings.Secure" throws ClassNotFoundException in
        // Class.forName, so the whole android_id spoof silently never installed.
        HookUtils.hookAllMethods("android.provider.Settings$Secure", "getString", chain -> {
            Object result = chain.proceed();
            List<Object> args = chain.getArgs();
            if (args.size() >= 2 && "android_id".equals(args.get(1)) && cachedAndroidId != null) {
                return cachedAndroidId;
            }
            return result;
        });
    }

    private static void hookPandoraMonitor() {
        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.DeviceInfoMonitor", "getImei", chain -> {
            Object result = chain.proceed();
            if (cachedImei != null) {
                return cachedImei;
            }
            return result;
        });

        // MonitorReporter.report is void -> block by returning null without proceeding.
        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.core.MonitorReporter", "report", chain -> {
            return null;
        });

        // NOTE: Do NOT hook getStrategyAndReport(). It sits on the NORMAL data-retrieval
        // path and returns a typed strategy object; forcing a wrong-typed result crashed
        // QQ's startup tasks on 9.3.50.
    }
}

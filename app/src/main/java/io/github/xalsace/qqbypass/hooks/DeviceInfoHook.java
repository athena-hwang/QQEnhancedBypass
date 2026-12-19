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

    private static volatile String cachedImei = null;
    private static volatile String cachedDeviceId = null;
    private static volatile String cachedSerial = null;
    private static volatile String cachedAndroidId = null;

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
        // Only install spoofing hooks when a fake value is configured, avoiding
        // unnecessary overhead on framework calls AND returning early before
        // chain.proceed() to avoid Android 10+ SecurityException when spoofing.
        if (cachedImei != null) {
            for (String method : new String[]{"getImei", "getMeid"}) {
                HookUtils.hookAllMethods("android.telephony.TelephonyManager", method, chain -> {
                    String fake = cachedImei;
                    return fake != null ? fake : chain.proceed();
                });
            }
        }

        if (cachedDeviceId != null) {
            HookUtils.hookAllMethods("android.telephony.TelephonyManager", "getDeviceId", chain -> {
                String fake = cachedDeviceId;
                return fake != null ? fake : chain.proceed();
            });
        }

        if (cachedSerial != null) {
            HookUtils.hookAllMethods("android.telephony.TelephonyManager", "getSimSerialNumber", chain -> {
                String fake = cachedSerial;
                return fake != null ? fake : chain.proceed();
            });
        }
    }

    private static void hookBuildSerial() {
        if (cachedSerial != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            HookUtils.hookMethod(Build.class, "getSerial", chain -> {
                String fake = cachedSerial;
                return fake != null ? fake : chain.proceed();
            });
        }
    }

    private static void hookSystemProperties() {
        if (cachedSerial == null) return;
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", chain -> {
            List<Object> args = chain.getArgs();
            if (!args.isEmpty() && args.get(0) instanceof String) {
                String key = (String) args.get(0);
                String fake = cachedSerial;
                if (fake != null && ("ro.boot.serialno".equals(key) || "gsm.serial".equals(key))) {
                    return fake;
                }
            }
            return chain.proceed();
        });
    }

    private static void hookAndroidId() {
        if (cachedAndroidId == null) return;
        // Inner class binary name must use '$' (Settings$Secure), not '.'!
        HookUtils.hookAllMethods("android.provider.Settings$Secure", "getString", chain -> {
            List<Object> args = chain.getArgs();
            String fake = cachedAndroidId;
            if (fake != null && args.size() >= 2 && "android_id".equals(args.get(1))) {
                return fake;
            }
            return chain.proceed();
        });
    }

    private static void hookPandoraMonitor() {
        if (cachedImei != null) {
            HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.DeviceInfoMonitor", "getImei", chain -> {
                String fake = cachedImei;
                return fake != null ? fake : chain.proceed();
            });
        }

        // MonitorReporter.report is void -> block by returning null without proceeding.
        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.core.MonitorReporter", "report", chain -> {
            Class<?> returnType = HookUtils.getReturnType(chain);
            if (returnType != null && returnType.isPrimitive() && returnType != void.class) {
                return HookUtils.defaultValueFor(returnType);
            }
            return null;
        });

        // NOTE: Do NOT hook getStrategyAndReport(). It sits on the NORMAL data-retrieval
        // path and returns a typed strategy object; forcing a wrong-typed result crashed
        // QQ's startup tasks on 9.3.50.
    }
}

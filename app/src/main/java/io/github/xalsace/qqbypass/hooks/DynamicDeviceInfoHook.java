package io.github.xalsace.qqbypass.hooks;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindMethod;
import org.luckypray.dexkit.query.matchers.MethodMatcher;
import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Device Info Consistency Protection (modern libxposed API).
 *
 * Locates every obfuscated reader of the device-identity APIs (IMEI,
 * Android ID, serial) through DexKit and observes them, so cross-validation
 * against the spoofed values in {@link DeviceInfoHook} can be audited in
 * logs regardless of QQ version.
 *
 * Value spoofing itself lives in the static {@link DeviceInfoHook}
 * (framework APIs, version-independent); this layer adds the dynamic
 * reader map for the obfuscated QQ call sites.
 */
public class DynamicDeviceInfoHook {

    public static void hook() {
        if (!HookConfig.ENABLE_DEVICE_SPOOF) return;

        XposedEntry.log("Initializing DexKit-based Device Info Protection");

        new Thread(() -> {
            try {
                // Wait for the single shared bridge instead of building our own.
                // Returns false immediately in a subprocess (DexKit gated off).
                if (!DexKitDetector.awaitReady(30000)) {
                    XposedEntry.log("DynamicDevice: DexKit not available, skipping");
                    return;
                }
                hookDeviceInfoReaders();

            } catch (Exception e) {
                XposedEntry.log("Dynamic device info hook failed: " + e.getMessage());
            }
        }, "QQBypass-DynamicDevice").start();
    }

    private static void hookDeviceInfoReaders() {
        try {
            XposedEntry.log("DynamicDevice: Searching for device info readers...");

            // Reuse the shared bridge (owned by DexKitDetector); do NOT close it here.
            DexKitBridge bridge = DexKitDetector.getBridge();
            if (bridge == null) {
                XposedEntry.log("DynamicDevice: shared bridge null, skipping");
                return;
            }

            // Find methods calling TelephonyManager.getDeviceId (IMEI)
            List<MethodData> imeiReaders = bridge.findMethod(
                FindMethod.create()
                    .matcher(MethodMatcher.create()
                        .addInvoke(MethodMatcher.create()
                            .declaredClass("android.telephony.TelephonyManager")
                            .name("getDeviceId"))
                    )
            );

            // Find methods calling Settings.Secure.getString(ANDROID_ID)
            List<MethodData> androidIdReaders = bridge.findMethod(
                FindMethod.create()
                    .matcher(MethodMatcher.create()
                        .addInvoke(MethodMatcher.create()
                            .declaredClass("android.provider.Settings$Secure")
                            .name("getString"))
                        .usingStrings("android_id")
                    )
            );

            // Find methods calling Build.getSerial()
            List<MethodData> serialReaders = bridge.findMethod(
                FindMethod.create()
                    .matcher(MethodMatcher.create()
                        .addInvoke(MethodMatcher.create()
                            .declaredClass("android.os.Build")
                            .name("getSerial"))
                    )
            );

            XposedEntry.log("DynamicDevice: Found " + imeiReaders.size() + " IMEI readers");
            XposedEntry.log("DynamicDevice: Found " + androidIdReaders.size() + " Android ID readers");
            XposedEntry.log("DynamicDevice: Found " + serialReaders.size() + " Serial readers");

            // Hook all discovered readers to monitor cross-validation
            hookDeviceReaderList(imeiReaders, "IMEI");
            hookDeviceReaderList(androidIdReaders, "AndroidID");
            hookDeviceReaderList(serialReaders, "Serial");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook device readers: "
                + e.getClass().getName() + ": " + e.getMessage());
        }
    }

    private static void hookDeviceReaderList(List<MethodData> readers, String type) {
        for (MethodData methodData : readers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(HookConfig.getClassLoader());
                } catch (Throwable t) {
                    continue;
                }

                // legacy afterHookedMethod monitor-only -> proceed, log, return
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    // Monitor but don't modify - just log cross-validation attempts
                    if (result != null && HookConfig.VERBOSE_LOGGING) {
                        XposedEntry.log("Device info read (" + type + "): " + className);
                    }
                    return result;
                });

                XposedEntry.log("Hooked " + type + " reader: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook " + type + " reader: " + e.getMessage());
            }
        }
    }
}

package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.detector.DexMethodRef;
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

        new Thread(() -> {
            if (!DexKitDetector.awaitReady(30000)) {
                XposedEntry.log("DynamicDevice: DexKit not available, skipping");
                return;
            }
            installNow();
        }, "QQBypass-DynamicDevice").start();
    }

    /** Install dynamic device-info observers immediately (caller guarantees DexKitDetector is ready). */
    public static void installNow() {
        if (!HookConfig.ENABLE_DEVICE_SPOOF || !DexKitDetector.isReady()) return;

        XposedEntry.log("Initializing DexKit-based Device Info Protection");
        try {
            hookDeviceInfoReaders();
        } catch (Throwable e) {
            XposedEntry.log("Dynamic device info hook failed: " + e.getMessage());
        }
    }

    private static void hookDeviceInfoReaders() {
        try {
            List<DexMethodRef> imeiReaders = DexKitDetector.getMethodRefs(DexKitDetector.KEY_IMEI_READERS);
            List<DexMethodRef> androidIdReaders = DexKitDetector.getMethodRefs(DexKitDetector.KEY_ANDROID_ID_READERS);
            List<DexMethodRef> serialReaders = DexKitDetector.getMethodRefs(DexKitDetector.KEY_SERIAL_READERS);

            XposedEntry.logVerbose("DynamicDevice: Found " + imeiReaders.size() + " IMEI, "
                + androidIdReaders.size() + " AndroidID, " + serialReaders.size() + " Serial readers");

            hookDeviceReaderList(imeiReaders, "IMEI");
            hookDeviceReaderList(androidIdReaders, "AndroidID");
            hookDeviceReaderList(serialReaders, "Serial");

        } catch (Throwable e) {
            XposedEntry.log("Failed to hook device readers: "
                + e.getClass().getName() + ": " + e.getMessage());
        }
    }

    private static void hookDeviceReaderList(List<DexMethodRef> readers, String type) {
        if (readers.isEmpty()) return;
        ClassLoader cl = HookConfig.getClassLoader();
        for (DexMethodRef ref : readers) {
            try {
                Member method = ref.resolve(cl);
                if (method == null) continue;

                final String className = ref.className;
                HookUtils.hookMember(method, chain -> {
                    Object result = chain.proceed();
                    if (result != null && HookConfig.VERBOSE_LOGGING) {
                        XposedEntry.logVerbose("Device info read (" + type + "): " + className);
                    }
                    return result;
                });

                XposedEntry.logVerbose("Hooked " + type + " reader: " + className + "." + ref.methodName);
            } catch (Exception e) {
                XposedEntry.log("Failed to hook " + type + " reader: " + e.getMessage());
            }
        }
    }
}

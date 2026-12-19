package io.github.xalsace.qqbypass;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.detector.DexMethodRef;
import io.github.xalsace.qqbypass.hooks.FrameworkHotPathHook;
import io.github.xalsace.qqbypass.hooks.XposedDetectionHook;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Pure-JVM unit tests for performance-critical fast paths and the persistent
 * DexKit descriptor cache.
 */
public class PerformanceFastPathTest {

    @Rule
    public TemporaryFolder tmpFolder = new TemporaryFolder();

    @Test
    public void dexMethodRefParsesAndResolvesMethodsAndConstructors() {
        DexMethodRef sub = DexMethodRef.parse("Ljava/lang/String;->substring(II)Ljava/lang/String;");
        assertNotNull(sub);
        assertEquals("java.lang.String", sub.className);
        assertEquals("substring", sub.methodName);
        assertArrayEquals(new String[]{"int", "int"}, sub.paramClassNames);

        Member resolved = sub.resolve(getClass().getClassLoader());
        assertTrue(resolved instanceof Method);
        assertEquals("substring", resolved.getName());

        DexMethodRef ctorRef = DexMethodRef.parse("Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V");
        assertNotNull(ctorRef);
        Member ctor = ctorRef.resolve(getClass().getClassLoader());
        assertTrue(ctor instanceof Constructor);

        DexMethodRef arrRef = DexMethodRef.parse("Ljava/lang/String;->valueOf([CII)Ljava/lang/String;");
        assertNotNull(arrRef);
        assertArrayEquals(new String[]{"[C", "int", "int"}, arrRef.paramClassNames);
        assertNotNull(arrRef.resolve(getClass().getClassLoader()));

        DexMethodRef objArrRef = DexMethodRef.parse("Ljava/util/Arrays;->asList([Ljava/lang/Object;)Ljava/util/List;");
        assertNotNull(objArrRef);
        assertArrayEquals(new String[]{"[Ljava.lang.Object;"}, objArrRef.paramClassNames);
        assertNotNull(objArrRef.resolve(getClass().getClassLoader()));

        assertNull(DexMethodRef.parse("invalid"));
        assertNull(DexMethodRef.parse(null));
    }

    @Test
    public void dexKitDiskCacheRoundTripAndInvalidation() throws Exception {
        File cacheFile = new File(tmpFolder.getRoot(), "qqbypass_dexkit_v1.cache");
        String fp = DexKitDetector.buildFingerprint("/data/app/base.apk", 390000000L, 1700000000L, false);

        Map<String, List<DexMethodRef>> data = new LinkedHashMap<>();
        data.put(DexKitDetector.KEY_SU_PATH, Arrays.asList(
            DexMethodRef.parse("Ljava/lang/String;->substring(II)Ljava/lang/String;")
        ));
        data.put(DexKitDetector.KEY_QSEC_HOOK, Collections.emptyList());

        assertTrue(DexKitDetector.writeCacheFile(cacheFile, fp, data));
        assertTrue(cacheFile.exists());

        // Matching fingerprint hits cache
        Map<String, List<DexMethodRef>> loaded = DexKitDetector.readCacheFile(cacheFile, fp);
        assertNotNull(loaded);
        assertEquals(1, loaded.get(DexKitDetector.KEY_SU_PATH).size());
        assertEquals("substring", loaded.get(DexKitDetector.KEY_SU_PATH).get(0).methodName);
        assertTrue(loaded.get(DexKitDetector.KEY_QSEC_HOOK).isEmpty());

        // Changed APK mtime invalidates cache
        String newFp = DexKitDetector.buildFingerprint("/data/app/base.apk", 390000000L, 1700009999L, false);
        assertNull(DexKitDetector.readCacheFile(cacheFile, newFp));
    }

    @Test
    public void frameworkFileExistsFastPathMatchesAccurately() {
        // Common QQ & storage paths rejected immediately
        assertFalse(FrameworkHotPathHook.shouldHidePath(
            "/data/user/0/com.tencent.mobileqq/files/test.db", true, true));
        assertFalse(FrameworkHotPathHook.shouldHidePath(
            "/storage/emulated/0/DCIM/photo.jpg", true, true));
        assertFalse(FrameworkHotPathHook.shouldHidePath(
            "/proc/self/maps", true, true));

        // Root binaries/paths hidden when hideRoot=true
        assertTrue(FrameworkHotPathHook.shouldHidePath("/system/bin/su", true, false));
        assertTrue(FrameworkHotPathHook.shouldHidePath("/data/adb/magisk", true, false));
        assertTrue(FrameworkHotPathHook.shouldHidePath("/data/adb/ksud", true, false));
        assertFalse(FrameworkHotPathHook.shouldHidePath("/system/bin/su", false, true));

        // Xposed artifacts hidden when hideXposed=true
        assertTrue(FrameworkHotPathHook.shouldHidePath("/data/adb/lsposed/bin", false, true));
        assertTrue(FrameworkHotPathHook.shouldHidePath("/system/framework/XposedBridge.jar", false, true));
        assertFalse(FrameworkHotPathHook.shouldHidePath("/data/adb/lsposed/bin", true, false));
    }

    @Test
    public void stackTraceFilterIsZeroAllocationWhenClean() {
        StackTraceElement[] clean = new StackTraceElement[]{
            new StackTraceElement("com.tencent.mobileqq.MainActivity", "onCreate", "MainActivity.java", 42),
            new StackTraceElement("android.app.Activity", "performCreate", "Activity.java", 8000)
        };
        assertSame(clean, XposedDetectionHook.filterStackTrace(clean));

        StackTraceElement[] dirty = new StackTraceElement[]{
            new StackTraceElement("com.tencent.mobileqq.MainActivity", "onCreate", "MainActivity.java", 42),
            new StackTraceElement("io.github.lsposed.LSPosedBridge", "invoke", "LSPosedBridge.java", 10),
            new StackTraceElement("io.github.xalsace.qqbypass.XposedEntry", "onPackageReady", "XposedEntry.java", 99)
        };
        StackTraceElement[] filtered = XposedDetectionHook.filterStackTrace(dirty);
        assertEquals(1, filtered.length);
        assertEquals("com.tencent.mobileqq.MainActivity", filtered[0].getClassName());
    }

    @Test
    public void containsIgnoreCaseZeroAllocWorks() {
        assertTrue(HookUtils.containsIgnoreCase("LSPosedBridge", "lsposed"));
        assertTrue(HookUtils.containsIgnoreCase("/system/lib64/libNative-Bypass.so", "libnative-bypass"));
        assertTrue(HookUtils.containsIgnoreCase("abc", ""));
        assertFalse(HookUtils.containsIgnoreCase("ab", "abc"));
        assertFalse(HookUtils.containsIgnoreCase("com.tencent.mobileqq", "xposed"));
        assertFalse(HookUtils.containsIgnoreCase(null, "xposed"));
    }

    @Test
    public void xposedPackageAndClassLoaderSanitizerWorkWithZeroRegex() {
        assertTrue(XposedDetectionHook.isXposedPackage("com.topjohnwu.magisk"));
        assertTrue(XposedDetectionHook.isXposedPackage("io.github.lsposed.manager"));
        assertTrue(XposedDetectionHook.isXposedPackage("org.meowcat.edxposed.manager"));
        assertTrue(XposedDetectionHook.isXposedPackage("de.robv.android.xposed.installer"));
        assertTrue(XposedDetectionHook.isXposedPackage("DE.ROBV.ANDROID.XPOSED.INSTALLER"));
        assertFalse(XposedDetectionHook.isXposedPackage("com.tencent.mobileqq"));
        assertFalse(XposedDetectionHook.isXposedPackage(null));

        String clean = "dalvik.system.PathClassLoader[/data/app/base.apk]";
        assertSame(clean, XposedDetectionHook.sanitizeClassLoaderString(clean));
        assertEquals("dalvik.system.dalvikBridge",
            XposedDetectionHook.sanitizeClassLoaderString("dalvik.system.LSPosedBridge"));
        assertEquals("dalvik.dalvik",
            XposedDetectionHook.sanitizeClassLoaderString("Xposed.LSPosed"));
    }
}

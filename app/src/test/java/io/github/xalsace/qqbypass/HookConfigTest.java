package io.github.xalsace.qqbypass;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * Pure-JVM unit tests for the runtime config parser (HookConfig.applyProperty)
 * and the root-package matcher. No Android classes are touched, so these run
 * on the host JVM via ./gradlew test.
 */
public class HookConfigTest {

    private boolean origRoot;
    private boolean origVerbose;
    private String origImei;
    private int origRootSize;

    @Before
    public void setUp() {
        origRoot = HookConfig.ENABLE_ROOT_BYPASS;
        origVerbose = HookConfig.VERBOSE_LOGGING;
        origImei = HookConfig.FAKE_IMEI;
        origRootSize = HookConfig.ROOT_PACKAGES.size();
    }

    @After
    public void tearDown() {
        HookConfig.ENABLE_ROOT_BYPASS = origRoot;
        HookConfig.VERBOSE_LOGGING = origVerbose;
        HookConfig.FAKE_IMEI = origImei;
        synchronized (HookConfig.ROOT_PACKAGES) {
            while (HookConfig.ROOT_PACKAGES.size() > origRootSize) {
                HookConfig.ROOT_PACKAGES.remove(HookConfig.ROOT_PACKAGES.size() - 1);
            }
        }
        HookConfig.refreshRootPackagesCache();
    }

    @Test
    public void boolToggle_false() {
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "false"));
        assertFalse(HookConfig.ENABLE_ROOT_BYPASS);
    }

    @Test
    public void boolToggle_acceptsSynonyms() {
        HookConfig.ENABLE_ROOT_BYPASS = true;
        // false-ish synonyms
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "0"));
        assertFalse(HookConfig.ENABLE_ROOT_BYPASS);
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "no"));
        assertFalse(HookConfig.ENABLE_ROOT_BYPASS);
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "off"));
        assertFalse(HookConfig.ENABLE_ROOT_BYPASS);
        // true-ish synonyms
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "yes"));
        assertTrue(HookConfig.ENABLE_ROOT_BYPASS);
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "on"));
        assertTrue(HookConfig.ENABLE_ROOT_BYPASS);
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "1"));
        assertTrue(HookConfig.ENABLE_ROOT_BYPASS);
    }

    @Test
    public void boolToggle_invalidKeepsDefault() {
        HookConfig.ENABLE_ROOT_BYPASS = true;
        assertTrue(HookConfig.applyProperty("enable.rootbypass", "maybe"));
        assertTrue(HookConfig.ENABLE_ROOT_BYPASS);
    }

    @Test
    public void keysAreCaseInsensitiveAndTrimmed() {
        assertTrue(HookConfig.applyProperty("  ENABLE.RootBypass ", "FALSE"));
        assertFalse(HookConfig.ENABLE_ROOT_BYPASS);
    }

    @Test
    public void fakeStringSetAndCleared() {
        assertTrue(HookConfig.applyProperty("fake.imei", "867123456789012"));
        assertEquals("867123456789012", HookConfig.FAKE_IMEI);
        assertTrue(HookConfig.applyProperty("fake.imei", ""));
        assertNull(HookConfig.FAKE_IMEI);
    }

    @Test
    public void rootPackagesAppendedAndDeduped() {
        int before = HookConfig.ROOT_PACKAGES.size();
        assertTrue(HookConfig.applyProperty(
            "root.packages", "com.example.root, COM.TOPJOHNWU.MAGISK ,com.other.su"));
        assertEquals(before + 2, HookConfig.ROOT_PACKAGES.size()); // magisk already default (case-insensitive)
        assertTrue(HookConfig.ROOT_PACKAGES.contains("com.example.root"));
        assertTrue(HookConfig.ROOT_PACKAGES.contains("com.other.su"));
    }

    @Test
    public void unknownKeyRejected() {
        assertFalse(HookConfig.applyProperty("enable.somethingelse", "true"));
        assertFalse(HookConfig.applyProperty(null, "true"));
    }

    @Test
    public void isRootPackageMatching() {
        assertTrue(HookConfig.isRootPackage("com.topjohnwu.magisk"));
        assertTrue(HookConfig.isRootPackage("COM.TOPJOHNWU.MAGISK"));
        assertTrue(HookConfig.isRootPackage("com.random.magisk.manager")); // contains heuristic
        assertTrue(HookConfig.isRootPackage("eu.chainfire.supersu.pro"));
        assertTrue(HookConfig.isRootPackage("COM.NOSHUFOU.ANDROID.SU")); // exact list match, case-insensitive
        assertFalse(HookConfig.isRootPackage("com.tencent.mobileqq"));
        assertFalse(HookConfig.isRootPackage(null));
    }

    @Test
    public void verboseAliasWorks() {
        HookConfig.VERBOSE_LOGGING = true;
        assertTrue(HookConfig.applyProperty("verbose.logging", "off"));
        assertFalse(HookConfig.VERBOSE_LOGGING);
    }

    @Test
    public void nativeHooksToggleWorks() {
        boolean origNative = HookConfig.ENABLE_NATIVE_HOOKS;
        try {
            assertTrue(HookConfig.applyProperty("enable.nativehooks", "false"));
            assertFalse(HookConfig.ENABLE_NATIVE_HOOKS);
            assertTrue(HookConfig.applyProperty("enable.nativehooks", "true"));
            assertTrue(HookConfig.ENABLE_NATIVE_HOOKS);
        } finally {
            HookConfig.ENABLE_NATIVE_HOOKS = origNative;
        }
    }

    @Test
    public void msfSignatureHooksDefaultOffAndToggleable() {
        boolean origMsf = HookConfig.ENABLE_MSF_SIGNATURE_HOOKS;
        try {
            assertFalse(HookConfig.ENABLE_MSF_SIGNATURE_HOOKS);
            assertTrue(HookConfig.applyProperty("enable.msfsignaturehooks", "true"));
            assertTrue(HookConfig.ENABLE_MSF_SIGNATURE_HOOKS);
            assertTrue(HookConfig.applyProperty("enable.msfsignaturehooks", "false"));
            assertFalse(HookConfig.ENABLE_MSF_SIGNATURE_HOOKS);
        } finally {
            HookConfig.ENABLE_MSF_SIGNATURE_HOOKS = origMsf;
        }
    }
}

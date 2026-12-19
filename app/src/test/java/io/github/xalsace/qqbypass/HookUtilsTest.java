package io.github.xalsace.qqbypass;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;

import io.github.xalsace.qqbypass.hooks.DynamicXposedDetectionHook;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Pure-JVM unit tests for HookUtils helpers and maps filtering logic.
 */
public class HookUtilsTest {

    @Test
    public void defaultValueForPrimitivesAndObjects() {
        assertEquals(Boolean.FALSE, HookUtils.defaultValueFor(boolean.class));
        assertEquals(0, HookUtils.defaultValueFor(int.class));
        assertEquals(0L, HookUtils.defaultValueFor(long.class));
        assertEquals((short) 0, HookUtils.defaultValueFor(short.class));
        assertEquals((byte) 0, HookUtils.defaultValueFor(byte.class));
        assertEquals('\0', HookUtils.defaultValueFor(char.class));
        assertEquals(0f, HookUtils.defaultValueFor(float.class));
        assertEquals(0d, HookUtils.defaultValueFor(double.class));
        assertNull(HookUtils.defaultValueFor(void.class));
        assertNull(HookUtils.defaultValueFor(String.class));
        assertNull(HookUtils.defaultValueFor(null));
    }

    @Test
    public void extractCommandStringHandlesAllFormats() {
        assertEquals("", HookUtils.extractCommandString(null));
        assertEquals("which su", HookUtils.extractCommandString("which su"));
        assertEquals("which su", HookUtils.extractCommandString(new String[]{"which", "su"}));
        assertEquals("/system/bin/sh -c type su",
            HookUtils.extractCommandString(Arrays.asList("/system/bin/sh", "-c", "type su")));
    }

    @Test
    public void isRootProbeCommandMatchesTrueProbesOnly() {
        // True root probes
        assertTrue(HookUtils.isRootProbeCommand("su"));
        assertTrue(HookUtils.isRootProbeCommand("which su"));
        assertTrue(HookUtils.isRootProbeCommand("type su"));
        assertTrue(HookUtils.isRootProbeCommand("/system/bin/sh -c 'su'"));
        assertTrue(HookUtils.isRootProbeCommand("/system/xbin/su -v"));
        assertTrue(HookUtils.isRootProbeCommand("magisk -v"));
        assertTrue(HookUtils.isRootProbeCommand("mount | grep rw"));

        // Must NOT false-positive on normal commands containing "su" substring
        assertFalse(HookUtils.isRootProbeCommand(null));
        assertFalse(HookUtils.isRootProbeCommand(""));
        assertFalse(HookUtils.isRootProbeCommand("dumpsys battery"));
        assertFalse(HookUtils.isRootProbeCommand("getprop ro.build.version.release"));
        assertFalse(HookUtils.isRootProbeCommand("echo result"));
        assertFalse(HookUtils.isRootProbeCommand("ls /data/local/tmp/surface"));
        assertFalse(HookUtils.isRootProbeCommand("sudo id"));
    }

    @Test
    public void filterMapsContentPreservesCleanContentExactly() {
        String clean = "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
            + "7f001000-7f002000 r--p 00000000 00:00 0 /system/lib64/libm.so";
        assertSame(clean, DynamicXposedDetectionHook.filterMapsContent(clean));
    }

    @Test
    public void filterMapsContentStripsHookAndOwnLibraries() {
        String raw = "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
            + "7f002000-7f003000 r-xp 00000000 00:00 0 /data/adb/lspd/liblspd.so\n"
            + "7f004000-7f005000 r-xp 00000000 00:00 0 /data/app/libnative-bypass.so\n"
            + "7f006000-7f007000 r-xp 00000000 00:00 0 /data/app/libdexkit.so\n"
            + "7f008000-7f009000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n";

        String filtered = DynamicXposedDetectionHook.filterMapsContent(raw);
        assertTrue(filtered.contains("libc.so"));
        assertTrue(filtered.contains("libart.so"));
        assertFalse(filtered.contains("lspd"));
        assertFalse(filtered.contains("libnative-bypass"));
        assertFalse(filtered.contains("libdexkit"));
        assertTrue(filtered.endsWith("\n"));
    }
}

# ============================================================
#  Modern libxposed (LSPosed) API - module rules
#  io.github.libxposed:api is compileOnly; the framework provides it at runtime.
# ============================================================

# The annotation package is referenced by the API but not packaged.
-dontwarn io.github.libxposed.annotation.**
-dontwarn io.github.libxposed.api.**

# Keep the module entry class(es); rewrite java_init.list if the name is obfuscated.
-adaptresourcefilecontents META-INF/xposed/java_init.list
-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}

# Keep hook modules (invoked from the entry; kept for clarity/safety).
-keep class io.github.xalsace.qqbypass.hooks.** {
    public *;
}

# ============================================================
#  JNI-resolved classes (native code looks these up by NAME)
# ============================================================

# NativeBypass: JNI symbols Java_io_github_xalsace_qqbypass_NativeBypass_*
# resolve class + native method names literally.
-keep class io.github.xalsace.qqbypass.NativeBypass { *; }

# UnifiedHookCoordinator.onNativeDetection(String,String)V is cached and
# invoked from native hook threads (covered by the hooks.** rule above, but
# pinned explicitly because the native side resolves it by string).
-keep class io.github.xalsace.qqbypass.hooks.UnifiedHookCoordinator {
    public static void onNativeDetection(java.lang.String, java.lang.String);
}

# ============================================================
#  DexKit (org.luckypray:dexkit) - JNI + reflection heavy
# ============================================================
-keep class org.luckypray.dexkit.** { *; }
-dontwarn org.luckypray.dexkit.**
-dontwarn kotlin.**

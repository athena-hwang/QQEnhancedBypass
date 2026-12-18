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

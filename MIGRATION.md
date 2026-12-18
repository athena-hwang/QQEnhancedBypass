# Migration to the modern LSPosed (libxposed) API

This branch migrates the module from the **legacy** Xposed API
(`de.robv.android.xposed:api:82`) to the **modern libxposed API**
(`io.github.libxposed:api:102.0.0`), the API generation used by current
LSPosed (1.9.2+). All functionality is preserved; only the API surface changed.

## Dependency

| Before | After |
|---|---|
| `compileOnly 'de.robv.android.xposed:api:82'` (+ `:sources`) | `compileOnly 'io.github.libxposed:api:102.0.0'` |

`settings.gradle` no longer needs the `https://api.xposed.info/` repo; the API
is on Maven Central.

## Module entry

| Before | After |
|---|---|
| `assets/xposed_init` listing the entry class | `src/main/resources/META-INF/xposed/java_init.list` |
| `implements IXposedHookLoadPackage` / `handleLoadPackage(lpparam)` | `extends XposedModule` / `onPackageReady(PackageReadyParam)` |
| `XC_LoadPackage.LoadPackageParam` (packageName / processName / classLoader) | `PackageReadyParam.getPackageName()` / `getClassLoader()`; process name via `ModuleLoadedParam.getProcessName()` in `onModuleLoaded` |

Hooks are now installed in `onPackageReady` (the app ClassLoader is ready), once
per QQ process. `HookConfig.init(this, param.getClassLoader())` captures the
module's `XposedInterface` and the target ClassLoader for the hook utils.

New metadata files under `src/main/resources/META-INF/xposed/`:
- `java_init.list` -> `io.github.xalsace.qqbypass.XposedEntry`
- `module.prop` -> `minApiVersion=101`, `targetApiVersion=102`
- `scope.list` -> `com.tencent.mobileqq`

## Hook model: XC_MethodHook -> Hooker interceptor chain

The legacy `XC_MethodHook` (before/after) model is replaced by the OkHttp-style
`Hooker` interceptor chain. `HookUtils` was rewritten to expose the same
operations on top of `XposedInterface.hook(...)`:

| Legacy | Modern |
|---|---|
| `XposedHelpers.findAndHookMethod(clazz, name, cb)` | `HookUtils.hookMethod(clazz, name, chain -> {...})` |
| `XposedBridge.hookAllMethods(clazz, name, cb)` | `HookUtils.hookAllMethods(className, name, chain -> {...})` |
| `XposedHelpers.findAndHookConstructor(...)` | `HookUtils.hookConstructor(...)` |
| `beforeHookedMethod` + `param.setResult(x)` | `chain -> { ...; return x; }` (skips the original) |
| `afterHookedMethod` | `chain -> { Object r = chain.proceed(); ...; return r; }` |
| `param.setResult(x)` | `return x` |
| `param.args` | `chain.getArgs()` / `chain.getArg(i)` |
| `param.thisObject` | `chain.getThisObject()` |
| `param.method` | `chain.getExecutable()` |
| `param.getResult()` | result of `chain.proceed()` |
| `XposedHelpers.callMethod/callStaticMethod/getObjectField` | `HookUtils.callMethod/callStaticMethod/getObjectField` (reflection) |

`HookUtils.hookAllMethods` walks the class hierarchy (like the legacy
`hookAllMethods`) and hooks every method with the given name.

### Exception handling

The default `ExceptionMode` is `PROTECTIVE` (a hooker exception thrown before
`proceed()` is swallowed and the call continues). The two `PackageManager`
hooks that intentionally `throw NameNotFoundException` to hide Xposed packages
use `ExceptionMode.PASSTHROUGH` so the exception reaches the caller, matching
the legacy `beforeHookedMethod` throw semantics.

## Manifest

Legacy `<meta-data>` entries (`xposedmodule`, `xposeddescription`,
`xposedminversion`, `xposedscope`) are removed. The modern framework reads:
- module name -> `android:label`
- description -> `android:description`
- scope -> `META-INF/xposed/scope.list`
- config -> `META-INF/xposed/module.prop`

## ProGuard / R8

`proguard-rules.pro` was rewritten. The old rules referenced a wrong package
(`io.github.qqenhanced.bypass`). New rules follow the libxposed README:

```
-dontwarn io.github.libxposed.annotation.**
-adaptresourcefilecontents META-INF/xposed/java_init.list
-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}
```

## Build

- `compileOptions` bumped to **Java 17** (the libxposed API is Java 17 bytecode);
  build with a **JDK 17+** toolchain.
- AGP 8.0.2 / Gradle 8.0 kept. A Gradle wrapper (`gradlew`, `gradlew.bat`,
  `gradle-wrapper.jar`) was added since the repo only shipped the `.properties`.
- `versionName` -> `2.0.0`, `versionCode` -> 2.

## Native layer

Unchanged. `NativeBypass.java` (JNI + ByteHook) and the C++ hooks under
`src/main/cpp/` do not touch the Java Xposed API, so the native side
(`libnative-bypass.so`, libfekit/libturingxq/libmsf hooks) is untouched.

## Verification

All 12 Java sources were compiled with `javac` (JDK 17) against the real
`io.github.libxposed:api:102.0.0` AAR + `android.jar` (API 34) + dependencies:
**exit code 0**, 12 class files produced.

## Building

Requirements: JDK 17+, Android SDK (platform 34, NDK + CMake for the native
layer). Then:

```
gradlew.bat :app:assembleRelease      # Windows
./gradlew :app:assembleRelease        # Linux/macOS
```

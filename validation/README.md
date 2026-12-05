# Independent Android validation

This branch preserves upstream application sources and GPL-3.0 LICENSE. Added
validation code is provided under the repository's GPL-3.0 license.

Baseline: `3091f166dddaf1be3d36ce73a60aad6d646b106d`.

## Checks

- Read-only inventory of upstream build files, wrapper, entry and license.
- Actual resolution of upstream compile/runtime dependencies (no upstream APK build).
- Independent app `org.example.ownedvalidation`, built with JDK 17, Gradle 8.0,
  AGP 8.0.2, compile/target SDK 34, NDK 25.1.8937393, CMake 3.22.1.
- Debug and minified release builds for ARMv7, ARM64 and x86_64.
- Android 14 x86_64 emulator test: launch our Activity, find our kept entry by
  reflection and call our JNI function with expected result 42.
- The release test APK uses a disposable debug signature. It is a test artifact.

The original project lacks Gradle wrapper launchers and JAR. CI installs a pinned
Gradle distribution independently; this does not repair the original wrapper.
AGP 8.0.2 with SDK 34 may produce a supported-SDK warning; logs are retained.

## Limits

These checks do not establish LSPosed/Xposed injection compatibility, ARM runtime
compatibility, or Android versions other than the tested emulator. No QQ app is
installed, launched or targeted. No upstream detection/anti-abuse bypass code is
executed. The test app contains no hooks or network permissions.

Upstream dependency failures are recorded separately and fail the overall run,
while still allowing the independent app checks to run.

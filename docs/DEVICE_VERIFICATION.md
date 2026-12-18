# Device Verification - MuMu Player 12 (Android 15)

Date: 2026-12-18 (CST). Module: v3.0.0 (vc3). Target: QQ 9.5.0 (build 44475, arm64-only).

## Environment

| Component | Value |
|---|---|
| Emulator | MuMu Player 12, instance index 1, Android 15, x86_64 + ARM translation (houdini) |
| Root | KernelSU via MuMu official path (device settings -> developer options -> root toggle; manager `me.weishu.kernelsu` v3.2.5). No Magisk needed on Android 15 |
| Hook framework | LSPosed 2.2.2 (`zygisk_lsposed`) + ZygiskNext 1.5.3 (`zygisksu`) |
| Module build | GitHub Actions CI artifact (`app-release-apk`), ABIs: arm64-v8a, armeabi-v7a, x86, x86_64 |

## Setup (reproducible)

```sh
# 1. root + framework modules
ksud module install LSPosed-v2.2.2-7954-release.zip
ksud module install Zygisk-Next-1.5.3.zip
adb reboot

# 2. persistent su entry points (overlay-backed)
ln -sf /data/adb/ksud /data/adb/ksu/bin/su
ln -sf /data/adb/ksu/bin/su /system/bin/su

# 3. module APK
adb install app-release.apk

# 4. scope (direct SQLite; re-run after every module reinstall - FK cascade wipes rows)
sqlite3 /data/adb/lspd/config/modules_config.db "
INSERT OR REPLACE INTO modules_state (module_pkg_name,user_id,enabled,scope_request_blocked)
  VALUES ('io.github.xalsace.qqbypass',0,1,0);
INSERT OR REPLACE INTO scope (module_pkg_name,app_pkg_name,user_id)
  VALUES ('io.github.xalsace.qqbypass','com.tencent.mobileqq',0);"

# 5. launch QQ, accept the privacy dialog, sign in
```

## Verified results (22:07-22:33 CST)

| Check | Result |
|---|---|
| Module load | `onModuleLoaded` + `onPackageReady` fire; `=== QQ Enhanced Bypass v3.0 (libxposed API 102) ===`, `Framework: LSPosed 2.2.2` |
| Java static hooks | File.exists, ChannelProxyExt/ChannelProxy, MsfCore.sendSsoMsg, turingfd, wlogin handlers hooked |
| Native hooks | libc, libfekit, libturingxq, libQSec, libturingmfa installed via ByteHook; `=== All Native Hooks Installed Successfully ===` |
| Native ABI | x86_64 libs load natively (no houdini translation fault; `loadLibrary(dexkit) OK`) |
| DexKit dynamic layer | scan complete: ProcessBuilder callers 23, su-path checkers 3, maps readers 10, wtlogin handlers 16, QSec detectors 2 |
| Protection level | `=== Final Protection Level: Full (80%) ===` |
| QQ runtime | no crash; privacy dialog accepted; login OK; message list live; stable >30 min |

## Environment pitfalls found (device-side, not module bugs)

1. **vdex write failure.** `/data/app/<qq>/oat/x86_64` ships system-owned `drwxr-x--x`; the app cannot create `base.vdex`
   (`Could not write anonymous vdex ... base.vdex`). SELinux is permissive on MuMu, so unix permissions were the
   blocker: `chmod 777 <qq>/oat <qq>/oat/x86_64` (or chown to the app uid). After the fix `base.vdex` (10.5 MB) writes fine.
2. **Stale lspd state after module uninstall/reinstall.** The daemon kept the old module view and never attached the
   module to newly forked QQ processes (bridge `init_v4` fires but no module callbacks). A reboot fixes it; the
   `modules_config.db` rows survive reboots, so re-insert scope rows only after a module *reinstall*.
3. **Splash "hang" is user interaction.** QQ sat on SplashActivity with the main thread idle in `epoll` and no blocked
   threads (132-thread SIGQUIT dump clean) while waiting for the privacy-agreement / login tap. The later
   `System.exit status 0` is QQ's own give-up timeout after long idle, not a crash.
4. MuMu NAT drops raw ICMP toward some IPs while DNS/TCP work fine - judge connectivity with `ping <hostname>` or `nc -z`, not raw IPs.
5. This Android 15 image's toybox `grep` segfaults on `|` alternation patterns; run separate single-pattern greps in shell scripts.

## Log tags for triage

`QQEnhancedBypass`, `QQNativeBypass`, `NativeBypass`, `DexKit`, `XposedInit` (framework bridge init),
`bytehook_tag`; daemon side: `/data/adb/lspd/log/verbose_*.log`, `/data/adb/lspd/log/modules_*.log`.

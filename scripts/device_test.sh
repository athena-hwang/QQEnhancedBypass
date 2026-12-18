#!/usr/bin/env bash
# ============================================================
# QQ Enhanced Bypass - on-device smoke test
#
# Usage:  bash scripts/device_test.sh [path-to-module.apk]
#
# Installs the module APK, cold-starts QQ, waits, then checks
# the logcat stream for the key initialization markers.
# Exits 0 when all markers are present, 1 otherwise.
# ============================================================
set -uo pipefail

APK="${1:-app/build/outputs/apk/release/app-release.apk}"
PKG="com.tencent.mobileqq"
MODULE_PKG="io.github.xalsace.qqbypass"
TAG="QQEnhancedBypass"
WAIT_SECS="${2:-30}"

command -v adb >/dev/null || { echo "adb not found in PATH"; exit 1; }
[ -f "$APK" ] || { echo "APK not found: $APK"; exit 1; }

echo "== Installing module APK: $APK"
adb install -r "$APK" || { echo "install failed"; exit 1; }

echo "== Enabling module in LSPosed scope (best effort)"
# Scope is normally set in the LSPosed manager UI; this is a no-op hint.
echo "   (make sure $MODULE_PKG is enabled for $PKG in LSPosed)"

echo "== Clearing log + cold-starting QQ"
adb logcat -c
adb shell am force-stop "$PKG"
adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1

echo "== Waiting ${WAIT_SECS}s for hooks + DexKit scan"
sleep "$WAIT_SECS"

LOG="$(adb logcat -d -s "$TAG:V" NativeBypass:V DexKitDetector:V)"

REQUIRED_MARKERS=(
  "QQ Enhanced Bypass v3.0"
  "Java Hooks Initialized"
  "QQ version:"
  "Protection Level"
)
# Main-process-only markers (informational):
OPTIONAL_MARKERS=(
  "DexKit Scan Complete"
  "Native->Java callback channel registered"
)

fail=0
echo "== Marker check"
for m in "${REQUIRED_MARKERS[@]}"; do
  if echo "$LOG" | grep -qF "$m"; then
    echo "  [PASS] $m"
  else
    echo "  [FAIL] $m"
    fail=1
  fi
done
for m in "${OPTIONAL_MARKERS[@]}"; do
  if echo "$LOG" | grep -qF "$m"; then
    echo "  [ok  ] $m"
  else
    echo "  [--  ] $m (subprocess or DexKit still scanning)"
  fi
done

echo "== Last 30 module log lines"
echo "$LOG" | tail -n 30

if [ "$fail" -eq 0 ]; then
  echo "RESULT: PASS"
else
  echo "RESULT: FAIL"
fi
exit "$fail"

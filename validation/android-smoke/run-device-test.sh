#!/usr/bin/env bash
set -euo pipefail
adb install -r validation/android-smoke/app/build/outputs/apk/release/app-release.apk
adb install -r validation/android-smoke/app/build/outputs/apk/androidTest/release/app-release-androidTest.apk
adb shell am instrument -w org.example.ownedvalidation.test/org.example.ownedvalidation.SmokeInstrumentation | tee validation/device-result.txt
grep -q 'LAB_RESULT=PASS' validation/device-result.txt

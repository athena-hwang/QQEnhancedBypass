package org.example.ownedvalidation;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;

public class SmokeInstrumentation extends Instrumentation {
    @Override public void onCreate(Bundle arguments) { super.onCreate(arguments); start(); }
    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            String pkg = getTargetContext().getPackageName();
            if (!"org.example.ownedvalidation".equals(pkg)) throw new AssertionError("Unexpected target");
            Intent intent = new Intent().setClassName(pkg, pkg + ".MainActivity")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            Activity activity = startActivitySync(intent);
            waitForIdleSync();
            if (activity == null || activity.isFinishing()) throw new AssertionError("Activity did not start");
            ClassLoader loader = getTargetContext().getClassLoader();
            Class<?> entry = loader.loadClass(pkg + ".ReflectionEntry");
            if (!"owned-app-entry".equals(entry.getMethod("identity").invoke(null))) {
                throw new AssertionError("Reflection entry mismatch");
            }
            Class<?> probe = loader.loadClass(pkg + ".NativeProbe");
            Object answer = probe.getMethod("roundTrip", int.class).invoke(null, 41);
            if (!Integer.valueOf(42).equals(answer)) throw new AssertionError("JNI result mismatch");
            runOnMainSync(activity::finish);
            result.putString("LAB_RESULT", "PASS");
            result.putString("CHECKS", "release_activity,reflection_entry,jni_round_trip");
            finish(Activity.RESULT_OK, result);
        } catch (Throwable error) {
            result.putString("LAB_RESULT", "FAIL");
            result.putString("ERROR", android.util.Log.getStackTraceString(error));
            finish(Activity.RESULT_CANCELED, result);
        }
    }
}

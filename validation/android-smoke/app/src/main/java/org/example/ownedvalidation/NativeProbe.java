package org.example.ownedvalidation;

public final class NativeProbe {
    static { System.loadLibrary("ownedprobe"); }
    public static native int roundTrip(int value);
}

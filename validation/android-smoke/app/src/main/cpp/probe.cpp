#include <jni.h>
extern "C" JNIEXPORT jint JNICALL
Java_org_example_ownedvalidation_NativeProbe_roundTrip(JNIEnv*, jclass, jint value) {
    return value + 1;
}

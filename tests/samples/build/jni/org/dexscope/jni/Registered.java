package org.dexscope.jni;

/**
 * Native methods the library registers in JNI_OnLoad through
 * RegisterNatives, under names no static JNI name states: an overload, an
 * instance method and a static one.
 */
public class Registered {
    public static native int sum(int a, int b);

    public static native long sum(long a, long b);

    public native String name();

    static {
        System.loadLibrary("native");
    }
}

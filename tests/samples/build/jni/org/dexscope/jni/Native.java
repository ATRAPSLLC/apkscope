package org.dexscope.jni;

/** Native methods whose JNI names need every mangling rule. */
public class Native {
    /** Overloaded: the long names tell them apart. */
    public static native int over(int a);

    public static native int over(String[] a, long b);

    /** An underscore in the name. */
    public native void with_underscore();

    /** A non-ASCII name. */
    public native void café();

    /** A nested class. */
    public static class In$ner {
        public native double value(float[][] f, Native n);
    }

    static {
        System.loadLibrary("native");
    }
}

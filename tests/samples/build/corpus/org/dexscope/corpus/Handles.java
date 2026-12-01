package org.dexscope.corpus;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/** Method handle invocation: invoke-polymorphic when the minimum API allows it. */
public class Handles {
    public static int twice(int x) {
        return x * 2;
    }

    public static int call(int x) throws Throwable {
        MethodHandle h = MethodHandles.lookup()
                .findStatic(Handles.class, "twice", MethodType.methodType(int.class, int.class));
        int a = (int) h.invokeExact(x);
        Object b = h.invoke(Integer.valueOf(x + 1));
        return a + (Integer) b;
    }
}

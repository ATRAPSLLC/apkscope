package org.dexscope.corpus;

import java.util.ArrayList;
import java.util.List;

/** Constants of every type, wide registers, switches, arrays, exceptions and monitors. */
public class Basics {
    public static final byte B = -7;
    public static final short S = -300;
    public static final char C = '€';
    public static final int I = 0x12345678;
    public static final long J = -0x123456789abcdefL;
    public static final float F = 1.5f;
    public static final double D = -2.25;
    public static final boolean Z = true;
    public static final String TEXT = "café 😀 \u0000 end";
    public static final String NOTHING = null;
    static final int[] TABLE = {1, 2, 3, 5, 8, 13, 21, 34};
    static final long[] WIDE = {1L << 40, -1L, 0x7fffffffffffffffL};

    private volatile int counter;
    protected transient long stamp;
    private final Object lock = new Object();
    List<String> names = new ArrayList<>();

    public Basics() {
    }

    public Basics(int start) {
        this.counter = start;
    }

    public static native int nativeAdd(int a, int b);

    public synchronized void bump() {
        counter++;
    }

    public int locked(int x) {
        synchronized (lock) {
            return x * 2 + counter;
        }
    }

    public static int sum(int... values) {
        int total = 0;
        for (int v : values) {
            total += v;
        }
        return total;
    }

    public static long mix(long a, double b, int c, float d, short e, byte f, char g) {
        long r = a ^ (long) b;
        r += c * 31L;
        r -= (long) (d * 7.0f);
        r <<= (e & 7);
        r >>= 1;
        r >>>= (f & 3);
        r |= g;
        r &= ~0xffL;
        return r % 1000003L + (long) (b / 3.0) - (a > 0 ? 1 : -1);
    }

    public static int arithmetic(int a, int b) {
        int r = a + 1;
        r += 1000;
        r -= 100000;
        r *= 3;
        r /= (b | 1);
        r %= 17;
        r = r << 2;
        r = r >> 1;
        r = r >>> 3;
        r = r & 0x7f;
        r = r | 0x100;
        r = r ^ 0x55;
        r = -r;
        r = ~r;
        float f = r;
        double d = f;
        long l = (long) d;
        int back = (int) l;
        byte by = (byte) back;
        char ch = (char) back;
        short sh = (short) back;
        return by + ch + sh + (f > 2.0f ? 1 : 0) + (d < 1.0 ? 2 : 0) + (l == 3 ? 4 : 0);
    }

    public static String packed(int n) {
        switch (n) {
            case 0: return "zero";
            case 1: return "one";
            case 2: return "two";
            case 3: return "three";
            case 4: return "four";
            default: return "many";
        }
    }

    public static int sparse(int n) {
        switch (n) {
            case -1000: return 1;
            case 7: return 2;
            case 4096: return 3;
            case 1 << 20: return 4;
            case Integer.MAX_VALUE: return 5;
            default: return 0;
        }
    }

    public static int strings(String s) {
        switch (s) {
            case "alpha": return 1;
            case "beta": return 2;
            case "gamma": return 3;
            default: return -1;
        }
    }

    public static int[][] arrays(int n) {
        int[][] grid = new int[n][n + 1];
        Object[] objs = new Object[] {"a", Integer.valueOf(n), null};
        String[] strs = {"x", "y", "z"};
        char[] chars = {'d', 'e', 'x'};
        double[] ds = {0.5, 1.5, 2.5};
        grid[0][0] = objs.length + strs.length + chars.length + (int) ds[1] + TABLE[n % TABLE.length];
        return grid;
    }

    public static int exceptions(String s) {
        int r = 0;
        try {
            r = Integer.parseInt(s);
            if (r < 0) {
                throw new IllegalArgumentException("negative: " + r);
            }
        } catch (NumberFormatException e) {
            r = -1;
        } catch (IllegalArgumentException | ArithmeticException e) {
            r = -2;
        } catch (Throwable t) {
            r = -3;
        } finally {
            r += 100;
        }
        try {
            try {
                r /= (s.length() - 3);
            } finally {
                r ^= 1;
            }
        } catch (RuntimeException e) {
            r = 0;
        }
        return r;
    }

    // The handler reads what the try held when the call threw: 0 when
    // length() threw, the length when parseInt() threw. The parse's result
    // is written only once parseInt() has returned, so no throw brings it.
    public static int caught(String s) {
        int r = 0;
        try {
            r = s.length();
            r = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return r;
        }
        return r * 2;
    }

    public boolean types(Object o) {
        if (o instanceof String) {
            return ((String) o).isEmpty();
        }
        if (o instanceof Basics[]) {
            return ((Basics[]) o).length > 0;
        }
        return o == this;
    }

    @Override
    public String toString() {
        return "Basics(" + counter + ", " + stamp + ", " + names + ")";
    }
}

package org.dexscope.corpus;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.function.IntSupplier;

/**
 * Operations the other sources leave out: arithmetic of every width, the narrow
 * field and array kinds, comparisons in each direction, wide moves, calls with
 * many arguments and branches past 127 code units.
 */
public class Ops {
    static int si;
    static long sj;
    static boolean sz;
    static byte sb;
    static char sc;
    static short ss;
    static float sf;
    static double sd;

    int ii;
    long ij;
    boolean iz;
    byte ib;
    char ic;
    short is;

    /** A base class whose six-argument method a subclass calls through super. */
    public static class Base {
        public int six(int a, int b, int c, int d, int e, int f) {
            return a + b + c + d + e + f;
        }
    }

    /** Overrides and calls the base method with every argument. */
    public static class Derived extends Base {
        @Override
        public int six(int a, int b, int c, int d, int e, int f) {
            return super.six(a, b, c, d, e, f) * 2;
        }
    }

    /** An interface method with six arguments. */
    public interface Six {
        int apply(int a, int b, int c, int d, int e, int f);
    }

    public static double doubles(double a, double b) {
        double c = a + b;
        double d = a - b;
        double e = a * b;
        double f = a / b;
        double g = a % b;
        c += d;
        c -= e;
        c *= f;
        c /= g;
        c %= a;
        return -c;
    }

    public static float floats(float a, float b) {
        float c = a + b;
        float d = a - b;
        float e = a * b;
        float f = a / b;
        float g = a % b;
        c += d;
        c -= e;
        c *= f;
        c /= g;
        c %= a;
        return -c;
    }

    public static long longs(long a, long b, int s) {
        long c = a + b;
        long d = a - b;
        long e = a * b;
        long f = a / b;
        long g = a % b;
        long h = a & b;
        long i = a | b;
        long j = a ^ b;
        long k = a << s;
        long l = a >> s;
        long m = a >>> s;
        c += d;
        c -= e;
        c *= f;
        c /= g;
        c %= h;
        c &= i;
        c |= j;
        c ^= k;
        c <<= s;
        c >>= s;
        c >>>= s;
        return -(c + l + m + ~a + 0x0123456789abcdefL * b);
    }

    public static int ints(int a, int b, int s) {
        int c = a - b;
        int d = a & b;
        int e = a | b;
        int f = a ^ b;
        int g = a << s;
        int h = a >> s;
        int i = a >>> s;
        c ^= d;
        c &= e;
        c >>>= s;
        int j = 1000 - a;
        int k = 10 - b;
        int l = (a & 1000) + (a / 1000) + (a % 1000) + (a * 1000) + (a ^ 1000);
        int m = (b / 7) + (b << 3) + (b >> 3) + (b % 7) + (b * 7);
        return c + e + f + g + h + i + j + k + l + m;
    }

    public static double conversions(int a, long b, float c, double d) {
        int x = (int) c;
        float y = (float) d;
        double z = a;
        double u = b;
        float v = b;
        return x + y + z + u + v;
    }

    public static int compares(int a, int b, float f, float g, double d, double e) {
        int r = 0;
        if (a > b) {
            r += 1;
        }
        if (a <= b) {
            r += 2;
        }
        if (a < b) {
            r += 4;
        }
        if (a > 0) {
            r += 8;
        }
        if (f < g) {
            r += 16;
        }
        if (d > e) {
            r += 32;
        }
        return r;
    }

    public static long statics(boolean z, byte b, char c, short s, int i, long j, float f, double d) {
        sz = z;
        sb = b;
        sc = c;
        ss = s;
        si = i;
        sj = j;
        sf = f;
        sd = d;
        return (sz ? 1 : 0) + sb + sc + ss + si + sj + (long) sf + (long) sd;
    }

    public long fields(boolean z, byte b, char c, short s, long j) {
        iz = z;
        ib = b;
        ic = c;
        is = s;
        ij = j;
        ii = b + c;
        return (iz ? 1 : 0) + ib + ic + is + ij + ii;
    }

    public static long arrays(boolean[] z, byte[] b, char[] c, short[] s, long[] j, int i) {
        z[i] = !z[i + 1];
        b[i] = (byte) (b[i + 1] + 1);
        c[i] = (char) (c[i + 1] + 1);
        s[i] = (short) (s[i + 1] + 1);
        j[i] = j[i + 1] + 1;
        return (z[i] ? 1 : 0) + b[i] + c[i] + s[i] + j[i];
    }

    static long next(long v) {
        return v * 6364136223846793005L + 1442695040888963407L;
    }

    public static long wideMoves(long seed, int rounds) {
        long a = seed;
        long b = seed ^ 0x5555L;
        for (int i = 0; i < rounds; i++) {
            long t = a;
            a = next(b);
            b = t;
        }
        return a ^ b;
    }

    private int privateSix(int a, int b, int c, int d, int e, int f) {
        return a * b + c * d + e * f + ii;
    }

    public static int sixStatic(int a, int b, int c, int d, int e, int f) {
        return a - b + c - d + e - f;
    }

    public int calls(Base base, Six six, int a) {
        int r = sixStatic(a, a + 1, a + 2, a + 3, a + 4, a + 5);
        r += privateSix(a, r, a, r, a, r);
        r += base.six(r, a, r, a, r, a);
        r += six.apply(a, a, r, r, a, a);
        int[] values = {a, r, a + 1, r + 1, a + 2, r + 2};
        return r + values[5];
    }

    public static int captures(int a, int b, int c, int d, int e, int f) {
        IntSupplier s = () -> a * b + c * d + e * f;
        return s.getAsInt();
    }

    public static int five(int a, int b, int c, int d, int e) {
        return a + b * c + d * e;
    }

    public static int handle(int x) throws Throwable {
        MethodHandle h = MethodHandles.lookup().findStatic(Ops.class, "five",
                MethodType.methodType(int.class, int.class, int.class, int.class, int.class, int.class));
        return (int) h.invokeExact(x, x + 1, x + 2, x + 3, x + 4);
    }

    public static int backward(int n, int limit) {
        int i = 0;
        int r = 1;
        do {
            r = r * 3 + i;
            i++;
        } while (i < limit);
        int k = n;
        do {
            r ^= k;
            k -= 2;
        } while (k > 0);
        return r;
    }

    public static int longBranch(int[] v, int n) {
        int r = 0;
        for (int i = 0; i < n; i++) {
            r += v[0] * v[1] + v[2] * v[3] + v[4] * v[5] + v[6] * v[7];
            r ^= v[8] * v[9] + v[10] * v[11] + v[12] * v[13] + v[14] * v[15];
            r += v[16] * v[17] + v[18] * v[19] + v[20] * v[21] + v[22] * v[23];
            r ^= v[24] * v[25] + v[26] * v[27] + v[28] * v[29] + v[30] * v[31];
            r += v[32] * v[33] + v[34] * v[35] + v[36] * v[37] + v[38] * v[39];
            r ^= v[40] * v[41] + v[42] * v[43] + v[44] * v[45] + v[46] * v[47];
        }
        return r;
    }
}

package org.dexscope.app;

import java.util.Objects;

/** Calls into the framework whose effects a model states. */
public final class Calls {
    private Calls() {}

    /** Ends the process on a negative code: the call never returns. */
    public static int exits(int code) {
        if (code < 0) {
            System.exit(code);
        }
        return code + 1;
    }

    /** Ends the process whatever its code: it never returns. */
    public static void quit(int code) {
        System.exit(code);
    }

    /** Quits on a negative code: what follows the call to quit is dead. */
    public static int guarded(int code) {
        if (code < 0) {
            quit(code);
            return -1;
        }
        return code;
    }

    /** Halts the runtime past a limit: the call never returns. */
    public static int halts(int code) {
        if (code > 100) {
            Runtime.getRuntime().halt(code);
        }
        return code - 1;
    }

    /** Throws on a null text: requireNonNull does not return for null. */
    public static int checked(String text) {
        if (text == null) {
            Objects.requireNonNull(null);
        }
        return text.length();
    }

    /** Returns its argument, which must not be null. */
    public static String required(String text) {
        return Objects.requireNonNull(text, "text").trim();
    }

    /** Reads a string through methods that read only their arguments. */
    public static int measured(String a, String b) {
        int sum = a.length() + a.indexOf('x') + a.substring(1).hashCode();
        if (a.equals(b)) {
            sum += a.compareTo(b);
        }
        return sum + Math.max(a.length(), b.length());
    }

    /** Builds a string through a builder only it holds. */
    public static String built(String a, int n) {
        return new StringBuilder(a).append(n).append('!').toString();
    }

    /** A switch on a string: a hash switch and an equals ladder. */
    public static int keyed(String key) {
        switch (key) {
            case "alpha":
                return 1;
            case "beta":
                return 2;
            case "gamma":
                return 3;
            default:
                return 0;
        }
    }
}

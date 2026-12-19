package org.dexscope.textkit;

/** Roman numerals. The application does not use this class. */
public final class Roman {
    private static final int[] VALUES = {1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1};
    private static final String[] SYMBOLS = {
        "M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I"
    };

    private Roman() {}

    /** {@code value} (1 to 3999) as a Roman numeral. */
    public static String of(int value) {
        if (value < 1 || value > 3999) {
            throw new IllegalArgumentException("range");
        }
        StringBuilder out = new StringBuilder();
        int left = value;
        for (int i = 0; i < VALUES.length; i++) {
            while (left >= VALUES[i]) {
                out.append(SYMBOLS[i]);
                left -= VALUES[i];
            }
        }
        return out.toString();
    }
}

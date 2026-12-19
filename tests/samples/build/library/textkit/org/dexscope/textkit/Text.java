package org.dexscope.textkit;

/** String helpers. */
public final class Text {
    private Text() {}

    /** {@code value} padded on the left with {@code fill} to {@code width} characters. */
    public static String padLeft(String value, int width, char fill) {
        StringBuilder out = new StringBuilder(width);
        for (int i = value.length(); i < width; i++) {
            out.append(fill);
        }
        return out.append(value).toString();
    }

    /** {@code value} with its characters in reverse order. */
    public static String reverse(String value) {
        char[] chars = value.toCharArray();
        for (int i = 0, j = chars.length - 1; i < j; i++, j--) {
            char held = chars[i];
            chars[i] = chars[j];
            chars[j] = held;
        }
        return new String(chars);
    }

    /** How many of {@code value}'s characters are ASCII vowels. */
    public static int countVowels(String value) {
        int count = 0;
        for (int i = 0; i < value.length(); i++) {
            switch (Character.toLowerCase(value.charAt(i))) {
                case 'a':
                case 'e':
                case 'i':
                case 'o':
                case 'u':
                    count++;
                    break;
                default:
                    break;
            }
        }
        return count;
    }

    /** {@code value}'s ASCII letters shifted by {@code shift} places in the alphabet. */
    public static String shift(String value, int shift) {
        int by = ((shift % 26) + 26) % 26;
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= 'a' && c <= 'z') {
                out.append((char) ('a' + (c - 'a' + by) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                out.append((char) ('A' + (c - 'A' + by) % 26));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}

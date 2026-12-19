package org.dexscope.libapp;

import org.dexscope.textkit.Checksums;
import org.dexscope.textkit.Escaper;
import org.dexscope.textkit.IntRing;
import org.dexscope.textkit.Text;

/**
 * An application bundling the textkit library: it uses most of it, not Roman, each method from
 * two places, so R8 keeps the larger ones out of line.
 */
public final class Main {
    private Main() {}

    /** A report line over {@code name} and {@code data}. */
    public static String report(String name, byte[] data) {
        IntRing recent = new IntRing(4);
        for (byte value : data) {
            recent.push(value);
        }
        String label = Text.padLeft(Text.shift(name, 3), 12, '.');
        return Escaper.json(label)
                + " vowels=" + Text.countVowels(name)
                + " reversed=" + Text.reverse(name)
                + " adler=" + Integer.toHexString(Checksums.adler32(data))
                + " crc=" + Checksums.crc8(data)
                + " recent=" + recent.sum() + "/" + recent.size()
                + " first=" + recent.pop();
    }

    /** One line per name: its padded, reversed and escaped form and its checksums. */
    public static String summary(String[] names) {
        StringBuilder out = new StringBuilder();
        IntRing lengths = new IntRing(names.length + 1);
        for (String name : names) {
            byte[] bytes = name.getBytes();
            lengths.push(name.length());
            out.append(Text.padLeft(Escaper.json(Text.reverse(name)), 16, ' '))
                    .append(' ')
                    .append(Checksums.adler32(bytes))
                    .append(' ')
                    .append(Checksums.crc8(bytes))
                    .append(' ')
                    .append(Text.shift(name, -1))
                    .append(' ')
                    .append(Text.countVowels(name))
                    .append('\n');
        }
        return out.append(lengths.sum()).append('/').append(lengths.size()).toString();
    }

    public static void main(String[] args) {
        System.out.println(report(args.length > 0 ? args[0] : "textkit", new byte[] {1, 2, 3, 4, 5}));
        System.out.println(summary(args));
    }
}

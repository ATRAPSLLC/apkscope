package org.dexscope.textkit;

/** Checksums over bytes. */
public final class Checksums {
    private static final int MOD_ADLER = 65521;

    private Checksums() {}

    /** The Adler-32 checksum of {@code data}. */
    public static int adler32(byte[] data) {
        int a = 1;
        int b = 0;
        for (byte value : data) {
            a = (a + (value & 0xff)) % MOD_ADLER;
            b = (b + a) % MOD_ADLER;
        }
        return (b << 16) | a;
    }

    /** The CRC-8 (polynomial 0x07) of {@code data}. */
    public static int crc8(byte[] data) {
        int crc = 0;
        for (byte value : data) {
            crc ^= value & 0xff;
            for (int bit = 0; bit < 8; bit++) {
                crc = (crc & 0x80) != 0 ? ((crc << 1) ^ 0x07) & 0xff : (crc << 1) & 0xff;
            }
        }
        return crc;
    }
}

// Writes ART profiles with androidx's ProfileTranscoder from fixed data about
// DEX files (classes.dex and classes2.dex, keyed by dex name as profgen keys
// baseline profiles; with one file given, classes2.dex is that file again
// under another checksum): baseline.prof (010, the format apps ship),
// primary.prof (015), app.dm holding it, and baseline.profm (the metadata,
// written here to the layout androidx reads). Lists the data (profile.txt)
// and checks that the transcoder reads baseline.prof and baseline.profm back
// to the same data.
//
//     ProfileGen <classes.dex> <out dir> [<classes2.dex>]
package androidx.profileinstaller;

import java.io.ByteArrayInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class ProfileGen {
    public static void main(String[] args) throws Exception {
        String out = args[1];
        ByteBuffer h = header(args[0]);
        long checksum = h.getInt(8) & 0xffffffffL;
        long types = h.getInt(0x40) & 0xffffffffL;
        int methods = h.getInt(0x58);
        ByteBuffer h2 = args.length > 2 ? header(args[2]) : h;
        long checksum2 = args.length > 2 ? h2.getInt(8) & 0xffffffffL : checksum ^ 1;
        DexProfileData[] data = {
            data("classes.dex", checksum, types, methods, new int[] {1, 4, (int) types - 1},
                new int[][] {{0, 1 | 2}, {3, 1}, {5, 2 | 4}, {methods - 1, 4}}),
            data("classes2.dex", checksum2, h2.getInt(0x40) & 0xffffffffL, h2.getInt(0x58),
                new int[] {0, 2}, new int[][] {{1, 1}, {2, 1 | 4}}),
        };
        write(out + "/baseline.prof", ProfileVersion.V010_P, data);
        write(out + "/primary.prof", ProfileVersion.V015_S, data);
        try (ZipOutputStream z = new ZipOutputStream(new FileOutputStream(out + "/app.dm"))) {
            ZipEntry e = new ZipEntry("primary.prof");
            e.setTime(1577934246000L);
            z.putNextEntry(e);
            z.write(Files.readAllBytes(Paths.get(out + "/primary.prof")));
            z.closeEntry();
        }
        Method key = ProfileTranscoder.class.getDeclaredMethod("generateDexKey", String.class, String.class, byte[].class);
        key.setAccessible(true);
        try (PrintStream p = new PrintStream(new FileOutputStream(out + "/profile.txt"), true, "UTF-8")) {
            for (DexProfileData d : data) {
                p.println("dex " + key.invoke(null, d.apkName, d.dexName, ProfileVersion.V010_P)
                        + " " + key.invoke(null, d.apkName, d.dexName, ProfileVersion.V015_S)
                        + " checksum=" + d.dexChecksum + " methods=" + d.numMethodIds + " types=" + d.mTypeIdCount);
                for (int c : d.classes) {
                    p.println("  class " + c);
                }
                for (Map.Entry<Integer, Integer> m : d.methods.entrySet()) {
                    p.println("  method " + m.getKey() + " flags=" + m.getValue());
                }
            }
        }
        writeMetadata(out + "/baseline.profm", data);
        // The transcoder reads its own baseline profile back.
        byte[] written = Files.readAllBytes(Paths.get(out + "/baseline.prof"));
        ByteArrayInputStream in = new ByteArrayInputStream(written);
        byte[] version = ProfileTranscoder.readHeader(in, new byte[] {'p', 'r', 'o', '\0'});
        DexProfileData[] back = ProfileTranscoder.readProfile(in, version, "base.apk");
        for (int i = 0; i < data.length; i++) {
            if (!back[i].methods.equals(data[i].methods) || back[i].dexChecksum != data[i].dexChecksum) {
                throw new IllegalStateException("read back differs for dex " + i);
            }
            back[i].mTypeIdCount = 0;
        }
        // And the metadata, onto the profile it read.
        ByteArrayInputStream meta = new ByteArrayInputStream(Files.readAllBytes(Paths.get(out + "/baseline.profm")));
        byte[] metaVersion = ProfileTranscoder.readHeader(meta, ProfileTranscoder.MAGIC_PROFM);
        DexProfileData[] withMeta = ProfileTranscoder.readMeta(meta, metaVersion, ProfileVersion.V015_S, back);
        for (int i = 0; i < data.length; i++) {
            if (withMeta[i].mTypeIdCount != data[i].mTypeIdCount) {
                throw new IllegalStateException("metadata differs for dex " + i);
            }
        }
    }

    /** The header of the DEX file at path, little-endian. */
    static ByteBuffer header(String path) throws IOException {
        return ByteBuffer.wrap(Files.readAllBytes(Paths.get(path))).order(ByteOrder.LITTLE_ENDIAN);
    }

    /** Writes metadata 002: per dex its index, key, type count and classes. */
    static void writeMetadata(String path, DexProfileData[] data) throws IOException {
        java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < data.length; i++) {
            DexProfileData d = data[i];
            Encoding.writeUInt16(body, i);
            Encoding.writeUInt16(body, Encoding.utf8Length(d.dexName));
            Encoding.writeString(body, d.dexName);
            Encoding.writeUInt32(body, d.mTypeIdCount);
            Encoding.writeUInt16(body, d.classes.length);
            int last = 0;
            for (int c : d.classes) {
                Encoding.writeUInt16(body, c - last);
                last = c;
            }
        }
        try (FileOutputStream os = new FileOutputStream(path)) {
            os.write(ProfileTranscoder.MAGIC_PROFM);
            os.write(ProfileVersion.METADATA_V002);
            Encoding.writeUInt16(os, data.length);
            Encoding.writeCompressed(os, body.toByteArray());
        }
    }

    static DexProfileData data(String name, long checksum, long types, int methods, int[] classes, int[][] flags) {
        TreeMap<Integer, Integer> m = new TreeMap<>();
        int hot = 0;
        for (int[] f : flags) {
            m.put(f[0], f[1]);
            if ((f[1] & 1) != 0) {
                hot++;
            }
        }
        return new DexProfileData("", name, checksum, types, classes.length, hot * 4, methods, classes, m);
    }

    static void write(String path, byte[] version, DexProfileData[] data) throws IOException {
        try (FileOutputStream os = new FileOutputStream(path)) {
            ProfileTranscoder.writeHeader(os, version);
            if (!ProfileTranscoder.transcodeAndWriteBody(os, version, data)) {
                throw new IllegalStateException("version not written");
            }
        }
    }
}

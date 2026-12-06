package com.company.hotupdate;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/** Bounded byte-level reconstruction, independent of the WebView. */
final class HUBytePatch {
    static final int MAX = 8 * 1024 * 1024;
    interface Check { void run() throws Exception; }
    static byte[] read(InputStream in, int limit, Check check) throws Exception {
        if (limit < 1 || limit > MAX) throw new Exception("Invalid advanced input limit");
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(limit, 65536));
        byte[] buffer = new byte[32768];
        int n;
        while ((n = in.read(buffer)) != -1) {
            if (check != null) check.run();
            if (n > limit - out.size()) throw new Exception("Advanced input exceeds signed limit");
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }
    static String hash(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        char[] out = new char[digest.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < digest.length; i++) { int b = digest[i] & 255; out[2*i] = alphabet[b >>> 4]; out[2*i+1] = alphabet[b & 15]; }
        return new String(out);
    }
    static boolean matches(byte[] data, int size, String digest) throws Exception {
        return data != null && size > 0 && size <= MAX && data.length == size && digest != null && digest.matches("[0-9a-f]{64}") && hash(data).equals(digest);
    }
    static byte[] apply(byte[] base, byte[] patch, int baseSize, String baseHash,
                        int patchSize, String patchHash, int prefix, int suffix,
                        int outputSize, String outputHash) throws Exception {
        if (!matches(base,baseSize,baseHash) || !matches(patch,patchSize,patchHash) ||
                outputSize < 1 || outputSize > MAX || prefix < 0 || suffix < 0 ||
                (long)prefix+suffix > baseSize || (long)prefix+suffix+patchSize != outputSize || patchSize >= outputSize)
            throw new Exception("Invalid partial update inputs");
        byte[] result = new byte[outputSize];
        System.arraycopy(base,0,result,0,prefix);
        System.arraycopy(patch,0,result,prefix,patchSize);
        System.arraycopy(base,baseSize-suffix,result,prefix+patchSize,suffix);
        if (!matches(result,outputSize,outputHash)) throw new Exception("Partial update output hash mismatch");
        return result;
    }
}

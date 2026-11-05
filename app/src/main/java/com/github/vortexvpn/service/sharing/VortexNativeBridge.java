package com.github.vortexvpn.service.sharing;

import java.io.IOException;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Vortex Shield V3 — Off-Heap DirectByteBuffer & JNI Cryptographic Bridge.
 *
 * Eliminates immutable `java.lang.String` exposure on the Java Heap by:
 * 1. Executing White-Box ARX seed generation inside off-heap `DirectByteBuffer` memory
 *    (via `libvortex_shield.so` JNI when loaded, or off-heap DirectByteBuffer ARX registers).
 * 2. Providing {@link WipeableUtf8Reader}: a streaming `java.io.Reader` that decodes decrypted
 *    UTF-8 `byte[]` or `DirectByteBuffer` bytes directly into a small reusable `char[]` window
 *    for Gson parsing—without ever constructing a `java.lang.String`—and wipes all buffers
 *    in `close()`.
 */
public final class VortexNativeBridge {

    private static final boolean NATIVE_LOADED;

    // Split non-linear ARX tables for off-heap DirectByteBuffer fallback when running in JVM unit tests
    private static final int[] WB_TABLE_A = {
            0x7A3F91C2, 0x4E81B5D9, 0xD16C2A73, 0x95B0E418,
            0x2C74F86B, 0xE3195D47, 0x89A2C6F1, 0x54D730BE
    };
    private static final int[] WB_TABLE_B = {
            0x1F6E8B34, 0xB842D97C, 0x63A917E5, 0xC7504F2A,
            0x91D3E860, 0x3A8F5219, 0xF42B7C8D, 0x48E163A7
    };

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("vortex_shield");
            loaded = true;
        } catch (Throwable ignored) {
            // Native .so not present in host JVM unit tests; uses off-heap DirectByteBuffer engine
        }
        NATIVE_LOADED = loaded;
    }

    private VortexNativeBridge() {
    }

    private static native boolean nativeFillWhiteBoxArxRaw(ByteBuffer directBuffer32);

    private static native void nativeZeroizeDirectBuffer(ByteBuffer directBuffer);

    /**
     * Populates a 32-byte off-heap {@link ByteBuffer#allocateDirect(int)} with the White-Box ARX seed.
     */
    public static void fillWhiteBoxArxDirect(ByteBuffer directBuf32) {
        if (directBuf32 == null || directBuf32.capacity() < 32) {
            throw new IllegalArgumentException("Direct buffer must have capacity >= 32");
        }
        directBuf32.clear();
        if (NATIVE_LOADED && directBuf32.isDirect()) {
            try {
                if (nativeFillWhiteBoxArxRaw(directBuf32)) {
                    directBuf32.position(0).limit(32);
                    return;
                }
            } catch (Throwable ignored) {
            }
        }
        directBuf32.order(ByteOrder.BIG_ENDIAN);
        for (int i = 0; i < 8; i++) {
            int a = WB_TABLE_A[i];
            int b = WB_TABLE_B[7 - i];
            int mixed = Integer.rotateLeft(a ^ 0x5A5A5A5A, (i * 5) + 3)
                    + Integer.rotateRight(b ^ 0x3C3C3C3C, (i * 3) + 1);
            mixed ^= (i * 0x9E3779B9);
            directBuf32.putInt(mixed);
        }
        directBuf32.flip();
    }

    /**
     * Deterministically overwrites all bytes in a {@link ByteBuffer} (both Direct off-heap and heap-backed)
     * with zeros so sensitive plaintext or key material never lingers in RAM.
     */
    public static void zeroizeBuffer(ByteBuffer buffer) {
        if (buffer == null) return;
        if (NATIVE_LOADED && buffer.isDirect()) {
            try {
                nativeZeroizeDirectBuffer(buffer);
                buffer.clear();
                return;
            } catch (Throwable ignored) {
            }
        }
        int cap = buffer.capacity();
        buffer.clear();
        for (int i = 0; i < cap; i++) {
            buffer.put(i, (byte) 0);
        }
        buffer.clear();
    }

    /**
     * Zero-String-Allocation `Reader` that streams UTF-8 bytes from a wipeable `byte[]` (and off-heap
     * `DirectByteBuffer`) directly into `Gson.fromJson(Reader, Type)` without creating any `String`
     * containing the decrypted configuration JSON.
     *
     * When {@link #close()} is called in `finally`, the underlying `byte[]`, off-heap `DirectByteBuffer`,
     * and internal `char[]` decode window are immediately overwritten with zeros.
     */
    public static final class WipeableUtf8Reader extends Reader {
        private final byte[] sourceBytes;
        private final ByteBuffer directByteWindow;
        private final char[] decodeWindowChars;
        private final CharBuffer decodeWindow;
        private final CharsetDecoder utf8Decoder;
        private boolean endOfInputReached = false;
        private boolean closed = false;

        public WipeableUtf8Reader(byte[] wipeableUtf8Bytes) {
            this.sourceBytes = wipeableUtf8Bytes != null ? wipeableUtf8Bytes : new byte[0];
            this.directByteWindow = ByteBuffer.allocateDirect(this.sourceBytes.length);
            this.directByteWindow.put(this.sourceBytes);
            this.directByteWindow.flip();

            this.decodeWindowChars = new char[512];
            this.decodeWindow = CharBuffer.wrap(this.decodeWindowChars);
            this.decodeWindow.flip(); // initially empty

            this.utf8Decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE);
        }

        @Override
        public int read(char[] cbuf, int off, int len) throws IOException {
            if (closed) {
                throw new IOException("WipeableUtf8Reader is closed");
            }
            if (len == 0) return 0;

            int totalCopied = 0;
            while (totalCopied < len) {
                if (decodeWindow.hasRemaining()) {
                    int toCopy = Math.min(len - totalCopied, decodeWindow.remaining());
                    decodeWindow.get(cbuf, off + totalCopied, toCopy);
                    totalCopied += toCopy;
                } else {
                    if (endOfInputReached) {
                        break;
                    }
                    decodeWindow.clear();
                    CoderResult res = utf8Decoder.decode(directByteWindow, decodeWindow, true);
                    if (res.isUnderflow()) {
                        utf8Decoder.flush(decodeWindow);
                        endOfInputReached = true;
                    }
                    decodeWindow.flip();
                    if (!decodeWindow.hasRemaining()) {
                        break;
                    }
                }
            }
            return totalCopied == 0 && endOfInputReached ? -1 : totalCopied;
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                Arrays.fill(sourceBytes, (byte) 0);
                Arrays.fill(decodeWindowChars, '\0');
                zeroizeBuffer(directByteWindow);
            }
        }
    }
}

/*
 * Copyright © 2026 jsonwebtoken.io
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.jsonwebtoken.impl.compression;

import io.jsonwebtoken.CompressionException;
import io.jsonwebtoken.impl.io.CountingInputStream;
import io.jsonwebtoken.impl.io.Streams;
import io.jsonwebtoken.io.CompressionAlgorithm;
import io.jsonwebtoken.lang.Assert;
import io.jsonwebtoken.lang.Objects;

import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Upper bound on the number of bytes a compressed JWT payload may decompress to.
 *
 * <p>The {@link #DEFAULT default} limit is the larger of {@link #DEFAULT_MIN_SIZE} bytes or
 * {@link #DEFAULT_RATIO} times the number of compressed bytes. A limit created with {@link #of(long)} is a fixed
 * number of bytes, or no limit at all when that number is zero.</p>
 *
 * @since 0.14.0
 */
public final class DecompressionLimit {

    public static final long DEFAULT_MIN_SIZE = 250L * 1024L;

    public static final long DEFAULT_RATIO = 10L;

    public static final DecompressionLimit DEFAULT = new DecompressionLimit(-1L);

    private static final String EXCEEDED_MSG = "Decompressed payload exceeds the maximum allowed size of %s bytes. " +
            "The larger payload is rejected to help mitigate potential Denial of Service attacks. A different " +
            "limit may be configured with JwtParserBuilder#maxDecompressedSize.";

    private final long maxSize; // < 0: default rule, 0: unlimited, > 0: fixed

    private DecompressionLimit(long maxSize) {
        this.maxSize = maxSize;
    }

    /**
     * Returns a limit of {@code maxSize} bytes, or no limit if {@code maxSize} is zero.
     *
     * @param maxSize the maximum number of decompressed bytes, or zero for no limit
     * @return the limit
     * @throws IllegalArgumentException if {@code maxSize} is negative
     */
    public static DecompressionLimit of(long maxSize) {
        Assert.isTrue(maxSize >= 0, "maxDecompressedSize cannot be negative.");
        return new DecompressionLimit(maxSize);
    }

    long getMaxSize(long compressedSize) {
        if (maxSize > 0) return maxSize;
        if (maxSize == 0) return Long.MAX_VALUE;
        long ratioSize = compressedSize > Long.MAX_VALUE / DEFAULT_RATIO ? Long.MAX_VALUE : compressedSize * DEFAULT_RATIO;
        return Math.max(DEFAULT_MIN_SIZE, ratioSize);
    }

    /**
     * Returns the decompressed form of {@code compressed}, failing once more bytes than allowed have been read.
     *
     * @param alg        the compression algorithm
     * @param compressed the compressed stream
     * @return the bounded decompressed stream
     */
    public InputStream decompress(CompressionAlgorithm alg, InputStream compressed) {
        Assert.notNull(alg, "CompressionAlgorithm cannot be null.");
        if (maxSize == 0) {
            return alg.decompress(compressed);
        }
        CountingInputStream counted = new CountingInputStream(compressed);
        return new BoundedInputStream(alg.decompress(counted), counted);
    }

    /**
     * Returns the decompressed form of {@code compressed}, failing if it is larger than allowed.
     *
     * @param alg        the compression algorithm
     * @param compressed the compressed bytes
     * @return the decompressed bytes
     */
    public byte[] decompress(CompressionAlgorithm alg, byte[] compressed) {
        InputStream in = decompress(alg, Streams.of(compressed));
        try {
            return read(in);
        } catch (IOException e) {
            if (alg instanceof DeflateCompressionAlgorithm) {
                try {
                    return ((DeflateCompressionAlgorithm) alg).doDecompressBackCompat(compressed,
                            getMaxSize(compressed.length));
                } catch (IOException ignored) {
                }
            }
            throw new CompressionException("Decompression failed. Cause: " + e.getMessage(), e);
        } finally {
            Objects.nullSafeClose(in);
        }
    }

    private static byte[] read(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        byte[] buffer = new byte[512];
        int read = 0;
        while (read != Streams.EOF) {
            read = in.read(buffer); //assignment separate from loop invariant check for code coverage checks
            if (read > 0) out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    static CompressionException exceeded(long max) {
        return new CompressionException(String.format(EXCEEDED_MSG, max));
    }

    private final class BoundedInputStream extends FilterInputStream {

        private final CountingInputStream compressed;
        private long count = 0;
        private long exceededMax = -1;

        private BoundedInputStream(InputStream decompressed, CountingInputStream compressed) {
            super(decompressed);
            this.compressed = compressed;
        }

        private void assertNotExceeded() {
            if (exceededMax >= 0) throw exceeded(exceededMax);
        }

        private void add(long n) {
            if (n > 0) {
                count += n;
                long max = getMaxSize(compressed.getCount());
                if (count > max) {
                    exceededMax = max;
                    throw exceeded(max);
                }
            }
        }

        @Override
        public int read() throws IOException {
            assertNotExceeded();
            int next = super.read();
            add(next == Streams.EOF ? 0 : 1);
            return next;
        }

        @Override
        public int read(byte[] b) throws IOException {
            return read(b, 0, b.length);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            assertNotExceeded();
            int n = super.read(b, off, len);
            add(n);
            return n;
        }

        @Override
        public long skip(long n) throws IOException {
            assertNotExceeded();
            long skipped = super.skip(n);
            add(skipped);
            return skipped;
        }

        @Override
        public boolean markSupported() {
            return false;
        }

        @Override
        public synchronized void mark(int readlimit) {
        }

        @Override
        public synchronized void reset() throws IOException {
            throw new IOException("mark/reset not supported");
        }
    }
}

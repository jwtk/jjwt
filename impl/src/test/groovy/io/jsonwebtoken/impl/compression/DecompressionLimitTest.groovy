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
package io.jsonwebtoken.impl.compression

import io.jsonwebtoken.CompressionException
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.impl.io.Streams
import io.jsonwebtoken.io.CompressionAlgorithm
import org.junit.Test

import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

import static org.junit.Assert.*

/**
 * @since 0.14.0
 */
class DecompressionLimitTest {

    private static final long MIN = DecompressionLimit.DEFAULT_MIN_SIZE

    private static final List<CompressionAlgorithm> ALGS = [Jwts.ZIP.DEF, Jwts.ZIP.GZIP]

    private static byte[] compress(CompressionAlgorithm alg, byte[] data) {
        return ((AbstractCompressionAlgorithm) alg).compress(data)
    }

    private static void assertExceeded(long max, Closure c) {
        try {
            c.call()
            fail()
        } catch (CompressionException expected) {
            assertTrue expected.getMessage(), expected.getMessage().startsWith(
                    "Decompressed payload exceeds the maximum allowed size of $max bytes.")
        }
    }

    @Test
    void testDefaults() {
        assertEquals 256000L, MIN
        assertEquals 10L, DecompressionLimit.DEFAULT_RATIO
    }

    @Test(expected = IllegalArgumentException)
    void testNegative() {
        DecompressionLimit.of(-1)
    }

    @Test
    void testDefaultMaxSize() {
        def limit = DecompressionLimit.DEFAULT
        assertEquals MIN, limit.getMaxSize(0)
        assertEquals MIN, limit.getMaxSize(MIN / 10 as long)
        assertEquals MIN * 10, limit.getMaxSize(MIN)
        assertEquals Long.MAX_VALUE, limit.getMaxSize(Long.MAX_VALUE)
    }

    @Test
    void testFixedMaxSize() {
        assertEquals 100L, DecompressionLimit.of(100).getMaxSize(Long.MAX_VALUE)
    }

    @Test
    void testUnlimitedMaxSize() {
        assertEquals Long.MAX_VALUE, DecompressionLimit.of(0).getMaxSize(0)
    }

    @Test
    void testDefaultAllowsMinimum() {
        byte[] data = new byte[(int) MIN]
        for (CompressionAlgorithm alg : ALGS) {
            assertArrayEquals data, DecompressionLimit.DEFAULT.decompress(alg, compress(alg, data))
        }
    }

    @Test
    void testDefaultRejectsHighlyCompressedBytes() {
        for (CompressionAlgorithm alg : ALGS) {
            byte[] compressed = compress(alg, new byte[(int) (MIN + 1)])
            assertExceeded(MIN) { DecompressionLimit.DEFAULT.decompress(alg, compressed) }
        }
    }

    @Test
    void testDefaultRejectsHighlyCompressedStream() {
        for (CompressionAlgorithm alg : ALGS) {
            byte[] compressed = compress(alg, new byte[8 * 1024 * 1024])
            InputStream is = DecompressionLimit.DEFAULT.decompress(alg, Streams.of(compressed))
            assertExceeded(MIN) { Streams.bytes(is, 'read') }
            assertExceeded(MIN) { is.read() }
            assertExceeded(MIN) { is.skip(1) }
        }
    }

    @Test
    void testDefaultAllowsTenTimesCompressedSize() {
        Random random = new Random(1)
        byte[] data = new byte[(int) (MIN * 2)]
        random.nextBytes(data) // incompressible: decompressed size is about the compressed size
        for (CompressionAlgorithm alg : ALGS) {
            assertArrayEquals data, DecompressionLimit.DEFAULT.decompress(alg, compress(alg, data))
        }
    }

    @Test
    void testFixedLimit() {
        def limit = DecompressionLimit.of(100)
        for (CompressionAlgorithm alg : ALGS) {
            assertArrayEquals new byte[100], limit.decompress(alg, compress(alg, new byte[100]))
            assertExceeded(100) { limit.decompress(alg, compress(alg, new byte[101])) }
        }
    }

    @Test
    void testFixedLimitAboveDefault() {
        byte[] data = new byte[(int) (MIN * 4)]
        def limit = DecompressionLimit.of(MIN * 4)
        for (CompressionAlgorithm alg : ALGS) {
            assertArrayEquals data, limit.decompress(alg, compress(alg, data))
        }
    }

    @Test
    void testUnlimited() {
        byte[] data = new byte[(int) (MIN * 4)]
        def limit = DecompressionLimit.of(0)
        for (CompressionAlgorithm alg : ALGS) {
            assertArrayEquals data, limit.decompress(alg, compress(alg, data))
            assertArrayEquals data, Streams.bytes(limit.decompress(alg, Streams.of(compress(alg, data))), 'read')
        }
    }

    @Test
    void testMarkResetNotSupported() {
        InputStream is = DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.DEF, Streams.of(compress(Jwts.ZIP.DEF, new byte[10])))
        assertFalse is.markSupported()
        is.mark(1)
        try {
            is.reset()
            fail()
        } catch (IOException expected) {
            assertEquals 'mark/reset not supported', expected.getMessage()
        }
    }

    @Test
    void testDeflateBackCompatFallbackIsLimited() {
        ByteArrayOutputStream baos = new ByteArrayOutputStream()
        DeflaterOutputStream dos = new DeflaterOutputStream(baos, new Deflater(Deflater.BEST_COMPRESSION), 512, true)
        dos.write(new byte[(int) (MIN * 4)])
        dos.flush() // sync flush without finish: only the 0.10.6 back-compat logic can read it
        byte[] compressed = baos.toByteArray()
        assertExceeded(MIN) { DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.DEF, compressed) }
        assertArrayEquals new byte[(int) (MIN * 4)], DecompressionLimit.of(0).decompress(Jwts.ZIP.DEF, compressed)
    }

    @Test
    void testInvalidCompressedBytes() {
        try {
            DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.GZIP, 'not gzip'.getBytes('UTF-8'))
            fail()
        } catch (CompressionException expected) {
            assertTrue expected.getMessage().startsWith('Decompression failed.')
        }
    }

    @Test
    void testSingleByteReadAndSkipWithinLimit() {
        InputStream is = DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.DEF, Streams.of(compress(Jwts.ZIP.DEF, new byte[3])))
        assertEquals 0, is.read()
        assertEquals 1L, is.skip(1)
        assertEquals 0, is.read()
        assertEquals Streams.EOF, is.read()
    }

    @Test
    void testInvalidDeflateBytes() {
        try {
            DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.DEF, 'not deflate'.getBytes('UTF-8'))
            fail()
        } catch (CompressionException expected) {
            assertTrue expected.getMessage().startsWith('Decompression failed.')
        }
    }

    @Test
    void testTruncatedGzipBytes() {
        byte[] compressed = compress(Jwts.ZIP.GZIP, new byte[1000])
        byte[] truncated = Arrays.copyOf(compressed, compressed.length - 10)
        try {
            DecompressionLimit.DEFAULT.decompress(Jwts.ZIP.GZIP, truncated)
            fail()
        } catch (CompressionException expected) {
            assertTrue expected.getMessage().startsWith('Decompression failed.')
        }
    }

    @Test
    void testDeflateBackCompatLimit() {
        def alg = new DeflateCompressionAlgorithm()
        byte[] compressed = alg.compress(new byte[1000])
        assertArrayEquals new byte[1000], alg.doDecompressBackCompat(compressed, 1000)
        assertExceeded(999) { alg.doDecompressBackCompat(compressed, 999) }
    }

    @Test
    void testDeflateBackCompatPublicApiUnchanged() {
        def alg = new DeflateCompressionAlgorithm()
        byte[] data = new byte[(int) (MIN * 4)]
        assertArrayEquals data, alg.doDecompressBackCompat(alg.compress(data))
        assertArrayEquals data, alg.decompress(alg.compress(data))
    }
}

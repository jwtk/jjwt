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
package io.jsonwebtoken.impl

import io.jsonwebtoken.CompressionCodec
import io.jsonwebtoken.CompressionCodecResolver
import io.jsonwebtoken.CompressionException
import io.jsonwebtoken.Header
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.io.CompressionAlgorithm
import org.junit.Test

import java.security.KeyPair

import static org.junit.Assert.*

/**
 * @since 0.14.0
 */
class DefaultJwtParserDecompressionLimitTest {

    private static final int MIB = 1024 * 1024

    private static final KeyPair PAIR = Jwts.SIG.RS256.keyPair().build()

    private static final List<CompressionAlgorithm> ALGS = [Jwts.ZIP.DEF, Jwts.ZIP.GZIP]

    private static String jwe(byte[] content, CompressionAlgorithm alg) {
        // only the recipient's public key is needed to create this JWE
        return Jwts.builder().content(content).compressWith(alg)
                .encryptWith(PAIR.getPublic(), Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A128GCM).compact()
    }

    private static void assertExceeded(Closure c) {
        try {
            c.call()
            fail()
        } catch (CompressionException expected) {
            assertTrue expected.getMessage(), expected.getMessage().startsWith(
                    'Decompressed payload exceeds the maximum allowed size of 256000 bytes.')
        }
    }

    @Test
    void testJweDecompressionBombRejectedByDefault() {
        for (CompressionAlgorithm alg : ALGS) {
            String jwe = jwe(new byte[8 * MIB], alg)
            assertTrue jwe.length() < 64 * 1024
            assertExceeded { Jwts.parser().decryptWith(PAIR.getPrivate()).build().parseEncryptedContent(jwe) }
        }
    }

    @Test
    void testJweClaimsDecompressionBombRejectedByDefault() {
        String jwe = Jwts.builder().claim('data', 'a' * MIB).compressWith(Jwts.ZIP.DEF)
                .encryptWith(PAIR.getPublic(), Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A128GCM).compact()
        assertExceeded { Jwts.parser().decryptWith(PAIR.getPrivate()).build().parseEncryptedClaims(jwe) }
    }

    @Test
    void testJwsDecompressionBombRejectedByDefault() {
        def key = Jwts.SIG.HS256.key().build()
        String jws = Jwts.builder().content(new byte[8 * MIB]).compressWith(Jwts.ZIP.GZIP).signWith(key).compact()
        assertExceeded { Jwts.parser().verifyWith(key).build().parseSignedContent(jws) }
    }

    @Test
    void testJwsClaimsDecompressionBombRejectedByDefault() {
        def key = Jwts.SIG.HS256.key().build()
        for (CompressionAlgorithm alg : ALGS) {
            String jws = Jwts.builder().claim('data', 'a' * MIB).compressWith(alg).signWith(key).compact()
            assertExceeded { Jwts.parser().verifyWith(key).build().parseSignedClaims(jws) }
        }
    }

    @Test
    void testUnsecuredDecompressionBombRejectedByDefault() {
        for (CompressionAlgorithm alg : ALGS) {
            String jwt = Jwts.builder().content(new byte[8 * MIB]).compressWith(alg).compact()
            assertExceeded { Jwts.parser().unsecured().unsecuredDecompression().build().parse(jwt) }
        }
    }

    @Test
    void testCustomCompressionAlgorithmDecompressionBombRejectedByDefault() {
        CompressionAlgorithm custom = new CompressionAlgorithm() {
            @Override
            String getId() {
                return 'CUSTOM'
            }

            @Override
            OutputStream compress(OutputStream out) {
                return Jwts.ZIP.GZIP.compress(out)
            }

            @Override
            InputStream decompress(InputStream inputStream) {
                return Jwts.ZIP.GZIP.decompress(inputStream)
            }
        }
        String jwe = jwe(new byte[8 * MIB], custom)
        assertExceeded {
            Jwts.parser().decryptWith(PAIR.getPrivate()).zip().add(custom).and().build().parseEncryptedContent(jwe)
        }
    }

    @Test
    void testCompressionCodecResolverDecompressionBombRejectedByDefault() {
        for (CompressionAlgorithm alg : ALGS) {
            String jwe = jwe(new byte[8 * MIB], alg)
            CompressionCodecResolver resolver = new CompressionCodecResolver() {
                @Override
                CompressionCodec resolveCompressionCodec(Header header) throws CompressionException {
                    return (CompressionCodec) alg
                }
            }
            assertExceeded {
                Jwts.parser().decryptWith(PAIR.getPrivate()).setCompressionCodecResolver(resolver).build()
                        .parseEncryptedContent(jwe)
            }
        }
    }

    @Test
    void testCompressedJweWithinDefaultLimit() {
        for (CompressionAlgorithm alg : ALGS) {
            String jwe = Jwts.builder().subject('alice').claim('data', 'x' * 10000).compressWith(alg)
                    .encryptWith(PAIR.getPublic(), Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A128GCM).compact()
            def claims = Jwts.parser().decryptWith(PAIR.getPrivate()).build().parseEncryptedClaims(jwe).getPayload()
            assertEquals 'alice', claims.getSubject()
            assertEquals 10000, ((String) claims.get('data')).length()
        }
    }

    @Test
    void testConfiguredLimit() {
        byte[] content = new byte[2 * MIB]
        for (CompressionAlgorithm alg : ALGS) {
            String jwe = jwe(content, alg)
            def parser = Jwts.parser().decryptWith(PAIR.getPrivate()).maxDecompressedSize(2 * MIB).build()
            assertArrayEquals content, parser.parseEncryptedContent(jwe).getPayload()
            try {
                Jwts.parser().decryptWith(PAIR.getPrivate()).maxDecompressedSize(2 * MIB - 1).build()
                        .parseEncryptedContent(jwe)
                fail()
            } catch (CompressionException expected) {
                assertTrue expected.getMessage().startsWith(
                        "Decompressed payload exceeds the maximum allowed size of ${2 * MIB - 1} bytes.")
            }
        }
    }

    @Test
    void testLimitDisabled() {
        byte[] content = new byte[8 * MIB]
        for (CompressionAlgorithm alg : ALGS) {
            def parser = Jwts.parser().decryptWith(PAIR.getPrivate()).maxDecompressedSize(0).build()
            assertArrayEquals content, parser.parseEncryptedContent(jwe(content, alg)).getPayload()
        }
    }
}

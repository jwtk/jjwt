/*
 * Copyright (C) 2014 jsonwebtoken.io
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
package io.jsonwebtoken.io

import io.jsonwebtoken.lang.Strings
import org.junit.Test

import static org.junit.Assert.assertArrayEquals
import static org.junit.Assert.assertEquals

class Base64DecoderTest {

    @Test(expected = IllegalArgumentException)
    void testDecodeWithNullArgument() {
        new Base64Decoder().decode(null)
    }

    @Test
    void decode() {
        String encoded = 'SGVsbG8g5LiW55WM' // Hello 世界
        byte[] bytes = new Base64Decoder().decode(encoded)
        String result = new String(bytes, Strings.UTF_8)
        assertEquals 'Hello 世界', result
    }

    private static void assertRejected(Decoder<CharSequence, byte[]> decoder, String s) {
        try {
            decoder.decode(s)
            org.junit.Assert.fail("Expected DecodingException for '${s}'")
        } catch (DecodingException expected) {
        }
    }

    @Test
    void lenientDecoderStillIgnoresLeadingAndTrailingIllegalChars() {
        // documents the (unchanged) default behavior described in the README
        assertEquals 'Hello', new String(Decoders.BASE64URL.decode('{SGVsbG8]'), Strings.UTF_8)
        assertEquals 'Hello', new String(Decoders.BASE64.decode(' SGVsbG8= \r\n'), Strings.UTF_8)
    }

    @Test
    void strictDecodesValidInput() {
        assertEquals 'Hello 世界', new String(Decoders.BASE64URL_STRICT.decode('SGVsbG8g5LiW55WM'), Strings.UTF_8)
        assertEquals 'Hello', new String(Decoders.BASE64URL_STRICT.decode('SGVsbG8'), Strings.UTF_8)   // unpadded
        assertEquals 'Hello', new String(Decoders.BASE64URL_STRICT.decode('SGVsbG8='), Strings.UTF_8)  // padded
        assertEquals 'a', new String(Decoders.BASE64URL_STRICT.decode('YQ=='), Strings.UTF_8)
        assertEquals 0, Decoders.BASE64URL_STRICT.decode('').length
        byte[] all = (0..255).collect { (byte) it } as byte[]
        assertArrayEquals all, Decoders.BASE64URL_STRICT.decode(Encoders.BASE64URL.encode(all))
        assertArrayEquals all, Decoders.BASE64_STRICT.decode(Encoders.BASE64.encode(all))
    }

    @Test
    void strictRejectsLeadingTrailingAndEmbeddedIllegalChars() {
        for (def d : [Decoders.BASE64URL_STRICT, Decoders.BASE64_STRICT]) {
            assertRejected d, '{SGVsbG8'
            assertRejected d, 'SGVsbG8]'
            assertRejected d, ' SGVsbG8'
            assertRejected d, 'SGVsbG8 '
            assertRejected d, 'SGVs\nbG8'
            assertRejected d, 'SGVs bG8'
            assertRejected d, 'SGVsbG8\r\n'
            assertRejected d, 'SGVs\u00e9bG8'     // non-ASCII
            assertRejected d, 'SGVs\u0100bG8'     // char above the lookup table range
        }
    }

    @Test
    void strictRejectsWrongAlphabet() {
        assertRejected Decoders.BASE64URL_STRICT, 'ab+/'
        assertRejected Decoders.BASE64_STRICT, 'ab-_'
    }

    @Test
    void strictRejectsMalformedPadding() {
        assertRejected Decoders.BASE64URL_STRICT, 'YQ==='     // too much padding
        assertRejected Decoders.BASE64URL_STRICT, 'YQ=Q'      // '=' not at the end
        assertRejected Decoders.BASE64URL_STRICT, '=YQ='
        assertRejected Decoders.BASE64URL_STRICT, 'Y='        // padded but not a multiple of 4
        assertRejected Decoders.BASE64URL_STRICT, '===='
        assertRejected Decoders.BASE64URL_STRICT, '='
    }

    @Test
    void strictRejectsImpossibleLength() {
        assertRejected Decoders.BASE64URL_STRICT, 'Y'         // 1 dangling char can't encode a byte
        assertRejected Decoders.BASE64URL_STRICT, 'SGVsbG8gY' // 4n+1
    }
}

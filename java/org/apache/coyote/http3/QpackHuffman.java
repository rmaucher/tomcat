/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote.http3;

import java.nio.ByteBuffer;

import org.apache.coyote.http2.HPackHuffman;
import org.apache.coyote.http2.HpackException;
import org.apache.tomcat.util.res.StringManager;


/**
 * Decoding of QPACK Huffman-coded string literals. Per RFC 9204
 * Section 4.1.2, QPACK uses the Huffman code defined in Appendix B of
 * RFC 7541 (the HPACK Huffman code) unmodified, so the decoding itself is
 * shared with HTTP/2's {@link HPackHuffman}. This class adapts the HTTP/2
 * exception type to the QPACK one.
 * <p>
 * Decode-only: a decoder must handle Huffman-coded input (it is optional
 * for a sender to use it), while this connector's response encoder always
 * emits non-Huffman literals ({@code QpackEncoder} writes the H bit as
 * {@code 0}), so no encoder is needed here.
 * </p>
 */
final class QpackHuffman {

    private static final StringManager sm = StringManager.getManager(QpackHuffman.class);

    private QpackHuffman() {
        // Hide default constructor
    }


    /**
     * Decodes a QPACK Huffman-encoded string. This validates only the Huffman
     * coding itself (EOS symbol, padding and prefix errors). Treating those
     * errors as failures and failing the connection is this
     * implementation's conservative choice: RFC 9204 does not mandate the
     * scoping. The error code is context-specific: field-section failures use
     * H3_QPACK_DECOMPRESSION_FAILED (RFC 9204 Section 6, registered in Section
     * 8.3), while encoder-stream instruction literal failures use
     * H3_QPACK_ENCODER_STREAM_ERROR (RFC 9204 Sections 6 and 8.3). Huffman
     * coding itself is defined by RFC 9204 Section 4.1.2 and RFC 7541
     * Section 5.2; decoder-stream instructions contain no string literals.
     * HTTP message-level
     * syntax of the decoded characters is deliberately not checked here:
     * field lines are classified as malformed messages (stream error of
     * type H3_MESSAGE_ERROR) by the message layer
     * ({@code Http3Processor.emitHeader}) independently of how the literal
     * was encoded, and RFC 9204 Section 3.2 places no character-level
     * restriction on dynamic table insertions.
     *
     * @param data The byte buffer; it must contain at least {@code length}
     *             bytes
     * @param length The number of bytes to decode
     * @param target The target StringBuilder
     * @throws QpackException If the Huffman coding is invalid or the buffer
     *                        does not contain {@code length} bytes
     */
    public static void decode(ByteBuffer data, int length, StringBuilder target)
            throws QpackException {
        if (length < 0 || data.remaining() < length) {
            throw new QpackException(sm.getString("qpack.huffmanInputTooShort",
                    Integer.valueOf(length),
                    Integer.valueOf(data.remaining())));
        }
        int start = data.position();
        try {
            HPackHuffman.decode(data, length, target);
        } catch (HpackException e) {
            // HPackHuffman.decode() consumes the literal's bytes while walking
            // the tree and only validates EOS/padding at the end. Restore the
            // caller's position so a failure leaves the buffer untouched,
            // matching the incomplete-input rewind contract of the QPACK
            // decoder.
            data.position(start);
            throw new QpackException(sm.getString("qpack.huffmanDecodingFailed",
                    e.getMessage()), e);
        }
    }
}

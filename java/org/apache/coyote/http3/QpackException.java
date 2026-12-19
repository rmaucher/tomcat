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

import java.io.Serial;


/**
 * Thrown when a QPACK decoding error occurs, including errors interpreting
 * instructions received on the peer's QPACK encoder or decoder stream.
 * <p>
 * Every {@code QpackException} other than {@link QpackBlockedException},
 * {@link QpackValueTooLargeException} and its subclass
 * {@link QpackIntegerEncodingLimitException} is treated by this connector as
 * a <em>fatal</em> connection error because the {@link QpackDecoder} is
 * shared by all streams of a connection. For invalid references, invalid
 * static indexes, impossible Encoded Insert Counts and encoder/decoder-stream
 * instruction errors, RFC 9204 requires the affected connection to be failed;
 * for Huffman decoding failures the connection failure is this
 * implementation's conservative choice, as noted below:
 * </p>
 * <ul>
 * <li>Field section errors (invalid reference per Section 2.2.3, invalid
 * static table index per Section 3.1, impossible Encoded Insert Count per
 * Section 4.5.1.1): connection error
 * {@code H3_QPACK_DECOMPRESSION_FAILED} (0x0200). Huffman decode failures
 * are treated as connection errors by this implementation; RFC 9204 does not
 * mandate that scoping, so the choice is conservative rather than required.</li>
 * <li>Encoder stream instruction errors: connection error
 * {@code H3_QPACK_ENCODER_STREAM_ERROR} (0x0201).</li>
 * <li>Decoder stream instruction errors: connection error
 * {@code H3_QPACK_DECODER_STREAM_ERROR} (0x0202).</li>
 * </ul>
 * <p>
 * The cases that are <em>not</em> fatal connection errors are signaled
 * differently:
 * </p>
 * <ul>
 * <li>Blocked streams (field section requires entries not yet inserted,
 * RFC 9204 Sections 2.2.1 and 2.1.2): {@link QpackBlockedException}. When
 * blocking is enabled, the caller first blocks the stream waiting for the
 * required inserts, bounded by {@code qpackBlockedStreamTimeoutMs} and the
 * per-connection blocked-stream slot allowance ({@code qpackBlockedStreams}),
 * and re-decodes the section once they have arrived; when blocking is disabled
 * (the default), the slot allowance is exhausted, the wait times out, or the
 * section blocks again, the caller maps it to a connection error of type
 * {@code H3_QPACK_DECOMPRESSION_FAILED}.</li>
 * <li>Oversize decode values (an integer or string larger than this
 * implementation can decode, RFC 9204 Section 7.4):
 * {@link QpackValueTooLargeException} - a <em>stream</em> error of type
 * {@code QPACK_DECOMPRESSION_FAILED} when met on a request stream, still
 * a connection error of the appropriate type on the encoder or decoder
 * stream.</li>
 * <li>Size/count violations on a request-stream field section: the applicable
 * limits are the advertised {@code max_field_section_size} (RFC 9114 Section
 * 7.2.4.1) and {@code AbstractProtocol.maxHeaderCount} for request header
 * sections, and {@code AbstractHttp3Protocol.maxTrailerSize} /
 * {@code maxTrailerCount} (negative disables the check) for trailer sections.
 * The decoder throws {@link Http3Exception} with {@code H3_MESSAGE_ERROR} -
 * fail only the affected stream. RFC 9114 Section 4.2.2 describes header-size
 * constraints and permits an HTTP 431 response; the {@code H3_MESSAGE_ERROR}
 * stream-reset classification is Tomcat's local policy under RFC 9114 Section
 * 4.1.2's malformed-message rule.</li>
 * </ul>
 */
public class QpackException extends Exception {

    @Serial
    private static final long serialVersionUID = 1L;


    /**
     * Constructs a new QPACK exception with the given message.
     *
     * @param msg The detail message
     */
    public QpackException(String msg) {
        super(msg);
    }


    /**
     * Constructs a new QPACK exception with the given message and cause.
     *
     * @param msg The detail message
     * @param cause The cause of this exception
     */
    public QpackException(String msg, Throwable cause) {
        super(msg, cause);
    }
}

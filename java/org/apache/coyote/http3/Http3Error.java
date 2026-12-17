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

/**
 * HTTP/3 error codes from the "HTTP/3 Error Codes" registry.
 *
 * <p>The same set of codes is used for both connection errors (signalled
 * via QUIC {@code CONNECTION_CLOSE}) and stream errors (signalled via QUIC
 * {@code RESET_STREAM}, or {@code STOP_SENDING} when aborting reading of a
 * stream), per RFC 9114 Section 8.1. Which context a given code is used in is
 * determined by the condition that triggered it (see the individual RFC
 * sections); {@link #isStreamError()} identifies the code whose base
 * {@code Http3Exception} dispatch is stream-scoped (currently
 * {@code H3_MESSAGE_ERROR}), while other stream-reset paths bypass it and are
 * documented on that method.
 *
 * <ul>
 * <li>0x0100-0x0110: defined in RFC 9114 Section 8.1</li>
 * <li>0x0200-0x0202: defined in RFC 9204 Section 6, registered in
 *     RFC 9204 Section 8.3 (QPACK)</li>
 * <li>0x33: H3_DATAGRAM_ERROR, defined in RFC 9297 and registered in the
 *     HTTP/3 error-code registry; not mirrored here because the datagram
 *     extension is not implemented</li>
 * </ul>
 */
/*
 * Full RFC 9114 / RFC 9204 error-code registry mirror (the RFC 9297
 * H3_DATAGRAM_ERROR code is deliberately omitted because the datagram
 * extension is not implemented). H3_GENERAL_PROTOCOL_ERROR,
 * H3_CONNECT_ERROR and H3_VERSION_FALLBACK are currently not emitted by this
 * implementation but are retained for registry completeness (H3_CONNECT_ERROR
 * would apply to failures of the TCP connection underlying a CONNECT tunnel,
 * which this connector does not establish or signal).
 */
public enum Http3Error {
    // @formatter:off
    // RFC 9114 Section 8.1 - HTTP/3 Error Codes
    /** No error; the connection or stream closed without an error. */
    H3_NO_ERROR                    (0x100),
    /** A general protocol error not covered by a more specific code. */
    H3_GENERAL_PROTOCOL_ERROR      (0x101),
    /** An internal error occurred. */
    H3_INTERNAL_ERROR              (0x102),
    /** A stream was created that cannot be created. */
    H3_STREAM_CREATION_ERROR       (0x103),
    /** A critical stream was closed. */
    H3_CLOSED_CRITICAL_STREAM      (0x104),
    /** A frame was received in a context where it is not allowed. */
    H3_FRAME_UNEXPECTED            (0x105),
    /** A frame was malformed or otherwise invalid. */
    H3_FRAME_ERROR                 (0x106),
    /** The endpoint detected excessive load. */
    H3_EXCESSIVE_LOAD              (0x107),
    /** An identifier was used incorrectly. */
    H3_ID_ERROR                    (0x108),
    /** A SETTINGS frame contained invalid values. */
    H3_SETTINGS_ERROR              (0x109),
    /** No SETTINGS frame was received at the start of the control stream. */
    H3_MISSING_SETTINGS            (0x10a),
    /** A server rejected a request without processing it. */
    H3_REQUEST_REJECTED            (0x10b),
    /** A request or response was cancelled. */
    H3_REQUEST_CANCELLED           (0x10c),
    /** A request stream ended before a complete message was sent. */
    H3_REQUEST_INCOMPLETE          (0x10d),
    /** A malformed message was received. */
    H3_MESSAGE_ERROR               (0x10e),
    /** A TCP connection used by a CONNECT request failed. */
    H3_CONNECT_ERROR               (0x10f),
    /** The requested operation cannot be served over HTTP/3. */
    H3_VERSION_FALLBACK            (0x110),
    // RFC 9204 Section 8.3 - QPACK Error Codes
    /** QPACK decompression failed. */
    H3_QPACK_DECOMPRESSION_FAILED  (0x200),
    /** An error occurred on the QPACK encoder stream. */
    H3_QPACK_ENCODER_STREAM_ERROR  (0x201),
    /** An error occurred on the QPACK decoder stream. */
    H3_QPACK_DECODER_STREAM_ERROR  (0x202);
    // @formatter:on

    private final long code;

    Http3Error(long code) {
        this.code = code;
    }


    long getCode() {
        return code;
    }


    /**
     * Returns whether a base {@link Http3Exception} carrying this code is
     * stream-scoped (emitted as a QUIC {@code RESET_STREAM}) rather than a
     * connection error. Only {@link #H3_MESSAGE_ERROR} is classified here. The
     * other stream-scoped resets this implementation emits bypass this method:
     * {@link #H3_REQUEST_INCOMPLETE}, {@link #H3_REQUEST_REJECTED},
     * {@link #H3_REQUEST_CANCELLED}, {@link #H3_QPACK_DECOMPRESSION_FAILED}
     * (for a truncated field section or an implementation-limit integer
     * encoding) and the stream-scoped uses of {@link #H3_FRAME_ERROR} are
     * emitted directly through {@code Http3StreamException} or
     * {@code handleStreamError()}. {@link #H3_REQUEST_REJECTED} is also
     * emitted by the transport-level stream-rejection path (the concurrent
     * stream-limit rejection, using
     * {@code AbstractHttp3Protocol.getStreamRejectErrorCode()} in the
     * accept/dispatch code of every backend), which bypasses both of those
     * mechanisms as well.
     * <p>
     * {@link #H3_FRAME_ERROR} is deliberately not classified here because it
     * has both scopes: a truncated final frame is a connection error (emitted
     * through {@code failConnection()} / {@code handleIncompleteFramePayload()}),
     * while an oversized frame that exceeds this receiver's local buffering
     * limit resets only the request stream and is wrapped in an
     * {@code Http3StreamException}. The classification below therefore
     * describes only whether the base-exception dispatch treats the code as
     * stream-scoped; it is not a statement that the code itself is always a
     * stream error.
     * <p>
     * Maintenance note: this list is kept in sync by hand. If a new
     * stream-scoped code can reach the base-exception dispatch, update both
     * {@link #isStreamError()} and this javadoc together.
     *
     * @return {@code true} if the base-exception dispatch treats this code as
     *         stream-scoped
     */
    boolean isStreamError() {
        return this == H3_MESSAGE_ERROR;
    }
}

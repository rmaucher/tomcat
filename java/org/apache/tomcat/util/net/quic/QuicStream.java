/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net.quic;

import java.nio.ByteBuffer;

/**
 * The QUIC transport view of a single QUIC stream.
 * <p>
 * QUIC multiplexes the data of an application protocol over one transport
 * connection, so the stream is the unit of I/O the application protocol
 * works with. Every stream normally belongs to a parent
 * {@link QuicConnection}, though the OpenSSL wrapper additionally supports
 * defensive construction without one (and a test double returns null), so
 * callers must null-check {@link #getConnection()}. A stream is readable,
 * writable or both, depending on
 * how it was created and by which peer (RFC 9000 Section 2).
 * <p>
 * This interface is part of the QUIC abstraction in this package that the
 * application protocol implementation (HTTP/3 in practice) depends on. The
 * concrete transport implementation is provided in a separate package (the
 * OpenSSL QUIC implementation in {@code org.apache.tomcat.util.net.quic.openssl},
 * the Cloudflare quiche implementation in
 * {@code org.apache.tomcat.util.net.quic.quiche}, or the ngtcp2 implementation
 * in {@code org.apache.tomcat.util.net.quic.ngtcp2}) and must not be
 * referenced by application protocol code.
 * <p>
 * Implementations must use identity semantics (must not override
 * {@code equals()} or {@code hashCode()}) so a wrapper object can be stored
 * in identity-keyed maps for the lifetime of its stream.
 */
public interface QuicStream {

    /**
     * The state of the read side of a QUIC stream, based on RFC 9000 Section
     * 3.2 and extended with local transport states: {@link #RESET_LOCAL} (the
     * read direction was aborted or shut down locally, for example via
     * {@code STOP_SENDING} or an equivalent read shutdown) and
     * {@link #CONN_CLOSED} (the owning connection is gone).
     */
    enum ReadState {
        /**
         * The stream can be read from; more data may or may not be buffered.
         */
        OK,
        /**
         * All stream data has been received and the peer has signalled the
         * end of the stream.
         */
        FINISHED,
        /**
         * The read side was reset locally (e.g. the application aborted the
         * read direction); further data will never be delivered.
         */
        RESET_LOCAL,
        /**
         * The peer reset the read side; any data received before the reset
         * may still be available.
         */
        RESET_REMOTE,
        /**
         * The owning connection is closed, so the stream can never progress.
         */
        CONN_CLOSED
    }


    /**
     * Returns the QUIC stream identifier assigned by the transport
     * (RFC 9000 Section 2.1).
     *
     * @return The stream ID
     */
    long getStreamId();


    /**
     * Returns the connection this stream belongs to.
     *
     * @return The parent QUIC connection, or {@code null} when the stream
     *         was defensively constructed without one (the OpenSSL wrapper
     *         supports this, and a test double returns null); callers must
     *         null-check the result
     */
    QuicConnection getConnection();


    /**
     * Returns the current state of the read side of the stream. The state is
     * updated by the transport as it observes state transitions.
     *
     * @return The current read state, never {@code null}
     */
    ReadState getReadState();


    /**
     * Returns whether release of this stream has been claimed/tombstoned.
     * Operations against a freed stream are undefined; code paths that may
     * race with stream teardown must check this first and fail fast.
     * Implementations must make the transition to freed and the native release
     * mutually exclusive, but the check is advisory: a {@code false} read does
     * not guarantee that the stream stays alive for the duration of the
     * subsequent operation, and a post-check failure must be treated as fatal
     * rather than retried. A {@code true} result guarantees callers must not
     * use the stream, but a failed native release (implementation-specific)
     * may leave the flag true while the native object is retained; such
     * implementations must record the failure separately and keep the owning
     * connection retained.
     *
     * @return {@code true} if release of the stream has been claimed, so the
     *         stream must not be used
     */
    boolean isFreed();


    /**
     * Returns whether this stream wrapper was created for a late readable
     * edge on a request that already completed. Such a dispatch carries no
     * new request and must be closed without protocol processing.
     * <p>
     * Transports whose event delivery cannot re-fire an edge for a finalised
     * stream (edge-driven poll sets with deregistration, or a read shutdown
     * that removes the stream from the readable set) may always return
     * {@code false}; a transport that can re-fire such an edge must mark the
     * wrapper so the protocol layer can close it without protocol
     * processing.
     *
     * @return {@code true} if this is a late duplicate edge
     */
    default boolean isLateDuplicate() {
        return false;
    }


    /**
     * Returns the data the transport has queued as pending to be written on
     * this stream in read mode, or {@code null} when no data is pending. The
     * pending bytes are {@code [position, limit)}. The buffer is owned by the
     * transport; readers must not leave its position, limit, mark or contents
     * mutated, because the transport still has to send exactly the bytes in
     * {@code [position, limit)}. Non-mutating reads use absolute
     * {@code get(int)} (or a {@code duplicate()} view for bulk copies),
     * {@code remaining()} and {@code hasRemaining()}. A relative {@code get()}
     * advances {@code position} and must not be left changed by protocol
     * callers; transport-internal code that saves and restores the position
     * must do so only on the thread that owns the buffer. Consuming bytes is
     * done by the transport's write path, not by the caller. The buffer is the
     * transport's live object: its position/limit may change between calls and
     * callers must not cache the reference across a write. The transport must
     * guarantee visibility for every thread that consumes the reference:
     * ngtcp2 and quiche use a volatile field; the OpenSSL transport publishes
     * it on the poll thread, consumes it there, and any stop-thread access is
     * serialized by the poll-thread join (there is no executor-worker
     * publication path for it).
     *
     * @return The pending write data in read mode, or {@code null} when no
     *         data is pending
     */
    ByteBuffer getWriteBuffer();
}
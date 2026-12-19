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
 * The QUIC transport view of a QUIC connection.
 * <p>
 * This interface is part of the QUIC abstraction in this package that the
 * application protocol implementation (HTTP/3 in practice) depends on. The
 * concrete transport implementation is provided in a separate package (the
 * OpenSSL QUIC implementation in
 * {@code org.apache.tomcat.util.net.quic.openssl}, the Cloudflare quiche
 * implementation in {@code org.apache.tomcat.util.net.quic.quiche} or the
 * ngtcp2 implementation in {@code org.apache.tomcat.util.net.quic.ngtcp2})
 * and
 * must not be referenced by application protocol code.
 * <p>
 * Implementations must use identity semantics (must not override
 * {@code equals()} or {@code hashCode()}): one wrapper object represents one
 * QUIC connection for its whole lifetime, so the wrapper can be used as the
 * key of identity-based per-connection maps.
 */
public interface QuicConnection {

    /**
     * Returns the application protocol connection manager registered for
     * this connection. The application protocol registers its manager when
     * the transport accepts the connection, so it is available to all code
     * that operates on the connection afterwards.
     *
     * @return The connection manager for this connection, or {@code null} if
     *         none is registered
     */
    QuicConnectionManager getQuicConnectionManager();


    /**
     * Returns the transport's per-stream re-assembly window: the maximum
     * number of bytes the endpoint will retain for a client-initiated
     * unidirectional stream and can make available in one read-buffer
     * capacity. Application protocols that parse length-prefixed frames on
     * such streams use this as the upper bound when deciding whether a
     * declared frame length can ever be re-assembled (for HTTP/3, the
     * control stream's known-frame limit).
     * <p>
     * Transports that always allocate the full read buffer for such a stream
     * return that effective read buffer size (including any transport-specific
     * minimum floor, which may exceed the raw configured property value). A
     * transport that starts with a smaller buffer and grows it on demand must
     * still return the grown window,
     * because the buffer grows to it once full; callers compare against the
     * larger of this value and the current buffer capacity.
     *
     * @return The re-assembly window in bytes, or 0 if the transport cannot
     *         provide one (callers then fall back to the current buffer
     *         capacity)
     */
    default int getReadBufferSize() {
        return 0;
    }


    /**
     * Records whether this connection has protocol data pending emission that
     * the transport's periodic flush must pick up (for HTTP/3: QPACK decoder
     * instructions queued from worker/protocol threads, emitted on the
     * transport thread). A mark that arrives after the connection has been
     * torn down is ignored by the OpenSSL and quiche wrappers; ngtcp2
     * compensates endpoint-side. Implementations that do not run a
     * protocol-data flush may keep the default no-op.
     *
     * @param pending {@code true} when data was queued, {@code false} once
     *                the flush has drained it
     */
    default void setProtocolDataPending(boolean pending) {
        // No pending-data tracking by default
    }


    /**
     * Returns whether protocol data is pending emission on this connection
     * (see {@link #setProtocolDataPending(boolean)}).
     *
     * @return {@code true} if a flush is pending
     */
    default boolean isProtocolDataPending() {
        return false;
    }


    /**
     * Returns the server name the peer requested for this connection
     * (TLS SNI, defined by RFC 6066 Section 3; RFC 9001 does not define it).
     * An empty string is returned both when
     * the peer sent no server name and when the value could not be obtained;
     * the two cases cannot be distinguished here, so callers must treat an
     * empty result as "no usable server name". Implementations sanitize the
     * client-controlled value: a malformed name (out-of-range length, control
     * or non-ASCII characters) is reported as an empty string by this method.
     * That report does not define handshake policy: transports may reject a
     * malformed SNI fail-closed during the handshake (the OpenSSL transport
     * does) instead of proceeding as if no SNI was sent. Implementations
     * normalize returned host names to lower case.
     *
     * @return The requested host name in lower case, or an empty string if
     *         none was sent, the value could not be determined, or it was
     *         malformed; never {@code null}
     */
    String getSniHostName();


    /**
     * Returns a stable identifier for this QUIC connection, suitable for the
     * Servlet {@code ServletConnection.getProtocolConnectionId()} contract.
     * <p>
     * Transports that expose the QUIC wire connection ID return it in
     * lowercase hexadecimal form. A transport whose public API does not
     * expose the wire connection ID may return a stable, transport-specific
     * opaque identifier instead; an identifier, when returned, must identify
     * the connection for its lifetime. A transport that can provide no
     * identifier returns an empty string, and callers must treat an empty
     * string as "no identifier available" rather than as an identifier.
     *
     * @return The connection identifier, possibly empty for a transport that
     *         can provide none; never {@code null}
     */
    default String getConnectionId() {
        return "";
    }


    /**
     * Signals a fatal connection error for this connection (RFC 9000
     * Section 19.19): the transport sends a {@code CONNECTION_CLOSE} frame
     * carrying the given error code and tears the connection down.
     * <p>
     * The native teardown performed by this explicit failure path must run
     * on the transport thread. Transports that are not called from their
     * transport thread hop the teardown there and may block the caller until
     * the hop completes (the SSL/Panama implementation waits for the poll
     * loop up to its hop timeout and then marks the connection closed), so
     * this method is not guaranteed to return immediately. The
     * reachability-based fallback that releases a native connection when its
     * wrapper becomes unreachable without an explicit failure or close is
     * transport-specific: the OpenSSL transport queues the connection free to
     * its poll thread (as it does for streams), while the quiche and ngtcp2
     * transports release the object directly from the Cleaner thread even
     * though their endpoints have poll threads (the poll loop is not needed
     * for a pure native free and the Cleaner may run on any thread).
     *
     * @param appErrorCode The application protocol error code carried in the
     *                     {@code CONNECTION_CLOSE} frame
     * @param reason       A diagnostic reason phrase
     */
    void failConnection(long appErrorCode, String reason);


    /**
     * Writes data on the given stream of this connection.
     * <p>
     * Must be called on the transport thread: writes to a native stream are
     * not thread-safe. The stop thread's shutdown-drain may call it after the
     * poll loop has stopped: all three backends can reach this method from
     * the stop thread's drain (the OpenSSL/quiche wrappers document the
     * extension directly, and the ngtcp2 stop drain reaches it through its
     * readable sweep and protocol-data flush). The bytes to write are taken
     * from {@code data}'s
     * current position to its limit; on return the position has advanced by
     * exactly the number of accepted bytes - the return value - which may
     * be a prefix of the buffer. A caller that retries must re-present the
     * remaining bytes unchanged (the accepted prefix is already in flight;
     * rebuilding the data from higher-level state would duplicate it).
     * <p>
     * A return value of {@code 0} means nothing was accepted and the write
     * should be retried later (e.g. once the peer's flow control allows it).
     * An implementation may also report {@code 0} while failing the
     * connection, so a {@code 0} return is not a guarantee that a later retry
     * will succeed. When the stream is in a terminal state that can never
     * accept the data, the transport consumes the buffer entirely and reports
     * every byte as accepted, so the caller drops its pending state instead
     * of retrying forever. A connection that has begun closing (a
     * {@code CONNECTION_CLOSE} has been queued) is terminal for writes as well:
     * transports consume the remaining buffer, advance its position to the
     * limit and return the remaining length without invoking a native send.
     * <p>
     * An implementation may throw an unchecked exception when the native write
     * fails. The buffer position is restored before the exception propagates,
     * so the queued data survives for a higher-level retry or teardown.
     * <p>
     * The stream must belong to this connection and must be the transport's own
     * {@link QuicStream} implementation: implementations may cast it to their
     * wrapper type and may rely on the stream's connection being this
     * connection.
     *
     * @param stream The stream to write to; must be a stream of this
     *               connection implemented by the same transport
     * @param data   The data to write, in read mode (from the current
     *               position to the limit); the position is advanced by the
     *               number of accepted bytes
     *
     * @return the number of bytes accepted by the stream
     *
     * @throws RuntimeException if the native write fails
     */
    int writeToStream(QuicStream stream, ByteBuffer data);
}
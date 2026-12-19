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
 * Tracks the application protocol state of a single QUIC connection and
 * supplies the protocol-specific data the QUIC endpoint needs to drive the
 * connection.
 * <p>
 * The QUIC transport must not depend on the application protocol package it
 * serves. The protocol provides an implementation of this interface (created
 * via {@link QuicProtocol#createQuicConnectionManager()}) and the endpoint
 * consumes it through here, keeping the dependency direction
 * protocol-to-QUIC.
 */
public interface QuicConnectionManager {

    /**
     * Called when a new QUIC connection is established.
     * <p>
     * Called once per connection on the explicit endpoint teardown/bootstrap
     * paths, paired with {@link #connectionClose(QuicConnection)}, and before
     * any stream or data for the connection is dispatched. A Cleaner-only
     * native release bypasses both hooks, as documented on
     * {@link #connectionClose(QuicConnection)}; implementations must
     * tolerate their state becoming unreachable without the close callback
     * and must not rely on {@code connectionClose()} for correctness of
     * externally reachable state. The transports invoke this hook on their
     * poll thread during connection bootstrap, after registering this manager
     * on the connection wrapper (the registration order is load-bearing: the
     * teardown path reaches {@link #connectionClose(QuicConnection)} through
     * the wrapper's manager reference) and before any stream is accepted or
     * dispatched. Implementations may rely on that registration order.
     * Implementations must only touch protocol state here (the native
     * connection is usable, but stream dispatch has not started). A throwing
     * implementation is treated as a connection-bootstrap failure: the
     * transport aborts the connection setup and tears the connection down
     * inline (so {@link #connectionClose(QuicConnection)} still runs), and
     * implementations must leave their state consistent before throwing.
     *
     * @param connection The QUIC connection wrapper
     */
    void connectionOpen(QuicConnection connection);


    /**
     * Called when a QUIC connection is closed.
     * <p>
     * Called once per connection (paired with
     * {@link #connectionOpen(QuicConnection)}) when the connection is torn
     * down on an explicit endpoint teardown/failure/stop path, possibly after
     * the native connection is no longer usable and from the thread performing
     * the teardown (poll thread or stop thread). The Cleaner-based
     * native-release paths bypass both hooks, so an implementation must
     * tolerate connection state becoming unreachable without a close callback
     * and must not rely on this hook to release externally reachable state.
     * Implementations must only release protocol state here and must not
     * touch the native QUIC connection.
     *
     * @param connection The QUIC connection wrapper
     */
    void connectionClose(QuicConnection connection);


    /**
     * Processes data read from a client-initiated unidirectional stream.
     * The stream is identified by the protocol-specific stream type the
     * sender wrote at the start of the stream, not by its stream ID. For
     * HTTP/3 this covers the client control stream and the QPACK encoder
     * and decoder streams; data on streams of unknown type is consumed and
     * discarded.
     * <p>
     * Buffer contract: {@code data} is presented in <em>read (flipped)
     * mode</em> - the buffered bytes to process are {@code [position, limit)}
     * (position is zero on entry), and the bytes between {@code limit} and the
     * capacity are not part of the current input. The implementation consumes
     * the bytes it understands with relative {@code get} operations, advancing
     * {@code position} past them, and MUST return with the buffer still in read
     * mode - it must not call {@code flip()}, {@code clear()} or {@code
     * compact()}. Any bytes the implementation does not consume are left
     * unread at {@code [position, limit)}; the caller compacts them back to the
     * start (restoring put mode) so a partial frame or instruction is
     * re-assembled with the bytes read on the next call. This applies equally
     * on a normal return and when an exception is thrown.
     * <p>
     * Threading contract: all three transports - OpenSSL, ngtcp2 and quiche -
     * invoke this inline on their poll thread (the measured cost of
     * protocol-only parsing is too small to justify dedicating a separate
     * thread). The ngtcp2 and quiche shutdown drains re-invoke it on the stop
     * thread after the poll thread has been joined; the OpenSSL shutdown drain
     * instead runs the queued protocol-data flush there. The implementation
     * must not assume it always runs on the poll thread, and MUST NOT touch
     * the native QUIC connection or
     * the poll set - it may only manipulate protocol state and the
     * protocol-specific decoder/encoder (whose own monitor serialises them
     * against worker threads). Any side effect that reaches the wire (for
     * HTTP/3, emitting QPACK decoder instructions) is queued here and flushed
     * by the caller on the poll thread, or on the stop thread during the
     * shutdown drain after poll-thread join (the OpenSSL drain invokes
     * {@link #flushPendingProtocolData(QuicConnection)} directly on the stop
     * thread).
     *
     * @param connection The QUIC connection
     * @param streamId   The stream ID
     * @param data       The data buffer, in read mode; the unconsumed tail
     *                   {@code [position, limit)} is retained by the caller for
     *                   the next read
     *
     * @throws Exception If a connection-level protocol error occurred. The
     *         connection must be failed, using
     *         {@link #getProtocolErrorCode(Throwable)} to determine the
     *         connection error code.
     */
    void processClientUniStreamData(QuicConnection connection, long streamId, ByteBuffer data)
            throws Exception;


    /**
     * Returns whether a client-initiated unidirectional stream has been
     * identified as an unknown type whose payload is being read and discarded
     * (RFC 9114 Section 9). All three endpoints use this to keep such a stream
     * on a small read buffer: its data is not retained, so the full re-assembly
     * window is not needed. The transports start client-uni read buffers small
     * and grow them to the effective read-buffer window when the protocol
     * still needs the data; when this hook becomes true, growth is skipped
     * (and OpenSSL/ngtcp2 shrink an already grown empty buffer back). The
     * default {@code false} keeps the path fully functional for protocols
     * that do not discard unknown streams.
     *
     * @param connection The QUIC connection
     * @param streamId   The client unidirectional stream identifier
     *
     * @return {@code true} if the stream is an unknown type being discarded
     */
    default boolean isClientUniStreamDiscarded(QuicConnection connection, long streamId) {
        return false;
    }


    /**
     * Returns the protocol-specific connection error code to use when a
     * critical client-initiated unidirectional stream terminates cleanly
     * (FIN) with data that the protocol parser retained as an incomplete
     * frame/instruction, or {@code 0} when the stream ended at a valid
     * boundary, was reset abruptly, or the protocol has no specific
     * truncated-stream error.
     * <p>
     * The endpoint uses this before mapping a terminal critical stream to the
     * generic "critical stream closed" error: RFC 9114 Section 7.1 requires a
     * truncated final frame on a cleanly terminated stream to be reported as
     * {@code H3_FRAME_ERROR}. For QPACK streams, RFC 9204 Section 4.2
     * mandates {@code H3_CLOSED_CRITICAL_STREAM} for the closure itself and
     * does not prescribe a truncation-specific error, so mapping a retained
     * partial QPACK instruction to the corresponding QPACK stream error is a
     * Tomcat-specific classification choice. Section 7.1 also states that
     * streams that terminate abruptly may be reset at any point in a frame,
     * so an abrupt reset must not be mapped to a frame/QPACK stream error;
     * the caller must pass {@code cleanFin=false} in that case and let the
     * critical-stream closure error apply.
     *
     * @param connection The QUIC connection
     * @param streamId   The client unidirectional stream identifier
     * @param partialRetained Whether the endpoint retained unconsumed bytes
     *                        from the last protocol parse
     * @param cleanFin Whether the stream ended cleanly (FIN) rather than
     *                 abruptly (reset/connection close). Truncated-frame
     *                 errors are only applicable to clean FIN termination.
     *
     * @return The protocol error code, or 0 for a clean frame boundary,
     *         abrupt termination, or a protocol-specific reason not to
     *         override the critical-stream closure error
     */
    default long getTruncatedClientUniStreamErrorCode(QuicConnection connection,
            long streamId, boolean partialRetained, boolean cleanFin) {
        return 0;
    }


    /**
     * Returns the application protocol state for a connection.
     *
     * @param connection The QUIC connection for which the state is required
     *
     * @return The connection state for the given connection, or {@code null}
     *         if none has been registered (before {@link #connectionOpen} or
     *         after {@link #connectionClose})
     */
    ConnectionState getState(QuicConnection connection);


    /**
     * Returns the index of the next server-initiated unidirectional stream
     * the protocol wants the endpoint to open for this connection, or
     * {@code -1} when the protocol has none pending right now (for HTTP/3:
     * index 0 is the control stream, then - once the peer's SETTINGS have
     * arrived - the QPACK encoder and decoder streams). The endpoint calls
     * this after connection acceptance and whenever an outgoing-stream event
     * or new client stream data may have advanced the protocol state.
     *
     * @param connection The QUIC connection
     *
     * @return The next server unidirectional stream index to create, or
     *         {@code -1} if none is required at this time
     */
    int nextServerUniStream(QuicConnection connection);


    /**
     * Returns whether the protocol is ready for the endpoint to promote and
     * dispatch accepted bidirectional request streams.
     * <p>
     * The endpoint parks accepted request streams until the protocol allows
     * promotion, so a protocol can commit its connection setup (for HTTP/3,
     * the server control stream carrying SETTINGS) before request data is
     * dispatched. Protocols that do not need any server-initiated stream may
     * keep the default {@code true} implementation; protocols that do must
     * override this method and return {@code true} once their setup is ready.
     *
     * @param connection The QUIC connection
     *
     * @return {@code true} if accepted request streams may be dispatched
     */
    default boolean isReadyForRequestStreams(QuicConnection connection) {
        return true;
    }


    /**
     * Returns the data the endpoint must write as the first bytes of the
     * server-initiated unidirectional stream with the given index (for
     * HTTP/3: index 0 is the control stream type plus the SETTINGS frame,
     * index 1/2 the QPACK encoder/decoder stream type bytes).
     * <p>
     * The returned buffer is in <em>read mode</em>: the bytes to write are
     * {@code [position, limit)}. The protocol must return a fresh read-ready
     * buffer on every call; the endpoint consumes it with relative {@code get}
     * operations and must not modify it otherwise, so a retried call cannot
     * observe a consumed buffer position. The endpoint may write the bytes in
     * several calls; it must not assume the buffer is retained after
     * {@link #serverUniStreamCreated} reports the stream.
     *
     * @param index The server unidirectional stream index as returned by
     *              {@link #nextServerUniStream(QuicConnection)}
     *
     * @return A buffer with the initialization data, or {@code null} if the
     *         stream carries none
     */
    ByteBuffer getServerUniStreamInitData(int index);


    /**
     * Notifies the protocol that the server-initiated unidirectional stream
     * with the given index has been created and registered, allowing the
     * protocol to store the stream handle it needs for later writes (for
     * HTTP/3: the QPACK decoder stream handle used to emit decoder
     * instructions).
     * <p>
     * The ordering relative to the delivery of
     * {@link #getServerUniStreamInitData(int)} is backend-specific (the
     * OpenSSL transport reports the stream before the queued init-data write
     * is flushed, quiche after it, and ngtcp2 announces streams in index order
     * once the lower-index streams' init data has been written), so
     * implementations must not assume the init data has already been written
     * when this is called.
     *
     * @param connection The QUIC connection
     * @param index      The server unidirectional stream index
     * @param stream     The wrapper of the created stream
     */
    void serverUniStreamCreated(QuicConnection connection, int index, QuicStream stream);


    /**
     * Notifies the protocol that a server-initiated unidirectional stream
     * identified by the protocol-specific creation index has been closed or
     * reset (or that the peer has requested that it be closed) while the
     * connection remains open. Protocol-critical streams (for HTTP/3 the
     * control stream and the QPACK encoder/decoder streams) must be treated
     * as a connection error by the protocol.
     * <p>
     * Note that the implementation may fail the connection inline as a side
     * effect (for HTTP/3, closing the control or a QPACK stream fails the
     * connection), potentially tearing down native stream/connection state
     * before this callback returns. Callers must re-check connection and stream
     * liveness before further native or wrapper operations.
     *
     * @param connection The QUIC connection
     * @param index      The server unidirectional stream index as returned by
     *                   {@link #nextServerUniStream(QuicConnection)}
     */
    default void serverUniStreamClosed(QuicConnection connection, int index) {
        // NO-OP: protocols without protocol-critical server streams need no
        // action.
    }


    /**
     * Generates the stream retirement notification (the HTTP/3 GOAWAY
     * frame, RFC 9114 Section 7.2.6) for the given connection and records
     * the identifier it carries on the connection state. The endpoint
     * writes it on server unidirectional stream index 0.
     * <p>
     * Per RFC 9114 Section 5.2 the frame carries the ID of the first
     * client-initiated bidirectional stream that may not have been
     * processed (the ID following the last processed one, as
     * client-initiated bidirectional stream IDs increase in steps of
     * four, RFC 9000 Section 2.1): requests with that ID or a greater one
     * are rejected by the sender of the GOAWAY, requests on stream IDs
     * less than it might have been processed. The identifier MUST NOT be
     * greater than the identifier of any GOAWAY previously sent on the
     * connection (RFC 9114 Section 5.2: a receiver treats a greater
     * identifier as a connection error of type H3_ID_ERROR), so it is
     * clamped to the identifier recorded in the connection state.
     * <p>
     * Recording the identifier is a side effect of calling this method: the
     * recorded value is provisional until the endpoint actually writes the
     * frame. If the write cannot be completed (or the frame is discarded
     * before it reaches the wire), the caller must roll the recorded
     * identifier back to its previous value (or fail the connection),
     * otherwise a later, smaller GOAWAY identifier would be incorrectly
     * clamped against a frame the peer never saw.
     *
     * @param state                 The connection state, used to record
     *                              and enforce monotonicity of the
     *                              identifiers sent on this connection
     * @param lastProcessedStreamId The ID of the last client-initiated
     *                              bidirectional stream processed by the
     *                              sender, or a negative value if none was
     *
     * @return A buffer containing the frame (type + length + payload)
     */
    ByteBuffer getStreamLimitFrame(ConnectionState state,
            long lastProcessedStreamId);


    /**
     * Emits any protocol data that has been queued for the connection and
     * is waiting to reach the peer on a server-initiated stream (for
     * HTTP/3: the pending QPACK decoder instructions). Intended to be
     * called periodically from the QUIC poll thread. The endpoint shutdown
     * drain may also invoke it on the stop thread after the poll loop has
     * stopped.
     * <p>
     * Note that the implementation may fail the connection inline as a side
     * effect (for HTTP/3, when the pending decoder-instruction backlog reaches
     * the per-connection cap it fails with {@code H3_EXCESSIVE_LOAD}); callers
     * must re-check connection liveness afterwards and must not touch torn-down
     * native state.
     *
     * @param connection The QUIC connection
     */
    void flushPendingProtocolData(QuicConnection connection);


    /**
     * Emits pending protocol data and reports whether the flush made any
     * progress, so the endpoint can distinguish "the flush could not move"
     * from "the flush succeeded and produced output". Implementations that
     * cannot track progress may keep the default, which reports progress for
     * every successful call.
     * <p>
     * As with {@link #flushPendingProtocolData(QuicConnection)}, the
     * implementation may fail the connection inline as a side effect. The
     * return value reports only protocol-data progress and does not imply that
     * the connection remains open; callers must re-check connection liveness
     * after the call.
     *
     * @param connection The QUIC connection
     *
     * @return {@code true} if bytes were emitted (or the protocol does not
     *         track progress), {@code false} if the pending data could not be
     *         advanced in this call
     */
    default boolean flushPendingProtocolDataProgress(QuicConnection connection) {
        flushPendingProtocolData(connection);
        return true;
    }


    /**
     * Notifies the protocol that a stream was rejected by the transport at
     * accept time (for HTTP/3: reset with H3_REQUEST_REJECTED at the
     * concurrent-stream limit, before any processor read a byte of it).
     * The protocol may need to record the abandonment independently of the
     * stream never having been dispatched (for HTTP/3: a QPACK Stream
     * Cancellation, RFC 9204 Section 2.2.2.2, since the peer's encoder may
     * already reference dynamic table entries for the section the rejected
     * stream carried).
     *
     * Note that the implementation may fail the connection inline as a side
     * effect (for HTTP/3, a pending QPACK decoder instruction backlog that has
     * reached the per-connection cap fails the connection with
     * H3_EXCESSIVE_LOAD), so callers must not assume this notification cannot
     * fail the connection.
     *
     * @param connection The QUIC connection
     * @param streamId   The ID of the rejected stream
     */
    default void noteStreamRejected(QuicConnection connection, long streamId) {
        // NO-OP: protocols without per-stream abandonment bookkeeping need
        // no action.
    }


    /**
     * Notifies the protocol that a request stream was reset by the peer or
     * that reading of it was abandoned before all of its application-protocol
     * field sections were processed. The protocol may need to record the
     * abandonment independently of the processor that handled the stream (for
     * HTTP/3: a QPACK Stream Cancellation, RFC 9204 Section 2.2.2.2).
     *
     * Note that the implementation may fail the connection inline as a side
     * effect (for HTTP/3, a pending QPACK decoder instruction backlog that has
     * reached the per-connection cap fails the connection with
     * H3_EXCESSIVE_LOAD), so callers must not assume this notification cannot
     * fail the connection.
     *
     * @param connection The QUIC connection
     * @param streamId   The ID of the reset/abandoned stream
     */
    default void noteStreamAbandoned(QuicConnection connection, long streamId) {
        // NO-OP: protocols without per-stream abandonment bookkeeping need
        // no action.
    }


    /**
     * Returns the application protocol connection error code carried by the
     * given throwable, to be propagated into the QUIC CONNECTION_CLOSE
     * frame.
     *
     * @param t The throwable
     *
     * @return The protocol error code, or {@code 0} if the throwable does
     *         not carry one
     */
    long getProtocolErrorCode(Throwable t);


    /**
     * Application protocol state for a single QUIC connection.
     */
    interface ConnectionState {

        /**
         * Returns the QUIC connection this state belongs to.
         *
         * @return The QUIC connection
         */
        QuicConnection getConnection();


        /**
         * Returns whether the peer's initial settings have been received.
         *
         * @return {@code true} if the settings have been received
         */
        boolean isClientSettingsReceived();


        /**
         * Checks whether a new request stream can be accepted, i.e. the
         * concurrent stream limit has not been reached and the stream
         * identifier is below the identifier of any GOAWAY already sent on
         * this connection (the sender MUST reject requests at or above the
         * identifier it advertised, RFC 9114 Section 5.2).
         *
         * @param streamId The stream ID of the new stream
         *
         * @return {@code true} if the stream can be accepted
         */
        boolean canAcceptStream(long streamId);


        /**
         * Sets the maximum number of concurrent application protocol streams
         * to enforce for this connection. The manager initializes the limit
         * in {@code connectionOpen()}; the endpoint may call it again after
         * the transport stream limits are known, with a value derived from the
         * configured application protocol limit that is clamped so it does not
         * normally exceed what the QUIC transport advertises to the peer
         * ({@code initial_max_streams_bidi}). The transport itself also caps
         * stream creation; the bundled endpoints do not propagate runtime
         * protocol limit changes to existing connections, so such changes
         * affect only new connections unless an endpoint explicitly updates
         * existing state.
         *
         * @param max The maximum number of concurrent streams
         */
        void setMaxConcurrentStreams(long max);


        /**
         * Records that a new bidirectional stream was accepted.
         * <p>
         * Each accepted stream must be counted exactly once, and the matching
         * {@link #decrementActiveStreams()} must be called exactly once when
         * that stream is closed or abandoned; no other path may adjust the
         * counter. The counter is maintained on the transport/poll thread and
         * read by enforcement paths on that thread.
         */
        void incrementActiveStreams();


        /**
         * Records that a bidirectional stream was closed.
         * <p>
         * Pairs with exactly one {@link #incrementActiveStreams()} call for
         * the same stream; see that method's contract.
         */
        void decrementActiveStreams();


        /**
         * Updates the last processed stream ID, used when generating the
         * stream retirement notification
         * ({@link #getStreamLimitFrame(ConnectionState, long)}).
         * <p>
         * Endpoints call this when a request stream is accepted, before
         * any processor has run a byte of it, so the recorded ID may name
         * a stream whose request has not completed (or will never
         * complete if the connection dies first). The resulting GOAWAY
         * identifier therefore means "may have been processed or might be
         * processed" (RFC 9114 Section 5.2), which is the most a
         * connector can promise at accept time.
         * <p>
         * Implementations MUST store the maximum of the current value and the
         * supplied identifier (a monotonic high-water mark): stream data can
         * arrive out of order, and a lower identifier would make the GOAWAY
         * identifier move backwards above a stream that may already have been
         * processed (RFC 9114 Section 5.2). The initial value before any stream
         * is processed is {@code -1}; {@link #getStreamLimitFrame} relies on
         * both properties.
         *
         * @param streamId The identifier of the accepted/processed stream
         */
        void setLastProcessedStreamId(long streamId);


        /**
         * Returns the last processed stream ID.
         *
         * @return The last processed stream ID
         */
        long getLastProcessedStreamId();


        /**
         * Returns the identifier currently recorded for GOAWAY clamping
         * ({@link #getStreamLimitFrame}), or -1 if none is recorded. This may
         * be a provisional identifier returned by {@link #getStreamLimitFrame}
         * that has not yet reached the wire and can later be rolled back; after
         * a rollback it returns the previously recorded value. Subsequent
         * notifications MUST NOT carry a greater identifier (RFC 9114 Section
         * 5.2).
         *
         * @return The currently recorded GOAWAY identifier, or -1
         */
        long getLastSentGoawayId();


        /**
         * Records a provisional or sent GOAWAY identifier for monotonic
         * clamping on this connection.
         *
         * @param goawayId The identifier the frame carries
         */
        void setLastSentGoawayId(long goawayId);


        /**
         * Returns whether the given client-initiated unidirectional stream
         * has been identified as a stream whose closure is a connection
         * error (for HTTP/3 the control stream, RFC 9114 Section 6.2.1, and
         * the QPACK encoder and decoder streams, RFC 9204 Section 4.2).
         *
         * @param streamId The identifier of the client unidirectional stream
         *
         * @return {@code true} if the stream is protocol-critical and must
         *         stay open for the connection lifetime
         */
        boolean isCriticalClientUniStream(long streamId);


        /**
         * Returns the application protocol error code with which the
         * connection must be failed when a stream reported critical by
         * {@link #isCriticalClientUniStream(long)} is closed (for HTTP/3
         * {@code H3_CLOSED_CRITICAL_STREAM}, RFC 9114 Section 6.2.1,
         * RFC 9204 Section 4.2).
         *
         * @return The protocol error code
         */
        long getClosedCriticalStreamErrorCode();


        /**
         * Notifies the protocol that a client-initiated unidirectional
         * stream was closed or reset while the connection remains open
         * (clean close, reset or poll failure), allowing the protocol to
         * release any per-stream bookkeeping it retained for that stream
         * (for HTTP/3 the read-and-discard state of an unknown stream type,
         * RFC 9114 Section 9). Stream IDs are never reused (RFC 9000 Section
         * 2.1), so the notification fires at most once per ID. Implementations
         * must ignore IDs they do not know.
         *
         * @param streamId The identifier of the client unidirectional stream
         */
        void clientUniStreamClosed(long streamId);
    }
}
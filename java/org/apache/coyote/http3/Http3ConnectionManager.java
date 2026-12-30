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

import java.io.IOException;
import java.io.StringReader;
import java.nio.BufferOverflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.http.parser.Priority;
import org.apache.tomcat.util.net.quic.QuicConnection;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicStream;
import org.apache.tomcat.util.res.StringManager;


/**
 * Manages HTTP/3 connection state per QUIC connection.
 * <p>
 * HTTP/3 unidirectional streams are identified by the stream type, which
 * the sender writes as the first (unframed) QUIC varint on the stream
 * (RFC 9114 Section 6.2.1, RFC 9204 Section 4.2). Stream IDs are assigned
 * in creation order (RFC 9000 Section 2.1), so a conforming client's
 * control stream or QPACK streams may appear on any client-initiated
 * unidirectional stream ID (2, 6, 10, ...). The stream types this
 * implementation recognizes are:
 * <ul>
 * <li>0x00 - control stream (SETTINGS, CANCEL_PUSH, GOAWAY,
 * MAX_PUSH_ID, PRIORITY_UPDATE frames)</li>
 * <li>0x01 - push stream: server-initiated only, so a client-initiated one
 * is rejected with H3_STREAM_CREATION_ERROR (RFC 9114 Section 6.2.2)</li>
 * <li>0x02 - QPACK encoder stream (encoder instructions)</li>
 * <li>0x03 - QPACK decoder stream (decoder instructions)</li>
 * <li>any other type - read and discarded; the stream type itself is not a
 * connection error (RFC 9114 Section 9). The per-connection
 * discard budget can still fail the connection with H3_EXCESSIVE_LOAD if
 * the peer wastes excessive resources (RFC 9114 Section 10.5)</li>
 * </ul>
 */
public class Http3ConnectionManager implements QuicConnectionManager {

    private static final Log log = LogFactory.getLog(Http3ConnectionManager.class);
    private static final StringManager sm = StringManager.getManager(Http3ConnectionManager.class);

    /**
     * Safety bound for the server SETTINGS grow-and-retry loop. Any plausible
     * SETTINGS payload is far below this; exceeding it means an encoding bug
     * rather than a legitimate configuration growth.
     */
    private static final int MAX_SERVER_SETTINGS_SIZE = 4096;

    /**
     * Maximum number of Priority Field Value bytes included in a trace log.
     */
    private static final int MAX_PRIORITY_FIELD_VALUE_LOG_BYTES = 128;

    /**
     * Per-connection state.
     * <p>
     * The manager is created once per QUIC connection, so this map holds at
     * most one entry: one between {@code connectionOpen()} and
     * {@code connectionClose()}, and none before opening or after closing.
     * The map keeps the {@link QuicConnectionManager} contract uniform with
     * implementations that could manage several connections; connection
     * counting, idle timeouts and eviction are endpoint-level concerns, not
     * handled here.
     */
    private final Map<QuicConnection, ConnectionState> connections = new ConcurrentHashMap<>();

    /**
     * HTTP/3 protocol reference for settings.
     */
    private final AbstractHttp3Protocol protocol;

    /**
     * Maximum number of decoder instructions (Section Acknowledgment,
     * Stream Cancellation and Insert Count Increment) that may be pending
     * per connection. When the
     * limit is reached the connection is failed instead of accumulating
     * unbounded state on the shared QUIC poll thread: a peer that never
     * reads its QPACK decoder stream must not be able to grow per-
     * connection memory and per-flush work without bound.
     */
    static final int MAX_PENDING_DECODER_INSTRUCTIONS = 65_536;

    /**
     * Maximum number of pre-open PRIORITY_UPDATE signals buffered per
     * connection. RFC 9218 Section 7 recommends (SHOULD) that servers buffer
     * the most recently received signal for each not-yet-opened stream. The
     * effective bound (see ConnectionState.applyPriorityUpdate) is
     * {@code min(MAX_PENDING_PRIORITY_UPDATES, max(16, maxConcurrentStreams))}:
     * the 4096 ceiling keeps a large concurrent-stream limit from turning the
     * buffer into unbounded per-connection memory, and the floor of 16 keeps
     * a small concurrent-stream limit from making the buffer unusably small.
     */
    static final int MAX_PENDING_PRIORITY_UPDATES = 4096;

    /**
     * Interval for rate-limiting the warning about a configured QPACK table
     * capacity clamped by the connection read-buffer retention window. The
     * rate limit is intentionally JVM-global so connection churn across
     * endpoints cannot flood the log; an {@link AtomicLong} CAS ensures only
     * one concurrent connection emits the warning at an interval boundary.
     */
    private static final long QPACK_CAPACITY_WARN_INTERVAL_MS = 60_000;
    private static final AtomicLong lastQpackCapacityClampWarnMs =
            new AtomicLong(0L);

    /**
     * Maximum number of QPACK instructions (encoder and decoder streams
     * combined) that may be parsed on one connection, and maximum total
     * instruction bytes charged on it. Complete instructions are counted and
     * charged when parsed; retained bytes of an incomplete instruction are
     * recharged on every re-parse attempt, so the byte budget also bounds
     * quadratic re-parsing work. The instructions are parsed inline on the
     * QUIC poll thread; without a bound a peer could keep sending tiny valid
     * instructions and occupy that thread for the connection's lifetime
     * (RFC 9114 Section 10.5). Exceeding either budget fails the connection
     * with H3_EXCESSIVE_LOAD.
     */
    static final int MAX_QPACK_INSTRUCTIONS = 262_144;
    static final long MAX_QPACK_INSTRUCTION_BYTES = 128L * 1024 * 1024;

    /**
     * Maximum number of ignored control-stream frames per connection.
     */
    static final int MAX_IGNORED_FRAMES = 16_384;

    /**
     * Per-connection byte budget for each of the two independent discard
     * classes: declared payload of ignored control-stream frames, and bytes
     * discarded from unknown unidirectional streams. Each is bounded
     * independently to 64 MiB. RFC 9114 Section 10.5 warns that undefined
     * protocol elements can be used to waste processing capacity; these bounds
     * keep the work per connection finite.
     */
    static final long MAX_IGNORED_BYTES = 64L * 1024 * 1024;

    /**
     * Maximum number of known control-stream frames per connection and
     * maximum total declared payload of those frames. Known control frames
     * are parsed inline on the QUIC poll thread; without a bound a peer could
     * keep sending valid GOAWAY/MAX_PUSH_ID/PRIORITY_UPDATE frames for the
     * connection's lifetime (RFC 9114 Section 10.5). Exceeding either budget
     * fails the connection with H3_EXCESSIVE_LOAD.
     */
    static final int MAX_KNOWN_CONTROL_FRAMES = 65536;
    static final long MAX_KNOWN_CONTROL_FRAME_BYTES = 32L * 1024 * 1024;

    /**
     * Connection-lifetime aggregate for ignored/padding frames on request
     * streams. The per-request budgets in Http3Processor bound one request,
     * but a peer can keep opening sequential request streams; this aggregate
     * keeps the total discard work on one connection finite.
     */
    static final int MAX_CONNECTION_NON_BODY_FRAMES = 262_144;
    static final long MAX_CONNECTION_NON_BODY_BYTES = 256L * 1024 * 1024;

    /**
     * Shared QPACK decoder for this connection.
     * Per RFC 9204, all streams on a connection share a single decoder with a
     * unified dynamic table (the client's encoder instructions, received on the
     * client QPACK encoder stream, update this table). The QPACK encoder is
     * not shared: each stream uses its own encoder instance because its
     * in-progress encoding state must not be visible to the worker threads
     * processing other streams of the same connection.
     */
    private final QpackDecoder sharedDecoder;

    /**
     * Effective settings values snapshotted when this per-connection manager
     * is created. Some values are clamped to the connection's enforced
     * limits. The decoder hard limit, request-header limit and SETTINGS frame
     * use these snapshots so a runtime connector change cannot make the
     * advertised and enforced values diverge within one connection.
     */
    private final long settingsQpackMaxTableCapacity;
    private final int settingsQpackBlockedStreams;
    private final long settingsMaxFieldSectionSize;
    private final boolean settingsEnableConnectProtocol;
    private final boolean settingsH2CompatibleIdentity;


    /**
     * Creates the per-connection manager for the given HTTP/3 protocol
     * handler, snapshotting and, where necessary, clamping the effective
     * settings values for this connection.
     *
     * @param protocol The HTTP/3 protocol handler for this connection
     */
    public Http3ConnectionManager(AbstractHttp3Protocol protocol) {
        this.protocol = protocol;
        long configuredQpackMaxTableCapacity =
                Constants.clampToNonNegativeInt(protocol.getQpackMaxTableCapacity());
        // The per-stream read buffer is the retention window for a partial
        // QPACK instruction. The largest instruction the decoder accepts is
        // bounded by QpackDecoder.encodedLiteralBudget(capacity): an entry's
        // name and value may encode to ceil(30N/8)+ceil(30M/8) <=
        // 15/4*(capacity-32)+2 bytes (RFC 9204 Sections 3.2.1 and 4.1.1)
        // plus a small instruction/name-length overhead (RFC 9204 Section
        // 4.3.3). Clamp the advertised SETTINGS_QPACK_MAX_TABLE_CAPACITY so
        // a conformant peer's largest legal Insert still fits the window
        // instead of letting the connection fail with H3_EXCESSIVE_LOAD.
        long instructionWindow = protocol.getQuicEndpoint().getReadBufferSize();
        long maxCapacityFitting = instructionWindow <= 22 ? 0 :
                (instructionWindow - 22) * 4 / 15 + 32;
        if (configuredQpackMaxTableCapacity > maxCapacityFitting) {
            // The endpoint configuration is connection-invariant; rate-limit
            // the warning so connection churn on a misconfiguration cannot
            // flood the log while retaining the per-connection snapshot clamp.
            long now = System.currentTimeMillis();
            long last = lastQpackCapacityClampWarnMs.get();
            while (now - last >= QPACK_CAPACITY_WARN_INTERVAL_MS) {
                if (lastQpackCapacityClampWarnMs.compareAndSet(last, now)) {
                    log.warn(sm.getString(
                            "http3ConnectionManager.qpackCapacityClamped",
                            Long.valueOf(configuredQpackMaxTableCapacity),
                            Long.valueOf(instructionWindow),
                            Long.valueOf(maxCapacityFitting)));
                    break;
                }
                last = lastQpackCapacityClampWarnMs.get();
            }
            this.settingsQpackMaxTableCapacity = maxCapacityFitting;
        } else {
            this.settingsQpackMaxTableCapacity = configuredQpackMaxTableCapacity;
        }
        // The clamp above is computed once, at connection creation. Changing
        // the endpoint's readBufferSize later (for example via JMX) does not
        // recompute this connection's decoder limit or advertised SETTINGS
        // value. A later reduction can make an otherwise legal instruction
        // larger than the available re-assembly window; the partial-instruction
        // guard then fails the connection with H3_EXCESSIVE_LOAD.
        this.settingsQpackBlockedStreams = protocol.getQpackBlockedStreams();
        long maxFieldSectionSize = protocol.getMaxFieldSectionSize();
        this.settingsMaxFieldSectionSize =
                maxFieldSectionSize > Constants.MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT ?
                        Constants.MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT :
                        maxFieldSectionSize;
        this.settingsEnableConnectProtocol = protocol.isEnableConnectProtocol();
        this.settingsH2CompatibleIdentity = protocol.isH2CompatibleIdentity();
        // The hard limit of the shared decoder must match the
        // SETTINGS_QPACK_MAX_TABLE_CAPACITY value advertised to the peer:
        // per RFC 9204 Section 4.5.1.1 the peer reconstructs the Required
        // Insert Count using the decoder's maximum table capacity, so a
        // decoder with a different limit would mis-decode field sections of
        // conformant peers. In particular an advertised maximum of 0 must
        // not be floored above 0 (RFC 9204 Section 3.2.3: with a maximum
        // capacity of 0 no entries may be inserted at all); the decoder
        // handles a zero-capacity table.
        // RFC 9204 Section 3.2.2: the dynamic table starts at capacity zero.
        // The encoder must send Set Dynamic Table Capacity before any insert;
        // the hard limit is the value this server advertises.
        sharedDecoder = new QpackDecoder(0, (int) settingsQpackMaxTableCapacity);
        protocol.configureDecoder(sharedDecoder);
    }


    /**
     * Called when a new QUIC connection is established.
     *
     * @param connection The QUIC connection wrapper
     */
    @Override
    public void connectionOpen(QuicConnection connection) {
        ConnectionState state = new ConnectionState(connection,
                settingsEnableConnectProtocol);
        // Start from the configured limit. The endpoint later clamps this to
        // the limit the QUIC transport actually advertises to the peer (see
        // the endpoint's transport stream limits handling), so the enforced
        // limit cannot exceed what the transport grants.
        state.setMaxConcurrentStreams(protocol.getMaxConcurrentStreams());
        connections.put(connection, state);
        if (log.isDebugEnabled()) {
            log.debug(sm.getString("http3ConnectionManager.connectionOpen",
                    Integer.toHexString(System.identityHashCode(connection))));
        }
    }


    /**
     * Called when a QUIC connection is closed.
     *
     * @param connection The QUIC connection wrapper
     */
    @Override
    public void connectionClose(QuicConnection connection) {
        // Mark the decoder closed so request streams waiting for inserts stop
        // at their next bounded wait poll; no further insert can arrive. Removing
        // the map entry makes subsequent lookups fail. Processors that already
        // hold a ConnectionState, and processors registered in priorityConsumers,
        // may retain the state graph until they are recycled; this method does
        // not explicitly clear those references.
        sharedDecoder.close();
        connections.remove(connection);
        if (log.isDebugEnabled()) {
            log.debug(sm.getString("http3ConnectionManager.connectionClose",
                    Integer.toHexString(System.identityHashCode(connection))));
        }
    }


    /**
     * Processes data on a client-initiated unidirectional stream.
     * <p>
     * The stream is identified by its stream type, not its stream ID
     * (RFC 9114 Section 6.2.1, RFC 9204 Section 4.2, RFC 9000 Section
     * 2.1). The stream type varint is read from the start of the stream
     * the first time data is seen; streams with unknown types are read
     * and discarded (RFC 9114 Section 9).
     *
     * @param connection The QUIC connection
     * @param streamId The stream ID
     * @param data The data buffer
     */
    @Override
    public void processClientUniStreamData(QuicConnection connection, long streamId, ByteBuffer data)
            throws Http3Exception {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return;
        }

        // Unknown stream type: consume and discard (RFC 9114 Section 9).
        // Checked before the identification block below so data bytes of an
        // already-discarded stream can never be mistaken for a stream type.
        // Consumed by advancing position to limit: the buffer contract (see
        // QuicConnectionManager.processClientUniStreamData()) requires the
        // buffer to stay in read mode - clear() would have the caller's
        // compact() replay the whole buffer capacity and leave it full.
        if (state.isUniStreamDiscarded(streamId)) {
            if (state.noteDiscardedUniStreamData(data.remaining())) {
                throw excessiveIgnoredData(streamId);
            }
            data.position(data.limit());
            return;
        }

        long streamType = state.getClientUniStreamType(streamId);
        if (streamType < 0) {
            // First data on this stream: identify it by stream type.
            if (!data.hasRemaining()) {
                return;
            }
            int sp = data.position();
            streamType = Qpack.decodeQuicInteger(data);
            if (streamType == -1) {
                // Incomplete stream type varint: retain for the next read,
                // unless the retained bytes already fill the stream read
                // buffer. The buffer is the entire retention window for a
                // partial frame, so a varint that cannot complete from it
                // never will: fail the connection instead of stalling the
                // stream forever (H3_EXCESSIVE_LOAD). Normally unreachable
                // (a partial varint retains at most 7 bytes and the bundled
                // transports use at least 1024-byte buffers), but reachable
                // when the endpoint readBufferSize is configured below 1024
                // (allowed on the quiche transport), so keep the guard.
                data.position(sp);
                if (data.limit() - sp >= data.capacity()) {
                    throw partialDataTooLarge(streamId);
                }
                return;
            }
            if (streamType == Constants.H3_STREAM_TYPE_CONTROL) {
                rejectSecondCriticalStream(state.isClientControlStreamOpen());
                state.setClientControlStreamId(streamId);
            } else if (streamType == Constants.H3_STREAM_TYPE_QPACK_ENCODER) {
                rejectSecondCriticalStream(state.isClientQpackEncoderStreamOpen());
                state.setClientQpackEncoderStreamId(streamId);
            } else if (streamType == Constants.H3_STREAM_TYPE_QPACK_DECODER) {
                rejectSecondCriticalStream(state.isClientQpackDecoderStreamOpen());
                state.setClientQpackDecoderStreamId(streamId);
            } else if (streamType == Constants.H3_STREAM_TYPE_PUSH) {
                // Push streams are server-initiated only (RFC 9114
                // Section 6.2.2): a client-initiated push stream is a
                // connection error of type H3_STREAM_CREATION_ERROR. It is a
                // known type, so the "ignore unknown stream types" rule of
                // Section 9 does not apply.
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.clientPushStream",
                                Long.valueOf(streamId)),
                        Http3Error.H3_STREAM_CREATION_ERROR);
            } else {
                // Unknown stream type (RFC 9114 Section 9): read and
                // discard; MUST NOT be treated as a connection error.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.unknownStreamType",
                            Long.valueOf(streamType), Long.valueOf(streamId)));
                }
                state.markUniStreamDiscarded(streamId);
                if (state.noteDiscardedUniStreamData(data.remaining())) {
                    throw excessiveIgnoredData(streamId);
                }
                data.position(data.limit());
                return;
            }
        }

        if (streamType == Constants.H3_STREAM_TYPE_CONTROL) {
            processClientControlStream(state, streamId, data);
        } else if (streamType == Constants.H3_STREAM_TYPE_QPACK_ENCODER) {
            // Client QPACK encoder stream: encoder instructions for the
            // server's QPACK decoder (RFC 9204 Section 4.2). A malformed
            // instruction is a connection error of type
            // H3_QPACK_ENCODER_STREAM_ERROR (RFC 9204 Section 6).
            long insertsBefore = sharedDecoder.getTotalInserts();
            processQpackEncoderStream(state, streamId, data);
            if (sharedDecoder.getTotalInserts() > insertsBefore) {
                // Inserts raise the decoder's insert count, which owes the peer
                // an Insert Count Increment instruction (RFC 9204 Section
                // 2.2.2.3). Mark only when this callback advanced the count;
                // capacity-only encoder instructions need no decoder-stream
                // flush. The field-section decode path marks via
                // noteSectionAcknowledgment.
                connection.setProtocolDataPending(true);
            }
        } else if (streamType == Constants.H3_STREAM_TYPE_QPACK_DECODER) {
            // Client QPACK decoder stream: decoder instructions for the
            // server's QPACK encoder (RFC 9204 Section 4.2). A malformed
            // instruction is a connection error of type
            // H3_QPACK_DECODER_STREAM_ERROR (RFC 9204 Section 6).
            processQpackDecoderStream(state, streamId, data);
        }

        // No native work here: this method only parses and updates the
        // connection state. Any pending decoder instructions (Section
        // Acknowledgment, Stream Cancellation, Insert Count Increment) are only
        // queued (into the connection state, thread-safely) and are emitted by
        // the caller on the poll thread, or on the stop thread during the
        // serialized shutdown drain - either explicitly right after this
        // returns, or by the endpoint's periodic flush
        // ({@link #flushPendingProtocolData}).
    }


    /**
     * {@inheritDoc}
     * <p>
     * Unknown stream types are read and discarded per RFC 9114 Section 9.
     * The endpoint checks this before growing a client unidirectional
     * stream's read buffer so discarded streams stay on their small buffer.
     */
    @Override
    public boolean isClientUniStreamDiscarded(QuicConnection connection,
            long streamId) {
        ConnectionState state = connections.get(connection);
        return state != null && state.isUniStreamDiscarded(streamId);
    }


    /**
     * {@inheritDoc}
     * <p>
     * A clean FIN with a retained partial frame on the client control stream
     * returns {@code H3_FRAME_ERROR} (RFC 9114 Section 7.1). A clean FIN with
     * a retained partial instruction on either client QPACK stream returns 0
     * so the endpoint applies {@code H3_CLOSED_CRITICAL_STREAM} for closure of
     * that critical stream (RFC 9204 Section 4.2). An abrupt reset also returns
     * 0: RFC 9114 Section 7.1 does not classify a frame truncated by an abrupt
     * reset as {@code H3_FRAME_ERROR}.
     * <p>
     * An unidentified or unknown stream type returns 0. RFC 9114 Section 6.2
     * requires tolerance of closure before the stream header is received, and
     * Section 9 forbids treating an unknown stream type as a connection error.
     */
    @Override
    public long getTruncatedClientUniStreamErrorCode(QuicConnection connection,
            long streamId, boolean partialRetained, boolean cleanFin) {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return 0;
        }
        if ((streamId & 3) != 2) {
            // Client-initiated unidirectional stream IDs are 2 mod 4. This
            // method must never classify a BIDI or server-initiated stream as
            // a truncated client-uni stream.
            return 0;
        }
        if (!cleanFin) {
            // Abrupt termination may occur at any point in a frame
            // (RFC 9114 Section 7.1), so only a clean FIN can make retained
            // bytes a truncated-final-frame error. The caller maps the
            // closure of a critical stream to H3_CLOSED_CRITICAL_STREAM.
            return 0;
        }
        long streamType = state.getClientUniStreamType(streamId);
        boolean partial = partialRetained ||
                (streamType == Constants.H3_STREAM_TYPE_CONTROL &&
                        state.controlFrameSkipRemaining > 0);
        if (!partial) {
            return 0;
        }
        if (streamType < 0) {
            // The type is unknown or its varint was not completely received.
            // RFC 9114 Section 6.2 requires tolerating closure before the
            // header is received, and Section 9 forbids treating an unknown
            // stream type as a connection error.
            return 0;
        }
        if (streamType == Constants.H3_STREAM_TYPE_CONTROL) {
            return Http3Error.H3_FRAME_ERROR.getCode();
        }
        // Closing either QPACK unidirectional stream is a connection error
        // of type H3_CLOSED_CRITICAL_STREAM (RFC 9204 Section 4.2), even if
        // the FIN arrived in the middle of an instruction. Returning 0 lets
        // the caller apply that mandatory critical-stream closure mapping.
        return 0;
    }


    /*
     * At most one control stream and at most one QPACK encoder and decoder
     * stream are permitted per peer: a second stream of any of these types
     * is a connection error of type H3_STREAM_CREATION_ERROR (RFC 9114
     * Section 6.2.1, RFC 9204 Section 4.2).
     */
    private void rejectSecondCriticalStream(boolean alreadyOpen)
            throws Http3Exception {
        if (alreadyOpen) {
            throw new Http3Exception(
                    sm.getString("http3ConnectionManager.streamCreationError"),
                    Http3Error.H3_STREAM_CREATION_ERROR);
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3 the server opens three unidirectional streams: index 0 is
     * the control stream, index 1 the QPACK encoder stream and index 2 the
     * QPACK decoder stream (RFC 9114 Section 6.2, RFC 9204 Section 4.2).
     * The two QPACK streams are deferred until the client's SETTINGS have
     * been received: RFC 9204 Section 4.2 does not require this - an
     * endpoint MAY create the streams at any time and MUST allow the peer
     * to do the same - but it keeps the QPACK streams from being created
     * before the peer's SETTINGS are known. The server's encoder never uses
     * the dynamic table, so its encoder stream carries only the stream type
     * byte and no encoder instructions (in particular no Set Dynamic Table
     * Capacity instruction; RFC 9204 Section 3.2.3 forbids encoder
     * instructions when the peer advertised a maximum table capacity of 0,
     * and the unmodified initial capacity is already zero).
     */
    @Override
    public int nextServerUniStream(QuicConnection connection) {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return -1;
        }
        if (!state.serverControlStreamCreated) {
            return SERVER_STREAM_INDEX_CONTROL;
        }
        if (!state.clientSettingsReceived) {
            return -1;
        }
        if (!state.serverQpackEncoderStreamCreated) {
            return SERVER_STREAM_INDEX_QPACK_ENCODER;
        }
        if (!state.serverQpackDecoderStreamCreated) {
            return SERVER_STREAM_INDEX_QPACK_DECODER;
        }
        return -1;
    }


    /**
     * Server unidirectional stream indices as defined by
     * {@link #nextServerUniStream(QuicConnection)}.
     */
    static final int SERVER_STREAM_INDEX_CONTROL = 0;
    static final int SERVER_STREAM_INDEX_QPACK_ENCODER = 1;
    static final int SERVER_STREAM_INDEX_QPACK_DECODER = 2;


    /**
     * {@inheritDoc}
     * <p>
     * Request streams are parked until the server control stream carrying
     * SETTINGS exists (RFC 9114 Section 7.2.4 requires SETTINGS to be sent
     * immediately after connection establishment).
     */
    @Override
    public boolean isReadyForRequestStreams(QuicConnection connection) {
        ConnectionState state = connections.get(connection);
        return state != null && state.isServerControlStreamCreated();
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3:
     * <ul>
     * <li>index 0: control stream type plus the SETTINGS frame (RFC 9114
     * Sections 6.2.1 and 7.2.4 require SETTINGS to be the first frame on
     * the control stream)</li>
     * <li>index 1: QPACK encoder stream type byte only. The server's
     * encoder never inserts into a dynamic table, so it sends no encoder
     * instructions. Omitting the Set Dynamic Table Capacity instruction is
     * required when the peer advertised a maximum capacity of 0 (RFC 9204
     * Section 3.2.3) and is harmless otherwise because the initial
     * capacity is already zero (Section 3.2.2).</li>
     * <li>index 2: QPACK decoder stream type byte (RFC 9204 Section 4.2)</li>
     * </ul>
     */
    @Override
    public ByteBuffer getServerUniStreamInitData(int index) {
        switch (index) {
            case SERVER_STREAM_INDEX_CONTROL:
                return createServerControlStreamData();
            case SERVER_STREAM_INDEX_QPACK_ENCODER:
                // Stream type only: the server encoder never inserts and
                // must not send encoder instructions when the peer's
                // maximum table capacity is zero.
                return ByteBuffer.wrap(new byte[]{
                        (byte) Constants.H3_STREAM_TYPE_QPACK_ENCODER });
            case SERVER_STREAM_INDEX_QPACK_DECODER:
                return ByteBuffer.wrap(new byte[]{
                        (byte) Constants.H3_STREAM_TYPE_QPACK_DECODER });
            default:
                return null;
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3 the QPACK decoder stream handle (index 2) is stored in the
     * connection state so decoder instructions (Section Acknowledgment,
     * Stream Cancellation, Insert Count Increment) can later be written
     * directly to the stream from the QUIC poll thread or the serialized
     * shutdown drain.
     */
    @Override
    public void serverUniStreamCreated(QuicConnection connection, int index,
            QuicStream stream) {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return;
        }
        if (index == SERVER_STREAM_INDEX_CONTROL) {
            state.serverControlStreamCreated = true;
        } else if (index == SERVER_STREAM_INDEX_QPACK_ENCODER) {
            state.serverQpackEncoderStreamCreated = true;
        } else if (index == SERVER_STREAM_INDEX_QPACK_DECODER) {
            state.serverQpackDecoderStream = stream;
            state.serverQpackDecoderStreamCreated = true;
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * The server control stream (index 0) and the QPACK encoder/decoder
     * streams (indices 1 and 2) are critical: RFC 9114 Section 6.2.1 and
     * RFC 9204 Section 4.2 require a connection error of type
     * H3_CLOSED_CRITICAL_STREAM when either control stream or either QPACK
     * stream is closed. Closing a server extension stream that is not one of
     * these three indices is not critical for HTTP/3.
     */
    @Override
    public void serverUniStreamClosed(QuicConnection connection, int index) {
        ConnectionState state = connections.get(connection);
        if (state != null && index >= SERVER_STREAM_INDEX_CONTROL &&
                index <= SERVER_STREAM_INDEX_QPACK_DECODER) {
            connection.failConnection(
                    Http3Error.H3_CLOSED_CRITICAL_STREAM.getCode(),
                    sm.getString("http3ConnectionManager.serverUniStreamClosed",
                            Integer.valueOf(index)));
        }
    }


    /**
     * Creates the data for the server control stream.
     * Per RFC 9114 Section 6.2.1, the control stream (stream type 0x00)
     * must begin with the SETTINGS frame, which MUST be the first frame
     * sent on the control stream (RFC 9114 Section 7.2.4).
     *
     * @return ByteBuffer containing the server control stream data
     */
    private ByteBuffer createServerControlStreamData() {
        ByteBuffer settingsPayload = encodeServerSettings();
        int settingsLen = settingsPayload.remaining();

        // Trace: log payload bytes
        if (log.isTraceEnabled()) {
            StringBuilder sb = new StringBuilder("SETTINGS payload (");
            sb.append(settingsLen).append(" bytes): ");
            while (settingsPayload.hasRemaining()) {
                sb.append(String.format("%02X ",
                        Integer.valueOf(settingsPayload.get() & 0xFF)));
            }
            settingsPayload.rewind();
            log.trace(sb.toString());
        }

        // A QUIC varint needs at most eight bytes (RFC 9000 Section 16); the
        // stream type and the SETTINGS frame type are single bytes. Size the
        // buffer from the actual payload rather than a fixed constant so a
        // future settings addition cannot overflow it.
        ByteBuffer buffer = ByteBuffer.allocate(1 + 1 + 8 + settingsLen);

        // Write stream type: control stream (0) - QUIC varint
        Qpack.encodeQuicInteger(buffer, Constants.H3_STREAM_TYPE_CONTROL);

        // Write SETTINGS frame - QUIC varint type + length + payload
        Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS);

        // Write SETTINGS frame length (QUIC varint)
        Qpack.encodeQuicInteger(buffer, settingsLen);

        // Write SETTINGS payload
        buffer.put(settingsPayload);

        buffer.flip();
        return buffer;
    }


    /*
     * Encodes the server SETTINGS payload into a buffer sized from the actual
     * encoded length. The initial capacity is a guess; a future settings
     * addition can legitimately exceed it, so grow and retry rather than
     * letting the fixed buffer overflow at connection open.
     */
    private ByteBuffer encodeServerSettings() {
        int capacity = 64;
        while (true) {
            ByteBuffer settingsPayload = ByteBuffer.allocate(capacity);
            try {
                Http3Settings.encode(settingsPayload,
                        settingsQpackMaxTableCapacity,
                        settingsQpackBlockedStreams,
                        settingsMaxFieldSectionSize,
                        settingsEnableConnectProtocol,
                        settingsH2CompatibleIdentity);
                settingsPayload.flip();
                return settingsPayload;
            } catch (BufferOverflowException boe) {
                if (capacity >= MAX_SERVER_SETTINGS_SIZE) {
                    // Bound the grow-and-retry: an encoding bug must fail fast
                    // instead of escalating allocations toward overflow.
                    throw new IllegalStateException(sm.getString(
                            "http3ConnectionManager.settingsTooLarge",
                            Integer.toString(capacity)));
                }
                capacity *= 2;
            }
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * Generates the HTTP/3 GOAWAY frame. Per RFC 9114 Section 5.2 the
     * payload is the ID of the first client-initiated bidirectional
     * stream that may not have been processed: requests with that ID or a
     * greater one are rejected by the sender of the GOAWAY, requests on
     * stream IDs less than it might have been processed. The identifier
     * is also clamped to be no greater than that of any GOAWAY previously
     * sent on the connection, which Section 5.2 requires (a receiver
     * MUST treat a greater identifier as a connection error of type
     * H3_ID_ERROR).
     */
    @Override
    public ByteBuffer getStreamLimitFrame(
            QuicConnectionManager.ConnectionState state,
            long lastProcessedStreamId) {
        // Client-initiated bidirectional stream IDs step by four (RFC 9000
        // Section 2.1), so the first stream that may not have been
        // processed is the one following the last processed one. A
        // negative recorded ID means no request stream was ever accepted:
        // the first client stream ID (0) is then the first that may be
        // unprocessed, and every request on the connection may be retried.
        // The largest client-initiated bidirectional stream ID is 2^62-4
        // (RFC 9000 Section 2.1: the 62-bit stream ID space with the low
        // two bits set to the client-initiated bidirectional pattern).
        // Clamp before adding four so an out-of-range recorded ID cannot
        // overflow into a negative value and bypass the upper clamp;
        // RFC 9114 Section 5.2 also states 2^62-4 is the largest identifier
        // a server may send in GOAWAY.
        long maxClientBidirectionalStreamId = (1L << 62) - 4;
        long identifier;
        if (lastProcessedStreamId < 0) {
            identifier = 0;
        } else if (lastProcessedStreamId > maxClientBidirectionalStreamId - 4) {
            identifier = maxClientBidirectionalStreamId;
        } else {
            identifier = lastProcessedStreamId + 4;
        }
        // Successive GOAWAY identifiers MUST NOT increase (RFC 9114
        // Section 5.2). The last processed ID grows as previously refused
        // rounds are accepted and completed, so clamp against the
        // identifier already sent on this connection.
        long sent = state.getLastSentGoawayId();
        if (sent >= 0 && identifier > sent) {
            identifier = sent;
        }
        state.setLastSentGoawayId(identifier);

        // GOAWAY frame per RFC 9114 Section 7.2.6
        // Payload: Stream ID / Push ID (i) - QUIC variable-length integer
        ByteBuffer payloadBuf = ByteBuffer.allocate(8);
        Qpack.encodeQuicInteger(payloadBuf, identifier);
        payloadBuf.flip();

        ByteBuffer buffer = ByteBuffer.allocate(4 + payloadBuf.remaining());
        Qpack.encodeQuicInteger(buffer, Constants.H3_GOAWAY);
        Qpack.encodeQuicInteger(buffer, payloadBuf.remaining());
        buffer.put(payloadBuf);
        buffer.flip();
        return buffer;
    }


    private void processClientControlStream(ConnectionState state, long streamId, ByteBuffer data) throws Http3Exception {
        if (log.isDebugEnabled()) {
            log.debug(sm.getString(
                    "http3ConnectionManager.processClientControlStream",
                    Long.valueOf(streamId),
                    Integer.valueOf(data.remaining())));
        }

        // The stream type varint has already been read by
        // processClientUniStreamData(). Frames on the control stream are
        // SETTINGS, GOAWAY, MAX_PUSH_ID, CANCEL_PUSH and PRIORITY_UPDATE;
        // per RFC 9114 Section 6.2.1
        // the first frame MUST be SETTINGS (otherwise a connection error
        // of type H3_MISSING_SETTINGS) and a second SETTINGS frame is a
        // connection error of type H3_FRAME_UNEXPECTED (Section 7.2.4).
        while (data.hasRemaining()) {
            // Continuation of a payload skip for an unknown frame whose
            // payload spans reads: consume the bytes without retaining
            // them (an unknown frame is ignored, not buffered; RFC 9114
            // Section 9).
            long skipRemaining = state.controlFrameSkipRemaining;
            if (skipRemaining > 0) {
                long skip = Math.min(skipRemaining, data.remaining());
                data.position(data.position() + (int) skip);
                state.controlFrameSkipRemaining = skipRemaining - skip;
                if (state.controlFrameSkipRemaining > 0) {
                    // Still inside the skipped payload: the whole buffer
                    // was consumed, wait for the rest.
                    break;
                }
                continue;
            }

            int sp = data.position();
            if (!Qpack.decodeFrameHeader(data, state.clientControlFrameHeader)) {
                // Incomplete frame header: retain for the next read, unless
                // the retained bytes already fill the stream read buffer.
                // The buffer is the entire retention window, so a header
                // that cannot complete from it never will: fail the
                // connection instead of stalling the stream (H3_EXCESSIVE_LOAD).
                // Normally unreachable (a partial two-varint header retains at
                // most 15 bytes and the bundled transports use at least
                // 1024-byte buffers), but reachable when the endpoint
                // readBufferSize is configured below 1024 (allowed on the
                // quiche transport), so keep the guard.
                data.position(sp);
                if (data.limit() - sp >= data.capacity()) {
                    throw partialDataTooLarge(streamId);
                }
                break;
            }
            long frameType = state.clientControlFrameHeader[0];
            long frameLength = state.clientControlFrameHeader[1];

            // RFC 9114 Section 6.2.1: the first frame on the control
            // stream MUST be SETTINGS. The frame type alone decides, so
            // this is checked on the parsed header, before any payload
            // retention (an oversized or never-completing first frame must
            // not delay the error).
            if (!state.clientControlFirstFrameSeen) {
                state.clientControlFirstFrameSeen = true;
                if (frameType != Constants.H3_SETTINGS) {
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("http3ConnectionManager.missingSettings"));
                    }
                    throw new Http3Exception(
                            sm.getString("http3ConnectionManager.missingSettings"),
                            Http3Error.H3_MISSING_SETTINGS);
                }
            }

            if (Constants.isHttp2ReservedFrame(frameType) ||
                    Constants.isForbiddenOnClientControlStream(frameType)) {
                // HTTP/2 frame types reserved by HTTP/3 (0x02, 0x06, 0x08,
                // 0x09) have no meaning here, and DATA, HEADERS and
                // PUSH_PROMISE carry request/push-stream semantics a client
                // control stream never has (a client MUST NOT send
                // PUSH_PROMISE at all): none of these are "unknown" values
                // to ignore - their receipt MUST be treated as a connection
                // error of type H3_FRAME_UNEXPECTED (RFC 9114 Sections
                // 7.2.1, 7.2.2, 7.2.5, 7.2.8, 11.2.1). Checked on the
                // header, so a rejected frame cannot claim buffer space
                // with a large declared length before failing.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.frameUnexpected",
                            Long.valueOf(streamId), Long.valueOf(frameType)));
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.frameUnexpected",
                                Long.valueOf(streamId), Long.valueOf(frameType)),
                        Http3Error.H3_FRAME_UNEXPECTED);
            }

            if (frameType == Constants.H3_SETTINGS &&
                    state.clientSettingsReceived) {
                // RFC 9114 Section 7.2.4: A receiver MUST treat receipt of a
                // second SETTINGS frame as a connection error of type
                // H3_FRAME_UNEXPECTED. Checked on the parsed header, before
                // any payload-size or completeness limit: the frame type is
                // already conclusive, and a large declared length must not
                // replace the required classification with a local
                // H3_EXCESSIVE_LOAD error or delay it until the payload has
                // arrived.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.duplicateSettings"));
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.duplicateSettings"),
                        Http3Error.H3_FRAME_UNEXPECTED);
            }

            if (!Constants.isKnownClientControlFrame(frameType)) {
                // Unknown frame type on the control stream: skip the
                // payload. Per RFC 9114 Section 9, unknown values in
                // extensible protocol elements (including frame types)
                // MUST be ignored. The payload is consumed rather than
                // retained, so a frame larger than the stream read buffer
                // is ignored (with any size) without stalling the stream.
                // The only position where a specific frame type is required
                // is the first frame (SETTINGS, enforced above).
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "http3ConnectionManager.ignoredControlFrame",
                            Long.valueOf(frameType),
                            Long.valueOf(streamId)));
                }
                if (state.noteIgnoredControlFrame(frameLength)) {
                    throw excessiveIgnoredData(streamId);
                }
                long skip = Math.min(frameLength, data.remaining());
                data.position(data.position() + (int) skip);
                if (skip < frameLength) {
                    // Payload spans reads: remember what is left to drop.
                    state.controlFrameSkipRemaining = frameLength - skip;
                    break;
                }
                continue;
            }

            if ((frameType == Constants.H3_GOAWAY ||
                    frameType == Constants.H3_MAX_PUSH_ID ||
                    frameType == Constants.H3_CANCEL_PUSH) &&
                    frameLength > 8) {
                // GOAWAY, MAX_PUSH_ID and CANCEL_PUSH carry exactly one
                // QUIC variable-length integer (RFC 9114 Sections 7.2.3,
                // 7.2.6 and 7.2.7), whose encoding is at most 8 bytes. A
                // longer declared payload is malformed regardless of the
                // local read-buffer size and MUST be classified as
                // H3_FRAME_ERROR (Section 7.1), not as the generic
                // H3_EXCESSIVE_LOAD re-assembly limit below.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "http3ConnectionManager.pushIdFrameMalformed",
                            Long.toHexString(frameType), Long.valueOf(frameLength)));
                }
                throw new Http3Exception(
                        sm.getString(
                                "http3ConnectionManager.pushIdFrameMalformed",
                                Long.toHexString(frameType), Long.valueOf(frameLength)),
                        Http3Error.H3_FRAME_ERROR);
            }

            // Compare the declared payload against the transport's per-stream
            // re-assembly window, not just the current buffer capacity: the
            // OpenSSL transport starts client uni-streams on a small (1 KiB)
            // buffer and only grows it to the configured read buffer size once
            // the buffer is full, so a frame that does not fit the current
            // capacity may still fit the window and complete once more data
            // arrives and the buffer grows.
            long window = Math.max((long) data.capacity(),
                    (long) state.getConnection().getReadBufferSize());
            if (frameLength > window - (data.position() - sp)) {
                // A known frame whose payload can never fit in the stream
                // re-assembly window cannot be completed from the retained
                // bytes. This is an implementation limit on re-assembly size,
                // signalled with H3_EXCESSIVE_LOAD rather than letting the
                // stream stall.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "http3ConnectionManager.controlFrameTooLarge",
                            Long.valueOf(frameType), Long.valueOf(frameLength),
                            Long.valueOf(window)));
                }
                throw new Http3Exception(
                        sm.getString(
                                "http3ConnectionManager.controlFrameTooLarge",
                                Long.valueOf(frameType), Long.valueOf(frameLength),
                                Long.valueOf(window)),
                        Http3Error.H3_EXCESSIVE_LOAD);
            }

            if (data.remaining() < frameLength) {
                // Incomplete (but small enough to fit) known frame payload:
                // retain partial bytes for the next read
                data.position(sp);
                break;
            }

            // The frame is complete and known. Charge it before parsing the
            // payload so a peer cannot keep the poll thread busy with an
            // unbounded stream of valid control frames (RFC 9114 Section
            // 10.5).
            if (state.noteKnownControlFrame(frameLength)) {
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "http3ConnectionManager.knownControlFrameBudget",
                            Long.valueOf(frameType), Long.valueOf(frameLength),
                            Integer.valueOf(MAX_KNOWN_CONTROL_FRAMES),
                            Long.valueOf(MAX_KNOWN_CONTROL_FRAME_BYTES)));
                }
                throw new Http3Exception(
                        sm.getString(
                                "http3ConnectionManager.knownControlFrameBudget",
                                Long.valueOf(frameType), Long.valueOf(frameLength),
                                Integer.valueOf(MAX_KNOWN_CONTROL_FRAMES),
                                Long.valueOf(MAX_KNOWN_CONTROL_FRAME_BYTES)),
                        Http3Error.H3_EXCESSIVE_LOAD);
            }

            if (frameType == Constants.H3_SETTINGS) {
                ByteBuffer settingsData = data.slice();
                settingsData.limit((int) frameLength);
                try {
                    // Parse (duplicate/reserved identifier checks, value
                    // ranges). The QPACK limits the peer advertises are not
                    // acted on: the server encoder does not use the dynamic
                    // table, so the peer's table capacity and blocked-stream
                    // count are irrelevant for outgoing field sections. The
                    // peer's SETTINGS_MAX_FIELD_SECTION_SIZE is retained on
                    // the connection state and applied when encoding
                    // response field sections (RFC 9114 Section 4.2.2).
                    Http3Settings clientSettings = new Http3Settings(settingsData);
                    // Publish the negotiated limit before the flag that
                    // tells other threads the SETTINGS have been consumed,
                    // so an observer that trusts the flag cannot see the
                    // stale default (-1, unlimited) peer limit. The limit
                    // field is volatile; the flag is only read on the poll
                    // thread today but is made volatile as well so the
                    // "settings received" publication is well ordered for
                    // any current or future cross-thread reader.
                    state.setPeerMaxFieldSectionSize(clientSettings.getMaxFieldSectionSize());
                    state.clientSettingsReceived = true;
                    if (log.isTraceEnabled()) {
                        log.trace(sm.getString(
                                "http3ConnectionManager.settingsReceived",
                                Long.valueOf(
                                        clientSettings.getMaxFieldSectionSize())));
                    }
                } catch (Http3Exception e) {
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("http3ConnectionManager.settingsError"), e);
                    }
                    throw e;
                }
                data.position(data.position() + (int) frameLength);
            } else if (frameType == Constants.H3_GOAWAY) {
                // RFC 9114 Section 7.2.6: GOAWAY frame from client
                // Payload: Push ID (i) - QUIC variable-length integer
                consumePushIdFrame(state, data, (int) frameLength, false);
            } else if (frameType == Constants.H3_MAX_PUSH_ID) {
                // RFC 9114 Section 7.2.7: MAX_PUSH_ID frame
                // Payload: Push ID (i) - QUIC variable-length integer
                consumePushIdFrame(state, data, (int) frameLength, true);
            } else if (frameType == Constants.H3_CANCEL_PUSH) {
                // RFC 9114 Section 7.2.3: CANCEL_PUSH is valid on the
                // control stream from either endpoint, but only for a push
                // ID the peer has promised with a PUSH_PROMISE frame. This
                // server does not implement push and never sends
                // PUSH_PROMISE, so the push ID can never have been promised:
                // receipt MUST be treated as a connection error of type
                // H3_ID_ERROR.
                long pushId = readPushId(data, (int) frameLength, Constants.H3_CANCEL_PUSH);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.cancelPushUnknown",
                            Long.valueOf(pushId)));
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.cancelPushUnknown",
                                Long.valueOf(pushId)),
                        Http3Error.H3_ID_ERROR);
            } else {
                // PRIORITY_UPDATE frames (RFC 9218 Sections 7 and 7.2) are
                // sent by clients on the control stream only; processing
                // applies or buffers the priority signal for the targeted
                // request stream. The type is known here: unknown types were
                // skipped above and reserved types rejected.
                processPriorityUpdateFrame(state, data, (int) frameLength, frameType);
            }
        }
    }


    /*
     * Reads the single QUIC variable-length integer (the Push ID) that makes
     * up the payload of the GOAWAY, MAX_PUSH_ID and CANCEL_PUSH frames
     * (RFC 9114 Sections 7.2.3, 7.2.6 and 7.2.7) and advances the buffer
     * past the frame payload. Per RFC 9114 Section 7.1 the payload MUST
     * contain exactly that field: additional bytes after it, or a payload
     * that terminates before the end of the integer, MUST be treated as a
     * connection error of type H3_FRAME_ERROR.
     */
    private long readPushId(ByteBuffer data, int frameLength, long frameType)
            throws Http3Exception {
        int payloadStart = data.position();
        long id = Qpack.decodeQuicInteger(data);
        if (id < 0 || data.position() != payloadStart + frameLength) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.pushIdFrameMalformed",
                        Long.toHexString(frameType), Long.valueOf(frameLength)));
            }
            throw new Http3Exception(
                    sm.getString("http3ConnectionManager.pushIdFrameMalformed",
                            Long.toHexString(frameType), Long.valueOf(frameLength)),
                    Http3Error.H3_FRAME_ERROR);
        }
        return id;
    }


    /*
     * Consumes a payload consisting of a single QUIC variable-length
     * integer (the Push ID) shared by the GOAWAY and MAX_PUSH_ID frames
     * (RFC 9114 Sections 7.2.6 and 7.2.7). When forMaxPushId is set, the
     * value is applied as a MAX_PUSH_ID, rejecting (per Section 7.2.7) a
     * value smaller than one previously received with a connection error of
     * type H3_ID_ERROR. When the payload is a GOAWAY identifier, a value
     * larger than one previously received is rejected with H3_ID_ERROR
     * (Section 5.2: successive GOAWAY identifiers must not increase; a
     * decrease is the normal graceful-shutdown pattern and is accepted).
     */
    private void consumePushIdFrame(ConnectionState state, ByteBuffer data, int frameLength,
            boolean forMaxPushId) throws Http3Exception {
        long id = readPushId(data, frameLength,
                forMaxPushId ? Constants.H3_MAX_PUSH_ID : Constants.H3_GOAWAY);
        if (forMaxPushId) {
            if (state.getMaxPushId() >= 0 && id < state.getMaxPushId()) {
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.maxPushIdDecreased",
                            Long.valueOf(id), Long.valueOf(state.getMaxPushId())));
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.maxPushIdDecreased",
                                Long.valueOf(id), Long.valueOf(state.getMaxPushId())),
                        Http3Error.H3_ID_ERROR);
            }
            state.setMaxPushId(id);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.maxPushIdProcessed",
                        Long.valueOf(id)));
            }
        } else {
            if (state.getLastGoawayId() >= 0 && id > state.getLastGoawayId()) {
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.goawayIdIncreased",
                            Long.valueOf(id), Long.valueOf(state.getLastGoawayId())));
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.goawayIdIncreased",
                                Long.valueOf(id), Long.valueOf(state.getLastGoawayId())),
                        Http3Error.H3_ID_ERROR);
            }
            state.setLastGoawayId(id);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.goawayReceived",
                        Long.valueOf(id)));
            }
        }
    }


    /*
     * Processes a PRIORITY_UPDATE frame (RFC 9218 Sections 7 and 7.2) from
     * the client control stream. Payload: a Prioritized Element ID (a QUIC
     * variable-length integer) followed by the Priority Field Value (ASCII
     * text, using the same representation as the Priority request header
     * field, RFC 9218 Section 5).
     * <p>
     * Validation applied per RFC 9218 Section 7.2:
     * <ul>
     * <li>The request-stream variant (0xF0700) MUST reference a request
     * stream (a client-initiated bidirectional stream ID, i.e. an ID with
     * (ID % 4) == 0); anything else is a connection error of type
     * H3_ID_ERROR. Note that, unlike HTTP/2 where stream 0 is the
     * connection stream, stream ID 0 is a valid request stream in
     * HTTP/3.</li>
     * <li>An ID beyond the client-initiated bidirectional stream limit
     * only SHOULD be an H3_ID_ERROR, and correctly evaluating the limit
     * requires knowledge of the transport-level stream window. The element ID
     * itself is therefore not range-checked here; the pending-update buffer
     * caps the number of buffered elements using the connection's
     * concurrent-stream limit (floored at 16 and capped at
     * MAX_PENDING_PRIORITY_UPDATES) in ConnectionState.applyPriorityUpdate.</li>
     * <li>The push-stream variant (0xF0701) MUST reference a promised push
     * stream. This implementation does not implement push and never sends
     * PUSH_PROMISE, so receipt is always a connection error of type
     * H3_ID_ERROR (the same reasoning as CANCEL_PUSH).</li>
     * <li>An unparsable Priority Field Value is ignored: RFC 9218 Section 7
     * only permits (MAY) a connection error for it, RFC 9218 Section 4
     * requires invalid priority parameters to be ignored, and this matches
     * the HTTP/2 behavior in Http2Parser.readPriorityUpdateFrame.</li>
     * </ul>
     */
    private void processPriorityUpdateFrame(ConnectionState state, ByteBuffer data,
            int frameLength, long frameType) throws Http3Exception {
        // An incomplete decode does not consume bytes: decodeQuicInteger()
        // restores the buffer position to the start of the integer. The
        // elementId/varintLength check below maps an incomplete or oversized
        // field to the mandated H3_FRAME_ERROR before the rest of the payload
        // is interpreted.
        int varintStart = data.position();
        long elementId = Qpack.decodeQuicInteger(data);
        int varintLength = data.position() - varintStart;

        // Per RFC 9114 Section 7.1, a frame payload that does not match the
        // frame definition (here: a Prioritized Element ID that is incomplete
        // or does not fit in the declared frame length) is a connection error
        // of type H3_FRAME_ERROR (the same treatment as the Push ID payload
        // of GOAWAY/MAX_PUSH_ID/CANCEL_PUSH in readPushId()).
        if (elementId < 0 || varintLength > frameLength) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.priorityUpdateFrameMalformed",
                        Long.valueOf(frameType)));
            }
            throw new Http3Exception(
                    sm.getString("http3ConnectionManager.priorityUpdateFrameMalformed",
                            Long.valueOf(frameType)),
                    Http3Error.H3_FRAME_ERROR);
        }

        if (frameType == Constants.H3_PRIORITY_UPDATE_PUSH) {
            // Push-stream variant: nothing can have been promised - reject
            // with H3_ID_ERROR (RFC 9218 Section 7.2).
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.priorityUpdateNoPushPromise",
                        Long.valueOf(elementId)));
            }
            throw new Http3Exception(
                    sm.getString("http3ConnectionManager.priorityUpdateNoPushPromise",
                            Long.valueOf(elementId)),
                    Http3Error.H3_ID_ERROR);
        }

        // Request-stream variant (0xF0700): the element ID must be a
        // client-initiated bidirectional stream ID or it is a connection
        // error of type H3_ID_ERROR (RFC 9218 Section 7.2).
        if ((elementId & 3) != 0) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.priorityUpdateRejectedElementId",
                        Long.valueOf(elementId)));
            }
            throw new Http3Exception(
                    sm.getString("http3ConnectionManager.priorityUpdateRejectedElementId",
                            Long.valueOf(elementId)),
                    Http3Error.H3_ID_ERROR);
        }

        // Parse the Priority Field Value. An unparsable value is ignored
        // (RFC 9218 Section 7 MAY-level, Section 4 "MUST be ignored"). An
        // empty field value is a valid empty Structured Fields Dictionary
        // and therefore applies the RFC 9218 default parameters; it is
        // parsed like any other value rather than skipped.
        Priority priority = null;
        int fieldValueLength = frameLength - varintLength;
        byte[] fieldBytes = new byte[fieldValueLength];
        ByteBuffer fieldData = data.duplicate();
        fieldData.limit(fieldData.position() + fieldValueLength);
        fieldData.get(fieldBytes);
        try {
            priority = Priority.parsePriority(new StringReader(
                    new String(fieldBytes, StandardCharsets.US_ASCII)));
        } catch (IOException ioe) {
            // Not possible with StringReader
        } catch (IllegalArgumentException iae) {
            if (log.isTraceEnabled()) {
                int logLength = Math.min(fieldBytes.length,
                        MAX_PRIORITY_FIELD_VALUE_LOG_BYTES);
                String logValue = new String(fieldBytes, 0, logLength,
                        StandardCharsets.ISO_8859_1);
                if (logLength < fieldBytes.length) {
                    logValue += "...";
                }
                log.trace(sm.getString(
                        "http3ConnectionManager.priorityUpdateIgnoredValue",
                        Long.valueOf(elementId), Http3Log.printable(logValue)), iae);
            }
        }

        if (priority != null) {
            state.applyPriorityUpdate(elementId, priority);
        }

        // Advance past the remainder of the frame payload: the field value
        // was read from a duplicate view, the control-stream loop continues
        // with the next frame at the end of this one.
        data.position(varintStart + frameLength);
    }


    /*
     * A single QPACK instruction handler (encoder or decoder stream).
     */
    private interface QpackInstructionHandler {
        void process(ByteBuffer data) throws QpackException;
    }


    /**
     * Processes the client QPACK encoder stream (stream type 0x02).
     * Per RFC 9204 Section 4.2, the encoder stream carries encoder
     * instructions from encoder to decoder. The stream type varint has
     * already been read by {@link #processClientUniStreamData}.
     */
    private void processQpackEncoderStream(ConnectionState state,
            long streamId, ByteBuffer data) throws Http3Exception {
        // Process QPACK encoder instructions on the shared decoder
        // (encoder stream -> decoder, per RFC 9204 Section 4.2)
        processQpackInstructions(state, streamId, data,
                sharedDecoder::processInstruction,
                Http3Error.H3_QPACK_ENCODER_STREAM_ERROR);
    }


    /**
     * Processes the client QPACK decoder stream (stream type 0x03).
     * Per RFC 9204 Section 4.2, the decoder stream carries decoder
     * instructions from decoder to encoder. The stream type varint has
     * already been read by {@link #processClientUniStreamData}.
     */
    private void processQpackDecoderStream(ConnectionState state,
            long streamId, ByteBuffer data) throws Http3Exception {
        // Process QPACK decoder instructions: Section Acknowledgment,
        // Stream Cancellation, Insert Count Increment (RFC 9204 Section 4.4)
        processQpackInstructions(state, streamId, data,
                this::processDecoderInstruction,
                Http3Error.H3_QPACK_DECODER_STREAM_ERROR);
    }


    /*
     * Consumes whole QPACK instructions from the buffer until it is
     * exhausted or an instruction is incomplete (the handler rewinds the
     * buffer, so the partial bytes are retained for the next read). A
     * failure to interpret an instruction is a connection error whose type
     * depends on the stream the instructions arrived on (RFC 9204
     * Section 6).
     */
    private void processQpackInstructions(ConnectionState state, long streamId,
            ByteBuffer data, QpackInstructionHandler handler,
            Http3Error streamError) throws Http3Exception {
        while (data.hasRemaining()) {
            int posBefore = data.position();
            try {
                handler.process(data);
            } catch (QpackException e) {
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("http3ConnectionManager.qpackError"), e);
                }
                throw new Http3Exception(
                        sm.getString("http3ConnectionManager.qpackError"), streamError, e);
            }
            if (data.position() == posBefore) {
                // Incomplete instruction: the handler rewound the buffer
                // waiting for more data. Retain it for the next read,
                // unless the retained bytes already fill the stream read
                // buffer: the buffer is the entire retention window, so the
                // instruction can never complete and must fail the
                // connection instead of stalling the stream forever.
                // (The constructor's capacity clamp keeps
                // QpackDecoder.encodedLiteralBudget() plus instruction
                // overhead within the endpoint's configured read-buffer window,
                // so bounded instruction forms normally retry only after
                // additional bytes arrive. A reduced readBufferSize at runtime
                // can invalidate that assumption, and this check also covers
                // any instruction form whose handler rewinds without a length
                // bound.)
                long retained = data.limit() - data.position();
                // Charge every incomplete re-parse attempt. The handler
                // rewinds and re-parses the retained prefix on each new read
                // event; without charging the retained bytes, a peer can
                // keep the poll thread re-parsing an incomplete instruction
                // indefinitely without consuming the instruction budget.
                if (state.noteQpackInstructionBytes(retained)) {
                    throw new Http3Exception(
                            sm.getString(
                                    "http3ConnectionManager.qpackInstructionBudget",
                                    Long.valueOf(streamId),
                                    Integer.valueOf(MAX_QPACK_INSTRUCTIONS),
                                    Long.valueOf(MAX_QPACK_INSTRUCTION_BYTES)),
                            Http3Error.H3_EXCESSIVE_LOAD);
                }
                if (retained >= data.capacity()) {
                    throw partialDataTooLarge(streamId);
                }
                break;
            }
            // Account the complete instruction against the per-connection
            // inbound budget. The instructions are parsed inline on the QUIC
            // poll thread, so the work per connection must stay finite
            // (RFC 9114 Section 10.5); an unbounded stream of tiny valid
            // instructions would otherwise occupy that thread indefinitely.
            if (state.noteQpackInstruction(data.position() - posBefore)) {
                throw new Http3Exception(
                        sm.getString(
                                "http3ConnectionManager.qpackInstructionBudget",
                                Long.valueOf(streamId),
                                Integer.valueOf(MAX_QPACK_INSTRUCTIONS),
                                Long.valueOf(MAX_QPACK_INSTRUCTION_BYTES)),
                        Http3Error.H3_EXCESSIVE_LOAD);
            }
        }
    }


    /**
     * Processes a single decoder instruction from the client QPACK
     * decoder stream (RFC 9204 Section 4.4). There are three forms:
     * <ul>
     * <li>Section Acknowledgment: 1 + iRP(m=7) stream ID (4.4.1)</li>
     * <li>Stream Cancellation: 01 + iRP(m=6) stream ID (4.4.2)</li>
     * <li>Insert Count Increment: 00 + iRP(m=6) increment (4.4.3)</li>
     * </ul>
     * This server's encoder never inserts into the dynamic table, so no
     * field section it emits references dynamic table entries: no Section
     * Acknowledgment can be associated with a field section (a connection
     * error of type QPACK_DECODER_STREAM_ERROR, RFC 9204 Section 4.4.1)
     * and no Insert Count Increment can be associated with insertions
     * (likewise QPACK_DECODER_STREAM_ERROR, RFC 9204 Section 4.4.3 - the
     * zero increment case is explicitly required there). Stream
     * Cancellation is advisory and has no effect here.
     * When the instruction is incomplete (spanning reads), the buffer
     * is rewound to its position before the instruction so the caller
     * observes no progress and retains the bytes for the next read.
     */
    private void processDecoderInstruction(ByteBuffer buffer) throws QpackException {
        if (buffer.remaining() < 1) {
            return;
        }

        int start = buffer.position();
        int firstByte = buffer.get() & 0xFF;

        boolean isSectionAck = (firstByte & 0x80) != 0;
        long value = Qpack.decodeIrp(buffer, isSectionAck ? 7 : 6, firstByte);
        if (value < 0) {
            // Incomplete instruction: rewind so the caller retains
            // the bytes for the next read.
            buffer.position(start);
            return;
        }

        if (isSectionAck) {
            // Section Acknowledgment (RFC 9204 Section 4.4.1): it cannot
            // be associated with any field section this server emitted
            // (none reference the dynamic table), which the RFC requires
            // to be treated as a connection error of type
            // QPACK_DECODER_STREAM_ERROR.
            throw new QpackException(sm.getString(
                    "http3ConnectionManager.qpackSectionAckUnexpected",
                    Long.valueOf(value)));
        }

        if ((firstByte & 0xC0) == 0x40) {
            // Stream Cancellation (RFC 9204 Section 4.4.2): advisory. No
            // stream can be blocked on this server's encoder output, so
            // the instruction has no state to release and is consumed.
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("http3ConnectionManager.qpackStreamCancellation",
                        Long.valueOf(value)));
            }
            return;
        }

        // Insert Count Increment (RFC 9204 Section 4.4.3): the increment
        // references insertions on this server's encoder stream that never
        // happened (the encoder does not use the dynamic table) and cannot
        // be associated; a zero increment is explicitly required to be a
        // connection error of type QPACK_DECODER_STREAM_ERROR.
        throw new QpackException(
                sm.getString("http3ConnectionManager.qpackInsertCountIncrementUnexpected",
                        Long.valueOf(value)));
    }


    /**
     * Gets the connection state for a connection.
     *
     * @param connection The QUIC connection for which the state is required
     *
     * @return The connection state for the given connection
     */
    @Override
    public ConnectionState getState(QuicConnection connection) {
        return connections.get(connection);
    }


    /**
     * Returns the shared QPACK decoder for this connection.
     * Per RFC 9204, all streams share a single decoder with a unified dynamic table.
     *
     * @return The shared QPACK decoder for this connection
     */
    public QpackDecoder getSharedDecoder() {
        return sharedDecoder;
    }


    /**
     * Accounts one ignored/padding frame on a request stream against the
     * connection-lifetime request padding budget.
     *
     * @param connection The QUIC connection
     * @param payloadLength The declared frame payload length
     *
     * @return {@code true} if the connection budget was exceeded
     */
    public boolean noteRequestNonBodyFrame(QuicConnection connection,
            long payloadLength) {
        ConnectionState state = connections.get(connection);
        return state != null && state.noteRequestNonBodyFrame(payloadLength);
    }


    /**
     * Returns the snapshotted SETTINGS_QPACK_BLOCKED_STREAMS value for this
     * connection.
     *
     * @return The snapshotted blocked-stream limit
     */
    int getQpackBlockedStreams() {
        return settingsQpackBlockedStreams;
    }


    /**
     * Returns the snapshotted SETTINGS_MAX_FIELD_SECTION_SIZE value for this
     * connection, clamped to a non-negative value. A configured negative
     * value is enforced and advertised as the explicit zero-byte limit, so
     * the snapshot matches the effective value rather than exposing the raw
     * configuration value.
     *
     * @return The snapshotted maximum field section size, clamped to a
     *         non-negative value
     */
    long getMaxFieldSectionSize() {
        return Constants.clampToNonNegativeInt(settingsMaxFieldSectionSize);
    }


    /**
     * Notes that a Section Acknowledgment instruction must be emitted for a
     * field section that was decoded on the given stream using
     * representations containing dynamic table references
     * (RFC 9204 Section 2.2.2.1). The instruction is written to the server
     * QPACK decoder stream by the next flush
     * ({@link #flushPendingDecoderInstructions}).
     *
     * @param connection The QUIC connection
     * @param streamId The stream ID the field section was received on
     *
     * @return {@code true} if the instruction was queued, or if the
     *         connection state is absent (the connection is gone, so no
     *         instruction can be delivered and there is nothing to fail);
     *         {@code false} if the per-connection limit of pending decoder
     *         instructions was reached (the caller MUST fail the connection)
     */
    public boolean noteSectionAcknowledgment(QuicConnection connection, long streamId) {
        ConnectionState state = connections.get(connection);
        if (state != null) {
            boolean queued = state.noteSectionAcknowledgment(streamId);
            if (queued) {
                connection.setProtocolDataPending(true);
            }
            return queued;
        }
        return true;
    }


    /**
     * Notes that a Stream Cancellation instruction must be emitted for the
     * given stream because it was reset or abandoned before all of its
     * encoded field sections were processed (RFC 9204 Section 2.2.2.2).
     * The instruction is written to the server QPACK decoder stream by the
     * next flush ({@link #flushPendingDecoderInstructions}).
     *
     * @param connection The QUIC connection
     * @param streamId The stream ID of the abandoned stream
     *
     * @return {@code true} if the instruction was queued, or if the
     *         connection state is absent (the connection is gone, so no
     *         instruction can be delivered and there is nothing to fail);
     *         {@code false} if the per-connection limit of pending decoder
     *         instructions was reached (the caller MUST fail the connection)
     */
    public boolean noteStreamCancellation(QuicConnection connection, long streamId) {
        ConnectionState state = connections.get(connection);
        if (state != null) {
            boolean queued = state.noteStreamCancellation(streamId);
            if (queued) {
                connection.setProtocolDataPending(true);
            }
            return queued;
        }
        return true;
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3 a stream the transport rejected at accept time was
     * abandoned before any of its field sections was processed, so the
     * peer's encoder is owed a Stream Cancellation for any dynamic table
     * entries the section it carried referenced (RFC 9204 Section 2.2.2.2).
     */
    @Override
    public void noteStreamRejected(QuicConnection connection, long streamId) {
        noteStreamAbandoned(connection, streamId);
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3 a request stream reset by the peer (or abandoned before all
     * of its encoded field sections were processed) must generate a Stream
     * Cancellation instruction (RFC 9204 Section 2.2.2.2). This notification
     * is used when no processor is able to observe the reset itself, for
     * example a request stream reset before it was dispatched.
     */
    @Override
    public void noteStreamAbandoned(QuicConnection connection, long streamId) {
        if (!noteStreamCancellation(connection, streamId)) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString(
                        "http3ConnectionManager.pendingDecoderInstructionsFull",
                        Integer.valueOf(MAX_PENDING_DECODER_INSTRUCTIONS)));
            }
            // Same treatment as the processor-side noteDecoderInstruction:
            // the backlog means the peer never drains the QPACK decoder
            // stream, which must not be able to grow state without bound.
            connection.failConnection(Http3Error.H3_EXCESSIVE_LOAD.getCode(),
                    sm.getString("http3ConnectionManager.qpackDecoderInstructionBacklog"));
        }
    }


    /**
     * Reserves one of the connection's slots for a request stream blocked
     * waiting for QPACK encoder stream inserts (RFC 9204 Section 2.1.2).
     *
     * @param connection The QUIC connection
     * @param limit      The per-connection limit on concurrently blocked
     *                   streams
     *
     * @return {@code true} if a slot was reserved; {@code false} if the
     *         limit (or the connection's absence) prevents blocking, in
     *         which case the caller MUST treat the field section as a
     *         decompression failure
     */
    public boolean acquireBlockedStreamSlot(QuicConnection connection, int limit) {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return false;
        }
        return state.acquireBlockedStreamSlot(limit);
    }


    /**
     * Releases a blocked-stream slot reserved by
     * {@link #acquireBlockedStreamSlot}.
     *
     * @param connection The QUIC connection
     */
    public void releaseBlockedStreamSlot(QuicConnection connection) {
        ConnectionState state = connections.get(connection);
        if (state != null) {
            state.releaseBlockedStreamSlot();
        }
    }


    /**
     * Emits the pending decoder instructions (Section Acknowledgment,
     * Stream Cancellation, Insert Count Increment) on the server QPACK
     * decoder stream (RFC 9204 Section 4.4). Any encoder instructions
     * received on the client QPACK encoder stream since the last flush are
     * acknowledged with an Insert Count Increment (Section 2.2.2.3).
     * <p>
     * Must be called on the QUIC poll thread, or on the stop thread during
     * the serialized shutdown drain after the poll thread has joined: it
     * writes to the native QPACK decoder stream. The {@code note*} methods
     * that queue instructions may be called from any thread. Internal to this
     * class: the endpoint reaches it through the
     * {@link #flushPendingProtocolData} guard.
     *
     * @param connection The QUIC connection
     *
     * @return {@code true} if at least one byte was accepted by the decoder
     *         stream write during this call
     */
    private boolean flushPendingDecoderInstructions(QuicConnection connection) {
        ConnectionState state = connections.get(connection);
        if (state == null) {
            return false;
        }

        QuicStream decoderStream = null;
        boolean clearPending = false;
        boolean backlogExceeded = false;
        // Take an initial snapshot so an idle connection does not need to
        // inspect the transport stream. The pending batch is recomputed after
        // the stream check because workers may queue while the lock is released.
        synchronized (state) {
            long totalInserts = sharedDecoder.getTotalInserts();
            long insertDelta = totalInserts - state.lastReportedInserts;
            int pendingCount = state.pendingSectionAcks.size()
                    + state.pendingCancellations.size();
            if (insertDelta <= 0 && pendingCount == 0 &&
                    state.unsentInstructions.isEmpty()) {
                clearPending = true;
            } else {
                decoderStream = state.serverQpackDecoderStream;
                if (decoderStream == null) {
                    // The server QPACK decoder stream does not exist yet; the
                    // instructions remain pending and are flushed on a later call.
                    return false;
                }
            }
        }

        if (clearPending) {
            clearProtocolDataPending(state, connection);
            return false;
        }

        // Do not serialize anything until the server QPACK decoder
        // stream exists and its stream-type/init bytes have been accepted by
        // the transport. Serializing while the stream is unavailable would create
        // InstructionChunk allocations that can never be written and
        // would let a peer that withholds SETTINGS grow the queue up to
        // the instruction cap with tiny inputs. The stream buffer is a
        // transport-owned object, so do not hold the state monitor while
        // inspecting it.
        ByteBuffer pendingInit = decoderStream.getWriteBuffer();
        if (pendingInit != null && pendingInit.hasRemaining()) {
            // The stream type byte has not been accepted by the transport yet
            // (the endpoint is retrying the init write); writing instructions
            // before it would corrupt the stream. The flush is retried on a
            // later call once the init bytes are out of the write buffer.
            return false;
        }

        synchronized (state) {
            // Do not write to a stale handle if its registration changed while
            // the lock was released.
            if (state.serverQpackDecoderStream != decoderStream) {
                return false;
            }

            long totalInserts = sharedDecoder.getTotalInserts();
            long insertDelta = totalInserts - state.lastReportedInserts;
            int pendingCount = state.pendingSectionAcks.size()
                    + state.pendingCancellations.size();
            if (insertDelta <= 0 && pendingCount == 0 &&
                    state.unsentInstructions.isEmpty()) {
                clearPending = true;
            } else if (insertDelta > 0 || pendingCount > 0) {
                // Serialize anything newly pending into the byte queue first.
                // From the moment a batch is serialized, its bytes (queue,
                // then wire) are the instructions' only representation: the
                // ID sets and the insert-count watermark are consumed by the
                // serialization, so a write the transport accepts only as a
                // prefix leaves exactly the unsent suffix queued. Rebuilding
                // a retry from the ID sets would re-emit bytes already in
                // flight.
                // The Insert Count Increment is generated by this flush,
                // outside noteDecoderInstruction(), so it must be included in
                // the same pending-instruction cap here. Without this check a
                // peer that keeps sending encoder instructions and never
                // reads the server decoder stream could grow the unsent byte
                // queue without bound (each flush appends a new increment
                // chunk even when earlier chunks cannot be written).
                int newInstructions = pendingCount + (insertDelta > 0 ? 1 : 0);
                if (state.unsentInstructionCount + newInstructions >
                        MAX_PENDING_DECODER_INSTRUCTIONS) {
                    backlogExceeded = true;
                } else {
                    // Build the instruction bytes:
                    // Section Acknowledgment (4.4.1): 1 + iRP(m=7) stream ID
                    // Stream Cancellation (4.4.2): 01 + iRP(m=6) stream ID
                    // Insert Count Increment (4.4.3): 00 + iRP(m=6) increment
                    // Each iRP-encoded value occupies at most
                    // Qpack.MAX_IRP_ENCODED_LENGTH bytes (the +1 accounts for the
                    // Insert Count Increment; a 9-byte per-value bound would
                    // overflow for a value whose iRP encoding is 10 bytes, and
                    // the resulting BufferOverflowException on the poll thread
                    // would poison every later flush of this connection).
                    ByteBuffer instructions = ByteBuffer.allocate(
                            32 + Qpack.MAX_IRP_ENCODED_LENGTH * (pendingCount + 1));
                    // The Insert Count Increment must precede the Section
                    // Acknowledgments of this batch. A Section Acknowledgment
                    // advances the peer's Known Received Count to the Required
                    // Insert Count of the acknowledged field section (RFC 9204
                    // Section 2.1.4). An Increment sent after it would then add
                    // the same inserts again and could take the peer's Known
                    // Received Count beyond the number of inserts the encoder
                    // sent - which RFC 9204 Section 4.4.3 requires the encoder
                    // to treat as a connection error (QPACK_DECODER_STREAM_ERROR).
                    // Sending the Increment first saturates the Known Received
                    // Count at totalInserts, after which the acknowledgments
                    // (whose Required Insert Count is at most totalInserts) are
                    // no-ops for the count. This also keeps a partial write safe:
                    // QUIC delivers the decoder stream in order, so a prefix can
                    // only contain the earlier instructions.
                    int serialized = pendingCount + (insertDelta > 0 ? 1 : 0);
                    int[] instructionEndOffsets = new int[serialized];
                    int instructionIndex = 0;
                    if (insertDelta > 0) {
                        // Insert Count Increment (4.4.3): 00 + iRP(m=6) increment
                        Qpack.encodeIrp(instructions, 0x00, 6, insertDelta);
                        instructionEndOffsets[instructionIndex++] =
                                instructions.position();
                    }
                    for (long streamId : state.pendingSectionAcks) {
                        // Section Acknowledgment (4.4.1): 1 + iRP(m=7) stream ID
                        Qpack.encodeIrp(instructions, 0x80, 7, streamId);
                        instructionEndOffsets[instructionIndex++] =
                                instructions.position();
                    }
                    for (long streamId : state.pendingCancellations) {
                        // Stream Cancellation (4.4.2): 01 + iRP(m=6) stream ID
                        Qpack.encodeIrp(instructions, 0x40, 6, streamId);
                        instructionEndOffsets[instructionIndex++] =
                                instructions.position();
                    }
                    instructions.flip();
                    state.unsentInstructions.addLast(
                            new ConnectionState.InstructionChunk(instructions,
                                    instructionEndOffsets));
                    state.unsentInstructionCount += serialized;
                    state.lastReportedInserts = totalInserts;
                    state.pendingSectionAcks.clear();
                    state.pendingCancellations.clear();
                }
            }
        }

        if (clearPending) {
            clearProtocolDataPending(state, connection);
            return false;
        }
        if (backlogExceeded) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString(
                        "http3ConnectionManager.pendingDecoderInstructionsFull",
                        Integer.valueOf(MAX_PENDING_DECODER_INSTRUCTIONS)));
            }
            // Native teardown may re-enter connection callbacks or block.
            // Never call it while holding the state monitor.
            connection.failConnection(Http3Error.H3_EXCESSIVE_LOAD.getCode(),
                    sm.getString("http3ConnectionManager.qpackDecoderInstructionBacklog"));
            return false;
        }

        // Drain the queue in wire order. A partial accept keeps the head
        // chunk queued with its position advanced past the accepted
        // prefix, so the next attempt re-presents exactly the bytes that
        // are still unsent. Only the queue snapshot and its bookkeeping are
        // done under the state monitor; native writes happen without it.
        boolean progress = false;
        while (true) {
            ConnectionState.InstructionChunk chunk;
            int before = 0;
            synchronized (state) {
                chunk = state.unsentInstructions.peekFirst();
                if (chunk != null) {
                    before = chunk.buffer.position();
                }
            }
            if (chunk == null) {
                break;
            }

            connection.writeToStream(decoderStream, chunk.buffer);

            boolean hasRemaining = false;
            synchronized (state) {
                int after = chunk.buffer.position();
                if (after != before) {
                    progress = true;
                    // Retire only the instructions whose final byte was
                    // accepted; an instruction partially accepted remains
                    // counted until the rest of its bytes reach the transport.
                    while (chunk.consumedInstructions <
                            chunk.instructionEndOffsets.length &&
                            after >= chunk.instructionEndOffsets[
                                    chunk.consumedInstructions]) {
                        chunk.consumedInstructions++;
                        state.unsentInstructionCount--;
                    }
                }
                hasRemaining = chunk.buffer.hasRemaining();
                if (!hasRemaining) {
                    state.unsentInstructions.pollFirst();
                }
            }
            if (hasRemaining) {
                break;
            }
        }

        boolean empty;
        synchronized (state) {
            empty = state.unsentInstructions.isEmpty();
        }
        if (empty) {
            // Nothing (further) pending: drop the transport's sweep mark.
            clearProtocolDataPending(state, connection);
        }
        // A non-empty queue remains marked for retry. Do not log every
        // no-progress poll sweep; the pending mark is the useful signal.
        return progress;
    }


    /*
     * Clear the transport's pending mark without holding the state monitor.
     * A worker can queue an instruction and set the mark while the clear is
     * in progress. Re-check after clearing and restore the mark if necessary;
     * a worker that queues after the re-check sets the mark after the clear.
     */
    private void clearProtocolDataPending(ConnectionState state,
            QuicConnection connection) {
        connection.setProtocolDataPending(false);
        boolean pending;
        synchronized (state) {
            pending = sharedDecoder.getTotalInserts() > state.lastReportedInserts ||
                    !state.pendingSectionAcks.isEmpty() ||
                    !state.pendingCancellations.isEmpty() ||
                    !state.unsentInstructions.isEmpty();
        }
        if (pending) {
            connection.setProtocolDataPending(true);
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * For HTTP/3 this emits the pending QPACK decoder instructions, if any,
     * for the given connection. Called periodically from the QUIC poll thread
     * and during the endpoint's serialized shutdown drain so that Section
     * Acknowledgment, Stream Cancellation and Insert Count Increment
     * instructions reach the peer without having to wait for the next client
     * unidirectional stream read (RFC 9204 Sections 2.2.2.1, 2.2.2.2,
     * 2.2.2.3).
     *
     * @param connection The QUIC connection
     */
    @Override
    public void flushPendingProtocolData(QuicConnection connection) {
        flushPendingDecoderInstructions(connection);
    }


    /**
     * {@inheritDoc}
     * <p>
     * Reports whether the decoder-instruction write advanced. A blocked
     * decoder stream (not created yet, or still waiting for its stream-type
     * byte to leave the write buffer) or a write that accepts no bytes
     * returns {@code false}, so the OpenSSL endpoint does not treat a
     * no-progress flush as a successful flush that warrants an engine tick.
     */
    @Override
    public boolean flushPendingProtocolDataProgress(QuicConnection connection) {
        return flushPendingDecoderInstructions(connection);
    }


    /*
     * A retained partial (uni-stream type varint, control-stream frame
     * header or QPACK instruction) that cannot complete from the stream
     * read buffer - which is the entire retention window - never will:
     * resolve the message, log it at debug level (the peer-triggered error is
     * reported to the peer and not a server fault) and return the connection
     * error of type H3_EXCESSIVE_LOAD, so callers can use
     * {@code throw partialDataTooLarge(streamId)} instead of stalling the
     * stream.
     */
    private Http3Exception partialDataTooLarge(long streamId) {
        return connectionError("http3ConnectionManager.partialDataTooLarge",
                streamId);
    }


    /*
     * The error for an ignored-frame/discarded-data budget exhaustion on the
     * given stream. Connection-scoped because the per-connection budget is
     * shared by all of the connection's ignored data.
     */
    private Http3Exception excessiveIgnoredData(long streamId) {
        return connectionError("http3ConnectionManager.excessiveIgnoredData",
                streamId);
    }


    /*
     * The connection error (H3_EXCESSIVE_LOAD) for a resource-limit violation
     * on the given stream: a partial frame/instruction that can never complete
     * from the read buffer, or an ignored-data budget exhaustion. Shared by
     * the two named factories so their only difference is the message key.
     */
    private Http3Exception connectionError(String messageKey, long streamId) {
        String message = sm.getString(messageKey, Long.valueOf(streamId));
        if (log.isDebugEnabled()) {
            log.debug(message);
        }
        return new Http3Exception(message, Http3Error.H3_EXCESSIVE_LOAD);
    }


    /*
     * Returns a connection ID for diagnostics, including for test
     * ConnectionState instances that have no connection.
     */
    private static String connectionId(QuicConnection connection) {
        return connection == null ? null : connection.getConnectionId();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Returns the HTTP/3 connection error code carried by the given
     * throwable, or 0 if it does not carry one. Used to propagate the
     * error code into the QUIC CONNECTION_CLOSE frame (RFC 9114 Section 8).
     *
     * @param t The throwable
     * @return The HTTP/3 error code, or 0
     */
    @Override
    public long getProtocolErrorCode(Throwable t) {
        if (t instanceof Http3StreamException) {
            // A stream-scoped failure must never be mapped to a
            // connection-level error code: callers treat a non-zero result as
            // a connection error, and stream error codes are not valid
            // connection codes (RFC 9114 Section 8.1). Returning 0 makes the
            // caller fall back to its generic connection error. Request-stream
            // failures are handled by the stream error path before they can
            // reach a connection-level catch; this is defence in depth.
            return 0L;
        }
        return (t instanceof Http3Exception e) ? e.getError().getCode() : 0L;
    }


    /**
     * Per-connection HTTP/3 state.
     */
    public static class ConnectionState implements QuicConnectionManager.ConnectionState {
        private final QuicConnection connection;
        // ENABLE_CONNECT_PROTOCOL value advertised in this connection's
        // SETTINGS frame. Kept on the state so request validation follows the
        // negotiated value even if the connector property changes later.
        private final boolean enableConnectProtocol;
        // Volatile so the SETTINGS-received publication (and the peer limit
        // written before it) is visible to readers outside the poll thread.
        private volatile boolean clientSettingsReceived;
        private long maxPushId = -1;
        private long lastGoawayId = -1;
        // Volatile because it is written on the QUIC poll thread (when the
        // client's SETTINGS are processed) and read by executor worker
        // threads (the response field section limit in Http3Processor).
        // -1 means the peer did not declare a limit; 0 is an explicit limit.
        private volatile long peerMaxFieldSectionSize = -1;
        private long activeStreamCount = 0;
        // Volatile because it is updated on the QUIC poll thread (transport
        // stream limit reconciliation) after the state has been published
        // via the connection map, and may be read through the public
        // accessor outside the poll thread.
        private volatile long maxConcurrentStreams = 100; // Tomcat connector default; RFC 9114 defines no default
        private long lastProcessedStreamId = -1;
        // Identifier carried by the most recent GOAWAY sent on this
        // connection, or -1 if none was sent. Successive identifiers MUST
        // NOT be greater than any previously sent one (RFC 9114
        // Section 5.2). Written and read on the QUIC poll thread (the
        // stream-limit notification); the endpoint shutdown notification
        // uses the same field after the poll loop has stopped and the poll
        // tasks have been drained, so it runs with the poll thread as the
        // only other caller serialized behind the drain.
        private long lastSentGoawayId = -1;

        // Client unidirectional streams, keyed by stream ID. Stream IDs are
        // assigned in creation order (RFC 9000 Section 2.1), so the IDs of
        // the client's control/QPACK streams are not known in advance; they
        // are identified by the stream type read from the start of each
        // stream (RFC 9114 Section 6.2.1, RFC 9204 Section 4.2).
        // These fields are confined to the QUIC poll thread, except for
        // serialized shutdown-drain callbacks invoked on the stop thread
        // after the poll thread has joined, as allowed by the
        // QuicConnectionManager.processClientUniStreamData() threading
        // contract. The critical-stream check-then-set below and the
        // per-connection control/QPACK budgets rely on that serialization;
        // callers must not dispatch this work to arbitrary threads. The fields
        // are volatile so any reader outside the poll thread sees a coherent
        // value and so the longs are non-torn on 32-bit JVMs, but volatility
        // does not make the check-then-set atomic. The interface method
        // clientUniStreamClosed() is invoked on the poll thread (or in the
        // serialized shutdown drain after poll-thread join).
        private volatile long clientControlStreamId = -1;
        private volatile long clientQpackEncoderStreamId = -1;
        private volatile long clientQpackDecoderStreamId = -1;
        private boolean clientControlFirstFrameSeen = false;
        // Scratch [type, length] for decoding a control-stream frame header.
        // Confined to the QUIC poll thread, like the other control-stream
        // fields above.
        private final long[] clientControlFrameHeader = new long[2];
        // Remaining bytes of an unknown control-stream frame's payload that
        // are being skipped without being retained (RFC 9114 Section 9).
        // Written and read on the QUIC poll thread, and in serialized
        // shutdown-drain callbacks after poll-thread join (see the
        // QuicConnectionManager.processClientUniStreamData contract). The
        // count is bounded by the frame's declared length and cleared as its
        // payload is consumed.
        private long controlFrameSkipRemaining;
        // Budgets for protocol elements this endpoint only ignores. The QUIC
        // poll thread processes client unidirectional stream data inline, so
        // an unbounded stream of unknown frames/padding could consume
        // processing capacity indefinitely (RFC 9114 Section 10.5).
        private int ignoredControlFrameCount;
        private long ignoredControlFrameBytes;
        // Budget for known control-stream frames, which are also parsed inline
        // on the poll thread. Unlike the ignored-frame budget this covers the
        // frames this implementation actually handles.
        private int knownControlFrameCount;
        private long knownControlFrameBytes;
        private long discardedUniStreamBytes;
        // Connection-lifetime request-stream ignored/padding budget. Guarded
        // by the ConnectionState monitor.
        private int requestNonBodyFrameCount;
        private long requestNonBodyFrameBytes;
        // Connection-lifetime inbound QPACK instruction budget (encoder and
        // decoder streams combined). Guarded by the ConnectionState monitor.
        private int qpackInstructionCount;
        private long qpackInstructionBytes;
        // IDs of client-initiated unidirectional streams whose type was
        // unknown, so subsequent data on them is consumed without being
        // re-parsed as a stream type (RFC 9114 Section 9). Entries are
        // removed when the stream closes or is reset
        // (clientUniStreamClosed(), called by the QUIC endpoint on the poll
        // thread), bounding the set by the number of concurrently open
        // client unidirectional streams rather than the connection lifetime;
        // stream IDs are never reused (RFC 9000 Section 2.1), so a pruned ID
        // is never seen again.
        // Entries are added/checked and pruned on the QUIC poll thread:
        // processClientUniStreamData runs inline on it (see the
        // QuicConnectionManager.processClientUniStreamData contract) and
        // the endpoints invoke the interface method clientUniStreamClosed()
        // on the same thread or in the serialized shutdown drain after
        // poll-thread join. The concurrent set is retained as cheap insurance
        // so a future teardown path that prunes from another thread cannot
        // corrupt a plain HashSet's add/remove.
        private final Set<Long> discardedUniStreamIds = ConcurrentHashMap.newKeySet();

        // Server unidirectional streams, as reported by
        // serverUniStreamCreated(). The flags drive
        // nextServerUniStream(); the QPACK decoder stream handle is needed
        // to write decoder instructions from the QUIC poll thread.
        private volatile boolean serverControlStreamCreated = false;
        private volatile boolean serverQpackEncoderStreamCreated = false;
        private volatile boolean serverQpackDecoderStreamCreated = false;
        private volatile QuicStream serverQpackDecoderStream = null;

        // Pending decoder instructions to be emitted on the server QPACK
        // decoder stream (RFC 9204 Section 4.4). Accessed under the
        // ConnectionState monitor (worker threads note instructions, the
        // poll thread flushes them).
        private final List<Long> pendingSectionAcks = new ArrayList<>();
        private final Set<Long> pendingCancellations = new HashSet<>();
        private volatile long lastReportedInserts = 0;
        // Serialized decoder instructions whose bytes have not fully reached
        // the transport yet (FIFO, wire order). Once a batch is serialized
        // the ID sets above are consumed and the queue is the byte-exact
        // source of truth: a partially accepted write leaves exactly the
        // unsent suffix at the head chunk. Mutated on the QUIC poll thread,
        // and in serialized shutdown-drain callbacks on the stop thread after
        // poll-thread join, under the ConnectionState monitor (the same monitor
        // the note* methods take to grow the ID sets and check the pending
        // cap, which counts the queued instructions via unsentInstructionCount).
        private final ArrayDeque<InstructionChunk> unsentInstructions = new ArrayDeque<>();
        private int unsentInstructionCount = 0;

        // One serialized batch of decoder instructions. Each instruction's
        // end offset in the buffer lets a partial write retire only the
        // instructions the transport has fully accepted, so the pending cap
        // does not over-count an already-sent prefix of a partially drained
        // chunk.
        private static final class InstructionChunk {
            private final ByteBuffer buffer;
            private final int[] instructionEndOffsets;
            private int consumedInstructions;

            InstructionChunk(ByteBuffer buffer, int[] instructionEndOffsets) {
                this.buffer = buffer;
                this.instructionEndOffsets = instructionEndOffsets;
            }
        }

        // Number of request streams currently blocked on this connection
        // waiting for dynamic table inserts (RFC 9204 Section 2.1.2).
        // Accessed under the ConnectionState monitor.
        private int blockedStreams = 0;

        /*
         * RFC 9218 (Sections 6 and 7) priority signal routing. Client
         * PRIORITY_UPDATE frames arrive on the control stream, which is
         * processed by Http3ConnectionManager, but they target request
         * streams that are handled by Http3Processor instances on other
         * threads, and they may legitimately reference streams that have
         * not been opened yet.
         * <p>
         * {@link #priorityConsumers} maps an open request stream ID to the
         * processor instance handling it (registered when the processor is
         * wired to this connection, unregistered when the processor is
         * recycled); QUIC stream IDs are never reused, so no stale entry
         * can be applied to a different stream.
         * <p>
         * {@link #pendingPriorityUpdates} holds the most recently received
         * PRIORITY_UPDATE for each element ID that has no registered
         * consumer yet ("Servers SHOULD buffer the most recently received
         * PRIORITY_UPDATE frame and apply it once the referenced stream is
         * opened", RFC 9218 Section 7), bounded to local policy (see
         * {@link #applyPriorityUpdate}).
         * <p>
         * Both maps are guarded by, and priority application happens
         * under, {@link #priorityLock} so that the "most recently received
         * PRIORITY_UPDATE ... overrides any other signal" rule (RFC 9218
         * Section 7) holds regardless of how frame arrival and processor
         * registration interleave.
         */
        private final Object priorityLock = new Object();
        private final Map<Long, Http3Processor> priorityConsumers = new HashMap<>();
        private final Map<Long, Priority> pendingPriorityUpdates =
                new LinkedHashMap<>(16, 0.75f, true);


        ConnectionState(QuicConnection connection) {
            this(connection, false);
        }


        ConnectionState(QuicConnection connection, boolean enableConnectProtocol) {
            this.connection = connection;
            this.enableConnectProtocol = enableConnectProtocol;
        }


        /**
         * Returns whether this connection advertised
         * {@code SETTINGS_ENABLE_CONNECT_PROTOCOL} (RFC 9220 Section 5).
         *
         * @return the per-connection ENABLE_CONNECT_PROTOCOL value
         */
        public boolean isEnableConnectProtocol() {
            return enableConnectProtocol;
        }


        /**
         * Reserves one of this connection's blocked-stream slots if the
         * per-connection limit has not been reached.
         *
         * @param limit The maximum number of concurrently blocked streams
         *
         * @return {@code true} if a slot was reserved
         */
        public boolean acquireBlockedStreamSlot(int limit) {
            synchronized (this) {
                if (blockedStreams >= limit) {
                    return false;
                }
                blockedStreams++;
                return true;
            }
        }


        /**
         * Releases a previously reserved blocked-stream slot.
         */
        public void releaseBlockedStreamSlot() {
            synchronized (this) {
                if (blockedStreams <= 0) {
                    // The interface requires exactly-once pairing. Keep the
                    // fail-safe clamp so an unmatched release cannot make the
                    // counter negative and over-admit blocked streams.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString(
                                "http3ConnectionManager.blockedStreamSlotUnderflow",
                                connectionId(connection)));
                    }
                    return;
                }
                blockedStreams--;
            }
        }


        /**
         * Registers a request-stream processor as the target of priority
         * signals for the given stream ID (RFC 9218 Section 7) and applies
         * the PRIORITY_UPDATE buffered for it, if any, from the point at
         * which the frame arrived before the stream opened. Called when the
         * processor is wired to the connection, before any request-stream
         * frames are processed. The buffered frame is the most recently
         * received signal, so it wins over the request's own (older)
         * Priority header field, which is consumed but does not supersede
         * it (RFC 9218 Section 7; see
         * {@link Http3Processor#setPriority(Priority)}). Later
         * PRIORITY_UPDATE frames for the stream are applied directly to the
         * registered processor.
         */
        void registerPriorityConsumer(Http3Processor processor, long streamId) {
            Long key = Long.valueOf(streamId);
            synchronized (priorityLock) {
                priorityConsumers.put(key, processor);
                Priority buffered = pendingPriorityUpdates.remove(key);
                if (buffered != null) {
                    processor.setPriority(buffered);
                }
            }
        }


        /**
         * Removes the request-stream processor of an already closed stream
         * from the priority consumer registry. PRIORITY_UPDATE frames that
         * still reference the stream are buffered instead (and evicted by
         * the {@link #applyPriorityUpdate} bounds); this is harmless since
         * QUIC stream IDs are never reused.
         */
        void unregisterPriorityConsumer(Http3Processor processor, long streamId) {
            synchronized (priorityLock) {
                priorityConsumers.remove(Long.valueOf(streamId), processor);
            }
        }


        /**
         * Applies a validated PRIORITY_UPDATE (RFC 9218 Sections 7 and
         * 7.2). If the referenced request stream is open, the signal is
         * applied to its processor; otherwise the signal is buffered,
         * replacing any previous signal for the same element ("the most
         * recently received PRIORITY_UPDATE ... overrides any other
         * signal", RFC 9218 Section 7), so that it is applied when the
         * stream opens.
         * <p>
         * The buffer is bounded by local implementation policy (RFC 9218
         * Section 7): only the most recent signal per element is kept and
         * the total number of buffered elements is limited to the smaller of
         * {@link #MAX_PENDING_PRIORITY_UPDATES} (4096) and the connection's
         * concurrent-stream limit (with a floor of 16), the
         * least-recently-used entries being evicted first (the map is
         * access-ordered). The independent 4096 ceiling prevents a large
         * configured concurrent-stream limit from turning the buffer into
         * unbounded per-connection memory.
         *
         * @param prioritizedElementId The target request-stream ID
         * @param priority The parsed priority signal
         */
        void applyPriorityUpdate(long prioritizedElementId, Priority priority) {
            Long key = Long.valueOf(prioritizedElementId);
            synchronized (priorityLock) {
                Http3Processor consumer = priorityConsumers.get(key);
                if (consumer != null) {
                    consumer.setPriority(priority);
                } else {
                    pendingPriorityUpdates.put(key, priority);
                    int maxPending = Math.min(MAX_PENDING_PRIORITY_UPDATES,
                            Math.max(16,
                                    (int) Math.min(Integer.MAX_VALUE,
                                            maxConcurrentStreams)));
                    while (pendingPriorityUpdates.size() > maxPending) {
                        Iterator<Long> eldest = pendingPriorityUpdates.keySet().iterator();
                        eldest.next();
                        eldest.remove();
                    }
                }
                if (log.isDebugEnabled()) {
                    if (consumer != null) {
                        log.debug(sm.getString("http3ConnectionManager.priorityUpdateApplied",
                                Long.valueOf(prioritizedElementId),
                                Integer.valueOf(priority.getUrgency()),
                                Boolean.valueOf(priority.getIncremental())));
                    } else {
                        log.debug(sm.getString("http3ConnectionManager.priorityUpdateBuffered",
                                Long.valueOf(prioritizedElementId),
                                Integer.valueOf(priority.getUrgency()),
                                Boolean.valueOf(priority.getIncremental())));
                    }
                }
            }
        }


        @Override
        public QuicConnection getConnection() {
            return connection;
        }


        /**
         * Returns the stream type of the given client unidirectional stream
         * when it is one of the three implemented critical client unidirectional
         * stream types (control, QPACK encoder or QPACK decoder), or -1 if the
         * stream has not yet been identified, is unknown/discarded, or is not a
         * critical stream type.
         *
         * @param streamId The identifier of the client unidirectional stream
         *
         * @return The critical stream type constant, or -1
         */
        public long getClientUniStreamType(long streamId) {
            if (streamId < 0) {
                return -1;
            }
            if (streamId == clientControlStreamId) {
                return Constants.H3_STREAM_TYPE_CONTROL;
            }
            if (streamId == clientQpackEncoderStreamId) {
                return Constants.H3_STREAM_TYPE_QPACK_ENCODER;
            }
            if (streamId == clientQpackDecoderStreamId) {
                return Constants.H3_STREAM_TYPE_QPACK_DECODER;
            }
            return -1;
        }


        /**
         * Returns whether the client's control stream has been identified.
         *
         * @return {@code true} if the client control stream is open
         */
        public boolean isClientControlStreamOpen() {
            return clientControlStreamId >= 0;
        }


        /**
         * Records the stream ID of the client's control stream.
         *
         * @param streamId The client control stream ID
         */
        public void setClientControlStreamId(long streamId) {
            this.clientControlStreamId = streamId;
        }


        /**
         * Returns whether the client's QPACK encoder stream has been
         * identified.
         *
         * @return {@code true} if the client QPACK encoder stream is open
         */
        public boolean isClientQpackEncoderStreamOpen() {
            return clientQpackEncoderStreamId >= 0;
        }


        /**
         * Records the stream ID of the client's QPACK encoder stream.
         *
         * @param streamId The client QPACK encoder stream ID
         */
        public void setClientQpackEncoderStreamId(long streamId) {
            this.clientQpackEncoderStreamId = streamId;
        }


        /**
         * Returns whether the client's QPACK decoder stream has been
         * identified.
         *
         * @return {@code true} if the client QPACK decoder stream is open
         */
        public boolean isClientQpackDecoderStreamOpen() {
            return clientQpackDecoderStreamId >= 0;
        }


        /**
         * Records the stream ID of the client's QPACK decoder stream.
         *
         * @param streamId The client QPACK decoder stream ID
         */
        public void setClientQpackDecoderStreamId(long streamId) {
            this.clientQpackDecoderStreamId = streamId;
        }


        /**
         * Records a client unidirectional stream whose type is unknown and
         * whose remaining data is being read and discarded (RFC 9114
         * Section 9).
         *
         * @param streamId The discarded client unidirectional stream ID
         */
        public void markUniStreamDiscarded(long streamId) {
            discardedUniStreamIds.add(streamId);
        }


        /**
         * Accounts one ignored control-stream frame and reports whether the
         * per-connection ignored-frame/frame-byte budget has been exceeded.
         *
         * @param payloadLength The declared frame payload length
         *
         * @return {@code true} if the budget was exceeded
         */
        public boolean noteIgnoredControlFrame(long payloadLength) {
            ignoredControlFrameCount++;
            ignoredControlFrameBytes += payloadLength;
            return ignoredControlFrameCount > MAX_IGNORED_FRAMES ||
                    ignoredControlFrameBytes > MAX_IGNORED_BYTES;
        }


        /**
         * Accounts one known control-stream frame and reports whether the
         * per-connection known-control-frame budget has been exceeded.
         *
         * @param payloadLength The declared frame payload length
         *
         * @return {@code true} if the budget was exceeded
         */
        boolean noteKnownControlFrame(long payloadLength) {
            knownControlFrameCount++;
            knownControlFrameBytes += payloadLength;
            return knownControlFrameCount > MAX_KNOWN_CONTROL_FRAMES ||
                    knownControlFrameBytes > MAX_KNOWN_CONTROL_FRAME_BYTES;
        }


        /**
         * Accounts one ignored/padding frame on a request stream against the
         * connection-lifetime request padding budget.
         *
         * @param payloadLength The declared frame payload length
         *
         * @return {@code true} if the budget was exceeded
         */
        public boolean noteRequestNonBodyFrame(long payloadLength) {
            synchronized (this) {
                requestNonBodyFrameCount++;
                requestNonBodyFrameBytes += payloadLength;
                return requestNonBodyFrameCount > MAX_CONNECTION_NON_BODY_FRAMES ||
                        requestNonBodyFrameBytes > MAX_CONNECTION_NON_BODY_BYTES;
            }
        }


        /**
         * Accounts one complete inbound QPACK instruction (encoder or decoder
         * stream) and reports whether the per-connection instruction budget
         * has been exceeded. Both the number of instructions and the total
         * number of instruction bytes are bounded, so a peer cannot keep the
         * QUIC poll thread parsing instructions for the connection's
         * lifetime (RFC 9114 Section 10.5).
         *
         * @param length The encoded length of the consumed instruction
         *
         * @return {@code true} if the budget was exceeded
         */
        public boolean noteQpackInstruction(int length) {
            synchronized (this) {
                qpackInstructionCount++;
                qpackInstructionBytes += length;
                return qpackInstructionCount > MAX_QPACK_INSTRUCTIONS ||
                        qpackInstructionBytes > MAX_QPACK_INSTRUCTION_BYTES;
            }
        }


        /**
         * Accounts retained bytes for an incomplete inbound QPACK instruction
         * that is re-parsed on each subsequent stream read, and reports
         * whether the per-connection instruction byte budget has been
         * exceeded. Charging every re-parse attempt prevents a peer from
         * keeping the QUIC poll thread busy with quadratic re-parsing of an
         * instruction that never completes.
         *
         * @param length The retained bytes re-parsed in this attempt
         *
         * @return {@code true} if the budget was exceeded
         */
        public boolean noteQpackInstructionBytes(long length) {
            synchronized (this) {
                qpackInstructionBytes += length;
                return qpackInstructionBytes > MAX_QPACK_INSTRUCTION_BYTES;
            }
        }


        /**
         * Accounts bytes discarded from an unknown unidirectional stream and
         * reports whether the per-connection discard budget has been
         * exceeded.
         *
         * @param length The number of discarded bytes
         *
         * @return {@code true} if the budget was exceeded
         */
        public boolean noteDiscardedUniStreamData(long length) {
            discardedUniStreamBytes += length;
            return discardedUniStreamBytes > MAX_IGNORED_BYTES;
        }


        /**
         * Returns whether the given unidirectional stream is currently being
         * read and discarded because its stream type is unknown.
         *
         * @param streamId The identifier of the unidirectional stream
         *
         * @return {@code true} if the stream is being discarded
         */
        public boolean isUniStreamDiscarded(long streamId) {
            return discardedUniStreamIds.contains(streamId);
        }


        @Override
        public void clientUniStreamClosed(long streamId) {
            // Release the read-and-discard state of an unknown-type stream
            // once the stream itself is gone (RFC 9114 Section 9); harmless
            // for IDs never marked (close/reset of an identified stream).
            discardedUniStreamIds.remove(Long.valueOf(streamId));
        }


        /**
         * Notes that a Section Acknowledgment instruction must be emitted
         * for a field section decoded on the given stream
         * (RFC 9204 Section 2.2.2.1).
         *
         * @param streamId The identifier of the stream whose field section
         *            was acknowledged
         *
         * @return {@code true} if the instruction was queued, {@code false}
         *         if the per-connection limit of pending decoder
         *         instructions was reached
         */
        public boolean noteSectionAcknowledgment(long streamId) {
            return noteDecoderInstruction(pendingSectionAcks, streamId);
        }


        /**
         * Notes that a Stream Cancellation instruction must be emitted for
         * the given stream (RFC 9204 Section 2.2.2.2).
         *
         * @param streamId The identifier of the cancelled stream
         *
         * @return {@code true} if the instruction was queued, {@code false}
         *         if the per-connection limit of pending decoder
         *         instructions was reached
         */
        public boolean noteStreamCancellation(long streamId) {
            return noteDecoderInstruction(pendingCancellations, streamId);
        }


        /*
         * Queues one decoder instruction (Section Acknowledgment or
         * Stream Cancellation) for the next flush, subject to the
         * per-connection pending limit.
         */
        private boolean noteDecoderInstruction(Collection<Long> queue, long streamId) {
            synchronized (this) {
                Long id = Long.valueOf(streamId);
                // A duplicate cancellation for a stream ID already in the
                // set-backed queue does not grow that queue, so it must
                // succeed as a no-op even when the pending cap is full.
                if (queue instanceof Set && queue.contains(id)) {
                    return true;
                }
                // The cap covers everything not yet delivered to the
                // transport: the ID sets plus the instructions already
                // serialized into the unsent byte queue.
                if (pendingSectionAcks.size() + pendingCancellations.size()
                        + unsentInstructionCount >= MAX_PENDING_DECODER_INSTRUCTIONS) {
                    return false;
                }
                queue.add(id);
            }
            return true;
        }


        @Override
        public boolean isClientSettingsReceived() {
            return clientSettingsReceived;
        }


        /**
         * Returns whether the server control stream has been created and
         * registered.
         *
         * @return {@code true} if the server control stream has been created
         */
        public boolean isServerControlStreamCreated() {
            return serverControlStreamCreated;
        }


        /**
         * Returns the largest MAX_PUSH_ID value received from the client, or
         * {@code -1} if no MAX_PUSH_ID frame has been received (RFC 9114
         * Section 7.2.7).
         *
         * @return The maximum push ID, or {@code -1} if none was received
         */
        public long getMaxPushId() {
            return maxPushId;
        }


        /**
         * Records the largest MAX_PUSH_ID value received from the client.
         *
         * @param maxPushId The maximum push ID
         */
        public void setMaxPushId(long maxPushId) {
            this.maxPushId = maxPushId;
        }


        /**
         * Returns the peer's advertised SETTINGS_MAX_FIELD_SECTION_SIZE
         * (RFC 9114 Section 4.2.2).
         *
         * @return The peer's maximum field section size, or a negative value
         *         if the peer did not declare a limit
         */
        public long getPeerMaxFieldSectionSize() {
            return peerMaxFieldSectionSize;
        }


        /**
         * Records the peer's advertised SETTINGS_MAX_FIELD_SECTION_SIZE
         * (RFC 9114 Section 4.2.2). A negative value means "unlimited".
         *
         * @param peerMaxFieldSectionSize The peer's maximum field section
         *                                size
         */
        public void setPeerMaxFieldSectionSize(long peerMaxFieldSectionSize) {
            this.peerMaxFieldSectionSize = peerMaxFieldSectionSize;
        }


        /**
         * Returns the most recent GOAWAY identifier received from the client
         * (a Push ID, RFC 9114 Section 7.2.6), or {@code -1} if no GOAWAY has
         * been received.
         *
         * @return The last received GOAWAY identifier, or {@code -1}
         */
        public long getLastGoawayId() {
            return lastGoawayId;
        }


        /**
         * Records the most recent GOAWAY identifier received from the client.
         *
         * @param lastGoawayId The GOAWAY identifier
         */
        public void setLastGoawayId(long lastGoawayId) {
            this.lastGoawayId = lastGoawayId;
        }


        /**
         * Increments the active stream count.
         * Called when a new bidirectional stream is accepted.
         */
        @Override
        public void incrementActiveStreams() {
            activeStreamCount++;
        }


        /**
         * Decrements the active stream count.
         * Called when a bidirectional stream is closed.
         */
        @Override
        public void decrementActiveStreams() {
            if (activeStreamCount <= 0) {
                // The interface requires exactly-once pairing. Keep the
                // fail-safe clamp, but make a violation diagnosable instead of
                // silently weakening the concurrent-stream enforcement.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "http3ConnectionManager.activeStreamCountUnderflow",
                            connectionId(connection)));
                }
            }
            activeStreamCount--;
            if (activeStreamCount < 0) {
                activeStreamCount = 0;
            }
        }


        /**
         * Checks if a new bidirectional stream can be accepted.
         * <p>
         * The concurrency limit (the QUIC transport stream limit this
         * endpoint advertises to the peer via its
         * {@code initial_max_streams_bidi} transport parameter and raises by
         * sending MAX_STREAMS frames, RFC 9000 Sections 18.2 and 19.10) caps
         * the number of concurrently open streams.
         * In addition, once a GOAWAY has been sent, a stream with an
         * identifier at or above the GOAWAY identifier must be rejected:
         * RFC 9114 Section 5.2 makes the sender responsible for rejecting
         * requests with an identifier at or above the one it advertised, and
         * a client may retry them on another connection after receiving the
         * GOAWAY.
         *
         * @param streamId The stream ID of the new stream
         * @return true if the stream can be accepted, false if limit reached
         *         or the stream is at/after a GOAWAY identifier already sent
         */
        @Override
        public boolean canAcceptStream(long streamId) {
            if (lastSentGoawayId >= 0 && streamId >= lastSentGoawayId) {
                return false;
            }
            return activeStreamCount < maxConcurrentStreams;
        }


        /**
         * {@inheritDoc}
         * <p>
         * Records the highest request-stream ID accepted so far. Stream IDs
         * are assigned in creation order but their data can arrive out of
         * order, so keeping the maximum (rather than the most recently
         * accepted value) ensures the GOAWAY identifier never moves backwards
         * above a stream that may already have been processed. A lower ID
         * that was not processed before a GOAWAY may consequently be reported
         * as "might have been processed" and not be retried; that is
         * preferable to allowing a processed non-idempotent request to be
         * retried and executed twice.
         *
         * @param streamId The identifier of the last processed stream
         */
        @Override
        public void setLastProcessedStreamId(long streamId) {
            this.lastProcessedStreamId = Math.max(lastProcessedStreamId, streamId);
        }


        /**
         * Returns the last processed stream ID for GOAWAY.
         *
         * @return The last processed stream ID
         */
        @Override
        public long getLastProcessedStreamId() {
            return lastProcessedStreamId;
        }


        /**
         * {@inheritDoc}
         */
        @Override
        public long getLastSentGoawayId() {
            return lastSentGoawayId;
        }


        /**
         * {@inheritDoc}
         */
        @Override
        public void setLastSentGoawayId(long goawayId) {
            this.lastSentGoawayId = goawayId;
        }


        /**
         * {@inheritDoc}
         * <p>
         * A stream counts as critical once it has been identified, by the
         * stream type written at its start, as the client's control stream
         * (RFC 9114 Section 6.2.1: closing either control stream is a
         * connection error of type H3_CLOSED_CRITICAL_STREAM) or as the
         * client's QPACK encoder or decoder stream (RFC 9204 Section 4.2:
         * closing either of them is likewise a connection error of type
         * H3_CLOSED_CRITICAL_STREAM).
         */
        @Override
        public boolean isCriticalClientUniStream(long streamId) {
            if (streamId < 0) {
                return false;
            }
            return streamId == clientControlStreamId ||
                    streamId == clientQpackEncoderStreamId ||
                    streamId == clientQpackDecoderStreamId;
        }


        @Override
        public long getClosedCriticalStreamErrorCode() {
            return Http3Error.H3_CLOSED_CRITICAL_STREAM.getCode();
        }


        /**
         * Sets the maximum concurrent streams.
         *
         * @param max The new maximum number of concurrent streams
         */
        @Override
        public void setMaxConcurrentStreams(long max) {
            this.maxConcurrentStreams = max;
        }


    }
}

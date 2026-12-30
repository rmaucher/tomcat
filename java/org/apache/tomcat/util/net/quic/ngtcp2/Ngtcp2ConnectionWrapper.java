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
package org.apache.tomcat.util.net.quic.ngtcp2;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Cleaner;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongConsumer;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.quic.QuicConnection;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicStream;

/**
 * Wraps a QUIC connection (a {@code ngtcp2_conn *} between a client and the
 * server) and implements the QUIC transport view {@link QuicConnection} the
 * application protocol layer (HTTP/3) operates on.
 * <p>
 * Each connection manages its own set of {@link Ngtcp2StreamWrapper}
 * instances. ngtcp2 has no per-stream native objects, so (unlike the OpenSSL
 * transport) there is no stream-before-connection free ordering: the single
 * native resource is the {@code ngtcp2_conn} itself, freed exactly once
 * through the shared {@link #freed} CAS.
 * <p>
 * All native access normally runs on the endpoint's poll thread; worker calls
 * hop through the endpoint mailbox (see the individual methods). The free path
 * is the exception: {@code freeConnOnce()} also runs routinely on the poll
 * thread (teardown/failure paths), on the stop/start lifecycle threads after
 * the poll loop has been joined, and on the last-handler worker path when the
 * mailbox is closed and the poll thread is dead. The Cleaner's
 * {@code State.run()} applies the same CAS protocol inline and does not call
 * {@code freeConnOnce()}. {@code closeAllStreams()} may likewise run from the
 * poll thread, the start/stop threads, or that last-handler worker path.
 */
public class Ngtcp2ConnectionWrapper implements QuicConnection {

    private static final Log log = LogFactory.getLog(Ngtcp2ConnectionWrapper.class);
    private static final Cleaner cleaner = Cleaner.create();

    /**
     * The native ngtcp2_conn* pointer for this connection.
     */
    private final MemorySegment conn;

    /**
     * Map of stream ID to stream wrapper.
     */
    private final ConcurrentHashMap<Long, Ngtcp2StreamWrapper> streams =
            new ConcurrentHashMap<>();

    /**
     * Connection IDs registered for this connection in the endpoint's demux
     * map. Lets connection teardown remove only this connection's entries
     * instead of scanning the whole fleet-sized map. Poll-thread confined,
     * like the register/remove CID callbacks.
     */
    private final Set<CidKey> cids = ConcurrentHashMap.newKeySet();

    /**
     * Stable identifier of this connection for the ServletConnection API,
     * taken from the first connection ID registered for the connection. The
     * set of connection IDs can change over the connection lifetime; the
     * field keeps the first one so the identifier remains stable.
     */
    private volatile String connectionId;

    /**
     * The negotiated ALPN protocol (e.g., "h3").
     */
    private volatile String negotiatedProtocol;

    /**
     * The SNI host name sent by the client. Read once on the poll thread
     * during connection setup and cached so worker threads never make a
     * native call on the connection. {@code null} only if the setup-time
     * read has not (successfully) happened; an empty string means the client
     * sent no SNI.
     */
    private volatile String sniHostName;

    /**
     * Cached peer certificate chain for the TLS request attributes, resolved
     * by {@code Ngtcp2SSLSupport.getPeerCertificateChain()}.
     * {@link #peerCertsResolved} distinguishes "not resolved yet" from a
     * cached {@code null} ("resolved as unavailable"), so the native read and
     * the JCA parse run once per connection instead of once per request.
     */
    private volatile X509Certificate[] cachedPeerCerts;

    /**
     * Whether {@link #cachedPeerCerts} has been resolved. Kept separately
     * because a cached {@code null} is authoritative.
     */
    private volatile boolean peerCertsResolved;

    /**
     * Cached negotiated TLS cipher suite of this connection, resolved lazily
     * by {@code Ngtcp2SSLSupport.getCipherSuite()} on the poll thread so every
     * stream request attribute read does not repeat the native hop. A
     * {@code null} value means not yet cached (an unavailable cipher is not
     * cached).
     */
    private volatile String cachedCipherSuite;

    /**
     * Cached TLS session ID of this connection, resolved lazily by
     * {@code Ngtcp2SSLSupport.getSessionId()} on the poll thread. A {@code null}
     * value means not yet cached (an unavailable session ID is not cached).
     */
    private volatile String cachedSessionId;

    /**
     * Remote address (client).
     */
    private volatile InetSocketAddress remoteAddress;

    /**
     * Local address (server).
     */
    private volatile InetSocketAddress localAddress;

    /**
     * The application protocol connection manager registered for this
     * connection by the endpoint at connection accept.
     */
    private volatile QuicConnectionManager quicConnectionManager;

    /**
     * Whether the connection is closing (a CONNECTION_CLOSE was queued).
     */
    private volatile boolean closing;

    /**
     * Whether the connection has been fully closed.
     */
    private volatile boolean closed;

    /*
     * Poll-thread confined timer-deadline cache backing the endpoint's
     * timer heap: the deadline (absolute millis, Long.MAX_VALUE when no
     * timer is armed) and a stamp bumped on every refresh so heap entries
     * pushed for an earlier read are recognised as stale without a native
     * call. Only touched on the poll thread.
     */
    private long timerDeadlineMs = Long.MAX_VALUE;
    private int timerSeq;

    /**
     * Set when ngtcp2_conn_handle_expiry() reported an error for this
     * connection. A failed expiry leaves the native timeout at zero, and
     * re-arming that at the poll loop's 1 ms floor would spin until the peer
     * closes or the idle timeout fires. Cleared by the next successfully
     * received datagram, which is the event that can recover the timer.
     */
    private boolean timerFailed;

    /**
     * ID of the most recently stream-limit-rejected client-initiated
     * bidirectional stream, or {@code -1}. Read and written only on the poll
     * thread (the readable sweep's rejection path); used to suppress the
     * repeated GOAWAY + shutdown that a client which keeps sending on an
     * already-rejected (never drained, never wrapped) stream would otherwise
     * trigger on each of its readable edges. Client stream IDs never repeat
     * on a connection, so a matching ID can only be a repeat of that same
     * rejection.
     */
    private long lastRejectedStreamId = -1;

    /**
     * Whether the native ngtcp2_conn has been freed. Prevents double-free
     * from both explicit cleanup and the Cleaner. An {@link AtomicBoolean}
     * shared with the Cleaner's {@link State} so the State does not keep
     * this wrapper strongly reachable.
     */
    private final AtomicBoolean freed = new AtomicBoolean(false);

    /**
     * Sticky flag set when an attempted native connection free threw. It is
     * intended to stop the Cleaner from retrying a failed free, and the
     * connection stays retained (and {@link #isFreed()} reports false) rather
     * than risking a second free. A narrow preemption window exists between
     * the freed CAS and the flag write, so the Cleaner can observe the flag
     * unset and still enter the free path; actual safety therefore relies on
     * {@code Ngtcp2Bindings.ngtcp2_conn_free()} being idempotent for an
     * already-removed connection (it removes its state-map entry before the
     * native free). A future refactor that moves the state removal after the
     * native frees would turn the window into a real double-free.
     */
    private final AtomicBoolean connectionFreeFailed = new AtomicBoolean(false);

    /**
     * Serializes native connection free/reset and stream teardown bookkeeping
     * across the poll thread, lifecycle threads, the last-handler worker and
     * the Cleaner. The Cleaner's {@link State} receives this lock without
     * keeping the wrapper strongly reachable.
     */
    private final Object cleanupLock = new Object();

    /**
     * Invoked with the native {@code SSL*} address of this connection
     * immediately before the native connection is freed. The endpoint uses it
     * to remove the client-auth policy captured by the shared certificate
     * manager at SNI time. Centralizing the callback in the once-only free
     * covers every teardown/stop/retention/Cleaner path, including those that
     * do not run {@code Ngtcp2Endpoint.teardownConnection()}.
     */
    private final LongConsumer connectionFreedHandler;

    /**
     * Number of outstanding dispatch references on this connection: a running
     * executor handler thread, an executor-queued dispatch task that may not
     * have started yet, or a parked claim-retry scheduling reference. While
     * greater than zero, the native connection must NOT be freed, because any
     * of those references may still touch native state; the free is deferred
     * until this count reaches zero (see {@link #pendingFree}).
     */
    private final AtomicInteger activeHandlers = new AtomicInteger(0);

    /**
     * Queued dispatch records whose task may not have started yet. Each
     * record owns one active-handler reference until either its task starts
     * or the stop path discards it. The per-record claim makes that transfer
     * race-free: exactly one of the task and the stop path wins and owns the
     * accounting (see {@link #discardQueuedDispatches()}).
     */
    private final ConcurrentLinkedQueue<QueuedDispatch> queuedDispatchStreams =
            new ConcurrentLinkedQueue<>();

    /**
     * Set when the poll thread wants to free this connection but must wait
     * for {@link #activeHandlers} to reach zero. The worker that decrements
     * the count to zero clears this flag and schedules the free on the poll
     * thread.
     */
    private final AtomicBoolean pendingFree = new AtomicBoolean(false);

    /**
     * Reused staging array for {@link #writeToStream} (confined to the single
     * native caller - the poll thread, or the stop thread during the shutdown
     * drain - and grown on demand) so a QPACK decoder-instruction flush does
     * not allocate a fresh byte[] on every call.
     */
    private byte[] writeScratch;

    /**
     * The server-initiated unidirectional streams of this connection, keyed
     * by the protocol-assigned stream index (index 0 is the primary stream
     * the endpoint uses for its own writes, e.g. the HTTP/3 control stream).
     */
    private final ConcurrentHashMap<Integer, Ngtcp2StreamWrapper> serverUniStreams =
            new ConcurrentHashMap<>();

    /**
     * Server-initiated unidirectional streams closed/reset by ngtcp2 (e.g. a
     * peer STOP_SENDING while the server writes). The native stream_close
     * callback records the ID here; the poll-thread sweep removes the wrapper,
     * discards the binding state and notifies the protocol manager (which
     * fails the connection for the HTTP/3 critical streams). A write-only
     * stream has no read side to produce a normal readable edge, so without
     * this record the endpoint would never learn that its control/QPACK
     * stream was stopped. Poll thread only.
     */
    private final Set<Long> closedServerUniStreamIds =
            ConcurrentHashMap.newKeySet();

    /**
     * Recently finalized client bidirectional stream IDs. A completed
     * request can still produce a late readable edge for a retransmitted FIN;
     * without a tombstone the endpoint would mistake that edge for a new
     * request and allocate a wrapper for an already-finished stream, which is
     * both wasted work and HTTP/3 active-stream accounting churn. The set is
     * bounded by {@link #MAX_DISCARDED_STREAM_IDS}; stream IDs are never
     * reused, so evicting the oldest tombstones only loses late-edge
     * recognition for very old streams. Poll thread only.
     */
    private final Set<Long> discardedBidiStreamIds =
            ConcurrentHashMap.newKeySet();

    /** Insertion order backing the bounded tombstones above. Poll thread only. */
    private final ArrayDeque<Long> discardedBidiStreamOrder = new ArrayDeque<>();

    /** Maximum number of finalized stream IDs remembered per connection. */
    static final int MAX_DISCARDED_STREAM_IDS = 4096;

    /**
     * Streams whose {@code OPEN_READ} dispatch was dropped by the
     * claim-retry budget. The readable edge was already popped from
     * ngtcp2's readable set when the dispatch was scheduled, so the event
     * has to be replayed by the endpoint's readable sweep once the
     * processing claim frees (see the endpoint's
     * rearmPendingReadDispatches). Entries are removed by the sweep when
     * they are replayed or the stream reaches a terminal state, and in
     * bulk by {@link #closeAllStreams()} when the connection goes away.
     */
    private final Set<Ngtcp2StreamWrapper> pendingReadDispatches =
            ConcurrentHashMap.newKeySet();

    /**
     * Client-initiated unidirectional streams whose bounded drain stopped
     * with ngtcp2 still reporting readable data level-wise. The readable
     * edge was already popped from ngtcp2's readable set, so the endpoint's
     * readable sweep has to re-drain these entries until the buffer is
     * empty (see the endpoint's rearmPendingUniStreamDrains). Entries are
     * removed by the sweep when the stream drains clean or reaches a
     * terminal state, and in bulk by {@link #closeAllStreams()} when the
     * connection goes away.
     */
    private final Set<Ngtcp2StreamWrapper> pendingUniStreamDrains =
            ConcurrentHashMap.newKeySet();

    /**
     * Accepted bidirectional streams whose readable edge arrived before the
     * application protocol reported readiness for request streams. The edge
     * was popped from ngtcp2's readable queue, so the endpoint re-drives
     * these IDs once the protocol is ready (see rearmPendingRequestStreams).
     */
    private final Set<Long> pendingRequestStreamIds =
            ConcurrentHashMap.newKeySet();

    /**
     * Reference to the owning endpoint (for protocol-data accounting and
     * poll-thread hops).
     */
    private volatile Ngtcp2Endpoint endpoint;

    /**
     * Whether protocol data (HTTP/3: QPACK decoder instructions) is queued
     * for emission on this connection. Set from worker threads via
     * {@link #setProtocolDataPending(boolean)} and cleared by the poll
     * thread when the flush drains the queue.
     */
    private final AtomicBoolean protocolDataPending = new AtomicBoolean();


    @Override
    public void setProtocolDataPending(boolean pending) {
        Ngtcp2Endpoint ep = endpoint;
        if (ep != null) {
            ep.setConnectionProtocolDataPending(this, pending);
        } else {
            protocolDataPending.set(pending);
        }
    }


    @Override
    public boolean isProtocolDataPending() {
        return protocolDataPending.get();
    }


    /**
     * Applies a pending-state transition, reporting whether it actually
     * changed the flag. Package-private: the owning endpoint keeps its
     * endpoint-wide pending count consistent with the flag.
     *
     * @param pending The new pending state
     *
     * @return {@code true} if the state changed
     */
    boolean protocolDataPendingTransition(boolean pending) {
        return protocolDataPending.getAndSet(pending) != pending;
    }


    /**
     * Creates a new connection wrapper.
     *
     * @param conn The ngtcp2_conn* pointer for the connection
     * @param connectionFreedHandler invoked with the native SSL address
     *            immediately before the native connection is freed; the
     *            address may be reused by a new connection once the free
     *            returns, so callers must not dereference it later;
     *            may be {@code null}
     */
    public Ngtcp2ConnectionWrapper(MemorySegment conn,
            LongConsumer connectionFreedHandler) {
        this.conn = conn;
        this.connectionFreedHandler = connectionFreedHandler;
        Ngtcp2Bindings.bindConnection(this, conn);
        // Pass the shared freed flag (not 'this') to the State so the
        // Cleaner does not keep this wrapper strongly reachable.
        State state = new State(conn, this.freed, this.connectionFreeFailed,
                connectionFreedHandler, this.cleanupLock);
        cleaner.register(this, state);
    }


    /**
     * Returns the native ngtcp2_conn* pointer for this connection.
     *
     * @return The ngtcp2_conn* pointer
     */
    public MemorySegment getConn() {
        return conn;
    }


    /**
     * Re-binds the native connection path to the current generation's
     * sockaddr copies. Serialized with {@link #freeConnOnce()} and
     * {@link #closeAllStreams()} so a concurrent free cannot leave a dangling
     * native path pointer.
     */
    public void resetPath() {
        synchronized (cleanupLock) {
            if (!freed.get()) {
                Ngtcp2Bindings.ngtcp2_conn_reset_path(conn);
            }
        }
    }


    MemorySegment getSsl() {
        return Ngtcp2Bindings.ngtcp2_conn_get_ssl(conn);
    }


    /**
     * Returns the cached peer certificate chain (defensive clone).
     *
     * @return the cached chain (possibly empty), or {@code null} when it has
     *         not been resolved or was unavailable
     */
    X509Certificate[] getCachedPeerCerts() {
        X509Certificate[] certs = cachedPeerCerts;
        return certs == null ? null : certs.clone();
    }


    /**
     * Atomically publishes an authoritative resolved peer certificate chain.
     * Only the first successful resolution wins; a concurrent resolver that
     * later obtains a different or unavailable result does not overwrite it.
     * Non-authoritative {@code null} results (parse/fetch failure) are not
     * published and leave the cache unresolved for a later retry.
     *
     * @param peerCerts the resolved chain, or {@code null} when unavailable
     *
     * @return {@code true} if this call published the cache
     */
    synchronized boolean cachePeerCertsIfUnresolved(
            X509Certificate[] peerCerts) {
        if (peerCertsResolved) {
            return false;
        }
        if (peerCerts == null) {
            // Unavailable/parse-failure results are not authoritative; leave
            // the cache unresolved so a later request can retry.
            return false;
        }
        cachedPeerCerts = peerCerts.clone();
        peerCertsResolved = true;
        return true;
    }


    /**
     * Whether the peer certificate chain has been resolved.
     *
     * @return {@code true} once a read has published an authoritative chain
     */
    boolean isPeerCertsResolved() {
        return peerCertsResolved;
    }


    /**
     * Returns the cached negotiated cipher suite, or {@code null} when it has
     * not been resolved.
     *
     * @return The cached cipher suite name, or {@code null}
     */
    String getCachedCipherSuite() {
        return cachedCipherSuite;
    }


    /**
     * Caches the negotiated cipher suite.
     *
     * @param cipherSuite The cipher suite name
     */
    void setCachedCipherSuite(String cipherSuite) {
        this.cachedCipherSuite = cipherSuite;
    }


    /**
     * Returns the cached TLS session ID, or {@code null} when it has not been
     * resolved.
     *
     * @return The cached session ID, or {@code null}
     */
    String getCachedSessionId() {
        return cachedSessionId;
    }


    /**
     * Caches the TLS session ID.
     *
     * @param sessionId The session ID
     */
    void setCachedSessionId(String sessionId) {
        this.cachedSessionId = sessionId;
    }


    /**
     * Returns the ngtcp2_conn pointer address for use as a map key.
     *
     * @return The pointer address
     */
    public long getConnAddress() {
        return conn.address();
    }


    /**
     * Returns the negotiated ALPN protocol.
     *
     * @return The protocol string, or {@code null} if not yet negotiated
     */
    public String getNegotiatedProtocol() {
        return negotiatedProtocol;
    }


    /**
     * Sets the negotiated ALPN protocol.
     *
     * @param protocol The protocol string
     */
    public void setNegotiatedProtocol(String protocol) {
        this.negotiatedProtocol = protocol;
    }


    /**
     * Returns the SNI host name sent by the client.
     * <p>
     * The value is normally read on the poll thread during connection setup
     * and cached, so this method does not make a native call on the calling
     * (worker) thread. Only if the setup-time read did not populate the
     * cache is the native read hopped to the poll thread once and cached.
     * <p>
     * An empty string is returned both when the client sent no SNI and when
     * the value could not be obtained; callers must treat an empty result
     * as "no usable SNI".
     *
     * @return the SNI host name, or an empty string if none was sent or the
     *         value could not be determined; never {@code null}
     */
    @Override
    public String getSniHostName() {
        String result = sniHostName;
        if (result == null) {
            Ngtcp2Endpoint endpoint = this.endpoint;
            if (endpoint == null || isClosed() || isFreed()) {
                // No poll thread to hop the native call to, or the native
                // connection is already gone. Calling into it here would
                // race the teardown. The SNI host name is not critical:
                // report "no SNI" and do not touch native memory.
                return "";
            }
            try {
                result = endpoint.callOnPollThread(this, this::readSniHostNameCached);
            } catch (Throwable t) {
                Throwable fatal = endpoint.recordFatalBindingFailure(
                        "getSniHostName", t);
                if (fatal != null) {
                    // A broken binding must fail the generation closed rather
                    // than silently degrade every connection to "no SNI".
                    throw (Error) fatal;
                }
                ExceptionUtils.handleThrowable(t);
                // The poll thread is not (or no longer) reachable: the SNI
                // host name is not critical, report "no SNI".
                if (log.isDebugEnabled()) {
                    log.debug("Failed to read the SNI host name", t);
                }
                result = "";
            }
        }
        return result;
    }


    @Override
    public String getConnectionId() {
        String result = connectionId;
        return result == null ? "" : result;
    }


    /**
     * Reads the SNI host name from the native connection and caches it.
     * Must only be called on the QUIC poll thread.
     */
    private String readSniHostNameCached() {
        if (isClosed() || isFreed()) {
            // The connection was torn down between queueing this hop and its
            // execution (the free is poll-thread-confined too, so this check
            // is race-free). The native connection may already be freed;
            // report "no SNI" and do not touch it. Do not cache the result:
            // it means "unknown", not "the client sent no SNI".
            return "";
        }
        String value = readSniHostName();
        sniHostName = value;
        return value;
    }


    /**
     * Reads the SNI host name from the native connection. Must only be
     * called on the QUIC poll thread. The endpoint calls this during
     * connection accept; {@link #getSniHostName()} hops to the poll thread
     * lazily when the accept-time read did not populate the cache.
     *
     * @return the SNI host name, in lower case, or an empty string if the
     *         client sent no SNI or sent a malformed name (out-of-range length,
     *         control characters, or non-ASCII characters, treated like a
     *         missing SNI); a native binding failure propagates (only
     *         {@link #getSniHostName()} converts failures to an empty string)
     */
    public String readSniHostName() {
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment out = localArena.allocate(ValueLayout.ADDRESS);
            MemorySegment outLen = localArena.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
            outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
            Ngtcp2Bindings.ngtcp2_conn_server_name(conn, out, outLen);
            MemorySegment data = out.get(ValueLayout.ADDRESS, 0);
            long len = outLen.get(ValueLayout.JAVA_LONG, 0);
            if (data.equals(MemorySegment.NULL) || len == 0) {
                return "";
            }
            // The TLS SNI field has a 16-bit length ceiling. Reject a value
            // outside that range rather than reinterpreting an out-of-range
            // native length (parity with the quiche/OpenSSL readers).
            if (len < 0 || len > 65535) {
                return "";
            }
            byte[] bytes = data.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
            // Host names are case-insensitive and the endpoint's SSL host
            // config look-ups are keyed by lower-cased names.
            String name = new String(bytes,
                    java.nio.charset.StandardCharsets.US_ASCII)
                    .toLowerCase(Locale.ENGLISH);
            // The SNI name is client-controlled and may be logged (strict SNI
            // mismatch) or used by the certificate manager, so reject control
            // and non-ASCII characters like the quiche/OpenSSL transports; a
            // malformed name is treated like a missing one. US_ASCII decoding
            // maps bytes >= 0x80 to U+FFFD, which is also rejected. RFC 6066
            // host names are ASCII.
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (c > 0x7F || Character.isISOControl(c)) {
                    return "";
                }
            }
            return name;
        }
    }


    /**
     * Fails this QUIC connection with the given application protocol error
     * (for HTTP/3, RFC 9114 Section 8): the connection is terminated with a
     * QUIC {@code CONNECTION_CLOSE} frame carrying the error code.
     * <p>
     * The native teardown must run on the QUIC poll thread. When called
     * from a worker thread the teardown is hopped there. If the hop cannot
     * be completed in time, the connection is marked closed and the poll
     * loop tears down closed-but-not-yet-torn-down connections on its next
     * iteration, so the close always reclaims the connection's state.
     *
     * @param appErrorCode The application protocol error code for the
     *                     CONNECTION_CLOSE frame
     * @param reason       A short description of the error (for logging)
     */
    @Override
    public void failConnection(long appErrorCode, String reason) {
        Ngtcp2Endpoint endpoint = this.endpoint;
        if (endpoint == null) {
            setClosed();
            return;
        }
        try {
            endpoint.callOnPollThread(this, () -> {
                endpoint.failConnection(this, appErrorCode, reason);
                return null;
            });
        } catch (Throwable t) {
            Throwable fatal = endpoint.recordFatalBindingFailure("failConnection", t);
            if (fatal != null) {
                // A broken binding must fail the generation closed rather than
                // silently degrade the close path.
                throw (Error) fatal;
            }
            ExceptionUtils.handleThrowable(t);
            // The hop did not run (or did not complete in time). Mark the
            // close JVM-side and wake the loop: its teardown sweep picks up
            // closed connections that are still registered and releases
            // their state.
            if (log.isDebugEnabled()) {
                log.debug("failConnection poll-thread hop failed", t);
            }
            setClosed();
            endpoint.kickPollLoop(this);
        }
    }


    /**
     * The client-chosen original destination connection ID (ODCID) this
     * connection was created from, or {@code null} before registration.
     * Used by the endpoint to distinguish a retransmission of this
     * connection's first Initial from another client's colliding ODCID.
     */
    private volatile CidKey originalDcidKey;


    /**
     * Returns the client-chosen original destination connection ID key.
     *
     * @return The ODCID key, or {@code null} if not registered yet
     */
    CidKey getOriginalDcidKey() {
        return originalDcidKey;
    }


    /**
     * Records the client-chosen original destination connection ID key.
     *
     * @param key The ODCID key
     */
    void setOriginalDcidKey(CidKey key) {
        originalDcidKey = key;
    }


    /**
     * Returns the remote (client) address.
     *
     * @return The remote address
     */
    public InetSocketAddress getRemoteAddress() {
        return remoteAddress;
    }


    /**
     * Sets the remote (client) address.
     *
     * @param address The remote address
     */
    public void setRemoteAddress(InetSocketAddress address) {
        this.remoteAddress = address;
    }


    /**
     * Returns the local (server) address.
     *
     * @return The local address
     */
    public InetSocketAddress getLocalAddress() {
        return localAddress;
    }


    /**
     * Sets the local (server) address.
     *
     * @param address The local address
     */
    public void setLocalAddress(InetSocketAddress address) {
        this.localAddress = address;
    }


    /**
     * Checks if this connection is closing.
     *
     * @return {@code true} if a close has been initiated
     */
    public boolean isClosing() {
        return closing;
    }


    /**
     * Marks this connection as closing.
     */
    public void setClosing() {
        this.closing = true;
    }


    /**
     * Whether a packet, including a generated CONNECTION_CLOSE, was dropped
     * by a hard local send error. Close detection must not declare such a
     * close delivered to the peer.
     */
    private volatile boolean closeDeliveryFailed;


    /**
     * Checks whether close delivery failed on this connection.
     *
     * @return {@code true} if a hard send error dropped a packet
     */
    public boolean isCloseDeliveryFailed() {
        return closeDeliveryFailed;
    }


    /**
     * Records that a hard send error dropped a packet.
     */
    public void setCloseDeliveryFailed() {
        closeDeliveryFailed = true;
    }


    /**
     * Returns the ID of the most recently stream-limit-rejected client bidi
     * stream, or {@code -1}. Poll thread only.
     *
     * @return the last rejected stream ID
     */
    public long getLastRejectedStreamId() {
        return lastRejectedStreamId;
    }


    /**
     * Records the ID of a stream-limit-rejected client bidi stream. Poll
     * thread only.
     *
     * @param streamId The rejected stream ID
     */
    public void setLastRejectedStreamId(long streamId) {
        this.lastRejectedStreamId = streamId;
    }


    /**
     * Checks if this connection is fully closed.
     *
     * @return {@code true} if the connection is closed
     */
    public boolean isClosed() {
        return closed;
    }


    /**
     * Marks this connection as closed.
     */
    public void setClosed() {
        this.closed = true;
    }


    /**
     * Whether the endpoint's teardown for this connection has been claimed.
     * Claiming makes {@code teardownConnection} idempotent even when the
     * JVM-side {@link #closed} flag was set by a path that did not tear the
     * connection down (e.g. a failed worker-side failConnection hop): the
     * first caller runs the teardown, every later caller is a no-op.
     */
    private final AtomicBoolean teardownStarted = new AtomicBoolean(false);


    /**
     * Claims the teardown of this connection.
     *
     * @return {@code true} if the caller claimed it (and must perform the
     *         teardown), {@code false} if a teardown already ran
     */
    boolean markTeardownStarted() {
        return !teardownStarted.getAndSet(true);
    }


    /**
     * Checks if the native connection has been freed.
     *
     * @return {@code true} if the native connection has been freed
     */
    public boolean isFreed() {
        return freed.get();
    }


    /**
     * Frees the native ngtcp2_conn exactly once, atomically. Explicit cleanup
     * paths call this; the Cleaner's {@code State.run()} applies the same CAS
     * protocol inline (not through this method), so the CAS admits at most one
     * free per successful path. After a failed free {@code connectionFreeFailed}
     * blocks retries, and the narrow preemption window is covered by the
     * binding's state-removal-before-free idempotency and the post-CAS sticky
     * failure re-check (see {@code connectionFreeFailed}).
     */
    public void freeConnOnce() {
        synchronized (cleanupLock) {
            freeConnOnceLocked();
        }
    }


    private void freeConnOnceLocked() {
        if (connectionFreeFailed.get()) {
            // A previous native free threw and may have partially run; keep
            // the connection retained instead of retrying an unsafe free.
            return;
        }
        if (!freed.getAndSet(true)) {
            // Re-check the sticky failure flag after winning the CAS: a
            // concurrent free that failed between the initial check and this
            // CAS set connectionFreeFailed and reset freed, which would
            // otherwise let this caller claim the free and report freed=true.
            if (connectionFreeFailed.get()) {
                freed.set(false);
                return;
            }
            // Only the CAS winner may dereference the connection. Capture the
            // shared SSL address before freeing it; the client-auth callback
            // may be needed by the SNI/verify path that populated the map.
            MemorySegment ssl;
            try {
                ssl = Ngtcp2Bindings.ngtcp2_conn_get_ssl(conn);
            } catch (Throwable t) {
                // A get_ssl failure does not make the native free unsafe:
                // roll freed back so a later attempt (explicit or Cleaner)
                // can still free the connection, without setting the sticky
                // failure flag (which would itself leak the native object).
                freed.set(false);
                throw t;
            }
            try {
                // Forget the SSL address before the native free: once
                // ngtcp2_conn_free() has returned, the address may be reused by
                // a new connection whose SNI/verify callback captures a fresh
                // client-auth policy, and a late notify would delete that policy
                // (the explicit endpoint teardown already forgets before
                // freeing). Keep the callback inside the guarded free path so a
                // throwing handler cannot leave freed=true without freeing the
                // native object.
                notifyConnectionFreed(ssl);
                Ngtcp2Bindings.ngtcp2_conn_free(conn);
            } catch (Throwable t) {
                // Do not leave freed=true: isFreed() decides whether the
                // native object is gone. Mark the failure sticky-first so a
                // concurrent Cleaner cannot retry the unsafe free.
                connectionFreeFailed.set(true);
                freed.set(false);
                throw t;
            }
        }
    }


    private void notifyConnectionFreed(MemorySegment ssl) {
        if (connectionFreedHandler != null && ssl != null &&
                !ssl.equals(MemorySegment.NULL)) {
            connectionFreedHandler.accept(ssl.address());
        }
    }


    /**
     * Streams on which a worker is currently parked in a blocking read wait
     * ({@code awaitReadableData}). The readable re-arm
     * ({@code rearmReadWaiters}) walks this index instead of the connection's
     * full live-stream map, so the re-arm cost is O(interest) rather than
     * O(streams). Membership is bracketed exactly by the wait: every parked
     * reader registers its stream before the waiter slot becomes observable
     * and deregisters it, in a finally, after clearing that slot, so the set
     * is never missing a stream that still has a parked reader. A connection
     * carries at most one parked reader per stream at a time (the NIO2
     * machinery keeps a single read in flight per wrapper), so add / remove
     * are balanced per stream and the set holds no stale entries; a
     * deregistration racing the sweep can only over-register, which costs the
     * sweep a redundant (no-op) signal, never a lost one.
     */
    private final Set<Ngtcp2StreamWrapper> readRearm =
            ConcurrentHashMap.newKeySet();

    /**
     * Per-stream count of poll-thread write interest: a parked blocking
     * writer ({@code awaitWritable}) plus a latched async write interest
     * ({@code registerWriteInterest}) are two independent producers, so a
     * stream that has both is counted twice and needs the write re-arm
     * ({@code rearmWriteWaiters}) until the last producer releases. The re-arm
     * walks the map's live key view (streams whose count is above zero)
     * instead of the full live-stream map, bounding the re-arm to O(interest)
     * rather than O(streams). Each producer transitions in through a
     * false→true latch / a pre-park registration that increments the count
     * before its interest becomes observable, and out through the matching
     * latch clear / post-unpark release that decrements it, so a stream stays
     * keyed while any producer is active and is dropped once none is. All
     * mutation runs through {@link ConcurrentHashMap}'s atomic
     * {@code merge} / {@code compute}, which is required because the latch
     * producers/clearers run on worker threads and the poll notify path
     * alike.
     */
    private final ConcurrentHashMap<Ngtcp2StreamWrapper, Integer> writeRearm =
            new ConcurrentHashMap<>();

    /**
     * Packets that left ngtcp2's send queue but met EAGAIN at the socket
     * (a GSO batch is atomic: when it fails, all of it is still unsent).
     * Drained by the next send flush, in order, before anything newer is
     * pulled from ngtcp2, so wire order survives a full socket buffer.
     * Mutated by the send loop on the poll thread; also cleared by
     * {@code closeAllStreams()} on a lifecycle thread once the poll loop is
     * guaranteed not to run, so a plain deque suffices. Bounded by
     * {@link #MAX_PENDING_SENDS} with oldest-first
     * loss - the queue merely moves the kernel's drop point into the heap.
     */
    private final ArrayDeque<PendingSend> pendingSends = new ArrayDeque<>();

    /** Pending-send queue cap (packets). */
    static final int MAX_PENDING_SENDS = 64;


    /**
     * The connection's unsent-packet queue (see {@link #pendingSends}). The
     * returned deque is the live object. It is mutated by the send loop on the
     * poll thread, and cleared by {@code closeAllStreams()} on a lifecycle
     * thread once the poll loop is guaranteed not to run.
     */
    ArrayDeque<PendingSend> pendingSends() {
        return pendingSends;
    }


    /**
     * One parked datagram: payload plus a snapshot of the destination (and
     * optional pinned source) ngtcp2 had recorded for it.
     */
    static final class PendingSend {
        final byte[] data;
        final byte[] to;
        final int toLen;
        final byte[] from;

        PendingSend(byte[] data, byte[] to, int toLen, byte[] from) {
            this.data = data;
            this.to = to;
            this.toLen = toLen;
            this.from = from;
        }
    }


    /**
     * One queued dispatch task's claim state. The task and the stop path race
     * on {@link AtomicBoolean#compareAndSet(boolean, boolean)}: exactly one of
     * them wins. The loser must not touch the stream claim or the
     * active-handler reference because the winner owns that accounting.
     */
    static final class QueuedDispatch {

        private final Ngtcp2StreamWrapper stream;
        private final AtomicBoolean claimed = new AtomicBoolean();

        QueuedDispatch(Ngtcp2StreamWrapper stream) {
            this.stream = stream;
        }

        Ngtcp2StreamWrapper getStream() {
            return stream;
        }

        /**
         * Attempts to claim this dispatch for either starting or discarding.
         *
         * @return {@code true} if this caller won the claim
         */
        boolean tryClaim() {
            return claimed.compareAndSet(false, true);
        }
    }


    /**
     * Registers a stream that is about to park a blocking reader. Callers must
     * pair every call with a {@link #removeReadRearm(Ngtcp2StreamWrapper)} in
     * a finally, and register before making the parked reader observable.
     */
    void addReadRearm(Ngtcp2StreamWrapper stream) {
        readRearm.add(stream);
    }


    /**
     * Deregisters a stream whose blocking reader has finished waiting, after
     * its waiter slot has been cleared.
     */
    void removeReadRearm(Ngtcp2StreamWrapper stream) {
        readRearm.remove(stream);
    }


    /**
     * Whether the readable re-arm has any stream to consider.
     *
     * @return {@code true} if at least one stream has a parked blocking reader
     */
    boolean hasReadRearm() {
        return !readRearm.isEmpty();
    }


    /**
     * The streams currently holding a parked blocking reader. The returned
     * view is the live (weakly consistent) set; the caller must not mutate it.
     */
    Set<Ngtcp2StreamWrapper> readRearmStreams() {
        return readRearm;
    }


    /**
     * Per-stream async read-interest latches waiting for the readable sweep.
     */
    private final Set<Ngtcp2StreamWrapper> readInterestRearm =
            ConcurrentHashMap.newKeySet();

    void addReadInterestRearm(Ngtcp2StreamWrapper stream) {
        readInterestRearm.add(stream);
    }

    void removeReadInterestRearm(Ngtcp2StreamWrapper stream) {
        readInterestRearm.remove(stream);
    }

    Set<Ngtcp2StreamWrapper> readInterestRearmStreams() {
        return readInterestRearm;
    }


    /**
     * Records one unit of poll-thread write interest on a stream (a parked
     * blocking writer or a write-interest latch transition). Callers must pair
     * every call with a {@link #releaseWriteRearm(Ngtcp2StreamWrapper)} and
     * register before the interest becomes observable.
     */
    void addWriteRearm(Ngtcp2StreamWrapper stream) {
        writeRearm.merge(stream, Integer.valueOf(1), Integer::sum);
    }


    /**
     * Releases one unit of write interest recorded with
     * {@link #addWriteRearm(Ngtcp2StreamWrapper)}, dropping the stream from
     * the index once its last producer has released.
     */
    void releaseWriteRearm(Ngtcp2StreamWrapper stream) {
        writeRearm.compute(stream, (k, v) ->
                v == null || v.intValue() <= 1 ? null : Integer.valueOf(v.intValue() - 1));
    }


    /**
     * Drops every write-interest unit recorded for a stream. Used when the
     * stream is deregistered/freed and no later release can be expected.
     *
     * @param stream The stream to remove from the write re-arm index
     */
    void removeWriteRearm(Ngtcp2StreamWrapper stream) {
        writeRearm.remove(stream);
    }


    /**
     * Whether the writable re-arm has any stream to consider.
     *
     * @return {@code true} if at least one stream has a parked blocking writer
     *         or a latched async write interest
     */
    boolean hasWriteRearm() {
        return !writeRearm.isEmpty();
    }


    /**
     * The streams currently holding poll-thread write interest, as a live
     * (weakly consistent) key view of the per-stream count. The caller must
     * not mutate the returned map.
     */
    Map<Ngtcp2StreamWrapper, Integer> writeRearmStreams() {
        return writeRearm;
    }


    int getTimerSeq() {
        return timerSeq;
    }


    long getTimerDeadlineMs() {
        return timerDeadlineMs;
    }


    void setTimerDeadline(long deadlineMs) {
        timerDeadlineMs = deadlineMs;
        timerSeq++;
    }


    /**
     * Whether ngtcp2_conn_handle_expiry() last reported an error. Poll thread
     * only.
     *
     * @return {@code true} if the timer expiry failed
     */
    boolean isTimerFailed() {
        return timerFailed;
    }


    /**
     * Records the outcome of ngtcp2_conn_handle_expiry(). Poll thread only.
     *
     * @param failed Whether the expiry returned an error
     */
    void setTimerFailed(boolean failed) {
        timerFailed = failed;
    }


    /**
     * Records that an executor worker is about to run the HTTP handler for a
     * stream on this connection.
     */
    public void incrActiveHandlers() {
        activeHandlers.incrementAndGet();
    }


    /**
     * Records that an executor worker finished running the HTTP handler.
     *
     * @return the remaining number of active handlers
     */
    public int decrActiveHandlers() {
        return activeHandlers.decrementAndGet();
    }


    /**
     * Checks whether any executor worker is currently running the HTTP
     * handler for a stream on this connection.
     *
     * @return {@code true} if at least one handler is active
     */
    public boolean hasActiveHandlers() {
        return activeHandlers.get() > 0;
    }


    /**
     * Records that a dispatch task carrying an active-handler reference was
     * queued in the executor for {@code stream}.
     *
     * @param stream The stream whose processing flag the task owns
     *
     * @return The claim record shared with the task and the stop path
     */
    QueuedDispatch incrQueuedDispatch(Ngtcp2StreamWrapper stream) {
        QueuedDispatch queued = new QueuedDispatch(stream);
        queuedDispatchStreams.add(queued);
        return queued;
    }


    /**
     * Removes a queued dispatch record when its task starts (or when the
     * executor rejects it).
     *
     * @param queued The queued dispatch record
     */
    void decrQueuedDispatch(QueuedDispatch queued) {
        queuedDispatchStreams.remove(queued);
    }


    /**
     * Balances the active-handler references of dispatch tasks that never
     * started and returns the streams whose processing claims those tasks
     * still hold. A task that won its claim and started is left alone: it
     * owns its active-handler reference and will release it when it finishes,
     * even if this method runs concurrently with its start. The caller clears
     * the returned streams' processing claims and releases any parked
     * claim-retry waiters; a parked waiter waits on that claim and holding it
     * would retain the connection forever even though no handler will ever
     * run. Called by the stop/start paths after the executor has terminated.
     * <p>
     * This method balances references directly and does not route through
     * {@code finishStreamDispatch()}'s pending-free completion trigger. A
     * caller that only balances references can leave the connection with
     * {@code pendingFree} set, zero handlers, and no trigger to free it; the
     * caller must subsequently drive the teardown free (typically by calling
     * {@link #closeAllStreams()} and {@link #freeConnOnce()}). Current
     * stop/start callers do so immediately after this method.
     *
     * @return The streams whose queued dispatch tasks were discarded unrun
     */
    List<Ngtcp2StreamWrapper> discardQueuedDispatches() {
        List<Ngtcp2StreamWrapper> streams = new ArrayList<>();
        QueuedDispatch queued;
        while ((queued = queuedDispatchStreams.poll()) != null) {
            if (queued.tryClaim()) {
                // The task did not start. Balance the active-handler reference
                // that was added when the task was queued and let the caller
                // release the processing claim.
                streams.add(queued.getStream());
                activeHandlers.decrementAndGet();
            }
        }
        return streams;
    }


    /**
     * Marks this connection's free as pending, waiting for
     * {@link #activeHandlers} to reach zero.
     */
    public void setPendingFree() {
        pendingFree.set(true);
    }


    /**
     * Clears the pending-free flag if it is set.
     *
     * @return {@code true} if this caller cleared the flag and is therefore
     *         responsible for performing the deferred free
     */
    public boolean clearPendingFree() {
        return pendingFree.compareAndSet(true, false);
    }


    /**
     * Returns the wrapper of the server-initiated unidirectional stream with
     * the given protocol-assigned index, if it has been registered.
     *
     * @param index The protocol-assigned server unidirectional stream index
     *
     * @return The stream wrapper, or {@code null} if the stream has not been
     *         created yet
     */
    public Ngtcp2StreamWrapper getServerUniStream(int index) {
        return serverUniStreams.get(Integer.valueOf(index));
    }


    /**
     * Returns the server-initiated unidirectional streams created for this
     * connection, ordered by protocol-assigned index. The send/retry sweep
     * relies on that order because ngtcp2 opens local unidirectional streams
     * sequentially: opening a later index first would make the binding reject
     * the assumed stream ID.
     *
     * @return The server unidirectional stream wrappers in index order
     */
    public Collection<Ngtcp2StreamWrapper> getServerUniStreams() {
        List<Ngtcp2StreamWrapper> ordered = new ArrayList<>(serverUniStreams.size());
        for (Integer index : new TreeSet<>(serverUniStreams.keySet())) {
            ordered.add(serverUniStreams.get(index));
        }
        return ordered;
    }


    /**
     * Registers the wrapper of a server-initiated unidirectional stream.
     *
     * @param index  The protocol-assigned server unidirectional stream index
     * @param stream The stream wrapper
     */
    public void registerServerUniStream(int index, Ngtcp2StreamWrapper stream) {
        serverUniStreams.put(Integer.valueOf(index), stream);
    }


    /**
     * Removes a server-initiated unidirectional stream wrapper from this
     * connection's protocol index map.
     *
     * @param stream The stream wrapper to remove
     */
    void removeServerUniStream(Ngtcp2StreamWrapper stream) {
        serverUniStreams.values().remove(stream);
    }


    /**
     * Records the ID of a server-initiated unidirectional stream whose native
     * state closed (peer STOP_SENDING/reset or local reset). Poll thread only.
     *
     * @param streamId The stream identifier
     */
    void addClosedServerUniStream(long streamId) {
        closedServerUniStreamIds.add(Long.valueOf(streamId));
    }


    /**
     * The server-initiated unidirectional streams awaiting cleanup after
     * their native close. The returned set is live; only the poll thread may
     * mutate it through {@link #addClosedServerUniStream(long)} and by
     * removing handled entries from this view.
     *
     * @return The closed server uni stream IDs
     */
    Set<Long> getClosedServerUniStreamIds() {
        return closedServerUniStreamIds;
    }


    /**
     * Records that a client bidirectional stream was finalized by its
     * handler (or rejected before a wrapper existed), so a later readable
     * edge for the same stream ID is treated as a late duplicate instead of
     * a new request. The record is bounded, oldest-first. Poll thread only.
     *
     * @param streamId The finalized stream identifier
     */
    void recordDiscardedBidiStream(long streamId) {
        if (!discardedBidiStreamIds.add(Long.valueOf(streamId))) {
            return;
        }
        discardedBidiStreamOrder.addLast(Long.valueOf(streamId));
        while (discardedBidiStreamOrder.size() > MAX_DISCARDED_STREAM_IDS) {
            discardedBidiStreamIds.remove(discardedBidiStreamOrder.pollFirst());
        }
    }


    /**
     * Whether a client bidirectional stream was already finalized.
     * Poll thread only.
     *
     * @param streamId The stream identifier
     *
     * @return {@code true} if the stream finished and may only produce late
     *         duplicate edges now
     */
    boolean isDiscardedBidiStream(long streamId) {
        return discardedBidiStreamIds.contains(Long.valueOf(streamId));
    }


    /**
     * Writes the remaining bytes of the given buffer to the provided stream
     * in one native {@code ngtcp2_conn_stream_send()} call. Must be called
     * on the QUIC poll thread (ngtcp2 connections are not thread-safe); the
     * only additional native caller is the stop thread during the shutdown
     * drain, after the poll loop has been joined.
     * <p>
     * As required by the {@link QuicConnection#writeToStream} contract, the
     * buffer's position is advanced by exactly the number of accepted bytes.
     * A positive capacity smaller than the buffer sends only that prefix,
     * making progress with the stream and connection credit currently
     * available instead of waiting for a later, larger window. A zero
     * capacity accepts nothing and is retried later.
     *
     * @param stream The stream to write to
     * @param data   The data to write, from the buffer's current position to
     *               its limit; the position is advanced by the accepted count
     *
     * @return the number of bytes accepted by the stream - the whole buffer
     *         also when the stream is in a terminal write state (negative
     *         capacity or a terminal stream error such as peer STOP_SENDING,
     *         RESET_STREAM, a collected stream or a shut write side); those
     *         bytes are dropped rather than retried forever
     */
    @Override
    public int writeToStream(QuicStream stream, ByteBuffer data) {
        int startPos = data.position();
        int length = data.remaining();
        if (length == 0) {
            return 0;
        }
        // Resolve and cast the stream before advancing the caller's buffer
        // (quiche parity): a contract violation must not leave the position
        // advanced, because the position-restoring try below only covers
        // native write failures.
        Ngtcp2StreamWrapper s = (Ngtcp2StreamWrapper) stream;
        byte[] bytes = writeScratch;
        if (bytes == null || bytes.length < length) {
            bytes = new byte[Math.max(length, 1024)];
            writeScratch = bytes;
        }
        data.get(bytes, 0, length);
        try {
            if (isClosed() || isFreed() || isClosing() ||
                    s.isFreed() || s.isDeregistered()) {
                // Terminal state: consume the buffer so the caller drops its
                // pending state instead of retrying a dead/closing
                // stream/connection (mirrors the quiche/OpenSSL wrappers;
                // callers must not rely solely on the endpoint's caller-side
                // guard).
                data.position(data.limit());
                return length;
            }
            long capacity = Ngtcp2Bindings.ngtcp2_conn_stream_capacity(conn, s.getStreamId());
            if (Ngtcp2Bindings.isTerminalWriteCapacity(capacity)) {
                // Any negative ngtcp2_conn_stream_capacity comes from the
                // binding facade's terminal state (local reset or closed,
                // including peer STOP_SENDING mirrored by the ngtcp2 1.26
                // callback after a native STREAM_SHUT_WR, or a collected
                // stream) or any error a future ngtcp2 adds to the negative
                // range. It means the stream can never accept these bytes:
                // terminal write state. On ngtcp2 1.16 peer STOP_SENDING is
                // only observed after a native send attempt reports
                // STREAM_SHUT_WR. The whole-negative-range rule is deliberately
                // the same one Ngtcp2SocketWrapper.writeBytes() applies; when
                // a ngtcp2 update adds a capacity error, revisit both sites
                // together. Report the bytes as consumed so the caller drops
                // its pending state instead of re-attempting the write on
                // every poll iteration for the remaining lifetime of the
                // connection.
                s.setWriteBuffer(null);
                s.setDeregistered();
                s.setFreed();
                notifyServerUniStreamClosed(s);
                data.position(startPos + length);
                return length;
            }
            if (capacity <= 0) {
                // Nothing accepted: leave the buffer for a retry with the
                // same bytes (per the interface contract).
                data.position(startPos);
                return 0;
            }
            int toSend = length;
            if (capacity < length) {
                // Send the prefix admitted by the current stream/connection
                // credit so the peer can acknowledge it and release more
                // credit instead of stalling until the whole window grows.
                toSend = (int) capacity;
            }
            long written = Ngtcp2Bindings.ngtcp2_conn_stream_send(conn, s.getStreamId(),
                    bytes, 0, toSend, false);
            if (written == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                Ngtcp2Endpoint ep = endpoint;
                Throwable fatal = ep == null ? null :
                        ep.recordFatalBindingFailure("stream write",
                                new Ngtcp2Endpoint.BindingFailureError(
                                        "ngtcp2_conn_stream_send binding failure"));
                // Restore the contract-visible position: the bytes were copied
                // out but none were accepted, and the interface promises the
                // position advances only by accepted bytes (a caller may catch
                // and retry the flush).
                data.position(startPos);
                if (fatal != null) {
                    // Match the wrapper's other fatal-binding paths: propagate
                    // the fatal Error so callers fail closed consistently
                    // instead of treating a broken binding as a retryable
                    // IllegalStateException.
                    throw (Error) fatal;
                }
                throw new IllegalStateException(
                        "Native QUIC binding failure while writing to a stream");
            }
            if (Ngtcp2Bindings.isTerminalStreamWriteError(written)) {
                // Terminal send error: same drop-and-report semantics as the
                // terminal capacity path above, including closure notification
                // so a critical server-uni stream fails the connection instead
                // of silently losing its protocol instructions.
                s.setWriteBuffer(null);
                s.setDeregistered();
                s.setFreed();
                notifyServerUniStreamClosed(s);
                data.position(startPos + length);
                return length;
            }
            int accepted = written > 0 ? (int) Math.min(written, toSend) : 0;
            if (written < 0) {
                // Unclassified negative result (neither the callback failure nor a
                // terminal error): treated as a retryable no-progress write, but
                // log it so a permanently failing send does not depend silently on
                // a caller-side backlog cap (mirrors the quiche wrapper).
                if (log.isDebugEnabled()) {
                    log.debug("ngtcp2_conn_stream_send returned unclassified code " +
                            written + " for stream " + s.getStreamId());
                }
            }
            data.position(startPos + accepted);
            return accepted;
        } catch (RuntimeException | Error t) {
            // Restore the contract-visible position on any unexpected checked-
            // or unchecked-path failure (for example an AssertionError from a
            // binding downcall, or a virtual-machine error): the interface
            // promises the position advances only by accepted bytes, so the
            // queued data must survive for a higher-level retry or teardown
            // (quiche parity; the OpenSSL wrapper advances only after the
            // native call returns).
            data.position(startPos);
            throw t;
        }
    }


    /**
     * Notifies the protocol manager that a server unidirectional stream was
     * closed locally so a critical stream (for example the QPACK decoder
     * stream) that can no longer be written fails the connection instead of
     * silently dropping instructions. Mirrors the endpoint's notification for
     * the other server-uni streams and the quiche wrapper's implementation.
     *
     * @param stream The closed server unidirectional stream
     */
    private void notifyServerUniStreamClosed(Ngtcp2StreamWrapper stream) {
        if (isClosed() || isFreed() || isClosing()) {
            return;
        }
        QuicConnectionManager connManager = getQuicConnectionManager();
        if (connManager == null) {
            return;
        }
        long streamId = stream.getStreamId();
        if (streamId < 3 || (streamId & 3) != 3) {
            return;
        }
        long index = (streamId - 3) / 4;
        if (index > Integer.MAX_VALUE) {
            return;
        }
        connManager.serverUniStreamClosed(this, (int) index);
    }


    /**
     * Returns the map of streams for this connection.
     *
     * @return The stream map
     */
    public ConcurrentHashMap<Long, Ngtcp2StreamWrapper> getStreams() {
        return streams;
    }


    /**
     * Records a connection ID owned by this connection.
     *
     * @param cid The demux-map key
     */
    void addCid(CidKey cid) {
        cids.add(cid);
        if (connectionId == null) {
            connectionId = cid.toString();
        }
    }


    /**
     * Forgets a connection ID retired by the peer.
     *
     * @param cid The demux-map key
     */
    void removeCid(CidKey cid) {
        cids.remove(cid);
    }


    /**
     * Returns the connection IDs currently owned by this connection.
     *
     * @return the CID keys
     */
    Set<CidKey> getCids() {
        return cids;
    }


    /**
     * Returns the set of streams with a dropped (claim-budget expired)
     * {@code OPEN_READ} dispatch awaiting replay by the readable sweep.
     *
     * @return The pending read-dispatch stream set
     */
    public Set<Ngtcp2StreamWrapper> getPendingReadDispatches() {
        return pendingReadDispatches;
    }


    /**
     * Returns the set of client unidirectional streams whose bounded drain
     * stopped with data still buffered, awaiting the readable sweep's level
     * re-drain.
     *
     * @return The pending uni-stream drain set
     */
    public Set<Ngtcp2StreamWrapper> getPendingUniStreamDrains() {
        return pendingUniStreamDrains;
    }


    /**
     * Returns the IDs of accepted bidirectional streams parked until the
     * application protocol is ready for request streams.
     *
     * @return The pending request-stream ID set
     */
    public Set<Long> getPendingRequestStreamIds() {
        return pendingRequestStreamIds;
    }


    /**
     * Returns the owning endpoint.
     *
     * @return The endpoint
     */
    public Ngtcp2Endpoint getEndpoint() {
        return endpoint;
    }


    @Override
    public int getReadBufferSize() {
        Ngtcp2Endpoint ep = endpoint;
        return ep == null ? 0 : ep.getReadBufferSize();
    }


    /**
     * Sets the owning endpoint.
     *
     * @param endpoint The endpoint
     */
    public void setEndpoint(Ngtcp2Endpoint endpoint) {
        this.endpoint = endpoint;
    }


    /**
     * {@inheritDoc}
     * <p>
     * The manager is registered by the endpoint at connection accept.
     */
    @Override
    public QuicConnectionManager getQuicConnectionManager() {
        return quicConnectionManager;
    }


    /**
     * Sets the application protocol connection manager for this connection.
     *
     * @param quicConnectionManager The connection manager
     */
    public void setQuicConnectionManager(QuicConnectionManager quicConnectionManager) {
        this.quicConnectionManager = quicConnectionManager;
    }


    /**
     * Marks all streams of this connection deregistered and freed and clears
     * the connection's stream maps. ngtcp2 streams have no native handle, so
     * there is nothing to free beyond bookkeeping; a stream whose HTTP
     * handler is still running keeps its processing flag and finishes
     * against the (still alive) connection - the connection free itself is
     * deferred until all active handlers complete. Parked claim-retry waiters
     * are polled and their active-handler references released here, which is
     * what lets a retained connection's deferred free complete; the
     * pending-dispatch/read-interest indexes and {@code pendingSends} are
     * cleared too.
     * <p>
     * This method decrements {@code activeHandlers} directly rather than
     * routing through {@code finishStreamDispatch()}'s pending-free completion
     * trigger. A caller that only balances references can leave the connection
     * with {@code pendingFree} set, zero handlers, and no trigger to free it;
     * the caller must subsequently drive {@link #freeConnOnce()} (or the
     * equivalent deferred/free path). Current callers do so immediately after
     * this method.
     * <p>
     * The method makes only Java/bookkeeping changes, so it may be called by
     * the start/stop threads during retention cleanup, by the last-handler
     * worker when it completes the final deferred free, as well as by the
     * QUIC poll thread. The native connection free remains poll-thread
     * confined (or runs on the stop thread once the poll loop has stopped, or
     * on the last-handler worker when the mailbox is closed and the poll
     * thread is dead).
     */
    public void closeAllStreams() {
        synchronized (cleanupLock) {
            closeAllStreamsLocked();
        }
    }


    private void closeAllStreamsLocked() {
        int discardedWaiters = 0;
        for (Ngtcp2StreamWrapper stream : streams.values()) {
            while (stream.pollClaimWaiter() != null) {
                discardedWaiters++;
            }
            stream.setDeregistered();
            stream.setFreed();
        }
        // A wrapper registered through the public registerServerUniStream()
        // may exist only in this map (or an exception may have interrupted
        // the two-map registration). Drain and mark those too; duplicate
        // handling for wrappers present in both maps is idempotent.
        for (Ngtcp2StreamWrapper stream : serverUniStreams.values()) {
            while (stream.pollClaimWaiter() != null) {
                discardedWaiters++;
            }
            stream.setDeregistered();
            stream.setFreed();
        }
        // A parked claim-retry waiter owns one active-handler reference. The
        // connection is going away, so those waiters will never run; release
        // their references here instead of retaining the connection forever.
        if (discardedWaiters > 0) {
            activeHandlers.addAndGet(-discardedWaiters);
        }
        streams.clear();
        serverUniStreams.clear();
        pendingReadDispatches.clear();
        pendingUniStreamDrains.clear();
        pendingRequestStreamIds.clear();
        readRearm.clear();
        readInterestRearm.clear();
        writeRearm.clear();
        // Packets still queued for a dead connection: their destination
        // ceases to exist with it.
        pendingSends.clear();
    }


    @Override
    public String toString() {
        return "QuicConnection[conn=0x" + Long.toHexString(conn.address()) +
                ",streams=" + streams.size() +
                ",protocol=" + negotiatedProtocol + "]";
    }


    /**
     * State object for Cleaner-based native resource cleanup.
     */
    private static class State implements Runnable {
        private final MemorySegment conn;
        // Shared freed flag (NOT the wrapper) so this State does not keep the
        // Ngtcp2ConnectionWrapper strongly reachable from the static Cleaner.
        private final AtomicBoolean freed;
        // Shared sticky native-free-failure flag: a failed free must not be
        // retried by the Cleaner. A narrow preemption window can still let the
        // Cleaner enter the free path after observing the flag unset; safety
        // there relies on ngtcp2_conn_free()'s idempotency (see the wrapper's
        // connectionFreeFailed javadoc).
        private final AtomicBoolean connectionFreeFailed;
        // Drop the shared certificate manager's captured client-auth policy
        // after the Cleaner wins the free. The callback captures only the
        // policy map, not the manager or endpoint, so it does not keep the
        // wrapper, endpoint or connection maps strongly reachable.
        private final LongConsumer connectionFreedHandler;
        private final Object cleanupLock;

        State(MemorySegment conn, AtomicBoolean freed,
                AtomicBoolean connectionFreeFailed,
                LongConsumer connectionFreedHandler, Object cleanupLock) {
            this.conn = conn;
            this.freed = freed;
            this.connectionFreeFailed = connectionFreeFailed;
            this.connectionFreedHandler = connectionFreedHandler;
            this.cleanupLock = cleanupLock;
        }

        @Override
        public void run() {
            synchronized (cleanupLock) {
                runLocked();
            }
        }


        private void runLocked() {
            // Free the native connection exactly once (races safely with
            // explicit cleanup via the shared AtomicBoolean). The endpoint's
            // bookkeeping keeps the wrapper strongly reachable while any
            // explicit teardown path can still run against the connection, so
            // reaching this point means the connection is already gone from
            // the endpoint's maps and no poll-loop iteration can touch it.
            if (connectionFreeFailed.get()) {
                return;
            }
            if (!freed.getAndSet(true)) {
                // Re-check the sticky failure flag after winning the CAS (see
                // freeConnOnce()): a concurrent failed free between the initial
                // check and this CAS sets connectionFreeFailed and resets freed,
                // which must not let this Cleaner claim freed=true.
                if (connectionFreeFailed.get()) {
                    freed.set(false);
                    return;
                }
                // The CAS winner owns the native object; get_ssl() must not be
                // called after an explicit free won the race. Unlike
                // freeConnOnce() (which treats a get_ssl failure as retryable
                // and does not set the sticky flag so a later attempt can still
                // free the connection), the Cleaner is the last-resort
                // reclamation: a get_ssl failure here sets connectionFreeFailed,
                // which blocks every later attempt, so the native connection is
                // leaked. That is deliberate: the Cleaner has no caller to retry
                // on its behalf.
                MemorySegment ssl = MemorySegment.NULL;
                try {
                    ssl = Ngtcp2Bindings.ngtcp2_conn_get_ssl(conn);
                    // Forget the SSL address before the native free: after
                    // ngtcp2_conn_free() the address may be reused by a new
                    // connection, and a late notify would delete the new
                    // connection's client-auth policy.
                    if (connectionFreedHandler != null && ssl != null &&
                            !ssl.equals(MemorySegment.NULL)) {
                        connectionFreedHandler.accept(ssl.address());
                    }
                    Ngtcp2Bindings.ngtcp2_conn_free(conn);
                } catch (Throwable t) {
                    // A partial free (or a get_ssl failure) makes a retry
                    // unsafe. Keep the flags consistent with the explicit
                    // path: sticky failure, not freed.
                    connectionFreeFailed.set(true);
                    freed.set(false);
                    // The explicit path logs through its callers; the Cleaner
                    // is the last-resort reclamation, so logging here is the
                    // only way a failure is not an invisible permanent native
                    // leak.
                    log.warn("Cleaner failed to free the native ngtcp2 connection; " +
                            "the native object is leaked", t);
                    ExceptionUtils.handleThrowable(t);
                }
            }
        }
    }
}

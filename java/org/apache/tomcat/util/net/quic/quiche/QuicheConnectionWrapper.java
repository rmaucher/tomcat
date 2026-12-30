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
package org.apache.tomcat.util.net.quic.quiche;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Cleaner;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.quic.QuicConnection;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicStream;
import org.apache.tomcat.util.res.StringManager;

/**
 * Wraps a QUIC connection (a {@code quiche_conn *} between a client and the
 * server) and implements the QUIC transport view {@link QuicConnection} the
 * application protocol layer (HTTP/3) operates on.
 * <p>
 * Each connection manages its own set of {@link QuicheStreamWrapper}
 * instances. quiche has no per-stream native objects, so (unlike the OpenSSL
 * transport) there is no stream-before-connection free ordering: the single
 * native resource is the {@code quiche_conn} itself, freed at most once per
 * successful attempt through the shared {@link #freeState}. A failed native
 * free leaves the state retryable rather than pretending the pointer was
 * released.
 * <p>
 * Native calls run on the endpoint's poll thread; worker calls hop through the
 * endpoint mailbox (see the individual methods). The endpoint's documented
 * exceptions apply: the shutdown thread may perform teardown after the poll
 * loop stops, and the Cleaner may free an unreachable connection.
 */
public class QuicheConnectionWrapper implements QuicConnection {

    private static final Log log = LogFactory.getLog(QuicheConnectionWrapper.class);
    private static final StringManager sm =
            StringManager.getManager(QuicheConnectionWrapper.class);
    private static final Cleaner cleaner = Cleaner.create();

    /**
     * The native quiche_conn* pointer for this connection.
     */
    private final MemorySegment conn;

    /**
     * Map of stream ID to stream wrapper.
     */
    private final ConcurrentHashMap<Long, QuicheStreamWrapper> streams =
            new ConcurrentHashMap<>();

    /**
     * Connection ID keys owned by this connection in the endpoint demux map.
     * Kept per connection so teardown removes only its own entries instead of
     * scanning the whole endpoint CID map.
     */
    private final Set<CidKey> cids = ConcurrentHashMap.newKeySet();

    /**
     * The client-chosen original destination connection ID (ODCID) that opened
     * this connection, or {@code null} when no ODCID mapping was registered.
     * Used by the demux path to drop a first Initial that collides with this
     * ODCID but arrives from a different peer address (a different connection
     * attempt reusing the same attacker-choosable ODCID).
     */
    private volatile CidKey originalDcidKey;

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
     * read has not (successfully) happened; an empty string means either that
     * the client sent no SNI or that the value could not be determined, so
     * callers must treat it as "no usable SNI".
     */
    private volatile String sniHostName;

    /**
     * Cached peer certificate chain for this connection, resolved when a TLS
     * request attribute first asks for it. quiche 0.30.1 exposes only the
     * peer's leaf certificate, so the chain has at most one element. Peer
     * certificates cannot change during a connection, so the cache needs no
     * invalidation and dies with this wrapper. An empty array means "the peer
     * sent no certificate". {@code null} with {@code peerCertsResolved == true}
     * means the chain was authoritatively resolved as unavailable (currently
     * only the over-the-size-ceiling result); a parse failure or a read on a
     * closed/freed connection leaves {@code peerCertsResolved == false} so a
     * later call retries. The array is replaced atomically; the accessors clone
     * it so a caller cannot mutate the cache.
     */
    private volatile X509Certificate[] cachedPeerCerts;

    /**
     * Whether {@link #cachedPeerCerts} has been resolved. Kept separately
     * because a cached {@code null} is authoritative.
     */
    private volatile boolean peerCertsResolved;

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

    /**
     * Whether a hard socket send failure dropped a packet after a close was
     * initiated. The close may never reach the peer, so close detection
     * reclaims the connection instead of waiting for quiche's draining timer.
     */
    private volatile boolean closeDeliveryFailed;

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
     * Native free state shared with the Cleaner's {@link State} so the State
     * does not keep this wrapper strongly reachable. {@link #FREE_STATE_LIVE}
     * means the native pointer is still usable; every other value means no
     * caller may touch it. A failed {@code quiche_conn_free()} leaves
     * {@link #FREE_STATE_FAILED} instead of pretending success, so a later
     * explicit call or the Cleaner can retry; the value is only set to
     * {@link #FREE_STATE_FREED} after the native call returned.
     */
    private final AtomicInteger freeState = new AtomicInteger(FREE_STATE_LIVE);

    /**
     * Serializes native connection free and stream/pending-send teardown
     * across the poll thread, lifecycle/shutdown threads, the last-handler
     * worker and the Cleaner. The lock object is shared with the Cleaner's
     * {@link State}, but does not keep this wrapper strongly reachable.
     */
    private final Object cleanupLock = new Object();

    private static final int FREE_STATE_LIVE = 0;
    private static final int FREE_STATE_IN_PROGRESS = 1;
    private static final int FREE_STATE_FAILED = 2;
    private static final int FREE_STATE_FREED = 3;

    /**
     * Number of dispatch references on this connection: running HTTP
     * handlers, queued dispatch tasks that have not started, and parked
     * claim-retry waiters. While greater than zero, the native connection
     * must NOT be freed, because a worker may still be about to make a native
     * call on the poll thread. The free is deferred until this count reaches
     * zero (see {@link #pendingFree}).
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
     * the count to zero clears this flag and submits the free to the poll
     * thread; when the mailbox is closed and no poll thread is alive, the last
     * worker performs the free directly through
     * {@code finishStreamDispatch()}/{@code freeRetainedConnection()}.
     */
    private final AtomicBoolean pendingFree = new AtomicBoolean(false);

    /**
     * The server-initiated unidirectional streams of this connection, keyed
     * by the protocol-assigned stream index (index 0 is the primary stream
     * the endpoint uses for its own writes, e.g. the HTTP/3 control stream).
     */
    private final ConcurrentHashMap<Integer, QuicheStreamWrapper> serverUniStreams =
            new ConcurrentHashMap<>();

    /**
     * Streams whose {@code OPEN_READ} dispatch was dropped by the
     * claim-retry budget. The readable edge was already popped from
     * quiche's readable set when the dispatch was scheduled, so the event
     * has to be replayed by the endpoint's readable sweep once the
     * processing claim frees (see the endpoint's
     * rearmPendingReadDispatches). Entries are removed by the sweep when
     * they are replayed or the stream reaches a terminal state, and in
     * bulk by {@link #closeAllStreams()} when the connection goes away.
     */
    private final Set<QuicheStreamWrapper> pendingReadDispatches =
            ConcurrentHashMap.newKeySet();

    /**
     * Client-initiated unidirectional streams whose bounded drain stopped
     * with quiche still reporting readable data level-wise. The readable
     * edge was already popped from quiche's readable set, so the endpoint's
     * readable sweep has to re-drain these entries until the buffer is
     * empty (see the endpoint's rearmPendingUniStreamDrains). Entries are
     * removed by the sweep when the stream drains clean or reaches a
     * terminal state, and in bulk by {@link #closeAllStreams()} when the
     * connection goes away.
     */
    private final Set<QuicheStreamWrapper> pendingUniStreamDrains =
            ConcurrentHashMap.newKeySet();

    /**
     * Accepted bidirectional streams whose readable edge arrived before the
     * application protocol reported readiness for request streams. The edge
     * was popped from quiche's readable set, so the endpoint re-drives these
     * IDs once the protocol is ready (see rearmPendingRequestStreams).
     */
    private final Set<Long> pendingRequestStreamIds =
            ConcurrentHashMap.newKeySet();

    /**
     * Reference to the owning endpoint (for protocol-data accounting and
     * poll-thread hops).
     */
    private volatile QuicheEndpoint endpoint;

    /**
     * Whether protocol data (HTTP/3: QPACK decoder instructions) is queued
     * for emission on this connection. Set from worker threads via
     * {@link #setProtocolDataPending(boolean)} and cleared by the poll
     * thread when the flush drains the queue.
     */
    private final AtomicBoolean protocolDataPending = new AtomicBoolean();


    @Override
    public void setProtocolDataPending(boolean pending) {
        if (pending && (isClosed() || isFreed())) {
            // A late worker/manager mark on a connection that has already
            // been torn down cannot be flushed and would otherwise strand
            // the per-connection flag plus this hop's marks (there is no
            // endpoint-wide pending counter). A false transition is still
            // allowed so an existing mark can be balanced.
            return;
        }
        QuicheEndpoint ep = endpoint;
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
     * protocol-data sweep bookkeeping consistent with the flag.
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
     * @param conn The quiche_conn* pointer for the connection
     */
    public QuicheConnectionWrapper(MemorySegment conn) {
        this.conn = conn;
        // Pass the shared free state (not 'this') to the State so the
        // Cleaner does not keep this wrapper strongly reachable.
        State state = new State(conn, this.freeState, this.cleanupLock);
        cleaner.register(this, state);
    }


    /**
     * Returns the native quiche_conn* pointer for this connection.
     *
     * @return The quiche_conn* pointer
     */
    public MemorySegment getConn() {
        return conn;
    }


    /**
     * Returns the quiche_conn pointer address for use as a map key.
     *
     * @return The pointer address
     */
    public long getConnAddress() {
        return conn.address();
    }


    /**
     * Records a connection ID key owned by this connection.
     *
     * @param key The CID key
     */
    void addCid(CidKey key) {
        cids.add(key);
        if (connectionId == null) {
            connectionId = key.toString();
        }
    }


    /**
     * Forgets a connection ID key retired by the peer.
     *
     * @param key The CID key
     */
    void removeCid(CidKey key) {
        cids.remove(key);
    }


    /**
     * Returns the connection ID keys owned by this connection.
     *
     * @return The owned CID keys
     */
    Set<CidKey> getCids() {
        return cids;
    }


    /**
     * Returns the client-chosen original destination connection ID key for
     * this connection, or {@code null} if none is tracked.
     *
     * @return The original DCID key
     */
    CidKey getOriginalDcidKey() {
        return originalDcidKey;
    }


    /**
     * Records the client-chosen original destination connection ID key for
     * this connection.
     *
     * @param key The original DCID key
     */
    void setOriginalDcidKey(CidKey key) {
        originalDcidKey = key;
    }


    /**
     * Clears the connection ID key set after teardown.
     */
    void clearCids() {
        cids.clear();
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
     * Returns the cached peer certificate chain (defensive clone).
     *
     * @return the cached chain (possibly empty), or {@code null} when the
     *         chain was resolved as unavailable
     */
    X509Certificate[] getCachedPeerCerts() {
        X509Certificate[] certs = cachedPeerCerts;
        return certs == null ? null : certs.clone();
    }


    /**
     * Caches the resolved peer certificate chain (defensive copy).
     *
     * @param peerCerts the chain, or {@code null} when unavailable
     */
    void setCachedPeerCerts(X509Certificate[] peerCerts) {
        this.cachedPeerCerts = peerCerts == null ? null : peerCerts.clone();
    }


    /**
     * Whether the peer certificate chain has been resolved (including a
     * cached null result).
     *
     * @return {@code true} once a read has completed
     */
    boolean isPeerCertsResolved() {
        return peerCertsResolved;
    }


    /**
     * Marks the peer certificate chain resolved.
     *
     * @param resolved whether the cache is authoritative
     */
    void setPeerCertsResolved(boolean resolved) {
        this.peerCertsResolved = resolved;
    }


    /**
     * Atomically publishes the first authoritative peer-certificate result.
     * Concurrent first callers race on this method; a later failure/unavailable
     * result cannot overwrite an already-resolved valid chain.
     *
     * @param peerCerts the resolved chain (may be null when authoritatively
     *                  unavailable)
     * @return {@code true} if this call published the result, {@code false}
     *         if another caller already resolved the cache
     */
    synchronized boolean cachePeerCertsIfUnresolved(
            X509Certificate[] peerCerts) {
        if (peerCertsResolved) {
            return false;
        }
        cachedPeerCerts = peerCerts == null ? null : peerCerts.clone();
        peerCertsResolved = true;
        return true;
    }


    /**
     * Returns the SNI host name sent by the client.
     * <p>
     * The value is normally read on the poll thread during connection setup
     * and cached, so this method does not make a native call on the calling
     * (worker) thread. Only if the cache is still {@code null} (the setup-time
     * read did not populate it) is the native read hopped to the poll thread; a
     * hop that reads a live connection caches the result. A hop that finds the
     * connection closed/freed returns {@code ""} without caching it (and later
     * calls return {@code ""} immediately via the closed/freed check), while a
     * hop that fails before execution (timeout/rejection) returns {@code ""}
     * without caching it, allowing a later call to retry while the connection
     * is live.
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
            QuicheEndpoint endpoint = this.endpoint;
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
                    // than silently degrading to "no SNI" (matching the
                    // ngtcp2 and OpenSSL backends).
                    throw (Error) fatal;
                }
                ExceptionUtils.handleThrowable(unwrapExecutionException(t));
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


    /**
     * Unwraps poll-hop {@link ExecutionException}s so a task failure that is a
     * {@link VirtualMachineError} is not hidden by the wrapper exception.
     *
     * @param t The failure caught from the hop
     *
     * @return The innermost non-{@code ExecutionException} cause, or {@code t}
     */
    private static Throwable unwrapExecutionException(Throwable t) {
        Throwable cause = t;
        while (cause instanceof ExecutionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }


    @Override
    public String getConnectionId() {
        String result = connectionId;
        return result == null ? "" : result;
    }


    /**
     * Reads the SNI host name from the native connection and caches it when
     * the connection is live. Deliberately does not cache the closed/freed
     * "unknown" result. Must only be called on the QUIC poll thread.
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
     * called on the QUIC poll thread. The endpoint calls {@link #getSniHostName()}
     * during connection accept; on the poll thread that reaches this method via
     * {@link #readSniHostNameCached()}. {@link #getSniHostName()} hops to the
     * poll thread lazily when the accept-time read did not populate the cache.
     *
     * @return the SNI host name, in lower case, or an empty string if the
     *         client sent no SNI or sent a malformed name. A native binding
     *         failure propagates unwrapped (only {@link #getSniHostName()}
     *         converts non-fatal hop failures to an empty string).
     */
    public String readSniHostName() {
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment out = localArena.allocate(ValueLayout.ADDRESS);
            MemorySegment outLen = localArena.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
            outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
            QuicheBindings.quiche_conn_server_name(conn, out, outLen);
            MemorySegment data = out.get(ValueLayout.ADDRESS, 0);
            long len = outLen.get(ValueLayout.JAVA_LONG, 0);
            if (data.equals(MemorySegment.NULL) || len == 0) {
                return "";
            }
            // The TLS SNI field has a 16-bit length ceiling. Reject a value
            // outside that range rather than reinterpreting an out-of-range
            // native length (defense against a quiche regression/ABI drift).
            if (len < 0 || len > 65535) {
                return "";
            }
            byte[] bytes = data.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
            // Host names are case-insensitive and the endpoint's SSL host
            // config look-ups are keyed by lower-cased names.
            String name = new String(bytes,
                    java.nio.charset.StandardCharsets.US_ASCII)
                    .toLowerCase(Locale.ENGLISH);
            // quiche accepts control and non-ASCII bytes in the SNI name. The
            // name is logged by the HTTP/3 processor (strictSni mismatch) and
            // used by the certificate manager, so a client could otherwise
            // inject CR/LF into the log; US_ASCII decoding maps every byte
            // >= 0x80 to U+FFFD, which is also rejected. RFC 6066 host names
            // are ASCII. This transport treats a malformed name like a missing
            // one (allowed by the QuicConnection contract and harmless because
            // quiche serves one TLS host); the OpenSSL transport's SNI callback
            // instead rejects a malformed name and fails the handshake closed.
            // Only the outward empty-string value is shared.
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
        QuicheEndpoint endpoint = this.endpoint;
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
                // silently degrading the close path (matching the ngtcp2 and
                // OpenSSL backends).
                throw (Error) fatal;
            }
            ExceptionUtils.handleThrowable(unwrapExecutionException(t));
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
     * Whether a hard socket send failure dropped a packet after close
     * initiation, so the close frame may never have reached the peer.
     *
     * @return {@code true} if close delivery failed
     */
    public boolean isCloseDeliveryFailed() {
        return closeDeliveryFailed;
    }


    /**
     * Records that a hard socket send failure dropped a packet after close
     * initiation.
     */
    public void setCloseDeliveryFailed() {
        this.closeDeliveryFailed = true;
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
     * Checks if the native connection is no longer usable because it has been
     * freed, a free is in progress, or a free failed. A failed free is
     * reported as freed so no caller touches the pointer, while
     * {@link #freeConnOnce()} still allows a retry.
     *
     * @return {@code true} if the native connection must not be used
     */
    public boolean isFreed() {
        return freeState.get() != FREE_STATE_LIVE;
    }


    /**
     * Frees the native quiche_conn, atomically and at most once per attempt.
     * Explicit cleanup paths call this method; the Cleaner's {@code State}
     * applies the same compare-and-set protocol inline (it holds only the
     * pointer and the shared free state, not this wrapper) with one bounded
     * retry, so a catchable failed free is retried exactly once more by the last
     * practical cleaner pass (a non-recoverable VirtualMachineError propagates
     * through ExceptionUtils.handleThrowable() before the retry). A failed free
     * leaves {@link #FREE_STATE_FAILED}; a later explicit call (or the Cleaner)
     * may retry it, while a successful or concurrent call is a no-op.
     * <p>
     * Retrying is safe for quiche specifically: {@code quiche_conn_free} is a
     * total {@code void} C free reached through a symbol resolved at
     * class-init, so a catchable failure cannot occur after partially freeing
     * the object (it either completes or faults the JVM). This differs from
     * the OpenSSL and ngtcp2 transports, which latch a sticky failure and
     * never retry a partially-run native free.
     */
    public void freeConnOnce() {
        synchronized (cleanupLock) {
            freeConnOnceLocked();
        }
    }


    private void freeConnOnceLocked() {
        int state = freeState.get();
        if (state != FREE_STATE_LIVE && state != FREE_STATE_FAILED) {
            return;
        }
        if (!freeState.compareAndSet(state, FREE_STATE_IN_PROGRESS)) {
            return;
        }
        try {
            QuicheBindings.quiche_conn_free(conn);
            freeState.set(FREE_STATE_FREED);
        } catch (Throwable t) {
            freeState.set(FREE_STATE_FAILED);
            throw t;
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
    private final Set<QuicheStreamWrapper> readRearm =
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
    private final ConcurrentHashMap<QuicheStreamWrapper, Integer> writeRearm =
            new ConcurrentHashMap<>();

    /**
     * Packets that left quiche's send queue but met EAGAIN at the socket
     * (a GSO batch is atomic: when it fails, all of it is still unsent).
     * Drained by the next send flush, in order, before anything newer is
     * pulled from quiche, so wire order survives a full socket buffer.
     * Poll-thread confined while the loop runs; the stop thread's shutdown
     * flush drains it after the poll loop has stopped. The concurrent deque
     * also permits {@code closeAllStreams()} to clear it during concurrent
     * lifecycle/worker cleanup without an ArrayDeque data race. Bounded by
     * {@link #MAX_PENDING_SENDS} with oldest-first
     * loss - the queue merely moves the kernel's drop point into the heap.
     */
    private final ConcurrentLinkedDeque<PendingSend> pendingSends =
            new ConcurrentLinkedDeque<>();

    /**
     * Reusable copy of the bytes passed to {@code QuicConnection.writeToStream}.
     * Only touched on the poll thread (or the stop thread after the poll loop
     * has stopped), so no synchronization is needed.
     */
    private byte[] writeScratch;

    /** Pending-send queue cap (packets). */
    static final int MAX_PENDING_SENDS = 64;


    /**
     * The connection's unsent-packet queue (see {@link #pendingSends}). The
     * returned deque is the live object; only the poll thread may mutate it
     * while the loop runs, the stop thread may drain it during the shutdown
     * flush after the poll loop has stopped, and {@code closeAllStreams()} may
     * clear it during teardown/free under {@link #cleanupLock}.
     */
    ConcurrentLinkedDeque<PendingSend> pendingSends() {
        return pendingSends;
    }


    /**
     * Cached locally generated CONNECTION_CLOSE packet bytes. quiche emits the
     * close once and then ignores incoming packets while draining, so the
     * endpoint re-sends these bytes on received packets (RFC 9000 Section
     * 10.2.1) with the ngtcp2 reference server's close_wait_
     * anti-amplification accounting. Poll-thread confined.
     */
    private byte[] closePacket;
    private long closeBytesRecv;
    private long closeNumPktsRecv;
    private long closeBytesSent;
    private long closeNextPktsRecv = 1;

    private static final long MAX_CLOSE_PKT_THRESHOLD = Long.MAX_VALUE / 2;


    /**
     * Captures the CONNECTION_CLOSE packet emitted by quiche (once) so it can
     * be re-sent while the connection drains.
     *
     * @param packet The generated close packet bytes
     */
    void captureClosePacket(byte[] packet) {
        if (closePacket == null) {
            closePacket = packet;
        }
    }


    /**
     * Returns the cached CONNECTION_CLOSE bytes when a retransmission is due
     * after receiving {@code recvLen} bytes, applying the reference server's
     * close_wait_ anti-amplification accounting.
     *
     * @param recvLen The size of the received datagram
     *
     * @return The cached close packet to re-send, or {@code null}
     */
    byte[] retransmitClose(int recvLen) {
        if (closePacket == null) {
            return null;
        }
        closeBytesRecv += recvLen;
        closeNumPktsRecv++;
        long sentCredit = closeBytesSent + closePacket.length;
        long recvCredit = closeBytesRecv > Long.MAX_VALUE / 3 ?
                Long.MAX_VALUE : closeBytesRecv * 3;
        if (closeNumPktsRecv < closeNextPktsRecv || recvCredit < sentCredit) {
            return null;
        }
        closeBytesSent = sentCredit;
        if (closeNextPktsRecv <= MAX_CLOSE_PKT_THRESHOLD) {
            closeNextPktsRecv *= 2;
        } else {
            closeNextPktsRecv = Long.MAX_VALUE;
        }
        return closePacket;
    }


    /**
     * One parked datagram: payload plus a snapshot of the destination (and
     * optional pinned source) quiche had recorded for it.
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

        private final QuicheStreamWrapper stream;
        private final AtomicBoolean claimed = new AtomicBoolean();

        QueuedDispatch(QuicheStreamWrapper stream) {
            this.stream = stream;
        }

        QuicheStreamWrapper getStream() {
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
     * pair every call with a {@link #removeReadRearm(QuicheStreamWrapper)} in
     * a finally, and register before making the parked reader observable.
     */
    void addReadRearm(QuicheStreamWrapper stream) {
        readRearm.add(stream);
    }


    /**
     * Deregisters a stream whose blocking reader has finished waiting, after
     * its waiter slot has been cleared.
     */
    void removeReadRearm(QuicheStreamWrapper stream) {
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
    Set<QuicheStreamWrapper> readRearmStreams() {
        return readRearm;
    }


    /**
     * Per-stream async read-interest latches waiting for the readable sweep.
     * A handler that registered read interest may still have buffered data
     * in quiche after the readable edge was consumed; the sweep uses this
     * index to deliver another OPEN_READ without waiting for new network
     * traffic.
     */
    private final Set<QuicheStreamWrapper> readInterestRearm =
            ConcurrentHashMap.newKeySet();

    void addReadInterestRearm(QuicheStreamWrapper stream) {
        readInterestRearm.add(stream);
    }


    void removeReadInterestRearm(QuicheStreamWrapper stream) {
        readInterestRearm.remove(stream);
    }


    Set<QuicheStreamWrapper> readInterestRearmStreams() {
        return readInterestRearm;
    }


    /**
     * Records one unit of poll-thread write interest on a stream (a parked
     * blocking writer or a write-interest latch transition). Callers must pair
     * every call with a {@link #releaseWriteRearm(QuicheStreamWrapper)} and
     * register before the interest becomes observable.
     */
    void addWriteRearm(QuicheStreamWrapper stream) {
        writeRearm.merge(stream, Integer.valueOf(1), Integer::sum);
    }


    /**
     * Releases one unit of write interest recorded with
     * {@link #addWriteRearm(QuicheStreamWrapper)}, dropping the stream from
     * the index once its last producer has released.
     */
    void releaseWriteRearm(QuicheStreamWrapper stream) {
        writeRearm.compute(stream, (k, v) ->
                v == null || v.intValue() <= 1 ? null : Integer.valueOf(v.intValue() - 1));
    }


    /**
     * Drops every write-interest unit recorded for a stream. Used when the
     * stream is deregistered/freed and no later release can be expected.
     *
     * @param stream The stream to remove from the write re-arm index
     */
    void removeWriteRearm(QuicheStreamWrapper stream) {
        writeRearm.remove(stream);
    }


    /**
     * Drops a write re-arm entry only if the stream still has no write
     * interest and no parked writer at the instant the map entry is removed.
     * The latch/parked check is performed inside the map compute so a
     * concurrent {@link #addWriteRearm(QuicheStreamWrapper)} cannot slip
     * between the check and the removal and leave a live stream without an
     * index entry.
     *
     * @param stream  The stream whose inactive entry should be removed
     * @param wrapper The socket wrapper used to inspect the parked writer
     */
    void removeWriteRearmIfInactive(QuicheStreamWrapper stream,
            QuicheSocketWrapper wrapper) {
        writeRearm.compute(stream, (k, v) -> {
            boolean parked = wrapper.hasWriteWaiter() && wrapper.hasBufferedWrites();
            return (!stream.hasWriteInterest() && !parked) ? null : v;
        });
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
    Map<QuicheStreamWrapper, Integer> writeRearmStreams() {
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
     * Checks whether any dispatch reference is outstanding on this connection
     * (a running handler, a queued dispatch task, or a parked claim-retry
     * waiter).
     *
     * @return {@code true} if at least one dispatch reference is outstanding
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
    QueuedDispatch incrQueuedDispatch(QuicheStreamWrapper stream) {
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
     * run. Called by the bind/start/stop cleanup paths when there is no
     * executor or the executor has terminated.
     * <p>
     * Caller invariant: balancing the returned streams' references does not
     * complete a deferred native free (this method decrements the active-handler
     * count directly instead of routing through finishStreamDispatch's
     * "reached zero && clearPendingFree()" completion). The caller must
     * subsequently drive any pending free (closeAllStreams() + freeConnOnce())
     * itself; a caller that only balances the count would leave the connection
     * with pendingFree set, no active handlers and no trigger to free it.
     *
     * @return The streams whose queued dispatch tasks were discarded unrun
     */
    List<QuicheStreamWrapper> discardQueuedDispatches() {
        List<QuicheStreamWrapper> streams = new ArrayList<>();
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
    public QuicheStreamWrapper getServerUniStream(int index) {
        return serverUniStreams.get(Integer.valueOf(index));
    }


    /**
     * Returns the collection of the server-initiated unidirectional streams
     * created for this connection.
     *
     * @return The server unidirectional stream wrappers
     */
    public Collection<QuicheStreamWrapper> getServerUniStreams() {
        return serverUniStreams.values();
    }


    /**
     * Registers the wrapper of a server-initiated unidirectional stream.
     *
     * @param index  The protocol-assigned server unidirectional stream index
     * @param stream The stream wrapper
     */
    public void registerServerUniStream(int index, QuicheStreamWrapper stream) {
        serverUniStreams.put(Integer.valueOf(index), stream);
    }


    /**
     * Writes the remaining bytes of the given buffer to the provided stream
     * in one native {@code quiche_conn_stream_send()} call. Must be called
     * on the QUIC poll thread (quiche connections are not thread-safe), or by
     * the stop thread's shutdown-drain after the poll loop has stopped (the
     * same extension applies to all three backends: the ngtcp2 stop drain can
     * also reach its writeToStream() through the readable sweep and
     * protocol-data flush).
     * <p>
     * As required by the {@link QuicConnection#writeToStream} contract, the
     * buffer's position is advanced by exactly the number of accepted bytes.
     * A positive capacity smaller than the buffer sends only that prefix,
     * making progress with the stream and connection credit currently
     * available instead of waiting for a later, larger window. A zero
     * capacity accepts nothing and is retried later. A negative capacity (a
     * stream not created yet, or already gone/stopped) still attempts the
     * native send, because quiche creates local streams lazily on the first
     * send and only the send can tell a never-created stream from a collected
     * one.
     *
     * @param stream The stream to write to
     * @param data   The data to write, from the buffer's current position to
     *               its limit; the position is advanced by the accepted count
     *
     * @return the number of bytes accepted by the stream - the whole buffer
     *         also when the stream is in a terminal state that can never
     *         accept the data (the bytes are dropped rather than retried
     *         forever)
     */
    @Override
    public int writeToStream(QuicStream stream, ByteBuffer data) {
        int startPos = data.position();
        int len = data.remaining();
        if (len == 0) {
            return 0;
        }
        // Resolve and cast the stream before advancing the caller's buffer:
        // a stream-type contract violation must not leave the position
        // advanced, because the position-restoring try below only covers
        // native write failures.
        QuicheStreamWrapper s = (QuicheStreamWrapper) stream;
        if (isClosed() || isFreed() || isClosing() ||
                s.isFreed() || s.isDeregistered()) {
            // The connection/stream went away while the caller held the data:
            // consume the buffer so the protocol stops retrying it, rather
            // than handing a freed quiche_conn pointer to the native calls.
            data.position(startPos + len);
            return len;
        }
        try {
            try (Arena localArena = Arena.ofConfined()) {
                long capacity = QuicheBindings.quiche_conn_stream_capacity(conn, s.getStreamId());
                // DONE here can be transient: quiche reports Done while the
                // stream's tx_cap is zero under congestion, so the stream_finished
                // gate below is load-bearing (dropping it would drop QPACK decoder
                // instructions). See quiche 0.30.1 stream_do_send.
                // A zero capacity accepts nothing and must be retried later;
                // return before allocating/copying the pending buffer. A
                // positive capacity smaller than the buffer is a partial write,
                // not a reason to accept nothing: send the prefix the peer's
                // stream/connection credit currently admits, so receiving it can
                // release more credit instead of stalling until the window happens
                // to grow. A negative capacity is not necessarily terminal: a
                // local server-initiated stream does not exist in quiche's map
                // until its first stream_send() creates it (capacity then reports
                // INVALID_STREAM_STATE). Attempt the full send there and classify
                // the result: STREAM_LIMIT/FLOW_CONTROL/DONE are retryable, while
                // STOPPED/RESET/INVALID_STREAM_STATE/FINAL_SIZE are terminal.
                if (capacity == 0) {
                    return 0;
                }
                int toSend = len;
                if (capacity > 0 && capacity < len) {
                    toSend = (int) capacity;
                }
                // Reuse a per-connection copy instead of allocating a fresh byte[] on
                // every QPACK decoder-instruction flush.
                if (writeScratch == null || writeScratch.length < len) {
                    writeScratch = new byte[Math.max(len, 1024)];
                }
                byte[] bytes = writeScratch;
                data.get(bytes, 0, len);
                MemorySegment dataSeg = localArena.allocate(toSend);
                dataSeg.asByteBuffer().put(bytes, 0, toSend);
                MemorySegment errPtr = localArena.allocate(ValueLayout.JAVA_LONG);
                errPtr.set(ValueLayout.JAVA_LONG, 0, 0L);
                long written = QuicheBindings.quiche_conn_stream_send(conn, s.getStreamId(),
                        dataSeg, toSend, false, errPtr);
                if (written > 0) {
                    int accepted = (int) Math.min(written, toSend);
                    data.position(startPos + accepted);
                    return accepted;
                }
                if (written == QuicheBindings.QUICHE_ERR_DONE &&
                        s.getStreamType() == QuicheStreamWrapper.TYPE_WRITE &&
                        QuicheBindings.quiche_conn_stream_finished(conn,
                                s.getStreamId())) {
                    // quiche returns Done for a collected local stream (the send
                    // cannot recreate a stream ID it has collected). The generic
                    // contract requires terminal streams to consume the caller's
                    // bytes so the protocol stops retrying; mark the wrapper
                    // terminal so later writes are dropped as well. This branch is
                    // gated on TYPE_WRITE because writeToStream's only production
                    // caller is the server unidirectional QPACK decoder stream;
                    // bidirectional request streams use QuicheSocketWrapper's
                    // write path. Broaden the gate if writeToStream is ever used
                    // for another stream type.
                    s.setDeregistered();
                    s.setFreed();
                    notifyServerUniStreamClosed(s);
                    data.position(startPos + len);
                    return len;
                }
                if (written == 0 ||
                        written == QuicheBindings.QUICHE_ERR_FLOW_CONTROL ||
                        written == QuicheBindings.QUICHE_ERR_DONE ||
                        written == QuicheBindings.QUICHE_ERR_STREAM_LIMIT) {
                    // Nothing accepted but the stream may still take the data
                    // later: leave the buffer intact for a retry.
                    data.position(startPos);
                    return 0;
                }
                if (written == QuicheBindings.QUICHE_ERR_STREAM_STOPPED ||
                        written == QuicheBindings.QUICHE_ERR_STREAM_RESET ||
                        written == QuicheBindings.QUICHE_ERR_INVALID_STREAM_STATE ||
                        written == QuicheBindings.QUICHE_ERR_FINAL_SIZE) {
                    // Terminal send error: consume the whole caller buffer so the
                    // protocol drops its pending state rather than retrying bytes
                    // the stream can never accept. Tombstone the stream wrapper
                    // like the DONE+collected branch and the endpoint's server-uni
                    // write path, then notify the protocol manager so a critical
                    // server-uni stream (the QPACK decoder stream) fails the
                    // connection instead of silently losing its instructions.
                    s.setWriteBuffer(null);
                    s.setDeregistered();
                    s.setFreed();
                    notifyServerUniStreamClosed(s);
                    data.position(startPos + len);
                    return len;
                }
                if (isClosed() || isFreed()) {
                    data.position(startPos + len);
                    return len;
                }
                // Unknown error: treat as would-block and retry later, but make the
                // unclassified code visible so a permanently failing send does not
                // depend silently on a caller-side backlog cap.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.unclassifiedSendError",
                            Long.valueOf(written)));
                }
                data.position(startPos);
                return 0;
            }
        } catch (RuntimeException | Error t) {
            // A native call failed before accepting anything: restore the
            // contract-visible position so the caller's queued data survives.
            // This matches the ngtcp2 wrapper's catch-all; the OpenSSL
            // wrapper is trivially compliant because it advances the position
            // only after the native call returns.
            data.position(startPos);
            throw t;
        }
    }


    /**
     * Notifies the protocol manager that a server unidirectional stream was
     * closed locally so a critical stream (for example the QPACK decoder
     * stream) that can no longer be written fails the connection instead of
     * silently dropping instructions. Mirrors the endpoint's notification for
     * the other server-uni streams.
     *
     * @param stream The closed server unidirectional stream
     */
    private void notifyServerUniStreamClosed(QuicheStreamWrapper stream) {
        if (isClosed() || isFreed() || isClosing()) {
            return;
        }
        QuicConnectionManager connManager = getQuicConnectionManager();
        if (connManager == null) {
            return;
        }
        int index = serverUniStreamIndex(stream.getStreamId());
        if (index < 0) {
            return;
        }
        connManager.serverUniStreamClosed(this, index);
    }


    /**
     * Derives the protocol-visible index of a server-initiated unidirectional
     * stream from its QUIC stream ID (RFC 9000 Section 2.1): server-uni IDs
     * are 3 mod 4, and the index is {@code (id - 3) / 4}.
     *
     * @param streamId The QUIC stream ID
     *
     * @return The non-negative index, or -1 if the ID is not a server-initiated
     *         unidirectional stream or the index overflows an int
     */
    static int serverUniStreamIndex(long streamId) {
        if (streamId < 3 || (streamId & 3) != 3) {
            return -1;
        }
        long index = (streamId - 3) / 4;
        if (index > Integer.MAX_VALUE) {
            return -1;
        }
        return (int) index;
    }


    /**
     * Returns the map of streams for this connection.
     *
     * @return The stream map
     */
    public ConcurrentHashMap<Long, QuicheStreamWrapper> getStreams() {
        return streams;
    }


    /**
     * Returns the set of streams with a dropped (claim-budget expired)
     * {@code OPEN_READ} dispatch awaiting replay by the readable sweep.
     *
     * @return The pending read-dispatch stream set
     */
    public Set<QuicheStreamWrapper> getPendingReadDispatches() {
        return pendingReadDispatches;
    }


    /**
     * Returns the set of client unidirectional streams whose bounded drain
     * stopped with data still buffered, awaiting the readable sweep's level
     * re-drain.
     *
     * @return The pending uni-stream drain set
     */
    public Set<QuicheStreamWrapper> getPendingUniStreamDrains() {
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
    public QuicheEndpoint getEndpoint() {
        return endpoint;
    }


    @Override
    public int getReadBufferSize() {
        QuicheEndpoint ep = endpoint;
        return ep == null ? 0 : ep.getReadBufferSize();
    }


    /**
     * Sets the owning endpoint.
     *
     * @param endpoint The endpoint
     */
    public void setEndpoint(QuicheEndpoint endpoint) {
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
     * the connection's stream maps. quiche streams have no native handle, so
     * there is nothing to free beyond bookkeeping; a stream whose HTTP
     * handler is still running keeps its processing flag and finishes
     * against the (still alive) connection - the connection free itself is
     * deferred until all active handlers complete.
     * <p>
     * This method makes no native call and may run on the QUIC poll thread or,
     * when that loop is not running, on a lifecycle/shutdown/worker thread
     * (start or unbind cleanup, the stop thread, or the last handler worker
     * after the mailbox has closed). Concurrent cleanup callers are serialized
     * by {@link #cleanupLock}, including the clearing of {@code pendingSends}.
     * <p>
     * Balancing the discarded waiters' references here does not complete a
     * deferred native free (it does not route through the
     * {@code QuicheEndpoint.finishStreamDispatch()} zero-check); a caller that
     * defers or may defer the free must drive it itself through
     * {@code QuicheEndpoint.freeConnectionOrDefer()} or {@link #freeConnOnce()}.
     */
    public void closeAllStreams() {
        synchronized (cleanupLock) {
            closeAllStreamsLocked();
        }
    }


    private void closeAllStreamsLocked() {
        int discardedWaiters = 0;
        for (QuicheStreamWrapper stream : streams.values()) {
            while (stream.pollClaimWaiter() != null) {
                discardedWaiters++;
            }
            stream.setDeregistered();
            stream.setFreed();
        }
        // Public registerServerUniStream() can register a wrapper only in the
        // serverUniStreams map. Mark those wrappers too; duplicate entries
        // already handled above are idempotent and have no remaining waiters.
        for (QuicheStreamWrapper stream : serverUniStreams.values()) {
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
        // Shared free state (NOT the wrapper) so this State does not keep the
        // QuicheConnectionWrapper strongly reachable from the static Cleaner.
        private final AtomicInteger freeState;
        private final Object cleanupLock;

        State(MemorySegment conn, AtomicInteger freeState, Object cleanupLock) {
            this.conn = conn;
            this.freeState = freeState;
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
            // explicit cleanup via the shared state). The endpoint's
            // bookkeeping keeps the wrapper strongly reachable while any
            // explicit teardown path can still run against the connection, so
            // reaching this point means the connection is already gone from
            // the endpoint's maps and no poll-loop iteration can touch it.
            // A catchable failed free is retried once here: the wrapper is
            // unreachable, so this pass is the last practical chance to release
            // the native connection. The retry is safe for quiche (see
            // freeConnOnce()): quiche_conn_free cannot partially execute and
            // throw. A non-recoverable VirtualMachineError is rethrown by
            // ExceptionUtils.handleThrowable() before the retry.
            int state = freeState.get();
            if (state != FREE_STATE_LIVE && state != FREE_STATE_FAILED) {
                return;
            }
            if (!freeState.compareAndSet(state, FREE_STATE_IN_PROGRESS)) {
                return;
            }
            try {
                QuicheBindings.quiche_conn_free(conn);
                freeState.set(FREE_STATE_FREED);
                return;
            } catch (Throwable t) {
                freeState.set(FREE_STATE_FAILED);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.cleanerFreeRetrying",
                            Long.toHexString(conn.address())), t);
                }
                ExceptionUtils.handleThrowable(t);
            }
            // Retry the failed attempt once (the CLEANER thread swallows a
            // Throwable escaping run(), so handle it locally). The leak warning
            // is emitted only if this last attempt also fails.
            if (!freeState.compareAndSet(FREE_STATE_FAILED,
                    FREE_STATE_IN_PROGRESS)) {
                return;
            }
            try {
                QuicheBindings.quiche_conn_free(conn);
                freeState.set(FREE_STATE_FREED);
            } catch (Throwable t) {
                freeState.set(FREE_STATE_FAILED);
                log.warn(sm.getString("quicheEndpoint.cleanerFreeFailed",
                        Long.toHexString(conn.address())), t);
                ExceptionUtils.handleThrowable(t);
            }
        }
    }
}

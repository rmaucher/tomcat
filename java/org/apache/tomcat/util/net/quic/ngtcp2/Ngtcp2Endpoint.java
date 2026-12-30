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

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Locale;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.ToLongFunction;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.AbstractEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketProcessorBase;
import org.apache.tomcat.util.net.SocketWrapperBase;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicEndpoint;
import org.apache.tomcat.util.net.quic.QuicNativeMailbox;
import org.apache.tomcat.util.net.quic.QuicProtocol;
import org.apache.tomcat.util.net.quic.QuicSSLContext;
import org.apache.tomcat.util.net.quic.QuicStream;
import org.apache.tomcat.util.res.StringManager;
import org.apache.tomcat.util.threads.LimitLatch;

/**
 * QUIC endpoint implementation using the ngtcp2 library via the
 * Java FFM (Panama) API - the transport backend selected by
 * {@code org.apache.coyote.http3.Http3Ngtcp2Protocol}, serving the unchanged
 * HTTP/3 stack through the same
 * {@link QuicProtocol} / QuicConnection / QuicStream / QuicSocketWrapper
 * abstraction as {@code QuicOpenSSLEndpoint}.
 * <p>
 * The endpoint owns the UDP socket and all packet I/O: ngtcp2 has no
 * listener engine, so the single poll thread demultiplexes every datagram by
 * destination connection ID, feeds it to the right {@code ngtcp2_conn}
 * ({@code ngtcp2_accept_custom()} for unknown Initials, {@code ngtcp2_conn_recv()}
 * otherwise), drives each connection's timers ({@code on_timeout}) and
 * transmits its output ({@code ngtcp2_conn_send()} until DONE, sent via
 * {@code sendmsg()} with the source address pinned from
 * {@code ngtcp2_send_info}). Stream readiness is discovered by the
 * {@code stream_readable_next()} queues and the writable re-arm sweeps
 * instead of an event poll set.
 * <p>
 * Threading follows the OpenSSL endpoint exactly: one poll thread owns every
 * {@code ngtcp2_conn}; executor workers hop all connection native operations
 * onto it through {@link QuicNativeMailbox} ({@link #callOnPollThread} /
 * {@link #submitPollTask}) and are woken via {@link Ngtcp2Wakeup}. Bind-time
 * socket setup and certificate generation build/install run on the lifecycle
 * or JMX threads, not the poll thread. All server connection IDs are minted at
 * a fixed 16-byte length so short-header demuxing with a constant {@code dcil}
 * is reliable.
 * <p>
 * <b>Deployment prerequisite (native TLS images must match):</b> this
 * transport creates its {@code SSL*} objects through Tomcat's
 * {@code openssl_h} bindings but hands them to
 * {@code libngtcp2_crypto_ossl} for the QUIC TLS callbacks. Both sides must
 * use the same libssl image. If Tomcat's OpenSSL and the libssl that
 * {@code libngtcp2_crypto_ossl} links against are different builds (for
 * example a custom {@code libssl.so.4} earlier on {@code LD_LIBRARY_PATH}
 * than the system {@code libssl.so.3}), the poll thread crashes in native TLS
 * setup (typically {@code SSL_set0_rbio} from
 * {@code ngtcp2_crypto_ossl_configure_server_session}), not with a Java
 * exception. Keep the OpenSSL bindings and the ngtcp2 crypto helper on the
 * same library path; {@code run-http3-tests.sh --ngtcp2} does this by
 * removing the custom OpenSSL directory from {@code LD_LIBRARY_PATH}.
 * <p>
 * Source connection IDs: the endpoint mints a 16-byte SCID at accept and lets
 * ngtcp2 manage the CID set. ngtcp2 1.16 automatically issues
 * NEW_CONNECTION_ID frames through the {@code get_new_connection_id} callback
 * (the binding registers each new CID in {@code cidMap}) and retires them via
 * {@code remove_connection_id}. The send path follows ngtcp2's current path,
 * so a client-observed path change (including migration) is sent to the new
 * peer address rather than the accept-time one; this endpoint does not add its
 * own CID-rotation or migration policy on top of the library's.
 */
public class Ngtcp2Endpoint extends QuicEndpoint<Long> {

    /**
     * Default constructor.
     */
    public Ngtcp2Endpoint() {
        // A fatal native-binding failure inside a certificate callback (SNI,
        // ALPN, PSK or verify), context release, or certificate snapshot build
        // must fail the whole generation closed, exactly as the OpenSSL
        // endpoint wires its certificate manager.
        certManager.setFatalFailureHandler(t -> {
            Throwable fatal = recordFatalBindingFailure(
                    "certificate callback", t);
            return fatal instanceof Error error ? error : null;
        });
    }


    private static final Log log = LogFactory.getLog(Ngtcp2Endpoint.class);
    /**
     * String manager for this class.
     */
    protected static final StringManager sm = StringManager.getManager(Ngtcp2Endpoint.class);

    /**
     * The StringManager of the base endpoint class, used to access the
     * shared {@code endpoint.*} messages.
     */
    private static final StringManager baseSm = StringManager.getManager(AbstractEndpoint.class);

    private static final int DEFAULT_READ_BUFFER_SIZE = 16384;

    /**
     * Pre-read buffer for a bidirectional request stream. The poll thread
     * drains a little data ahead of the handler so the first read (and any
     * FIN) is visible without another hop; the handler reads the rest
     * directly from ngtcp2 into its socket buffer, so this does not need to
     * be the full application read size. Keeping it small removes an 8 KiB
     * zeroed allocation from every request.
     */
    private static final int STREAM_PRE_READ_BUFFER_SIZE = 1024;
    /**
     * Initial read buffer for client-initiated unidirectional streams while
     * their stream type is still unknown. The full re-assembly window is grown
     * only after protocol processing and only when the initial buffer was full
     * before that processing. Growth is skipped for streams marked as
     * discarded; an empty discarded buffer is shrunk back to this initial size,
     * avoiding a full-window allocation for unknown streams.
     */
    private static final int UNI_INITIAL_READ_BUFFER_SIZE = 1024;
    /**
     * Minimum read buffer for client-initiated unidirectional streams. It only
     * needs to hold the HTTP/3 stream type plus the incomplete-frame retention
     * window; using a smaller configured application read size here would let
     * a legal QPACK encoder instruction (up to roughly 15 KiB for the default
     * 4 KiB dynamic table, see QpackDecoder.encodedLiteralBudget()) fill the
     * buffer and be rejected with H3_EXCESSIVE_LOAD. The configured
     * {@code readBufferSize} may raise this floor but cannot lower it (the
     * quiche transport uses the same property for these streams), and the
     * 16-stream initial uni limit bounds the per-connection total.
     */
    private static final int CLIENT_UNI_MIN_READ_BUFFER_SIZE = DEFAULT_READ_BUFFER_SIZE;
    private static final int MIN_READ_BUFFER_SIZE = 1;
    /**
     * Upper bound for the per-stream read buffer. This is a trusted
     * configuration value, but an unbounded value can multiply into hundreds
     * of megabytes per connection; 1 MiB matches the receive flow-control
     * scale without allowing accidental OOM.
     */
    private static final int MAX_READ_BUFFER_SIZE = 1024 * 1024;

    private static final long DEFAULT_POLL_TIMEOUT_MS = 10;
    private static final long MIN_POLL_TIMEOUT_MS = 1;
    private static final long MAX_POLL_TIMEOUT_MS = 60_000;
    // Upper bound on any single wait: bounds shutdown responsiveness even
    // without a wake kick (the stop path always kicks, this is the fallback).
    private static final long WAIT_CAP_MS = 1000;
    // Cadence of the safety-net scan reclaiming connections closed JVM-side
    // without a mailbox hop (see scanClosedForTeardown). Every real close
    // path hops or kicks, so this only bounds a future path that forgets
    // both; a second is plenty for a reclaim that is otherwise immediate.
    private static final long CLOSED_SCAN_INTERVAL_MS = 1000;
    // Timer heap stale-entry backlog floor before a rebuild: the heap may
    // hold four times the live fleet plus this many re-stamped entries
    // before the wrapper-cached deadlines are used to rebuild it.
    private static final int HEAP_STALE_FLOOR = 256;
    private static final long PENDING_TASK_POLL_TIMEOUT_MS = 10;
    // Idle cadence: no connections and no queued work. An incoming packet
    // wakes the socket fd immediately, so this only bounds timer-less wake
    // checks; keep it low enough to bound stop latency.
    private static final long IDLE_POLL_TIMEOUT_MS = 100;

    private static final int DEFAULT_MAX_CONNECTIONS = 8192;
    private static final int PENDING_LIMIT_FLOOR = 1024;

    /**
     * Upper bound on the expensive capacity/pause rejection path (full native
     * accept + TLS/crypto setup per Initial). Additional rejected Initials
     * are dropped cheaply instead, so a flood cannot force unbounded
     * per-datagram crypto work while the endpoint is saturated.
     */
    private static final int MAX_REJECTS_PER_SECOND = 16;

    /** Length of every server-minted connection ID (see class doc). */
    private static final int SERVER_CID_LEN = 16;


    /**
     * Maximum number of datagrams delivered by one receive pass.
     * <p>
     * Both receive paths charge GRO-expanded segments against this budget.
     * A coalesced read is truncated to the remaining budget before delivery;
     * tail segments, and batch slots not processed after the budget is
     * exhausted, are discarded and can be recovered by QUIC loss recovery.
     * {@code exhaustedOut} forces a timeout-0 retry when the budget is
     * consumed.
     */
    private static final int RECV_BUDGET = 64;

    /**
     * Messages taken per recvmmsg call. Each slot carries its own data
     * buffer (full size, because GRO coalescing happens inside the kernel
     * before the read lands in a slot), so the count trades syscalls
     * against buffer memory; eight covers the queue depth a busy poll
     * iteration typically finds at half a megabyte per endpoint thread with
     * 64 KiB slots, or about 4 MiB when UDP GRO is enabled and every slot must
     * hold a maximum-size coalesced read ({@link #MAX_GRO_RECV_SIZE}).
     */
    private static final int RECV_BATCH = 8;
    /** Maximum sweep iterator steps per connection per iteration. */
    private static final int SWEEP_BUDGET = 256;

    private static final int MAX_DATAGRAM_SIZE = 65536;
    /**
     * Receive buffer size when UDP GRO is enabled on the socket: the kernel
     * coalesces same-size segments up to {@code GRO_MAX_SIZE} ({@code 8 *
     * 65535}) before the read lands in the buffer. A smaller buffer would be
     * truncated by {@code recvmsg()} (the truncated length is returned and
     * MSG_TRUNC is set, which this endpoint does not inspect) and the GRO
     * splitter would deliver a partial trailing segment to ngtcp2 - silently
     * losing the rest of the coalesced batch. Sized to the kernel maximum,
     * like the quiche backend's MAX_GRO_RECV_SIZE.
     */
    private static final int MAX_GRO_RECV_SIZE = 8 * 65535;
    private static final int SEND_BUFFER_SIZE = 1500;

    /**
     * Packets staged for one segmented (GSO) sendmsg; the staging region
     * carries one extra slot so a destination change mid-collection parks
     * the odd packet for the next batch head instead of losing it.
     */
    private static final int GSO_MAX_BATCH = Ngtcp2Bindings.GSO_MAX_BATCH;

    /**
     * Smallest datagram a client-initiated connection may specify. RFC 9000
     * Section 14.1 requires an Initial packet to be padded to at least 1200
     * bytes and a server to discard a smaller Initial datagram; Section 5.2.2
     * additionally requires small datagrams that specify unsupported versions
     * to be dropped. Used as the size gate for Version Negotiation replies so
     * the server never answers an undersized datagram.
     */
    private static final int MIN_CLIENT_DATAGRAM_SIZE = 1200;

    /**
     * Layout for reading the wire (big-endian) version field of a long
     * header at datagram offset 1.
     */
    private static final ValueLayout.OfInt VERSION_FIELD =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

    /**
     * Error code with which a connection whose negotiated ALPN protocol is
     * not served is closed: the TLS {@code no_application_protocol} alert
     * (120) prefixed with {@code 0x100} (RFC 9001 Section 4.8/8.1).
     */
    private static final long NO_APPLICATION_PROTOCOL_ERROR = 0x100 + 120;

    /**
     * TLS {@code internal_error} alert (RFC 8446 Section 6.2) prefixed with
     * {@code 0x100} for use as a QUIC transport error code (RFC 9001
     * Section 4.8).
     */
    private static final long TLS_INTERNAL_ERROR = 0x100 + 80;

    /**
     * Upper bound for notifications appended to the primary server
     * unidirectional stream while it is flow-control blocked. A legitimate
     * SETTINGS + GOAWAY sequence is far smaller; the cap prevents repeated
     * rejection notifications from growing the Java write buffer without
     * bound.
     */
    private static final int MAX_CONTROL_STREAM_NOTIFICATION_BUFFER = 8192;

    private static final long GRACEFUL_SHUTDOWN_DRAIN_MS = 500;
    private static final long ACTIVE_HANDLER_SHUTDOWN_WAIT_MS = 1000;
    private static final int READ_DRAIN_MAX_ATTEMPTS = 20;
    /**
     * Bound on the drain/process rounds one
     * {@link #readUnidirectionalStream} call performs, mirroring the
     * {@link #READ_DRAIN_MAX_ATTEMPTS} bound of the bidirectional drain.
     * A stream still readable level-wise when the budget runs out is handed
     * to the connection's pending uni-stream drain set so a later sweep
     * continues the drain.
     */
    private static final int UNI_DRAIN_MAX_ROUNDS = 20;
    private static final int STREAM_WRITE_RETRY_ATTEMPTS = 3;
    private static final long STREAM_CLAIM_BUDGET_MS = 500;
    private static final long POLL_TASK_HOP_TIMEOUT_MS = 30000;
    /** Hop-task execution state: queued, not started yet. */
    private static final int HOP_PENDING = 0;
    /** Hop-task execution state: the poll thread has claimed and is running it. */
    private static final int HOP_RUNNING = 1;
    /** Hop-task execution state: the task finished (normally or exceptionally). */
    private static final int HOP_DONE = 2;
    /** Hop-task execution state: the caller abandoned the hop before it ran. */
    private static final int HOP_ABANDONED = 3;
    private static final long MAX_CONNECTIONS_LOG_INTERVAL_MS = 60_000;

    private static final boolean NGTCP2_AVAILABLE = Ngtcp2Bindings.NGTCP2_AVAILABLE;

    // ------------------------------------- Instance fields

    /**
     * The address this endpoint is bound to.
     */
    private volatile InetSocketAddress bindAddress;

    /**
     * Owns the TLS side of the endpoint: the {@code ngtcp2_config}
     * generations, the ALPN list and the certificate reload lifecycle.
     */
    private final Ngtcp2CertificateManager certManager =
            new Ngtcp2CertificateManager(this::getName,
                    this::getQuicProtocol,
                    this::resolveHostConfigForSni);

    /**
     * The certificate configuration generation staged for a reload swap.
     * A reload builds the new generation off the poll thread and stores it
     * here; the poll task that performs the swap claims it with
     * {@code getAndSet(null)} and {@link #stopInternal()} claims and frees
     * whatever the task never got to run (a task can be queued but then
     * discarded/stranded by a concurrent mailbox close, so the payload must
     * not live in the task closure - the claim is what guarantees the
     * generation is installed exactly once or freed exactly once).
     */
    private final AtomicReference<Ngtcp2CertificateManager.Config> stagedCertConfig =
            new AtomicReference<>();

    /**
     * Serializes certificate-generation lifecycle operations: initialise,
     * reload/direct install, staged-config discard/release and poll-thread
     * publication/start. Without it a reload taking the synchronous branch
     * while the poll thread is dead can free an {@code SSL_CTX} concurrently
     * with {@code startInternal()} publishing a new poll thread that accepts
     * with it, and releaseBindResources() can concurrently free the staged
     * generation.
     */
    private final Object certificateLifecycleLock = new Object();

    /**
     * The native UDP socket file descriptor (created by libc socket()).
     */
    private int socketFd = -1;

    /**
     * Poll-loop scratch: shared arena (used by the poll thread and, after
     * the loop has stopped, by the stop thread's shutdown drain) holding all
     * native buffers the packet loop and the send/recv paths need.
     */
    private volatile Arena loopArena;
    private MemorySegment recvBuf;
    /** Size of {@link #recvBuf} and every {@code recvBatchBuf} slot. */
    private int recvBufSize = MAX_DATAGRAM_SIZE;
    private MemorySegment sendBuf;
    private MemorySegment saFrom;
    private MemorySegment saTo;
    private MemorySegment saBind;
    private MemorySegment saSendFallback;
    private MemorySegment scratchRecv;
    private MemorySegment scratchSend;
    // recvmmsg batch slots (poll-thread confined; recvBatchVec stays null
    // when the symbol is unavailable and recvPass keeps reading one recvmsg
    // at a time). Every slot pointer is invariant, so the mmsghdr array is
    // filled once at bind and only msg_namelen/msg_controllen are re-armed
    // per call.
    private MemorySegment recvBatchVec;
    private MemorySegment recvBatchFrom;
    private MemorySegment recvBatchTo;
    private MemorySegment recvBatchToLen;
    private MemorySegment recvBatchCmsg;
    private MemorySegment[] recvBatchBuf;
    private MemorySegment recvInfo;
    private MemorySegment sendInfo;
    private MemorySegment hdrVersion;
    private MemorySegment hdrType;
    private MemorySegment hdrScid;
    private MemorySegment hdrScidLen;
    private MemorySegment hdrDcid;
    private MemorySegment hdrDcidLen;
    private MemorySegment hdrVersionCid;
    private MemorySegment mintedScid;
    private MemorySegment toLenOut;
    private MemorySegment errCode;
    private MemorySegment finFlag;
    /**
     * GSO send staging: {@code GSO_MAX_BATCH + 1} slots of SEND_BUFFER_SIZE
     * (the extra slot parks the packet whose destination ended a batch, so
     * it becomes the next batch's head without another ngtcp2_conn_send), the
     * batch scratch for the segmented sendmsg, and the sockaddr storage the
     * pending-send drain re-sends through.
     */
    private MemorySegment batchSlots;
    private MemorySegment batchScratch;
    private MemorySegment sendInfoK;
    private MemorySegment drainTo;
    private MemorySegment drainFrom;
    /**
     * The datagram currently being delivered: recvBuf, or - while a GRO
     * coalesced read is being split - the slice holding the current segment.
     * Poll-thread confined.
     */
    private MemorySegment curPkt;
    /** Whether the receive socket has UDP_GRO enabled (probe-gated). */
    private boolean groReceive;
    /** groSegOut sink for recvDatagram (poll-thread confined). */
    private final int[] groSeg = new int[1];
    /** Per-slot lengths for the next segmented sendmsg. */
    private final int[] batchLens = new int[Ngtcp2Bindings.GSO_MAX_BATCH];

    /**
     * Established connections, keyed by the {@code ngtcp2_conn} pointer
     * address.
     */
    private final ConcurrentHashMap<Long, Ngtcp2ConnectionWrapper> connections =
            new ConcurrentHashMap<>();

    /**
     * Accepted-but-not-yet-established connections, keyed by conn address.
     * Membership doubles as the "not yet accepted" marker: the first datagram
     * that finds {@code ngtcp2_conn_is_established()} true promotes the
     * connection out of this map (and into {@link #connections}).
     */
    private final ConcurrentHashMap<Long, Ngtcp2ConnectionWrapper> pendingConns =
            new ConcurrentHashMap<>();

    /**
     * CID to connection demux map. Both the minted SCID and the client's
     * original DCID (ODCID) are registered for a pending connection so the
     * client's Initial retransmissions (which keep the ODCID until they see
     * the server's response) demux correctly.
     */
    private final ConcurrentHashMap<CidKey, Ngtcp2ConnectionWrapper> cidMap =
            new ConcurrentHashMap<>();

    /**
     * Connections a request handler still owned when {@link #stopInternal()}
     * released the rest of the endpoint. Their native connections are not
     * freed (a free under a running handler is a use-after-free); holding the
     * wrappers keeps their Cleaners from running too.
     * <p>
     * The list is not drained during the stop itself - that is deliberate,
     * not an oversight: reachability via this list is what holds the
     * Cleaner back while a handler may still touch the connection.
     * {@link #startInternal()} releases the entries whose handlers have
     * completed (freeing their native connections), so the list cannot
     * accumulate across stop/start cycles; entries whose handlers outlived
     * even that are reclaimed when the endpoint itself becomes unreachable
     * (an undeployed connector) and the Cleaner runs.
     */
    private final Set<Ngtcp2ConnectionWrapper> stoppedBusyConnections =
            ConcurrentHashMap.newKeySet();

    /**
     * Poll loop thread. Published across threads (the reload/unbind guards
     * read it from lifecycle and JMX threads), so it must be volatile: a
     * stale {@code null} seen by {@link #reloadCertificates} while the poll
     * loop is live would take the off-thread direct-install branch and free a
     * config the poll thread is still using in {@code ngtcp2_accept_custom}.
     */
    private volatile Thread pollThread;

    /**
     * The thread performing shutdown cleanup after the poll loop has stopped.
     * Once the poll thread is gone this thread is the sole native caller, so
     * wrapper operations invoked from it may run their native calls directly
     * instead of queueing a hop that nothing would drain.
     */
    private volatile Thread shutdownThread;

    /**
     * Set when a stop or poll-loop failure left native cleanup incomplete.
     * The next bind/start must not replace the socket, arena, wakeup or
     * certificate generation until the deferred cleanup has run.
     */
    private volatile boolean failedStopCleanupRequired;

    /**
     * One-shot guard for {@link #markPollLoopFailed()} so a deep queue of
     * failing mailbox tasks does not repeat the fleet-wide waiter walk and
     * wake kick once per task. Reset by {@link #startInternal()}.
     */
    private final AtomicBoolean pollLoopMarkedFailed = new AtomicBoolean();

    /**
     * Monotonic count of fatal binding failures recorded by
     * {@link #recordFatalBindingFailure(String, Throwable)}. Stop cleanup
     * snapshots this at entry and keeps {@link #failedStopCleanupRequired} set
     * if a fatal failure is recorded while the cleanup steps run; this avoids
     * clearing the marker that {@link #markPollLoopFailed()} set during the
     * stop.
     */
    private final AtomicInteger fatalBindingFailureCount = new AtomicInteger();

    /**
     * Identity set of fatal throwables already recorded by
     * {@link #recordFatalBindingFailure(String, Throwable)}, so a deep queue of
     * failing tasks or a worker re-recording the same wrapped cause does not
     * log and count the same failure repeatedly.
     */
    private final Set<Throwable> recordedFatalBindingFailures =
            java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());

    /**
     * Single owner of the queue that crosses the poll-thread confinement
     * boundary. The confinement check it applies is the endpoint's own
     * {@link #assertNativeAccess(String)}.
     */
    private final QuicNativeMailbox mailbox =
            new QuicNativeMailbox(this::assertNativeAccess, this::handlePollTaskFailure);

    /**
     * The poll thread's blocking wait primitive (UDP socket + mailbox kick
     * eventfd). Created in {@code bind()} once the UDP socket exists.
     */
    private volatile Ngtcp2Wakeup quicWakeup;

    /**
     * Poll-thread confined sweep gating state (idle cost scaling). ngtcp2
     * connection state can only change through poll-thread actions: a
     * datagram delivered to the connection ({@link #sweepTouchedConns}), a
     * timer deadline expiring (the timer heap), a worker mailbox hop (named
     * via {@link #hopInterest}, or unattributed - which forces a full pass),
     * a queued protocol-data flush (a named connection mark), a pending
     * handshake that was just fed ({@link #sweepPendingConns}) or a deferred
     * dispatch replay ({@link #sweepRetryConns}). Iterations with none of these skip the
     * connection sweep entirely, so the poll loop's per-iteration work is
     * O(work), not O(live connections).
     */
    private final Set<Ngtcp2ConnectionWrapper> sweepTouchedConns = new HashSet<>();
    private final Set<Ngtcp2ConnectionWrapper> sweepPendingConns = new HashSet<>();
    private final Set<Ngtcp2ConnectionWrapper> sweepRetryConns = new HashSet<>();
    private final Set<Ngtcp2ConnectionWrapper> sweepDueConns = new HashSet<>();
    private final Set<Ngtcp2ConnectionWrapper> sweepScratch = new HashSet<>();
    private final Set<Ngtcp2ConnectionWrapper> sweepHopConns = new HashSet<>();

    /**
     * Hop interest crossing the confinement boundary: every mailbox
     * submission marks the connection whose native state its task changes
     * (or {@link #HOP_UNKNOWN} when the submitting caller does not know one,
     * which conservatively forces a full pass). The poll loop consumes the
     * queue immediately before draining the mailbox, so every mark it sees
     * belongs to a task that drain executes and the sweep that follows sees
     * the task's effects.
     */
    private final ConcurrentLinkedQueue<Object> hopInterest =
            new java.util.concurrent.ConcurrentLinkedQueue<>();
    private static final Object HOP_UNKNOWN = new Object();

    /**
     * Timer deadline index: a min-heap of (absolute deadline, stamp,
     * connection) entries, one pushed every time a connection's
     * {@code ngtcp2_conn_timeout_as_millis()} is re-read (see
     * {@link #refreshTimerDeadline}). Entries whose stamp no longer matches
     * the connection's current one are stale and dropped on pop without a
     * native call; the heap is rebuilt from the per-connection deadlines
     * when stale entries pile up. Replaces the per-iteration O(fleet)
     * earliest-timer scan and pinpoints which connections a timer wake must
     * service.
     */
    private final PriorityQueue<TimerEntry> timerHeap = new PriorityQueue<>(
            Comparator.comparingLong(e -> e.deadlineMs));

    /**
     * Monotonic timestamp ({@link #monotonicMillis()}) of the last pass that
     * walked every connection (a full sweep, or a full teardown scan).
     * Bounds the reclaim latency of the JVM-side-closed safety scan to
     * {@link #WAIT_CAP_MS} even while the loop stays event-driven.
     */
    private long lastClosedScanMs;

    /**
     * Connection ID randomness (per-connection SCIDs).
     */
    private final SecureRandom cidRandom = new SecureRandom();

    /**
     * Per-endpoint transport parameters advertised on accept. They used to be
     * static fields in {@link Ngtcp2Bindings}, so a second connector (or a
     * restart with a changed configuration) silently changed the limits of
     * every other endpoint.
     */
    private volatile long serverMaxStreams = 100;
    private volatile long serverIdleTimeoutMs = 30000;

    private volatile int maxConnections = DEFAULT_MAX_CONNECTIONS;
    private long lastMaxConnectionsLogMs = 0;
    private long lastPausedLogMs = 0;
    /** Token window for {@link #MAX_REJECTS_PER_SECOND}; poll thread only. */
    private long rejectWindowStartMs = 0;
    private int rejectWindowCount = 0;
    private long lastNoDestinationLogMs = 0;
    private long lastProtocolDataFlushWarnMs = 0;
    private long lastAlpnNotServedLogMs = 0;
    /** Rate limits for attacker-influenced error diagnostics. */
    private long lastLocalConnectionErrorLogMs = 0;
    private long lastPollLoopErrorLogMs = 0;
    private long lastDeliverErrorLogMs = 0;
    /** Rate limit for hard sendmsg() failures (peer-address/diagnostic). */
    private long lastSendFailedLogMs = 0;
    private volatile long pollTimeoutMs = DEFAULT_POLL_TIMEOUT_MS;
    private volatile int readBufferSize = DEFAULT_READ_BUFFER_SIZE;

    /**
     * Cached value of the {@code pendingLimit} system property; {@code null}
     * until first resolved.
     */
    private volatile Integer pendingLimitOverride;


    // ------------------------------------- Properties

    public int getMaxConnections() {
        return maxConnections;
    }

    public void setMaxConnections(int maxConnections) {
        // Deliberately no super.setMaxConnections() call: the base
        // implementation couples the limit to the connection-limit latch,
        // which the QUIC endpoints must never initialize (see
        // initializeConnectionLatch() below). The limit is enforced against
        // the connections/pending maps in the demux path and reported
        // through the getMaxConnections() override above.
        if (maxConnections < -1) {
            // Only -1 is the documented unlimited sentinel. Treating other
            // negative values as unlimited would silently remove the
            // connection cap for a mistyped configuration (the OpenSSL and
            // quiche endpoints reject them the same way).
            throw new IllegalArgumentException(sm.getString(
                    "ngtcp2Endpoint.maxConnectionsInvalid",
                    Integer.valueOf(maxConnections)));
        }
        this.maxConnections = maxConnections;
    }

    /**
     * {@inheritDoc}
     * <p>
     * The QUIC endpoints never create the base-class connection-limit latch
     * (see {@link #initializeConnectionLatch()}), so the base implementation
     * would always report {@code -1}. Report the live count from the
     * connection maps plus retained connections whose handlers are still
     * draining: those retained wrappers still own native connection, TLS and
     * stream state and count against the configured limit.
     */
    @Override
    public long getConnectionCount() {
        return connections.size() + pendingConns.size() +
                stoppedBusyConnections.size();
    }


    /**
     * {@inheritDoc}
     * <p>
     * The base-class map is not used by this endpoint (the QUIC connection
     * wrappers are not {@code SocketWrapperBase} instances), so graceful stop
     * must consult the endpoint's own established/pending connection maps plus
     * the retained connections whose handlers are still draining. Without this
     * override {@code awaitConnectionsClose()} returns immediately and the
     * graceful-shutdown window never waits for in-flight requests to drain.
     */
    @Override
    protected boolean hasOpenConnections() {
        return !connections.isEmpty() || !pendingConns.isEmpty() ||
                !stoppedBusyConnections.isEmpty();
    }

    /**
     * Never initialize the base-class connection-limit latch.
     * <p>
     * The latch models acceptor-based counting: one count up per accepted
     * socket (Acceptor / {@code countUpOrAwaitConnection()}) paired with one
     * count down per socket close. A QUIC endpoint has neither side of that
     * pair: no acceptor takes slots, while {@code SocketWrapperBase.close()}
     * calls {@code countDownConnection()} once per request stream wrapper -
     * many per connection, never matched by a count up. A latch created here
     * (setMaxConnections(), or a pause/resume cycle) would therefore only
     * ever be driven negative, logging a spurious incorrect-connection-count
     * warning per stream close and reporting a bogus negative count through
     * JMX. Connection slots are enforced against the connections/pending
     * maps in the demux path instead, and the accurate live count is
     * reported by {@link #getConnectionCount()}.
     *
     * @return {@code null} always: connection counting through the latch is
     *         disabled for this endpoint
     */
    @Override
    protected LimitLatch initializeConnectionLatch() {
        return null;
    }

    /**
     * Returns the poll timeout in milliseconds.
     *
     * @return The poll timeout in milliseconds
     */
    public long getPollTimeoutMs() {
        return pollTimeoutMs;
    }

    /**
     * Sets the poll timeout in milliseconds.
     *
     * @param pollTimeoutMs The poll timeout in milliseconds
     */
    public void setPollTimeoutMs(long pollTimeoutMs) {
        if (pollTimeoutMs < MIN_POLL_TIMEOUT_MS || pollTimeoutMs > MAX_POLL_TIMEOUT_MS) {
            log.warn(sm.getString("ngtcp2Endpoint.pollTimeoutInvalid",
                    String.valueOf(pollTimeoutMs),
                    String.valueOf(MIN_POLL_TIMEOUT_MS),
                    String.valueOf(MAX_POLL_TIMEOUT_MS)));
            return;
        }
        this.pollTimeoutMs = pollTimeoutMs;
    }

    /**
     * Returns the effective per-stream read buffer size in bytes. Client
     * unidirectional streams always use at least
     * {@link #CLIENT_UNI_MIN_READ_BUFFER_SIZE}, which is the retention window
     * the HTTP/3 application protocol must use for frame and QPACK
     * instruction re-assembly.
     *
     * @return The effective read buffer size in bytes
     */
    public int getReadBufferSize() {
        return Math.max(CLIENT_UNI_MIN_READ_BUFFER_SIZE, readBufferSize);
    }

    /**
     * Sets the per-stream read buffer size in bytes.
     *
     * @param readBufferSize The read buffer size in bytes
     */
    public void setReadBufferSize(int readBufferSize) {
        if (readBufferSize < MIN_READ_BUFFER_SIZE) {
            log.warn(sm.getString("ngtcp2Endpoint.readBufferSizeInvalid",
                    String.valueOf(readBufferSize),
                    String.valueOf(MIN_READ_BUFFER_SIZE),
                    String.valueOf(this.readBufferSize)));
            return;
        }
        if (readBufferSize > MAX_READ_BUFFER_SIZE) {
            // Every accepted client unidirectional stream can allocate this
            // buffer; an unbounded value multiplied by the stream limit and
            // connection count can exhaust the heap.
            log.warn(sm.getString("ngtcp2Endpoint.readBufferSizeTooLarge",
                    String.valueOf(readBufferSize),
                    String.valueOf(MAX_READ_BUFFER_SIZE),
                    String.valueOf(this.readBufferSize)));
            return;
        }
        this.readBufferSize = readBufferSize;
    }


    /**
     * Availability entry point, part of the convention any QUIC endpoint
     * implementation follows (used by the HTTP/3 test suite to decide
     * whether to skip). Mirrors
     * {@code QuicOpenSSLEndpoint.isAvailable()}.
     *
     * @return {@code true} if the ngtcp2 QUIC transport is usable
     */
    public static boolean isAvailable() {
        return NGTCP2_AVAILABLE;
    }


    // ------------------------------------- AbstractEndpoint overrides

    @Override
    public void bind() throws Exception {
        if (!NGTCP2_AVAILABLE) {
            throw new IllegalStateException(sm.getString("ngtcp2Endpoint.quicNotAvailable"));
        }
        // A poll thread that survived stopInternal()'s bounded join still owns
        // the native socket, arena and wakeup. Refuse before initialiseSsl()
        // or createUdpSocket() replace any of that live state.
        Thread oldPollThread = pollThread;
        if (oldPollThread != null && oldPollThread.isAlive()) {
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.pollThreadStillRunning", getName()));
        }
        if (failedStopCleanupRequired) {
            // A previous stop did not complete its native cleanup and left
            // connections or bind resources behind. The blocking condition has
            // now cleared; rerun the full cleanup before replacing the socket,
            // arena, wakeup and certificate generation with this new one.
            log.warn(sm.getString("ngtcp2Endpoint.failedStopRecovery", getName()));
            stopInternal();
            if (failedStopCleanupRequired) {
                throw new IllegalStateException(sm.getString(
                        "ngtcp2Endpoint.failedStopRecoveryFailed", getName()));
            }
        }
        // Balance queued dispatch references whose executor has terminated
        // before deciding a handler is still active; otherwise disposable
        // queued references can block recovery forever.
        if (canBalanceDiscardedDispatches(getExecutor())) {
            for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
                discardQueuedDispatches(conn);
            }
        }
        // A previous generation's handler may still own a connection and use
        // the endpoint's native scratch. Releasing the old bind resources
        // under such a handler is unsafe; wait for it to finish.
        if (hasActiveRequestHandlers()) {
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.retainedHandlersRunning", getName()));
        }
        // releaseBindResources() is idempotent; it reclaims a previous
        // generation's socket/wakeup/arena/certificate if one is still
        // allocated.
        releaseBindResources();
        if (failedStopCleanupRequired) {
            // A fatal native failure was recorded by the retained-connection
            // reclaim while releasing the previous generation. Do not replace
            // the bind resources with a new generation over that state; a
            // later bind/start can run failed-stop recovery once the binding
            // is repaired.
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.startAbortedBindingFailure", getName()));
        }

        // QUIC mandates TLS (RFC 9001) and the config must exist before the
        // first connection can be created, so the SSL setup runs before the
        // UDP socket is created. Release anything allocated if bind fails,
        // including when bind() is called directly rather than through
        // AbstractEndpoint.bindWithCleanup().
        try {
            initialiseSsl();
            createUdpSocket();
        } catch (Throwable t) {
            try {
                releaseBindResources();
            } catch (Throwable cleanupFailure) {
                Throwable fatal = recordFatalBindingFailure(
                        "bind failure cleanup", cleanupFailure);
                if (fatal != null) {
                    t.addSuppressed(fatal);
                } else {
                    t.addSuppressed(cleanupFailure);
                }
            }
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Exception e) {
                throw e;
            }
            if (t instanceof Error e) {
                throw e;
            }
            throw new RuntimeException(t);
        }

        if (log.isInfoEnabled()) {
            log.info(sm.getString("ngtcp2Endpoint.bind", getName(),
                    bindAddress != null ? bindAddress.toString() : "0.0.0.0:0",
                    String.valueOf(Ngtcp2Bindings.NGTCP2_VERSION)));
        }
    }


    /**
     * Initialises the TLS side of the endpoint: validates the host
     * configuration and builds the initial {@code ngtcp2_config}. The
     * certificate manager loads every configured host and resolves the SSL
     * host config from the ClientHello SNI, so multiple hosts/certificates
     * are supported.
     *
     * @throws Exception If the TLS setup failed
     */
    @Override
    public void initialiseSsl() throws Exception {
        synchronized (certificateLifecycleLock) {
            initialiseSslLocked();
        }
    }


    private void initialiseSslLocked() throws Exception {
        if (!isSSLEnabled()) {
            throw new IllegalStateException(sm.getString("ngtcp2Endpoint.tlsRequired"));
        }

        // Fail fast if no default SSLHostConfig is configured.
        SSLHostConfig sslHostConfig = getSSLHostConfig(null);
        boolean runningPollThread = pollThread != null && pollThread.isAlive();
        Ngtcp2CertificateManager.Config prepared = null;

        if (runningPollThread) {
            // This public method may be used to switch an already bound,
            // running endpoint to TLS. Build the native config off the poll
            // thread, then install it through the same staged poll-task swap
            // as certificate reloads: initialize() would free the old config
            // while the poll thread could still be inside ngtcp2_accept_custom()
            // with that pointer. Clear any earlier staged generation now, but
            // do not publish the new one until super.initialiseSsl() succeeds.
            prepared = certManager.prepareConfig(sslHostConfig,
                    findSslHostConfigs(), "initialiseSsl");
            Ngtcp2CertificateManager.Config superseded =
                    stagedCertConfig.getAndSet(null);
            if (superseded != null) {
                certManager.discardPrepared(superseded);
            }
        } else {
            certManager.initialize(sslHostConfig, findSslHostConfigs());
        }

        QuicProtocol protocol = getQuicProtocol();
        if (protocol != null) {
            serverMaxStreams = protocol.getMaxConcurrentStreams();
            serverIdleTimeoutMs = protocol.getIdleTimeoutMs();
        }

        // Populate the JMX / Manager TLS information (protocols,
        // certificates) for every configured host via the base loop, which
        // calls the createSSLContext(SSLHostConfig) override below. If this
        // fails, do not leave a staged install task behind: the method
        // reports failure and the new generation must not be installed.
        try {
            super.initialiseSsl();
        } catch (Throwable t) {
            // Discard the prepared generation on Error as well as Exception:
            // a LinkageError/AssertionError from the base SSL setup must not
            // leave the prepared native config behind. It was never published,
            // so no queued task can have claimed it.
            if (prepared != null) {
                certManager.discardPrepared(prepared);
            }
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Exception e) {
                throw e;
            }
            throw (Error) t;
        }

        if (runningPollThread) {
            // Publish only after the Java/JMX update succeeded, so a failed
            // initialiseSsl() cannot leave a queued swap that installs the
            // generation anyway.
            Ngtcp2CertificateManager.Config superseded =
                    stagedCertConfig.getAndSet(prepared);
            if (superseded != null) {
                certManager.discardPrepared(superseded);
            }
            if (!submitPollTask(this::runStagedCertInstall)) {
                Ngtcp2CertificateManager.Config leftover =
                        stagedCertConfig.getAndSet(null);
                if (leftover != null) {
                    certManager.discardPrepared(leftover);
                }
                throw new IllegalStateException(
                        sm.getString("ngtcp2Endpoint.pollTaskRejected"));
            }
        }
    }


    /**
     * Releases the native resources allocated by {@link #bind()} in reverse
     * order. Idempotent; also called when {@code bind()} fails (via
     * {@code unbind()}), so a partial bind is always reclaimed. The poll
     * thread is not running at this point.
     */
    private void releaseBindResources() {
        // Reclaim retained connections whose handler has since completed. The
        // deferred free task can be rejected or discarded once the stop-time
        // mailbox is closed, so this is the last stop/unbind path that can
        // release them before the native state is left to the GC cleaner.
        reclaimRetainedConnections();
        if (socketFd >= 0) {
            Ngtcp2Bindings.close(socketFd);
            socketFd = -1;
        }
        // Never report the previous generation's address after the socket has
        // been released / a bind failed before a new address was resolved.
        bindAddress = null;
        mailbox.setWaker(null);
        Ngtcp2Wakeup wakeup = quicWakeup;
        if (wakeup != null) {
            quicWakeup = null;
            try {
                wakeup.close();
            } catch (Throwable t) {
                if (log.isDebugEnabled()) {
                    log.debug("Error closing QUIC wakeup during bind cleanup", t);
                }
            }
        }
        // Release the config generations last: a config is only referenced
        // by accepts (poll thread, stopped) and by connections' TLS material
        // through OpenSSL internal references that ngtcp2_config_free
        // decrements safely once no accept can run. A staged generation whose
        // install task never ran (bind-failure cleanup or unbind) is claimed
        // and released here so it cannot leak.
        synchronized (certificateLifecycleLock) {
            Ngtcp2CertificateManager.Config staged =
                    stagedCertConfig.getAndSet(null);
            if (staged != null) {
                try {
                    certManager.discardPrepared(staged);
                } catch (Throwable t) {
                    Throwable fatal = recordFatalBindingFailure(
                            "certificate release", t);
                    ExceptionUtils.handleThrowable(t);
                    if (fatal == null && log.isDebugEnabled()) {
                        log.debug("Error discarding staged QUIC certificate "
                                + "generation during bind cleanup", t);
                    }
                }
            }
            try {
                certManager.release();
            } catch (Throwable t) {
                Throwable fatal = recordFatalBindingFailure(
                        "certificate release", t);
                ExceptionUtils.handleThrowable(t);
                if (fatal == null && log.isDebugEnabled()) {
                    log.debug("Error releasing QUIC certificate manager "
                            + "during bind cleanup", t);
                }
            }
        }
        Arena arena = loopArena;
        if (arena != null) {
            loopArena = null;
            try {
                arena.close();
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug("Error closing QUIC loop arena during bind cleanup", t);
                }
            }
        }
    }


    /**
     * Creates the UDP socket, binds it and arms the packet-info socket
     * options (IP_PKTINFO / IPV6_RECVPKTINFO) the demux path needs for the
     * local address of every datagram. With no connector address configured
     * it binds the dual-stack wildcard ({@code ::} accepting IPv4 as well),
     * mirroring the NIO endpoints' default, and falls back to the IPv4
     * wildcard when the IPv6 family is unusable. Ported from the OpenSSL
     * endpoint's createUdpSocket() (no listener attachment).
     */
    private void createUdpSocket() throws Exception {
        int configuredPort = getPort();
        long portWithOffset = configuredPort > 0 ?
                (long) configuredPort + getPortOffset() : configuredPort;
        if ((configuredPort > 0 && portWithOffset < 0) ||
                portWithOffset > 65535) {
            throw new IOException(sm.getString("ngtcp2Endpoint.portOutOfRange",
                    Long.valueOf(portWithOffset)));
        }
        int port = (int) portWithOffset;
        // Port -1 (Tomcat's ephemeral convention) or 0 means "assign any free
        // port". Use port 0 so the OS assigns one, then resolve the actual
        // port after bind() (mirrors NioEndpoint).
        boolean ephemeralPort = port <= 0;
        if (ephemeralPort) {
            port = 0;
        }

        loopArena = Arena.ofShared();
        try (Arena localArena = Arena.ofConfined()) {
            InetAddress configuredAddr = getAddress();
            InetAddress bindAddr;
            int sockFd;
            if (configuredAddr != null) {
                // Explicit address: family taken from the address, V6ONLY
                // left at the system default (previous behaviour).
                bindAddr = configuredAddr;
                sockFd = bindUdpSocket(localArena, bindAddr, port, false);
            } else {
                // No configured address: mirror the NIO endpoints' default of
                // the dual-stack wildcard (:: with IPV6_V6ONLY=0, which also
                // accepts IPv4), falling back to the IPv4 wildcard when the
                // IPv6 family is unusable in this environment or when the
                // JVM prefers IPv4 (java.net.preferIPv4Stack, the same switch
                // the NIO bind honours).
                bindAddr = null;
                sockFd = -1;
                if (!Boolean.getBoolean("java.net.preferIPv4Stack")) {
                    try {
                        bindAddr = InetAddress.getByName("::");
                        sockFd = bindUdpSocket(localArena, bindAddr, port, true);
                    } catch (DualStackUnavailable e) {
                        if (log.isDebugEnabled()) {
                            log.debug("IPv6 wildcard bind unavailable, "
                                    + "falling back to IPv4: " + e.getMessage());
                        }
                        sockFd = -1;
                    }
                }
                if (sockFd < 0) {
                    bindAddr = InetAddress.getByName("0.0.0.0");
                    sockFd = bindUdpSocket(localArena, bindAddr, port, false);
                }
            }

            // Publish the FD as soon as it is bound so any later setup
            // failure releases it through releaseBindResources(). Failures
            // inside bindUdpSocket() are not published: that method releases
            // its fd before throwing.
            this.socketFd = sockFd;

            try {
                // Wake primitive for the poll loop: the loop waits on this
                // socket together with an eventfd, and the mailbox kicks that
                // eventfd whenever another thread queues a poll task.
                quicWakeup = new Ngtcp2Wakeup(sockFd);
                mailbox.setWaker(quicWakeup::kick);

                // Resolve the actually-assigned port for an ephemeral bind.
                int actualPort = port;
                if (ephemeralPort) {
                    MemorySegment nameAddr = localArena.allocate(
                            Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                    MemorySegment nameLen = localArena.allocate(ValueLayout.JAVA_INT);
                    nameLen.set(ValueLayout.JAVA_INT, 0,
                            Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                    if (Ngtcp2Bindings.getsockname(sockFd, nameAddr, nameLen) != 0) {
                        // Without the assigned port the endpoint would
                        // publish a port-0 bindAddress (wrong log/JMX value
                        // for a socket that is actually bound). There is no
                        // sane fallback for an ephemeral bind: fail the bind
                        // like the other socket setup errors do.
                        int errno = Ngtcp2Bindings.errno();
                        throw new IOException(sm.getString(
                                "ngtcp2Endpoint.socketNameError",
                                Ngtcp2Bindings.strerror(errno),
                                String.valueOf(errno)));
                    }
                    actualPort = ((nameAddr.get(ValueLayout.JAVA_BYTE, 2) & 0xFF) << 8)
                            | (nameAddr.get(ValueLayout.JAVA_BYTE, 3) & 0xFF);
                }
                bindAddress = new InetSocketAddress(bindAddr, actualPort);
                // Allocate the poll-loop scratch inside this cleanup scope so
                // a partial allocation failure releases the socket, wakeup and
                // shared loop arena.
                allocateLoopScratch();
            } catch (Exception | Error e) {
                // Past the publish above, the fd is published: release it
                // (and un-publish, so releaseBindResources() does not close
                // a reused number).
                Ngtcp2Bindings.close(socketFd);
                socketFd = -1;
                // A failure after the wakeup was created must close it here:
                // a direct bind() caller need not follow with unbind(), and a
                // stale eventfd/waker targeting the closed socket would
                // otherwise survive until the next bind/unbind.
                Ngtcp2Wakeup wakeup = quicWakeup;
                if (wakeup != null) {
                    quicWakeup = null;
                    mailbox.setWaker(null);
                    try {
                        wakeup.close();
                    } catch (Throwable t) {
                        ExceptionUtils.handleThrowable(t);
                        if (log.isDebugEnabled()) {
                            log.debug(sm.getString("ngtcp2Endpoint.wakeupCloseError"), t);
                        }
                    }
                }
                Arena arena = loopArena;
                loopArena = null;
                if (arena != null) {
                    arena.close();
                }
                throw e;
            }
        }
    }


    /**
     * Creates a non-blocking UDP socket, arms the endpoint's socket options
     * on it and binds it to {@code bindAddr:port}. Every failure path closes
     * the fd before throwing, so the fd belongs to the caller only once this
     * method returns it.
     *
     * @param localArena  Arena for the bind/option scratch
     * @param bindAddr    The address to bind
     * @param port        The port to bind (already offset-mapped; {@code 0}
     *                    requests an ephemeral port)
     * @param dualStack   {@code true} to clear IPV6_V6ONLY before the bind so
     *                    an {@code ::} bind also accepts IPv4 (the NIO
     *                    endpoints' default); the option is immutable after
     *                    bind, so this has to be armed here
     *
     * @return The bound socket fd
     *
     * @throws DualStackUnavailable  The attempt failed for a reason that
     *         rules out only this address family (no IPv6 stack, IPv6
     *         administratively disabled, dual-stack mode refused) - the
     *         default-bind caller falls back to the IPv4 wildcard
     * @throws IOException  A genuine failure: socket(), a bind failure that
     *         is not family-related (port in use, no permission), or a
     *         refused socket option on an otherwise usable socket
     */
    private int bindUdpSocket(Arena localArena, InetAddress bindAddr, int port,
            boolean dualStack) throws DualStackUnavailable, IOException {
        // Each bind candidate must probe UDP_GRO independently; a previous
        // successful GRO bind or failed candidate must not leak its state into
        // the next socket's receive-buffer sizing/dispatch path.
        groReceive = false;
        boolean isIPv6 = bindAddr instanceof java.net.Inet6Address;
        int af = isIPv6 ? Ngtcp2Bindings.AF_INET6 : Ngtcp2Bindings.AF_INET;
        int sockFd = Ngtcp2Bindings.socket(af,
                Ngtcp2Bindings.SOCK_DGRAM | Ngtcp2Bindings.SOCK_NONBLOCK |
                        Ngtcp2Bindings.SOCK_CLOEXEC, 0);
        if (sockFd < 0) {
            int errno = Ngtcp2Bindings.errno();
            if (dualStack && errno == Ngtcp2Bindings.EAFNOSUPPORT) {
                // No IPv6 stack at all (e.g. ipv6.disable=1): the IPv4
                // wildcard fallback covers this, it is not a bind failure.
                throw new DualStackUnavailable("socket(AF_INET6): "
                        + Ngtcp2Bindings.strerror(errno));
            }
            throw new IOException(sm.getString("ngtcp2Endpoint.socketCreateError",
                    String.valueOf(errno)));
        }
        try {
            // Neither SO_REUSEADDR nor SO_REUSEPORT is set, deliberately.
            // SO_REUSEPORT would let independent processes share the port and
            // Linux would then split datagrams of one QUIC connection across
            // them (silently breaking connections). SO_REUSEADDR is omitted
            // too: for a UDP listener it buys nothing (there is no TIME_WAIT
            // to shorten, so a single listener restarts cleanly without it),
            // yet on Linux it relaxes the UDP bind-conflict rule to
            // last-binder-wins - a second local process that also sets the
            // flag can bind this endpoint's address and port and then receive
            // the unicast datagrams addressed to it, a same-host hijack.
            // Staying on the default keeps the single-binder guarantee.

            int rxBufSize = socketProperties.getRxBufSize();
            if (rxBufSize > 0) {
                MemorySegment v = localArena.allocate(ValueLayout.JAVA_INT);
                v.set(ValueLayout.JAVA_INT, 0, rxBufSize);
                setOption(sockFd, Ngtcp2Bindings.SOL_SOCKET, Ngtcp2Bindings.SO_RCVBUF,
                        v, "SO_RCVBUF");
            }
            int txBufSize = socketProperties.getTxBufSize();
            if (txBufSize > 0) {
                MemorySegment v = localArena.allocate(ValueLayout.JAVA_INT);
                v.set(ValueLayout.JAVA_INT, 0, txBufSize);
                setOption(sockFd, Ngtcp2Bindings.SOL_SOCKET, Ngtcp2Bindings.SO_SNDBUF,
                        v, "SO_SNDBUF");
            }

            if (isIPv6 && dualStack) {
                // Clear V6ONLY before the bind: an :: bind then also accepts
                // IPv4 (the NIO endpoints' dual-stack default). If the kernel
                // refuses it, this socket cannot give the wildcard candidate
                // its whole purpose - defer to the IPv4 wildcard instead.
                MemorySegment zero = localArena.allocate(ValueLayout.JAVA_INT);
                zero.set(ValueLayout.JAVA_INT, 0, 0);
                if (Ngtcp2Bindings.setsockopt(sockFd, Ngtcp2Bindings.IPPROTO_IPV6,
                        Ngtcp2Bindings.IPV6_V6ONLY, zero,
                        (int) zero.byteSize()) != 0) {
                    throw new DualStackUnavailable("IPV6_V6ONLY: "
                            + Ngtcp2Bindings.strerror(Ngtcp2Bindings.errno()));
                }
            }

            // Packet info: the receive path needs the local address of
            // every datagram (wildcard binds otherwise tell ngtcp2
            // "0.0.0.0" for every path) and the send path pins the
            // source address from ngtcp2_send_info via IP_PKTINFO cmsg.
            // On a dual-stack socket every datagram - IPv4 included -
            // arrives with an IPV6_PKTINFO cmsg carrying the (v4-mapped
            // where applicable) local address, and the send path picks
            // its cmsg per packet from the ngtcp2-recorded family, so
            // the IPv6 option serves the whole mixed traffic.
            MemorySegment one = localArena.allocate(ValueLayout.JAVA_INT);
            one.set(ValueLayout.JAVA_INT, 0, 1);
            if (isIPv6) {
                setOption(sockFd, Ngtcp2Bindings.IPPROTO_IPV6,
                        Ngtcp2Bindings.IPV6_RECVPKTINFO, one, "IPV6_RECVPKTINFO");
            } else {
                setOption(sockFd, Ngtcp2Bindings.IPPROTO_IP,
                        Ngtcp2Bindings.IP_PKTINFO, one, "IP_PKTINFO");
            }

            // UDP_GRO: let GRO-delivered runs of same-size datagrams arrive
            // as single reads with a segment-size cmsg the recv pass splits
            // back into packets. Enabled only when the class-init probe
            // proved this kernel answers coalesced reads WITH that cmsg;
            // without the cmsg a merged read cannot be taken apart (ngtcp2
            // wants one packet per ngtcp2_conn_recv call), and the plain
            // socket then keeps receiving the kernel's own per-datagram
            // segmentation - the safe fallback, identical to pre-feature
            // behaviour.
            if (Ngtcp2Bindings.UDP_GRO_RECEIVE &&
                    Ngtcp2Bindings.setsockopt(sockFd, Ngtcp2Bindings.SOL_UDP,
                            Ngtcp2Bindings.UDP_GRO, one,
                            (int) one.byteSize()) == 0) {
                groReceive = true;
                if (log.isInfoEnabled()) {
                    log.info(sm.getString("ngtcp2Endpoint.udpGroEnabled"));
                }
            }

            // Bind via a native sockaddr built from the Java address.
            MemorySegment sockaddr = localArena.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
            int addrlen = Ngtcp2Bindings.fillSockaddr(sockaddr,
                    new InetSocketAddress(bindAddr, port));

            int rc = Ngtcp2Bindings.bind(sockFd, sockaddr, addrlen);
            if (rc != 0) {
                int errno = Ngtcp2Bindings.errno();
                if (dualStack && (errno == Ngtcp2Bindings.EAFNOSUPPORT ||
                        errno == Ngtcp2Bindings.EADDRNOTAVAIL ||
                        errno == Ngtcp2Bindings.EPERM)) {
                    // The IPv6 family itself cannot carry the bind (disabled
                    // or refused): fall back to the IPv4 wildcard. A busy
                    // port (EADDRINUSE) or a permission problem (EACCES) is
                    // a real failure - it would sink the IPv4 attempt too.
                    throw new DualStackUnavailable("bind(::): "
                            + Ngtcp2Bindings.strerror(errno));
                }
                throw new IOException(sm.getString("ngtcp2Endpoint.socketBindError",
                        Ngtcp2Bindings.strerror(errno), String.valueOf(errno)));
            }
            return sockFd;
        } catch (Exception | Error e) {
            // Nothing has seen this fd yet; releaseBindResources() cannot
            // reach it and the caller never receives it.
            Ngtcp2Bindings.close(sockFd);
            throw e;
        }
    }


    /**
     * Signals a bind candidate that failed for a reason which rules out
     * only its address family, so the default (no configured address) bind
     * can fall back from the dual-stack wildcard to the IPv4 wildcard. A
     * genuine bind failure (busy port, no permission) is never reported
     * this way: it propagates as the bind error it is.
     */
    private static final class DualStackUnavailable extends Exception {

        private static final long serialVersionUID = 1L;

        private DualStackUnavailable(String message) {
            super(message);
        }
    }


    private void setOption(int fd, int level, int opt, MemorySegment val, String name)
            throws IOException {
        if (Ngtcp2Bindings.setsockopt(fd, level, opt, val, (int) val.byteSize()) != 0) {
            throw new IOException(sm.getString("ngtcp2Endpoint.socketOptionError",
                    name, String.valueOf(Ngtcp2Bindings.errno())));
        }
    }


    /**
     * Allocates all poll-loop native scratch buffers from the loop arena.
     * Runs once, at bind, before the poll loop starts.
     */
    private void allocateLoopScratch() {
        Arena a = loopArena;
        // When UDP GRO is enabled the kernel can hand up a coalesced read of
        // up to GRO_MAX_SIZE bytes; a single-datagram buffer would truncate it
        // (recvmsg returns the truncated length without MSG_TRUNC, so the
        // splitter would deliver a corrupt trailing segment). Buffers are only
        // enlarged when GRO is actually on, so a GRO-less host keeps the small
        // footprint.
        recvBufSize = receiveBufferSize(groReceive);
        recvBuf = a.allocate(recvBufSize);
        sendBuf = a.allocate(SEND_BUFFER_SIZE);
        saFrom = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        saTo = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        saBind = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        saSendFallback = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        scratchRecv = Ngtcp2Bindings.allocateScratch(a);
        scratchSend = Ngtcp2Bindings.allocateScratch(a);
        recvInfo = a.allocate(Ngtcp2Bindings.RECV_INFO_SIZE);
        sendInfo = a.allocate(Ngtcp2Bindings.SEND_INFO_SIZE);
        hdrVersion = a.allocate(ValueLayout.JAVA_INT);
        hdrVersionCid = a.allocate(Ngtcp2Bindings.VERSION_CID_SIZE);
        hdrType = a.allocate(ValueLayout.JAVA_BYTE);
        hdrScid = a.allocate(Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN);
        hdrScidLen = a.allocate(ValueLayout.JAVA_LONG);
        hdrDcid = a.allocate(Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN);
        hdrDcidLen = a.allocate(ValueLayout.JAVA_LONG);
        mintedScid = a.allocate(Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN);
        toLenOut = a.allocate(ValueLayout.JAVA_INT);
        errCode = a.allocate(ValueLayout.JAVA_LONG);
        finFlag = a.allocate(ValueLayout.JAVA_BOOLEAN);
        batchSlots = a.allocate((long) (GSO_MAX_BATCH + 1) * SEND_BUFFER_SIZE);
        batchScratch = a.allocate(Ngtcp2Bindings.BATCH_SCRATCH_SIZE);
        sendInfoK = a.allocate(Ngtcp2Bindings.SEND_INFO_SIZE);
        drainTo = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        drainFrom = a.allocate(Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
        if (Ngtcp2Bindings.RECV_MMSG) {
            recvBatchVec = a.allocate((long) RECV_BATCH * Ngtcp2Bindings.MMSGHDR_SIZE);
            recvBatchFrom = a.allocate(
                    (long) RECV_BATCH * Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
            recvBatchTo = a.allocate(
                    (long) RECV_BATCH * Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
            recvBatchToLen = a.allocate(
                    (long) RECV_BATCH * ValueLayout.JAVA_INT.byteSize());
            recvBatchCmsg = a.allocate((long) RECV_BATCH * Ngtcp2Bindings.CMSG_SPACE);
            recvBatchBuf = new MemorySegment[RECV_BATCH];
            for (int i = 0; i < RECV_BATCH; i++) {
                recvBatchBuf[i] = a.allocate(recvBufSize);
            }
            // Fill the slot headers once: the kernel writes back name
            // length, control length, flags and msg_len, but reads only
            // name/iov/control pointers, which never change.
            for (int i = 0; i < RECV_BATCH; i++) {
                MemorySegment iov = a.allocate(Ngtcp2Bindings.IOVEC_LAYOUT.byteSize());
                iov.set(ValueLayout.ADDRESS, Ngtcp2Bindings.IOVEC_BASE, recvBatchBuf[i]);
                iov.set(ValueLayout.JAVA_LONG, Ngtcp2Bindings.IOVEC_LEN, recvBufSize);
                MemorySegment hdr = recvBatchVec.asSlice(
                        (long) i * Ngtcp2Bindings.MMSGHDR_SIZE, Ngtcp2Bindings.MMSGHDR_SIZE);
                hdr.set(ValueLayout.ADDRESS, Ngtcp2Bindings.MSGHDR_NAME,
                        recvBatchFrom.asSlice(
                                (long) i * Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE,
                                Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE));
                hdr.set(ValueLayout.JAVA_INT, Ngtcp2Bindings.MSGHDR_NAMELEN,
                        Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                hdr.set(ValueLayout.ADDRESS, Ngtcp2Bindings.MSGHDR_IOV, iov);
                hdr.set(ValueLayout.JAVA_LONG, Ngtcp2Bindings.MSGHDR_IOVLEN, 1);
                hdr.set(ValueLayout.ADDRESS, Ngtcp2Bindings.MSGHDR_CONTROL,
                        recvBatchCmsg.asSlice((long) i * Ngtcp2Bindings.CMSG_SPACE,
                                Ngtcp2Bindings.CMSG_SPACE));
                hdr.set(ValueLayout.JAVA_LONG, Ngtcp2Bindings.MSGHDR_CONTROLLEN,
                        Ngtcp2Bindings.CMSG_SPACE);
                hdr.set(ValueLayout.JAVA_INT, Ngtcp2Bindings.MSGHDR_FLAGS, 0);
            }
        }
        curPkt = recvBuf;
        // saBind (the recv_info.to fallback) stays zero-filled here: every
        // use re-fills it from the current local/bind address immediately
        // before use, and pre-filling at bind time would either run before
        // bindAddress exists or use a stale address on a rebind.
    }


    /**
     * Receive buffer size for the current UDP GRO state. Package-private so
     * the unit test can pin the sizing contract: with GRO enabled the buffer
     * must hold a maximum coalesced read ({@code GRO_MAX_SIZE = 8 * 65535}),
     * because {@code recvmsg()} truncates an oversized coalesced read to the
     * buffer and returns the truncated length (the endpoint does not inspect
     * MSG_TRUNC), which would corrupt the trailing segment of the split.
     *
     * @param groEnabled whether UDP_GRO was successfully enabled on the socket
     * @return the size for the receive data buffers
     */
    static int receiveBufferSize(boolean groEnabled) {
        return groEnabled ? MAX_GRO_RECV_SIZE : MAX_DATAGRAM_SIZE;
    }


    @Override
    public void startInternal() throws Exception {
        // A poll loop that survived stopInternal()'s bounded join still owns
        // the native state: it is running pollLoop() against the same socket
        // FD, loop-arena scratch buffers, wakeup and mailbox (stopInternal
        // logged and deliberately leaked them, and unbind() skipped releasing
        // them). Starting a second loop on top of it would interleave ngtcp2
        // calls on that shared native state - the exact use-after-free the
        // native-access guard and the stoppedBusyConnections lifecycle exist
        // to prevent. Refuse the start rather than race it; a start attempt
        // once the leaked loop has terminated is allowed again (port of the
        // OpenSSL endpoint's guard). A staged certificate generation is not
        // claimed here: the still-running loop (or the stop path's mailbox
        // close) must claim it exactly once, and discarding it locally could
        // race that claim.
        Thread oldPollThread = pollThread;
        if (oldPollThread != null && oldPollThread.isAlive()) {
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.pollThreadStillRunning", getName()));
        }
        if (failedStopCleanupRequired) {
            // The previous stop did not complete its native cleanup. Its
            // deferred cleanup must run now before a new loop starts against
            // the same socket, wakeup, arena, certificate generation and
            // connection state.
            log.warn(sm.getString("ngtcp2Endpoint.failedStopRecovery", getName()));
            stopInternal();
            if (failedStopCleanupRequired) {
                throw new IllegalStateException(sm.getString(
                        "ngtcp2Endpoint.failedStopRecoveryFailed", getName()));
            }
        }
        // A late handler from the previous generation may have queued a mark
        // for a retained connection after the stop path cleared the queue;
        // those connections are not part of this generation's sweep set, so
        // drop the marks instead of letting them drive work against wrappers
        // that are no longer registered.
        hopInterest.clear();
        // Re-open the mailbox before the retention sweep: open() may discard
        // queued dispatch tasks and release the active-handler references
        // they held. The sweep below must observe those releases so a
        // connection whose handler has actually completed is freed instead
        // of being retained until a later cycle.
        mailbox.open();
        // An external executor that has terminated between stop and start can
        // no longer run any queued dispatch; balance those references before
        // the active-handler guard and retention sweep, or the affected
        // connections stay retained forever. isShutdown() alone is not enough:
        // a graceful shutdown still runs tasks that were already queued.
        java.util.concurrent.Executor executor = getExecutor();
        if (canBalanceDiscardedDispatches(executor)) {
            for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
                discardQueuedDispatches(conn);
            }
        }
        if (hasActiveRequestHandlers()) {
            // Previous-generation handlers still own connections whose
            // native state cannot be replaced or serviced by a new poll loop
            // safely. Refuse the start until they finish; the next bind/start
            // recreates a consistent generation. Close the mailbox again so a
            // worker cannot submit work for a generation with no poll thread.
            mailbox.close();
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.retainedHandlersRunning", getName()));
        }
        // Release the connections a previous generation's stop retained
        // because a handler still owned them: the retention exists only
        // while such a handler might still touch the native connection.
        // Once the handler count reached zero, nothing can reference the
        // connection any more, so free it and drop it from the set -
        // otherwise the wrappers and their native connections accumulate
        // across stop/start cycles for the endpoint's lifetime. Entries
        // with handlers still running stay retained (a free under a live
        // handler would be a use-after-free). The liveness condition is
        // belt-and-braces: the guard above already refused the start while
        // the previous poll thread was alive to touch these connections.
        if (pollThread == null || !pollThread.isAlive()) {
            Iterator<Ngtcp2ConnectionWrapper> iterator =
                    stoppedBusyConnections.iterator();
            while (iterator.hasNext()) {
                Ngtcp2ConnectionWrapper conn = iterator.next();
                // The old loop arena (which held the address pointers
                // ngtcp2_conn_recv() stored in the connection's path) has been
                // closed by unbind(). Re-bind the path to the accept-time
                // sockaddr copies before this generation's scratch is used, so
                // a retained handler that later writes cannot pass dangling
                // pointers to ngtcp2.
                if (!conn.isFreed()) {
                    conn.resetPath();
                }
                if (conn.hasActiveHandlers()) {
                    continue;
                }
                // Clear this retained connection's protocol-data mark: a
                // handler that outlived the stop's handler wait could still
                // have marked it pending after the stop loop cleared it, and
                // its queued data can never be flushed (stop already dropped
                // the manager state). The mark is only a named sweep hint;
                // there is no endpoint-wide pending-data tally.
                setConnectionProtocolDataPending(conn, false);
                conn.closeAllStreams();
                conn.setClosed();
                try {
                    conn.freeConnOnce();
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("connection free", t) == null) {
                        log.warn(sm.getString("ngtcp2Endpoint.connectionFreeError",
                                Long.toHexString(conn.getConnAddress())), t);
                    }
                }
                iterator.remove();
            }
        }
        if (failedStopCleanupRequired) {
            // A fatal native failure was recorded by mailbox.open()'s discard
            // listeners or by the retention sweep while this start was
            // preparing the generation. Do not publish a poll thread over it;
            // a later start/bind can run the normal failed-stop recovery once
            // the binding is repaired.
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.startAbortedBindingFailure", getName()));
        }
        // Clear any per-connection protocol-data pending flags left by the
        // previous generation; a late worker mark racing this start is handled
        // by the closed/freed transition check in
        // setConnectionProtocolDataPending().
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            setConnectionProtocolDataPending(conn, false);
        }
        for (Ngtcp2ConnectionWrapper conn : pendingConns.values()) {
            setConnectionProtocolDataPending(conn, false);
        }
        for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
            setConnectionProtocolDataPending(conn, false);
        }
        if (getExecutor() == null) {
            createExecutor();
        }
        // A start clears any prior pause, as the other endpoints do.
        paused = false;
        pollLoopMarkedFailed.set(false);
        running = true;
        // One poll thread, deliberately (same reasoning as the OpenSSL
        // endpoint: ngtcp2 connections are not thread-safe and all
        // per-connection work is serialized on this thread anyway). Publish
        // and start it under the certificate lifecycle lock so a reload either
        // installs before the loop can accept or observes the live thread and
        // stages its install on the poll thread.
        synchronized (certificateLifecycleLock) {
            pollThread = new Thread(() -> {
                try {
                    pollLoop();
                } catch (Throwable t) {
                    markPollLoopFailed();
                    ExceptionUtils.handleThrowable(t);
                    log.error(sm.getString("ngtcp2Endpoint.pollLoopCrashed"), t);
                }
            }, getName() + "-Poller");
            pollThread.setDaemon(true);
            pollThread.start();
        }
        log.info(sm.getString("ngtcp2Endpoint.started", getName()));
    }


    @Override
    public void stopInternal() throws Exception {
        synchronized (certificateLifecycleLock) {
            stopInternalLocked();
        }
    }


    private void stopInternalLocked() throws Exception {
        int fatalFailuresAtStopStart = fatalBindingFailureCount.get();
        boolean cleanupFailed = false;
        running = false;
        // Stop accepting new QUIC connections/streams for the duration of the
        // stop cleanup. The connector is normally paused before stop, but a
        // direct endpoint stop must also prevent the shutdown receive path
        // below from creating fresh connections.
        paused = true;
        // Wake workers parked in blocking reads/writes now that running is
        // false. Their wait checks the running state on the next cycle; an
        // executor that does not interrupt running tasks would otherwise
        // leave them parked for the full timeout. Keep a signalling failure
        // contained so the poll-thread join and native cleanup below still
        // run, while marking the generation for recovery.
        try {
            signalAllStreamWaiters();
        } catch (Throwable t) {
            cleanupFailed = true;
            ExceptionUtils.handleThrowable(t);
            log.warn(sm.getString("ngtcp2Endpoint.waitersSignalError"), t);
        }

        if (pollThread != null) {
            pollThread.interrupt();
            // A thread blocked in the native poll(2) is not woken by
            // Thread.interrupt(): kick the wake eventfd so the loop
            // re-checks the stop flag on its next iteration.
            Ngtcp2Wakeup wakeup = quicWakeup;
            if (wakeup != null) {
                wakeup.kick();
            }
            // Wait out the bounded budget even if the stopping thread is
            // interrupted: Thread.interrupt() clears the interrupt status
            // when join() throws, so keep joining until the deadline and
            // restore the flag afterwards. Proceeding to native cleanup while
            // the poll thread is still alive would be a use-after-free.
            long joinDeadline = saturatedAdd(System.nanoTime(),
                    TimeUnit.MILLISECONDS.toNanos(5000L));
            boolean interrupted = false;
            while (pollThread.isAlive()) {
                long remaining = remainingMillis(joinDeadline);
                if (remaining <= 0L) {
                    break;
                }
                try {
                    pollThread.join(remaining);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            // If the poll thread is still alive it may be dereferencing the
            // native state; leak it (logged) instead of a use-after-free.
            if (pollThread.isAlive()) {
                log.warn(sm.getString("ngtcp2Endpoint.pollThreadNotStopped"));
                failedStopCleanupRequired = true;
                return;
            }
        }

        shutdownThread = Thread.currentThread();
        try {
            // Run tasks that worker threads submitted but the poll thread did not
            // drain before stopping, so workers waiting on a hop complete.
            drainWhile(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(5000L), mailbox::hasPollTasks);

            // Graceful shutdown (RFC 9114 Section 5.2): announce GOAWAY first and
            // give in-flight handlers a bounded drain window. The CONNECTION_CLOSE
            // is deliberately queued later, after the handler wait and the
            // executor shutdown, because ngtcp2 discards still-queued stream frames
            // once a connection enters CLOSING. The poll loop is stopped, so this
            // thread is the only native caller while these run (worker operations
            // arrive as poll tasks drained here).
            notifyConnectionsGoingAway();
            drainConnectionsForShutdown();

            // Wait for request handlers still running on executor workers,
            // keeping the workers' hop tasks serviced while waiting. This must
            // run before shutdownExecutor(): shutdownNow() interrupts the worker
            // threads that are executing those handlers, so waiting only after
            // the shutdown can never wait for them - the handlers would be cut
            // off after the graceful drain (500 ms) at the latest, dropping
            // their in-flight responses and surfacing the interrupt as a close
            // failure inside the transport. Handlers that outlive this budget
            // are interrupted by the executor shutdown below.
            drainWhile(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ACTIVE_HANDLER_SHUTDOWN_WAIT_MS),
                    this::hasActiveRequestHandlers);

            try {
                shutdownExecutor();
            } catch (Throwable t) {
                // A failing executor shutdown must not abort native cleanup,
                // but handler threads from this generation may still exist;
                // keep the generation marked for recovery.
                cleanupFailed = true;
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("executor shutdown", t) == null) {
                    log.warn(sm.getString("ngtcp2Endpoint.executorShutdownError"), t);
                }
            }

            // Give the handlers the executor shutdown just interrupted a short
            // window to unwind while their hop tasks keep being serviced, so
            // their close paths run against live native state rather than
            // stranding in-flight poll tasks.
            drainWhile(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ACTIVE_HANDLER_SHUTDOWN_WAIT_MS),
                    this::hasActiveRequestHandlers);

            // Handlers may have left staged bytes or the held FIN tail in their
            // wrapper buffers. Push them into ngtcp2 before queueing the close,
            // otherwise the close discards them. This runs on the stop thread
            // after the handler waits, so wrapper operations execute their native
            // calls directly (see isNativeCaller()). Use one deadline for both
            // passes so a congested connection cannot multiply the shutdown
            // delay by the fleet size.
            long shutdownDrainDeadline = saturatedAdd(System.nanoTime(),
                    TimeUnit.MILLISECONDS.toNanos(GRACEFUL_SHUTDOWN_DRAIN_MS));
            flushStagedStreamWritesForShutdown(shutdownDrainDeadline);
            queueConnectionClosesForShutdown(shutdownDrainDeadline);

            // shutdownExecutor() uses shutdownNow() for the internal executor:
            // queued dispatch tasks are discarded without running their finally
            // block, so balance the active-handler references they hold. Without
            // this, hasActiveHandlers() stays true forever and the connection is
            // retained permanently. An external executor is not shut down here;
            // its tasks may still run and must not be balanced. Only once such
            // an executor has terminated is it safe to balance what is left:
            // isShutdown() alone is also true for a graceful shutdown whose
            // queued tasks still run.
            java.util.concurrent.Executor executor = getExecutor();
            if (canBalanceDiscardedDispatches(executor)) {
                for (Ngtcp2ConnectionWrapper conn : connections.values()) {
                    discardQueuedDispatches(conn);
                }
                for (Ngtcp2ConnectionWrapper conn : pendingConns.values()) {
                    discardQueuedDispatches(conn);
                }
                for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
                    discardQueuedDispatches(conn);
                }
            }

            // Clean up HTTP/3 connection managers. A failing protocol callback
            // must not abort the rest of the shutdown cleanup.
            for (Ngtcp2ConnectionWrapper conn : connections.values()) {
                QuicConnectionManager connManager = conn.getQuicConnectionManager();
                conn.setQuicConnectionManager(null);
                if (connManager != null) {
                    try {
                        connManager.connectionClose(conn);
                    } catch (Throwable t) {
                        ExceptionUtils.handleThrowable(t);
                        if (recordFatalBindingFailure("manager close", t) == null) {
                            log.warn(sm.getString("ngtcp2Endpoint.managerCloseError",
                                    Long.toHexString(conn.getConnAddress())), t);
                        }
                    }
                }
            }

            // Release every connection. A connection a handler still owns is
            // retained (leaked) rather than freed under it - the same rule as the
            // OpenSSL endpoint's stoppedBusyConnections handling.
            for (Ngtcp2ConnectionWrapper conn : connections.values()) {
                // Protocol data still queued for this connection can never be
                // flushed now (the manager state was dropped by the
                // connectionClose() sweep above, so the flush finds no state).
                // Clear this connection's pending mark, as teardownConnection()
                // does. The mark only targets sweep/flush work; there is no
                // endpoint-wide pending-data tally to balance.
                setConnectionProtocolDataPending(conn, false);
                if (conn.hasActiveHandlers()) {
                    // Claim the free and retain the wrapper on
                    // stoppedBusyConnections; the worker that drops the handler
                    // count to zero will complete the free if still possible.
                    // Remove it from the live map first so the retained sets
                    // stay disjoint and the connection is not double-counted.
                    connections.remove(conn.getConnAddress(), conn);
                    freeConnectionOrDefer(conn);
                    if (!conn.isFreed()) {
                        if (log.isDebugEnabled()) {
                            log.debug("Retaining connection 0x" +
                                    Long.toHexString(conn.getConnAddress()) +
                                    " still owned by a request handler at stop");
                        }
                    }
                    continue;
                }
                conn.closeAllStreams();
                conn.setClosed();
                try {
                    conn.freeConnOnce();
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("connection free", t) == null) {
                        log.warn(sm.getString("ngtcp2Endpoint.connectionFreeError",
                                Long.toHexString(conn.getConnAddress())), t);
                    }
                }
            }
            for (Ngtcp2ConnectionWrapper conn : pendingConns.values()) {
                if (conn.hasActiveHandlers()) {
                    // Unreachable today: a pending connection is never
                    // dispatched to a handler (acceptConnection moves it into
                    // the established map first, and only the established-side
                    // sweeps dispatch). The guard makes the invariant local
                    // rather than structural: should a future dispatch path
                    // ever reach a pending connection while the mailbox is
                    // still open, the same retain-don't-free rule as the
                    // established loop above applies instead of freeing the
                    // native connection under a running handler.
                    pendingConns.remove(conn.getConnAddress(), conn);
                    freeConnectionOrDefer(conn);
                    if (!conn.isFreed()) {
                        if (log.isDebugEnabled()) {
                            log.debug("Retaining pending connection 0x" +
                                    Long.toHexString(conn.getConnAddress()) +
                                    " still owned by a request handler at stop");
                        }
                    }
                    continue;
                }
                conn.setClosed();
                try {
                    conn.freeConnOnce();
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("pending connection free", t) == null
                            && log.isDebugEnabled()) {
                        log.debug("Error freeing pending connection at stop", t);
                    }
                }
            }
            // A connection that failed during acceptConnection() may be
            // reachable only through cidMap; free those too instead of dropping
            // the only reference to their native state.
            Set<Ngtcp2ConnectionWrapper> known =
                    java.util.Collections.newSetFromMap(
                            new java.util.IdentityHashMap<Ngtcp2ConnectionWrapper, Boolean>());
            known.addAll(connections.values());
            known.addAll(pendingConns.values());
            known.addAll(stoppedBusyConnections);
            for (Ngtcp2ConnectionWrapper conn : cidMap.values()) {
                if (!known.add(conn)) {
                    continue;
                }
                if (conn.hasActiveHandlers()) {
                    freeConnectionOrDefer(conn);
                    continue;
                }
                conn.setClosed();
                try {
                    conn.freeConnOnce();
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("connection free", t) == null) {
                        log.warn(sm.getString("ngtcp2Endpoint.connectionFreeError",
                                Long.toHexString(conn.getConnAddress())), t);
                    }
                }
            }
            // A handler that completed while this stop was releasing the
            // connections may have left its deferred-free task in the mailbox
            // (which is closed below, so a plain free task would be discarded).
            // Complete those frees here; connections still owned by a running
            // handler stay retained for the start-time sweep. This mirrors the
            // OpenSSL endpoint's post-handler retention pass.
            Iterator<Ngtcp2ConnectionWrapper> retainedIterator =
                    stoppedBusyConnections.iterator();
            while (retainedIterator.hasNext()) {
                Ngtcp2ConnectionWrapper conn = retainedIterator.next();
                if (conn.hasActiveHandlers()) {
                    continue;
                }
                if (conn.isFreed()) {
                    retainedIterator.remove();
                    continue;
                }
                setConnectionProtocolDataPending(conn, false);
                conn.closeAllStreams();
                conn.setClosed();
                try {
                    conn.freeConnOnce();
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("connection free", t) == null) {
                        log.warn(sm.getString("ngtcp2Endpoint.connectionFreeError",
                                Long.toHexString(conn.getConnAddress())), t);
                    }
                }
                retainedIterator.remove();
            }
            connections.clear();
            pendingConns.clear();
            cidMap.clear();
            // Poll-thread confined sweep state: the poll loop is stopped (the
            // guard at the top of this section refuses to proceed otherwise),
            // so clearing here races with nothing.
            sweepTouchedConns.clear();
            sweepPendingConns.clear();
            sweepRetryConns.clear();
            sweepDueConns.clear();
            sweepScratch.clear();
            sweepHopConns.clear();
            hopInterest.clear();
            timerHeap.clear();
            lastClosedScanMs = 0;

            // Close the mailbox now that every connection this generation owns
            // has been freed (or retained as stopped-busy): tasks submitted from
            // here on - e.g. by a request handler that outlived the bounded
            // handler wait - target freed native connections and must not linger
            // in the queue to be drained against them by the next start.
            mailbox.close();

            // A staged certificate reload generation whose install task was
            // discarded by the close (or never submitted) is still claimed here:
            // the mailbox is closed, so no task can claim it any more and this
            // stop generation owns it. Serialize the claim with a concurrent
            // reload/start under the certificate lifecycle lock.
            synchronized (certificateLifecycleLock) {
                Ngtcp2CertificateManager.Config staged =
                        stagedCertConfig.getAndSet(null);
                if (staged != null) {
                    try {
                        certManager.discardPrepared(staged);
                    } catch (Throwable t) {
                        Throwable fatal = recordFatalBindingFailure(
                                "certificate discard", t);
                        ExceptionUtils.handleThrowable(t);
                        if (fatal == null && log.isDebugEnabled()) {
                            log.debug("Error discarding staged QUIC certificate "
                                    + "generation during stop", t);
                        }
                    }
                }
            }

            if (log.isInfoEnabled()) {
                log.info(sm.getString("ngtcp2Endpoint.stopped", getName()));
            }
            // Native cleanup completed: a later bind/start can safely replace
            // the previous generation. Keep the marker set if a cleanup step
            // failed (including executor shutdown or waiter signalling) or a
            // fatal binding failure was recorded while the cleanup steps ran,
            // even when those steps did not throw (a failed send/flush/free is
            // often caught and logged locally).
            failedStopCleanupRequired = cleanupFailed ||
                    fatalBindingFailureCount.get() != fatalFailuresAtStopStart;
        } catch (Throwable t) {
            // Leave the generation marked so a later bind/unbind/start can
            // rerun the cleanup against whatever native state remains.
            failedStopCleanupRequired = true;
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Exception e) {
                throw e;
            }
            throw (Error) t;
        } finally {
            shutdownThread = null;
        }
    }


    /**
     * Signals every read/write waiter parked on a live connection. The stop
     * path calls this after clearing {@code running} so a worker blocked in a
     * wrapper wait observes the shutdown even when its executor does not
     * interrupt running tasks. Harmless when no waiter is registered.
     */
    private void signalAllStreamWaiters() {
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            signalWaiters(conn);
        }
        for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
            signalWaiters(conn);
        }
        Ngtcp2Wakeup wakeup = quicWakeup;
        if (wakeup != null) {
            wakeup.kick();
        }
    }


    /**
     * Releases read/write waiters parked on a live connection without touching
     * native state. Harmless when no waiter is registered.
     */
    private static void signalWaiters(Ngtcp2ConnectionWrapper conn) {
        if (conn.isFreed()) {
            return;
        }
        for (Ngtcp2StreamWrapper stream : conn.getStreams().values()) {
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper != null) {
                wrapper.signalReadWaiter();
                wrapper.signalWriteWaiter();
            }
        }
    }


    /**
     * Announces the endpoint shutdown to every live connection by sending the
     * application protocol's stream retirement notification (GOAWAY for
     * HTTP/3) on its primary server unidirectional stream. Must run while the
     * connections are alive. Request handlers may still be unwinding at this
     * point; their native calls are serialized on this stop thread, but
     * their wrapper/protocol state may still be observed concurrently.
     */
    private void notifyConnectionsGoingAway() {
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            if (conn.isFreed() || conn.isClosed()) {
                continue;
            }
            try {
                QuicConnectionManager connManager = conn.getQuicConnectionManager();
                if (connManager == null) {
                    continue;
                }
                QuicConnectionManager.ConnectionState state =
                        connManager.getState(conn);
                if (state == null) {
                    continue;
                }
                sendStreamLimitNotification(connManager, state);
                // Push the GOAWAY (and any other buffered server-stream
                // data) onto the wire now. ngtcp2_conn_close() discards
                // still-queued stream frames, so the notification must be
                // transmitted before queueConnectionClosesForShutdown()
                // closes the connection, or it never reaches the peer.
                if (!conn.isClosed() && !conn.isFreed()) {
                    flushSend(conn);
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("go-away notification", t) == null
                        && log.isDebugEnabled()) {
                    log.debug("Error announcing go-away on connection 0x" +
                            Long.toHexString(conn.getConnAddress()), t);
                }
            }
        }
    }


    /**
     * Bounded shutdown drain: keeps executing worker hop tasks and driving
     * each live connection (receive pass, readable sweep, writable flush,
     * pending protocol-data flush, send pass) until the request handlers that
     * were in flight when the endpoint stopped have finished, or the budget is
     * used up.
     */
    private void drainConnectionsForShutdown() {
        long deadline = saturatedAdd(System.nanoTime(),
                TimeUnit.MILLISECONDS.toNanos(GRACEFUL_SHUTDOWN_DRAIN_MS));
        while (hasActiveRequestHandlers() && System.nanoTime() - deadline < 0) {
            drainWhile(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50L), mailbox::hasPollTasks);
            // The poll thread has stopped, so this is the only thread that can
            // feed datagrams to ngtcp2. Without this receive pass an in-flight
            // request body that arrives during the graceful drain never reaches
            // the handler, which then waits until the executor shutdown
            // interrupts it.
            try {
                recvPass(new boolean[1]);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("shutdown receive", t) == null &&
                        log.isDebugEnabled()) {
                    log.debug("Error receiving datagrams during shutdown drain", t);
                }
            }
            for (Ngtcp2ConnectionWrapper conn : connections.values()) {
                if (conn.isClosed() || conn.isFreed()) {
                    continue;
                }
                try {
                    sweepReadable(conn);
                    sweepWritable(conn);
                    if (conn.isProtocolDataPending()) {
                        flushProtocolData(conn);
                    }
                    flushSend(conn);
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("shutdown connection drain", t) == null &&
                            log.isDebugEnabled()) {
                        log.debug("Error driving connection during shutdown drain", t);
                    }
                }
            }
            try {
                Thread.sleep(1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        // The final 500 ms budget is for mailbox work only. The connection
        // flush passes below use a separate shared deadline; a congested
        // connection can consume that deadline before later connections get a
        // retry, so a later CONNECTION_CLOSE may be dropped and the peer learns
        // of the shutdown only via idle timeout. This is best effort:
        // notifyConnectionsGoingAway() called flushSend() once per connection
        // and ignored its retry result, so if that send hit the packet budget
        // or EAGAIN the GOAWAY (and other queued output) may still be pending.
        drainWhile(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500L), mailbox::hasPollTasks);
    }


    /**
     * Queues a CONNECTION_CLOSE (application protocol graceful-shutdown code)
     * on every live connection and transmits it.
     *
     * @param deadlineNanos Shared deadline for all connection drain attempts
     */
    private void queueConnectionClosesForShutdown(long deadlineNanos) {
        long code = getGracefulShutdownErrorCode();
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            try {
                if (!conn.isClosed() && !conn.isFreed()) {
                    queueConnectionClose(conn, code, "endpoint shutdown");
                }
                // The poll loop has stopped, so an EAGAIN here has no retry
                // sweep to rely on: the close packet would be dropped when
                // the stop path frees the connection. Keep flushing (each
                // pass drains the parked queue first and then continues after
                // the per-call packet budget) until the socket accepts it or
                // the shared drain deadline is used up. flushSendDrain still
                // makes one attempt per connection after that deadline.
                if (!conn.isFreed()) {
                    flushSendDrain(conn, deadlineNanos);
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("shutdown connection close", t) == null
                        && log.isDebugEnabled()) {
                    log.debug("Error queuing connection close on shutdown", t);
                }
            }
        }
        // Pending handshakes are freed below; queue and flush a transport-level
        // refusal first so the peer does not have to wait for its handshake
        // timeout. queueConnectionClose() selects the transport close while
        // the connection is not established.
        for (Ngtcp2ConnectionWrapper conn : pendingConns.values()) {
            try {
                if (!conn.isClosed() && !conn.isFreed()) {
                    queueConnectionClose(conn, code,
                            "endpoint shutdown (pending handshake)");
                }
                if (!conn.isFreed()) {
                    flushSendDrain(conn, deadlineNanos);
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("shutdown pending connection close", t) == null
                        && log.isDebugEnabled()) {
                    log.debug("Error queuing pending connection close on shutdown", t);
                }
            }
        }
    }


    /**
     * Best-effort flush of wrapper-staged stream bytes before the shutdown
     * CONNECTION_CLOSE is queued. Runs after the handler waits and the
     * executor shutdown, while the stop thread is the only native caller.
     * Failures are logged at debug level: the connection is about to be
     * closed anyway.
     *
     * @param deadlineNanos Shared deadline for all connection drain attempts
     */
    private void flushStagedStreamWritesForShutdown(long deadlineNanos) {
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            if (conn.isClosed() || conn.isFreed()) {
                continue;
            }
            try {
                for (Ngtcp2StreamWrapper stream : conn.getServerUniStreams()) {
                    ByteBuffer writeBuf = stream.getWriteBuffer();
                    if (writeBuf != null && writeBuf.hasRemaining()) {
                        flushServerUniStreamWrite(conn, stream);
                    }
                }
                for (Ngtcp2StreamWrapper stream : conn.getStreams().values()) {
                    Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
                    if (wrapper != null && !wrapper.isClosed()) {
                        wrapper.flushForShutdown();
                    }
                }
                // Use the shared shutdown deadline rather than a fresh 500 ms
                // window per connection. flushSendDrain keeps calling flushSend
                // until no output remains or the deadline passes, and still
                // makes one best-effort attempt per connection after it passes,
                // so queued stream frames are transmitted before the close.
                flushSendDrain(conn, deadlineNanos);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("shutdown staged write flush", t) == null
                        && log.isDebugEnabled()) {
                    log.debug("Error flushing staged stream writes during shutdown", t);
                }
            }
        }
    }


    /*
     * Whether the queued-dispatch references can be balanced because no
     * queued task can start any more. The internal executor is null once
     * shutdownExecutor() has run (it uses shutdownNow()). An external executor
     * must have terminated: a graceful shutdown still executes queued tasks,
     * so isShutdown() alone is not safe here.
     */
    private static boolean canBalanceDiscardedDispatches(
            java.util.concurrent.Executor executor) {
        if (executor == null) {
            return true;
        }
        return executor instanceof java.util.concurrent.ExecutorService executorService &&
                executorService.isTerminated();
    }


    private boolean hasActiveRequestHandlers() {
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            if (conn.hasActiveHandlers()) {
                return true;
            }
        }
        // Connections removed from the connections map by a deferred
        // teardown are retained in stoppedBusyConnections until their active
        // handlers complete. They must still be included in the stop-time
        // handler wait or the executor shutdown interrupts those handlers.
        for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
            if (conn.hasActiveHandlers()) {
                return true;
            }
        }
        return false;
    }


    @Override
    public void unbind() throws Exception {
        // releaseBindResources() frees native objects the poll thread
        // dereferences. If the poll thread is still alive (it could not be
        // joined during stop), freeing them here would be a use-after-free.
        // Fail the unbind instead of reporting success: the caller keeps the
        // endpoint bound, so a later stop/destroy can retry once the thread has
        // exited.
        if (pollThread != null && pollThread.isAlive()) {
            failedStopCleanupRequired = true;
            log.warn(sm.getString("ngtcp2Endpoint.pollThreadNotStopped"));
            throw new IllegalStateException(
                    sm.getString("ngtcp2Endpoint.pollThreadNotStopped"));
        }
        if (failedStopCleanupRequired) {
            // A previous stop returned without completing native cleanup.
            // The blocking condition has now cleared, so complete that
            // deferred full cleanup before releaseBindResources() drops the
            // native generation the connections still reference.
            log.warn(sm.getString("ngtcp2Endpoint.failedStopRecovery", getName()));
            stopInternal();
            if (failedStopCleanupRequired) {
                throw new IllegalStateException(sm.getString(
                        "ngtcp2Endpoint.failedStopRecoveryFailed", getName()));
            }
        }
        if (canBalanceDiscardedDispatches(getExecutor())) {
            for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
                discardQueuedDispatches(conn);
            }
        }
        if (hasActiveRequestHandlers()) {
            throw new IllegalStateException(sm.getString(
                    "ngtcp2Endpoint.retainedHandlersRunning", getName()));
        }
        releaseBindResources();
        super.unbind();
    }


    @Override
    protected void doCloseServerSocket() throws IOException {
        // No-op by design (same reasoning as the OpenSSL endpoint): closing
        // the shared listener socket here would black-hole the in-flight
        // connections that the graceful shutdown still waits for. The FD is
        // closed in releaseBindResources().
        // The base closeServerSocketGraceful() stops an acceptor and the
        // handler pause is not the QUIC gate; QUIC has no acceptor, so pause
        // the endpoint here instead. The accept path and Http3Processor then
        // refuse new connections/streams during the graceful window while
        // existing requests drain (StandardService.stopInternal() calls this
        // before awaitConnectionsClose(), well before connector.pause()).
        paused = true;
    }


    @Override
    protected InetSocketAddress getLocalAddress() throws IOException {
        return bindAddress;
    }


    @Override
    protected Log getLog() {
        return log;
    }


    @Override
    protected Long serverSocketAccept() throws Exception {
        throw new UnsupportedOperationException(sm.getString("ngtcp2Endpoint.noTcpAccept"));
    }


    @Override
    protected boolean setSocketOptions(Long socket) {
        return false;
    }


    /*
     * Required override (AbstractEndpoint's abstract contract), reached by
     * async Servlet completion/error/timeout events through
     * {@code SocketWrapperBase.processSocket()} ->
     * {@code AbstractEndpoint.processSocket()}; see the QuicSocketProcessor
     * comment for the dispatch accounting.
     */
    @Override
    protected SocketProcessorBase<QuicStream> createSocketProcessor(
            SocketWrapperBase<QuicStream> socket, SocketEvent event) {
        return new QuicSocketProcessor(socket, event);
    }


    @Override
    protected void startAcceptorThread() {
        // No-op - QUIC uses the packet loop instead of an acceptor thread.
    }


    @Override
    protected void destroySocket(Long socket) {
        // No-op. Stream teardown is owned by the QUIC close paths.
    }


    @Override
    protected void unlockAccept() {
        // No-op - QUIC does not use acceptor locking.
    }


    /**
     * Resolves an already lower-cased SNI host name to its host config for
     * the shared certificate manager's SNI callback.
     *
     * @param name The lower-cased SNI host name
     *
     * @return The matching host configuration, or {@code null}
     */
    private SSLHostConfig resolveHostConfigForSni(String name) {
        try {
            return getSSLHostConfig(name);
        } catch (IllegalStateException e) {
            // getSSLHostConfig() signals "no matching host" with
            // IllegalStateException (AbstractEndpoint), never
            // IllegalArgumentException; the previous catch was dead code and
            // let the exception escape into the SNI callback, failing the
            // handshake instead of falling back to the default certificate.
            return null;
        }
    }


    // ------------------------------------- Certificate lifecycle

    /**
     * The TLS 1.3 cipher suites the ngtcp2 native stack supports and has
     * enabled by default. QUIC mandates TLS 1.3 (RFC 9001) and the ngtcp2 C
     * API exposes neither the enabled-suite list nor the per-connection
     * negotiated suite (suite selection happens inside the native stack), so
     * the connector-level information consumers read from the
     * {@link SSLHostConfig} (the Manager application, JMX) reports this fixed
     * built-in set rather than nothing - a null there trips callers that
     * assume a configured connector reports a list.
     */
    private static final String[] DEFAULT_CIPHER_SUITES = {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
    };

    private static final Set<String> TLS13_CIPHER_SUITES =
            Set.of(DEFAULT_CIPHER_SUITES);


    /**
     * Records the TLS information exposed via JMX and logs the certificate
     * configuration for the given host. This method runs on lifecycle and JMX
     * calling threads, not on the poll thread, so it deliberately does not
     * touch the shared native SSL_CTX: OpenSSL does not serialise concurrent
     * {@code SSL_CTX} modification against {@code SSL_new()} or a config
     * swap. The certificate installer (initialize/swapConfig on the poll
     * thread) applies the configured cipher policy; here the configured
     * TLS 1.3 suites (or the built-in default) are reported to consumers such
     * as the Manager application and JMX. Consumers that read the certificate
     * data through the certificate's SSLContext are served by a
     * {@link QuicSSLContext} reporting the Java-parsed chain. An SSLContext
     * provided directly (e.g. embedded) is left in place.
     */
    @Override
    protected void createSSLContext(SSLHostConfig sslHostConfig) throws IllegalArgumentException {
        sslHostConfig.setEnabledProtocols(new String[] { "TLSv1.3" });
        // Never publish the shared static default array: SSLHostConfig
        // stores the array by reference, so a JMX/Manager consumer mutating
        // getEnabledCiphers() would corrupt every host and endpoint.
        String[] ciphers = DEFAULT_CIPHER_SUITES.clone();
        String cipherSuites = sslHostConfig.getCipherSuites();
        if (cipherSuites != null && !cipherSuites.isEmpty()) {
            // Resolve the TLS 1.3 subset of the configured OpenSSL cipher
            // expression, honoring explicit suites and ! exclusions. General
            // operators (ALL/HIGH/DEFAULT) select the built-in default set.
            Set<String> configured = new java.util.LinkedHashSet<>();
            Set<String> excluded = new HashSet<>();
            boolean includeDefaults = false;
            for (String token : cipherSuites.split(":")) {
                String trimmed = token.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if (trimmed.startsWith("!")) {
                    excluded.add(trimmed.substring(1).trim());
                } else if ("ALL".equalsIgnoreCase(trimmed) ||
                        "HIGH".equalsIgnoreCase(trimmed) ||
                        "DEFAULT".equalsIgnoreCase(trimmed)) {
                    includeDefaults = true;
                } else if (TLS13_CIPHER_SUITES.contains(trimmed)) {
                    configured.add(trimmed);
                }
            }
            if (configured.isEmpty()) {
                includeDefaults = true;
            }
            if (includeDefaults) {
                for (String suite : DEFAULT_CIPHER_SUITES) {
                    configured.add(suite);
                }
            }
            configured.removeAll(excluded);
            // Preserve an explicitly filtered empty set. Falling back to the
            // defaults here would publish suites the operator excluded.
            ciphers = configured.toArray(new String[0]);
        }
        sslHostConfig.setEnabledCiphers(ciphers);
        for (SSLHostConfigCertificate certificate : sslHostConfig.getCertificates()) {
            org.apache.tomcat.util.net.SSLContext sslContext = certificate.getSslContext();
            if (sslContext == null || sslContext instanceof QuicSSLContext) {
                // Store a generated context, not a provided one: the base
                // unbind() clears generated contexts but deliberately keeps a
                // provided context for a restart. Marking this QUIC wrapper as
                // generated lets the certificate chain be released with the
                // endpoint while preserving an operator-provided SSLContext.
                certificate.setSslContextGenerated(new QuicSSLContext(
                        certManager.parseChain(certificate)));
            }
            logCertificate(certificate);
        }
    }


    @Override
    public void addSslHostConfig(SSLHostConfig sslHostConfig, boolean replace)
            throws IllegalArgumentException {
        super.addSslHostConfig(sslHostConfig, replace);
        reloadCertificates("addSslHostConfig");
    }


    @Override
    public SSLHostConfig removeSslHostConfig(String hostName) {
        SSLHostConfig removed = super.removeSslHostConfig(hostName);
        if (removed != null) {
            reloadCertificates("removeSslHostConfig");
        }
        return removed;
    }


    /**
     * Re-registers every configured host and rebuilds the ngtcp2
     * certificate configuration once. Note what "reload" means here (the
     * base class javadoc's "re-read the configuration files" is loose for
     * this transport): the base {@code addSslHostConfig(..., true)} only
     * re-runs {@link #createSSLContext(SSLHostConfig)}, which for ngtcp2
     * re-parses the configured PEM files, and the actual {@code ngtcp2_config}
     * rebuild happens in the trailing {@link #reloadCertificates(String)}.
     */
    @Override
    public void reloadSslHostConfigs() {
        for (String hostName : sslHostConfigs.keySet()) {
            SSLHostConfig sslHostConfig = sslHostConfigs.get(hostName.toLowerCase(Locale.ENGLISH));
            if (sslHostConfig == null) {
                throw new IllegalArgumentException(
                        baseSm.getString("endpoint.unknownSslHostName", hostName));
            }
            super.addSslHostConfig(sslHostConfig, true);
        }
        reloadCertificates("reloadSslHostConfigs");
    }


    /**
     * Rebuilds the {@code ngtcp2_config} from the current host
     * configuration and swaps it in. The (blocking) rebuild runs on the
     * calling thread; only the fast pointer swap is submitted to the poll
     * thread, where it is serialized with connection accepts - submitting
     * the build there would stall the packet loop on (slow) disk reads,
     * which the mailbox fast-task contract forbids. A failed rebuild keeps
     * the previous configuration.
     *
     * @param reason a short description of what triggered the reload
     *
     * @implNote When the poll thread is running, the reload is staged and
     *           installed asynchronously by a poll task: build and swap
     *           failures are logged but not reported to the management caller
     *           (the previous configuration stays active). Without a running
     *           poll thread the install is synchronous and failures propagate
     *           to the caller.
     */
    private void reloadCertificates(String reason) {
        synchronized (certificateLifecycleLock) {
            reloadCertificatesLocked(reason);
        }
    }


    private void reloadCertificatesLocked(String reason) {
        if (!isSSLEnabled()) {
            return;
        }
        if (getBindState() == BindState.UNBOUND) {
            // Not bound yet; bind() will build the configuration.
            return;
        }
        SSLHostConfig sslHostConfig;
        try {
            sslHostConfig = getSSLHostConfig(null);
        } catch (IllegalStateException e) {
            // No host configuration left. Defense-in-depth only: the base
            // getSSLHostConfig signals an empty host map with
            // IllegalStateException, and the map cannot actually become
            // empty through this API - removeSslHostConfig refuses to
            // remove the default host, and while additional hosts are
            // supported by this transport the default host always remains,
            // so the map cannot become empty while TLS is enabled. Should a
            // future change break that invariant, fail the reload softly:
            // the caller's removal has already taken effect, failing it here
            // too would report a failure after the fact, and going without a
            // config is not an option for live connections. Keep serving the
            // previous certificate generation and say so.
            log.info(sm.getString("ngtcp2Endpoint.noSslHostConfigReload", reason));
            return;
        }
        if (pollThread != null && pollThread.isAlive()) {
            Ngtcp2CertificateManager.Config prepared;
            try {
                prepared = certManager.prepareConfig(sslHostConfig,
                        findSslHostConfigs(), reason);
            } catch (IOException e) {
                // Keep the previous config, but never fail silently. The
                // adapter (build()) already logged the failure with its cause
                // at ERROR; log here only at debug so one failure does not
                // produce two near-identical records from two loggers.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.certificateReloadFailed",
                            reason), e);
                }
                return;
            }
            // The install task claims the staged generation (it must not
            // capture it in the closure: a task can be queued and then
            // discarded by a concurrent mailbox close). A generation already
            // staged by a racing reload is superseded: no later claim can
            // see it (the staging getAndSet removed it), so it is safe to
            // free here.
            Ngtcp2CertificateManager.Config superseded =
                    stagedCertConfig.getAndSet(prepared);
            if (superseded != null) {
                certManager.discardPrepared(superseded);
            }
            if (!submitPollTask(this::runStagedCertInstall)) {
                // The mailbox is closed (endpoint stopping): the swap will
                // never run. Claim the staged generation back (nobody else
                // can) and release it.
                Ngtcp2CertificateManager.Config leftover = stagedCertConfig.getAndSet(null);
                if (leftover != null) {
                    certManager.discardPrepared(leftover);
                }
            }
        } else {
            // No running poll loop to serialize against.
            assertNativeAccess("swapCertConfig");
            try {
                certManager.installConfig(
                        certManager.prepareConfig(sslHostConfig,
                                findSslHostConfigs(), reason));
            } catch (IOException e) {
                // The synchronous install failed. The builder/adapter already
                // logged the concrete cause at ERROR; log the endpoint-side
                // detail only at debug and propagate the failure to the
                // management caller, as the @implNote documents.
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString(
                            "ngtcp2Endpoint.certificateReloadFailed", reason), e);
                }
                throw new IllegalStateException(sm.getString(
                        "ngtcp2Endpoint.certificateReloadFailed", reason), e);
            }
        }
    }


    /*
     * Poll-task half of a certificate reload: claim the staged generation and
     * install it. Runs on the poll thread (or the stop thread during a stop
     * drain), serialized with connection accepts. A concurrent stop may claim
     * and discard the staged generation instead; the AtomicReference claim
     * gives exactly one of the two paths the object.
     */
    private void runStagedCertInstall() {
        Ngtcp2CertificateManager.Config prepared = stagedCertConfig.getAndSet(null);
        if (prepared != null) {
            certManager.installConfig(prepared);
        }
    }


    // ------------------------------------- Poll-thread confinement

    /**
     * Checks whether the current thread is the QUIC poll thread.
     */
    boolean isPollThread() {
        return Thread.currentThread() == pollThread;
    }


    /**
     * Returns whether the endpoint packet loop is running. Blocking wrapper
     * waits consult this so a stopped endpoint does not leave a worker parked
     * until its full read/write timeout; this also covers executors whose
     * shutdown does not interrupt already-running tasks.
     *
     * @return {@code true} while the endpoint is running
     */
    boolean isEndpointRunning() {
        return running;
    }


    /**
     * Whether the current thread may execute native connection operations
     * directly. This is the poll thread, or the stop thread once the poll loop
     * has stopped and shutdown cleanup is in progress. The latter keeps a
     * wrapper operation invoked by a shutdown callback (for example a protocol
     * manager failing a connection while a server stream is flushed) from
     * queueing a hop that no poll thread remains to execute.
     */
    private boolean isNativeCaller() {
        Thread current = Thread.currentThread();
        return current == pollThread ||
                (current == shutdownThread &&
                        (pollThread == null || !pollThread.isAlive()));
    }


    /**
     * Debug-only guard for the endpoint's poll-thread confinement
     * discipline (same semantics as the OpenSSL endpoint's). Assertions are
     * compiled but only enforced with {@code -ea}.
     *
     * @param operation a short name for the guarded operation
     */
    private void assertNativeAccess(String operation) {
        assert isPollThread() || pollThread == null || !pollThread.isAlive()
                : "Native QUIC access (" + operation + ") reached off the poll thread from "
                        + Thread.currentThread().getName();
    }


    /**
     * Submits an unattributed task to be executed on the poll thread. The
     * task must be a single fast operation; it must never block. Every
     * submission kicks the wake primitive so a queued task is executed on
     * the next iteration. An unattributed submission conservatively forces
     * a full sweep pass (the caller cannot name the connection its task
     * touches); prefer {@link #submitConnPollTask}.
     */
    boolean submitPollTask(Runnable task) {
        // Submit the task first, then announce the interest mark. This ensures
        // the common case where a sweep consumes the mark after the task is
        // queued. It is not an absolute ordering guarantee: the poll loop can
        // drain and execute the task after a hop-consume but before the
        // submitter's hopInterest.add() lands, in which case the mark is picked
        // up on the next poll iteration (bounded by the wait cap), so the
        // effect is never lost.
        boolean submitted = mailbox.submitPollTask(task);
        if (submitted) {
            hopInterest.add(HOP_UNKNOWN);
        }
        return submitted;
    }


    /**
     * Submits a task whose native effects are confined to {@code conn} (a
     * {@code null} conn degenerates to the unattributed full-pass case).
     * The named connection is marked for sweeping in the iteration that
     * runs the task, or in the next iteration if the mark is added after the
     * current iteration's last hop-consume, keeping the sweep targeted instead
     * of fleet-wide.
     */
    boolean submitConnPollTask(Ngtcp2ConnectionWrapper conn, Runnable task) {
        // Submit the task first, then announce the interest mark. A task can
        // still be drained after the first hop-consume but before
        // hopInterest.add() (or after the second consume); the mark is then
        // picked up on the next poll iteration, so the task's effects are
        // swept no later than that iteration (bounded by the wait cap), never
        // lost. No extra unattributed full-pass fallback is required.
        boolean submitted = mailbox.submitPollTask(task);
        if (submitted) {
            hopInterest.add(conn != null ? conn : HOP_UNKNOWN);
        }
        return submitted;
    }


    /**
     * Wakes the poll loop to sweep one specific connection.
     */
    void kickPollLoop(Ngtcp2ConnectionWrapper conn) {
        submitConnPollTask(conn, () -> {
            // No-op: the mailbox submission itself kicks the wait, and the
            // woken loop iteration performs the recv/sweep/send pass.
        });
    }


    /**
     * Records whether a connection has protocol data (for HTTP/3: QPACK
     * decoder instructions) pending emission. Called from any thread.
     *
     * @param conn    The connection wrapper
     * @param pending {@code true} when instructions were queued,
     *                {@code false} once the flush drained them
     */
    void setConnectionProtocolDataPending(Ngtcp2ConnectionWrapper conn, boolean pending) {
        if (pending && (conn.isClosed() || conn.isFreed())) {
            // Defense in depth for callers that bypass the wrapper method:
            // a mark for a torn-down connection can never be flushed.
            return;
        }
        if (conn.protocolDataPendingTransition(pending)) {
            if (pending) {
                if (conn.isClosed() || conn.isFreed()) {
                    // Teardown raced the mark. Roll back only if we still own
                    // the mark; a stale pending flag would otherwise make the
                    // sweep re-target a dead connection forever.
                    conn.protocolDataPendingTransition(false);
                    return;
                }
                // Target the flush sweep at this connection.
                hopInterest.add(conn);
                if (isPollThread()) {
                    // One-shot retry so data queued during a sweep is not
                    // delayed until the next network event or idle cadence.
                    sweepRetryConns.add(conn);
                } else {
                    // hopInterest is a sweep hint, not a wake primitive: an
                    // off-thread transition must kick the wait so the queued
                    // QPACK instructions are flushed now instead of after
                    // the current idle wait.
                    Ngtcp2Wakeup wakeup = quicWakeup;
                    if (wakeup != null) {
                        wakeup.kick();
                    }
                }
            }
        }
    }


    /**
     * Runs {@code task} on the QUIC poll thread and waits for its result.
     * ngtcp2 connections are not thread-safe for concurrent access, so
     * native operations must execute on the poll thread: when the caller
     * already is the poll thread the task runs directly, otherwise it is
     * queued and the caller blocks until the poll loop has executed it.
     * An unattributed hop conservatively forces a full sweep pass.
     *
     * @param task The operation to run on the poll thread
     * @param <T>  The task's result type
     *
     * @return The task's result
     *
     * @throws Exception The task's exception, or a
     *                   {@link java.util.concurrent.TimeoutException} if the
     *                   poll thread did not execute the task in time
     */
    <T> T callOnPollThread(Callable<T> task) throws Exception {
        return callOnPollThread(null, task);
    }


    /**
     * {@link #callOnPollThread(Callable)} for a task whose native effects
     * are confined to {@code conn}: the hop marks only that connection for
     * the following sweep instead of forcing a full pass.
     *
     * @param conn The connection the task touches, or {@code null} when it
     *             touches more than one (or none) and the full-pass
     *             behaviour is required
     * @param task The operation to run on the poll thread
     * @param <T>  The task's result type
     *
     * @return The task's result
     *
     * @throws Exception The task's exception, or a
     *                   {@link java.util.concurrent.TimeoutException} if the
     *                   poll thread did not execute the task in time
     */
    <T> T callOnPollThread(Ngtcp2ConnectionWrapper conn, Callable<T> task)
            throws Exception {
        if (isNativeCaller()) {
            return task.call();
        }
        CompletableFuture<T> future = new CompletableFuture<>();
        // Atomic execution handshake between the poll thread (run()) and a
        // caller that times out or is interrupted: either the caller's
        // abandon CAS wins and the task never starts, or the task's claim wins
        // and the caller waits (bounded) for the single fast native operation
        // to finish before returning. This closes the check-then-act window
        // where the poll thread passed the old isDone() guard just as the
        // caller cancelled, and then ran against buffers the caller had
        // already released.
        AtomicInteger executionState = new AtomicInteger(HOP_PENDING);
        // Task before mark (see submitConnPollTask): the hop's native
        // effects always precede a sweep naming this connection. The task is
        // discard-aware so a mailbox close/open completes the waiting future
        // exceptionally instead of making the worker wait out the 30 s hop
        // timeout for a task that was silently discarded.
        DiscardablePollTask pollTask = new DiscardablePollTask() {
            @Override
            public void run() {
                if (!executionState.compareAndSet(HOP_PENDING, HOP_RUNNING)) {
                    // The caller abandoned the hop (timeout/interrupt) before
                    // this task started and has already taken its buffers back.
                    return;
                }
                try {
                    future.complete(task.call());
                } catch (Throwable t) {
                    Throwable fatal = recordFatalBindingFailure("poll task", t);
                    future.completeExceptionally(t);
                    if (fatal != null) {
                        // Let the mailbox's failure handler abort this drain.
                        // Returning normally would run later tasks against a
                        // binding that has already been marked broken.
                        throw (Error) fatal;
                    }
                } finally {
                    executionState.set(HOP_DONE);
                }
            }


            @Override
            public void onDiscard() {
                future.completeExceptionally(new RejectedExecutionException(
                        sm.getString("ngtcp2Endpoint.pollTaskRejected")));
            }
        };
        if (!mailbox.submitPollTask(pollTask)) {
            // Mailbox closed (endpoint stopped): fail fast rather than wait
            // out the hop timeout for a task that will never run.
            throw new RejectedExecutionException(
                    sm.getString("ngtcp2Endpoint.pollTaskRejected"));
        }
        hopInterest.add(conn != null ? conn : HOP_UNKNOWN);
        try {
            return future.get(POLL_TASK_HOP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(false);
            abandonOrAwaitHop(executionState);
            throw e;
        } catch (InterruptedException e) {
            future.cancel(false);
            abandonOrAwaitHop(executionState);
            Thread.currentThread().interrupt();
            throw e;
        }
    }


    /**
     * After a hop timeout or interrupt, makes sure the task will not touch the
     * caller's buffers after the caller returns: if the task has not started
     * yet the abandon CAS wins and it never will; if the poll thread already
     * claimed it, wait (bounded) for the single fast native operation to
     * finish. The remaining window (a hop task that violates its "single fast,
     * never block" contract and runs longer than the grace period) is accepted
     * as a best-effort bound, since such a task already stalls the poll loop.
     *
     * @param executionState the hop task's execution state
     */
    private static void abandonOrAwaitHop(AtomicInteger executionState) {
        if (executionState.compareAndSet(HOP_PENDING, HOP_ABANDONED)) {
            return;
        }
        boolean interrupted = Thread.interrupted();
        try {
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1000);
            while (executionState.get() != HOP_DONE &&
                    System.nanoTime() < deadline) {
                LockSupport.parkNanos(100_000L);
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }


    /**
     * {@link #callOnPollThread(Callable)} with the socket wrapper's
     * exception surface: the hop failure modes are translated into plain
     * {@link IOException}s (interrupts restore the interrupt flag, the hop
     * timeout reports the poll-task timeout, execution failures surface
     * their cause; a failed native binding call stays an {@link Error}).
     * One translation implementation shared by the wrapper's native-call
     * paths and any endpoint-side caller that wants the same contract
     * instead of the raw {@code Exception} surface of
     * {@link #callOnPollThread(Callable)}.
     *
     * @param task The operation to run on the poll thread
     * @param <T>  The task's result type
     *
     * @return The task's result
     *
     * @throws IOException If the task fails or the poll thread does not
     *                     complete it in time
     */
    <T> T callOnPollThreadChecked(Callable<T> task) throws IOException {
        return callOnPollThreadChecked(null, task);
    }


    /**
     * {@link #callOnPollThreadChecked(Callable)} for a task confined to
     * {@code conn} (see
     * {@link #callOnPollThread(Ngtcp2ConnectionWrapper, Callable)}).
     *
     * @param conn The connection the task touches, or {@code null} for the
     *             conservative full-pass behaviour
     * @param task The operation to run on the poll thread
     * @param <T>  The task's result type
     *
     * @return The task's result
     *
     * @throws IOException If the task fails or the poll thread does not
     *                     complete it in time
     */
    <T> T callOnPollThreadChecked(Ngtcp2ConnectionWrapper conn, Callable<T> task)
            throws IOException {
        try {
            return callOnPollThread(conn, task);
        } catch (RejectedExecutionException e) {
            // Closed mailbox/poll loop is an endpoint-state condition, not an
            // unchecked caller error; surface it as the wrapper's IOException.
            throw new IOException(
                    sm.getString("ngtcp2Endpoint.pollTaskRejected"), e);
        } catch (IOException | RuntimeException | Error e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        } catch (TimeoutException e) {
            throw new IOException(sm.getString("socketWrapper.quicPollTaskTimeout"), e);
        } catch (Exception e) {
            Throwable cause = (e instanceof ExecutionException ec && ec.getCause() != null)
                    ? ec.getCause() : e;
            if (cause instanceof RejectedExecutionException ree) {
                throw new IOException(
                        sm.getString("ngtcp2Endpoint.pollTaskRejected"), ree);
            }
            if (cause instanceof Error err) {
                // A failed native binding call (AssertionError from
                // Ngtcp2Bindings) means ngtcp2 is broken: fatal, do not
                // downgrade it to an IOException the caller may survive.
                throw err;
            }
            if (cause instanceof IOException ioe) {
                throw ioe;
            }
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            throw new IOException(cause);
        }
    }


    private boolean drainPollTasks() {
        return mailbox.drainPollTasks();
    }


    /**
     * Drains the poll-task queue repeatedly until {@code hasWork} reports no
     * more work or {@code deadlineNanos} passes, sleeping briefly between
     * drains, so a worker whose native hop the poll loop would normally
     * service can complete while the poll loop is stopped. A final
     * unconditional drain runs on exit. Used by the stop path.
     * <p>
     * The deadline is a {@link System#nanoTime()} value so a wall-clock step
     * (NTP, manual clock change) cannot extend or prematurely abort the
     * shutdown budget.
     *
     * @param deadlineNanos absolute {@link System#nanoTime()} deadline
     * @param hasWork  reports whether another drain is worthwhile
     */
    private void drainWhile(long deadlineNanos, BooleanSupplier hasWork) {
        while (hasWork.getAsBoolean() && System.nanoTime() - deadlineNanos < 0) {
            drainPollTasks();
            try {
                Thread.sleep(1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        drainPollTasks();
    }


    /**
     * Returns the number of whole milliseconds remaining until the monotonic
     * deadline, rounded up, or zero when it has passed.
     *
     * @param deadlineNanos The absolute {@link System#nanoTime()} deadline
     *
     * @return The remaining milliseconds, saturating at {@link Long#MAX_VALUE}
     */
    private static long remainingMillis(long deadlineNanos) {
        long remainingNanos = deadlineNanos - System.nanoTime();
        if (remainingNanos <= 0L) {
            return 0L;
        }
        if (remainingNanos > Long.MAX_VALUE - 999_999L) {
            return Long.MAX_VALUE;
        }
        return (remainingNanos + 999_999L) / 1_000_000L;
    }


    /**
     * Adds two values, saturating at the long range limits instead of
     * overflowing.
     *
     * @param a The first value
     * @param b The second value
     *
     * @return The sum, saturated to {@link Long#MIN_VALUE} or
     *         {@link Long#MAX_VALUE}
     */
    private static long saturatedAdd(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException e) {
            return a < 0 ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
    }


    /**
     * Frees the connection, or defers the free if an executor worker is
     * still running the HTTP handler for a stream on this connection. The
     * worker that brings {@code activeHandlers} to zero schedules a
     * discard-aware poll task for the free; if the mailbox has already been
     * closed and no poll thread is alive, it performs the free directly.
     */
    private void freeConnectionOrDefer(Ngtcp2ConnectionWrapper conn) {
        assertNativeAccess("freeConnectionOrDefer");
        // Claim the free first, then re-check the handler count: a handler
        // that exits between an initial count check and setting the flag
        // would find nothing pending and the deferred free would never run.
        conn.setPendingFree();
        if (!conn.hasActiveHandlers() && conn.clearPendingFree()) {
            conn.freeConnOnce();
            stoppedBusyConnections.remove(conn);
            return;
        }
        if (log.isDebugEnabled()) {
            log.debug("Deferring connection free (0x"
                    + Long.toHexString(conn.getConnAddress())
                    + ") until active handlers complete");
        }
        // Retention: a connection removed from the endpoint maps by a
        // deferred teardown must stay visible to stopInternal()'s handler
        // wait and to the start-time sweep. The worker that brings the
        // handler count to zero removes the entry after freeing.
        stoppedBusyConnections.add(conn);
        if (conn.isFreed()) {
            // A concurrent worker may have won the CAS and freed the
            // connection while this caller took the deferred branch; do not
            // retain an already-freed wrapper.
            stoppedBusyConnections.remove(conn);
        }
    }


    /**
     * Frees a connection retained by a deferred stop-time free. The caller
     * has established that no active handler can still use the connection and
     * that no live poll thread can race the native free. The stop/start thread
     * or the last handler worker therefore performs the work directly when
     * the mailbox has already been closed.
     *
     * @param conn The retained connection to free
     */
    private void freeRetainedConnection(Ngtcp2ConnectionWrapper conn) {
        try {
            // The stop-time active-handler path defers the free without
            // running the normal stream teardown. The handler is now
            // finished, so mark the connection and its streams terminal
            // before releasing the native handle; the teardown path may
            // already have done this, in which case both operations are
            // idempotent.
            conn.closeAllStreams();
            conn.setClosed();
            setConnectionProtocolDataPending(conn, false);
            conn.freeConnOnce();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection free", t) == null) {
                log.warn(sm.getString("ngtcp2Endpoint.connectionFreeError",
                        Long.toHexString(conn.getConnAddress())), t);
            }
        } finally {
            stoppedBusyConnections.remove(conn);
        }
    }


    /**
     * Frees retained connections whose handler has completed. Entries whose
     * handler is still running stay retained (a native free under a live
     * handler would be a use-after-free). This method is called from
     * {@link #releaseBindResources()} during bind/unbind cleanup. The last
     * handler worker uses {@link #freeRetainedConnection(Ngtcp2ConnectionWrapper)}
     * directly when it finishes, rather than calling this method.
     */
    private void reclaimRetainedConnections() {
        for (Ngtcp2ConnectionWrapper conn : stoppedBusyConnections) {
            if (conn.hasActiveHandlers()) {
                continue;
            }
            if (conn.isFreed()) {
                stoppedBusyConnections.remove(conn);
                continue;
            }
            freeRetainedConnection(conn);
        }
    }


    // ------------------------------------- Poll loop

    /**
     * Main packet loop: wait on {UDP socket, mailbox kick, earliest ngtcp2
     * timer}, drain the mailbox (worker hops), read datagrams into the
     * demuxer, then process the connections the iteration produced work for
     * (readable/writable sweeps, timers, protocol-data flush, send flush,
     * close detection).
     * <p>
     * The sweep is work-gated, not fleet-gated: a datagram delivered to a
     * connection marks it touched, timer expiries are collected from the
     * deadline heap ({@link #timerHeap}), worker hops name the connection
     * they touch ({@link #hopInterest}), queued protocol data names its
     * connection, and deferred replays keep their own retry set; only
     * unattributed hops and wait failures sweep every connection. An iteration
     * whose wait timed out with none of these pending skips the sweep entirely,
     * so an idle fleet
     * costs the poll thread O(events) per wake, not O(live connections) -
     * the property the kernel selector gives the NIO endpoint for TCP.
     */
    private void pollLoop() {
        if (log.isDebugEnabled()) {
            log.debug("QUIC poll loop starting, socketFd=" + socketFd);
        }
        boolean recvBudgetExhausted = false;
        while (running && !Thread.currentThread().isInterrupted()) {
            try {
                long waitMs = computeWait(recvBudgetExhausted);
                int events = quicWakeup.await(waitMs);
                quicWakeup.consumeWake();
                // Consume hop interest before draining the mailbox: a mark
                // already in the queue belongs to a task this drain will
                // execute, so marking the connection for sweeping now makes
                // this iteration's sweep see the task's effects. Tasks
                // submitted during the drain queue their mark for the next
                // iteration (whose drain runs the task) - a one-iteration
                // delay at worst, never a lost sweep.
                boolean unknownHops = false;
                sweepHopConns.clear();
                Object hopMark;
                while ((hopMark = hopInterest.poll()) != null) {
                    if (hopMark == HOP_UNKNOWN) {
                        unknownHops = true;
                    } else {
                        sweepHopConns.add((Ngtcp2ConnectionWrapper) hopMark);
                    }
                }
                drainPollTasks();
                if (!running) {
                    // A fatal binding failure recorded during the drain clears
                    // running; stop before touching native state again.
                    break;
                }
                if (events < 0) {
                    // Persistent wait failure: back off instead of spinning.
                    try {
                        Thread.sleep(1);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                sweepTouchedConns.addAll(sweepHopConns);
                recvBudgetExhausted = false;
                if (events >= 0) {
                    boolean[] exhausted = new boolean[1];
                    recvPass(exhausted);
                    recvBudgetExhausted = exhausted[0];
                }
                // Tasks submitted during the receive pass (worker stream I/O
                // reacting to delivered data) queue their hop marks. Consume
                // the marks BEFORE draining so the drain runs the tasks and
                // the sweep below sees their effects. The reverse order
                // (drain then consume) would sweep a task whose effect has
                // not been applied yet and, because the mark was consumed,
                // strand that effect until an unrelated trigger. A task
                // queued during this drain keeps its mark for the next
                // iteration, whose own consume-then-drain ordering runs the
                // task before the sweep - never a lost sweep.
                while ((hopMark = hopInterest.poll()) != null) {
                    if (hopMark == HOP_UNKNOWN) {
                        unknownHops = true;
                    } else {
                        sweepHopConns.add((Ngtcp2ConnectionWrapper) hopMark);
                    }
                }
                drainPollTasks();
                if (!running) {
                    // Fatal binding failure during the second drain: stop the
                    // iteration before timers/sweeps touch native state.
                    break;
                }
                sweepTouchedConns.addAll(sweepHopConns);

                long nowMs = monotonicMillis();
                collectDueTimers(monotonicMillis());
                // Unattributed hops and wait failures can touch any connection:
                // full pass. A mailbox drain that ran work not naming any
                // connection also falls back to the full pass. Protocol-data
                // marks name their connection, as do the other work sets.
                boolean hopPass = unknownHops || events < 0;
                boolean closedScanDue = nowMs - lastClosedScanMs >=
                        CLOSED_SCAN_INTERVAL_MS;
                if (hopPass || closedScanDue ||
                        !sweepPendingConns.isEmpty() ||
                        !sweepDueConns.isEmpty() ||
                        !sweepTouchedConns.isEmpty() ||
                        !sweepRetryConns.isEmpty()) {
                    // Pending (handshaking) connections are not in
                    // `connections`; process the ones fed this iteration and
                    // the ones whose timer-heap deadline is due separately,
                    // so a full established pass and a targeted pass see the
                    // same handshake work. Each is removed from
                    // sweepDueConns here: once processed/accepted it is
                    // handled by the normal connection pass below.
                    for (Ngtcp2ConnectionWrapper conn : sweepPendingConns) {
                        processPendingConnection(conn);
                    }
                    sweepPendingConns.clear();
                    Iterator<Ngtcp2ConnectionWrapper> dueIterator =
                            sweepDueConns.iterator();
                    while (dueIterator.hasNext()) {
                        Ngtcp2ConnectionWrapper conn = dueIterator.next();
                        if (pendingConns.containsKey(conn.getConnAddress())) {
                            dueIterator.remove();
                            processPendingConnection(conn);
                        }
                    }
                    if (hopPass) {
                        // Full pass (it also reclaims any JVM-side closed
                        // connection on the way). Include the iteration's
                        // work sets and the retained stopped-busy wrappers:
                        // they are not necessarily in `connections`, and a
                        // mark/retry/timer for such a wrapper must still be
                        // swept in this iteration. The retry set is consumed
                        // here and re-derived by the sweep itself.
                        sweepScratch.clear();
                        sweepScratch.addAll(connections.values());
                        sweepScratch.addAll(stoppedBusyConnections);
                        sweepScratch.addAll(sweepTouchedConns);
                        sweepScratch.addAll(sweepRetryConns);
                        sweepScratch.addAll(sweepDueConns);
                        sweepRetryConns.clear();
                        for (Ngtcp2ConnectionWrapper conn : sweepScratch) {
                            sweepConn(conn);
                        }
                        lastClosedScanMs = nowMs;
                    } else {
                        // Targeted pass over the union of this iteration's
                        // work sets; the retry set is re-derived by the sweep
                        // itself (connections still holding deferred replays
                        // re-register).
                        sweepScratch.clear();
                        sweepScratch.addAll(sweepDueConns);
                        sweepScratch.addAll(sweepTouchedConns);
                        sweepScratch.addAll(sweepRetryConns);
                        sweepRetryConns.clear();
                        for (Ngtcp2ConnectionWrapper conn : sweepScratch) {
                            sweepConn(conn);
                        }
                        if (closedScanDue) {
                            // Slow-path reclaim of flag-only closes (see
                            // scanClosedForTeardown): a flag scan, no native
                            // work for the fleet.
                            scanClosedForTeardown();
                            lastClosedScanMs = nowMs;
                        }
                    }
                    sweepTouchedConns.clear();
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("poll loop", t) != null) {
                    break;
                }
                long now = monotonicMillis();
                if (now - lastPollLoopErrorLogMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                    lastPollLoopErrorLogMs = now;
                    log.error(sm.getString("ngtcp2Endpoint.pollLoopError"), t);
                } else if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.pollLoopError"), t);
                }
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("QUIC poll loop stopped");
        }
    }


    /**
     * Sweeps one connection: reclaims it if closed, otherwise runs its
     * stream sweeps, timers, protocol data, send flush and close detection,
     * then re-registers its deferred-replay interest (if any) and refreshes
     * its timer-deadline heap entry. Runs only on the poll thread.
     */
    private void sweepConn(Ngtcp2ConnectionWrapper conn) {
        if (conn.isFreed()) {
            return;
        }
        if (pendingConns.containsKey(conn.getConnAddress())) {
            processPendingConnection(conn);
            return;
        }
        if (conn.isClosed()) {
            // Closed JVM-side but still registered: a close path that
            // flipped the flag without running the teardown (e.g. a failed
            // worker hop). A generated CONNECTION_CLOSE may still be parked
            // on the pending-send queue; flush it before reclaiming, and do
            // not tear down while delivery is still pending. The teardown
            // claim makes this race-free against any other trigger.
            if (!conn.isCloseDeliveryFailed() &&
                    Ngtcp2Bindings.ngtcp2_conn_close_delivery_pending(
                            conn.getConn())) {
                boolean retry = flushSend(conn);
                if (retry || Ngtcp2Bindings.ngtcp2_conn_close_delivery_pending(
                        conn.getConn())) {
                    sweepRetryConns.add(conn);
                    return;
                }
            }
            teardownConnSafe(conn);
            return;
        }
        processConnection(conn);
        if (!conn.getPendingReadDispatches().isEmpty() ||
                !conn.getPendingUniStreamDrains().isEmpty()) {
            // Deferred replays need another sweep of this connection; the
            // retry set keeps the pass targeted while the computeWait floor
            // keeps the cadence. Pending protocol data is event-driven (a
            // hopInterest mark on queueing and a kick off-thread), so it must
            // not re-add the connection here and hold the loop at the service
            // cadence while the peer withholds credit/SETTINGS.
            sweepRetryConns.add(conn);
        }
        if (running && !conn.isFreed() && !conn.isClosed()) {
            refreshTimerDeadline(conn);
        }
    }


    private void teardownConnSafe(Ngtcp2ConnectionWrapper conn) {
        try {
            teardownConnection(conn);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection teardown", t) == null) {
                log.warn(sm.getString("ngtcp2Endpoint.connectionError",
                        Long.toHexString(conn.getConnAddress())), t);
            }
        }
    }


    /**
     * Marker for the explicit binding-failure assertions constructed by the
     * ngtcp2 endpoint/wrapper code. Using a dedicated type keeps them
     * distinguishable from application or protocol assertions that merely
     * happen to pass through endpoint or wrapper frames.
     */
    static final class BindingFailureError extends AssertionError {
        private static final long serialVersionUID = 1L;

        BindingFailureError(String message) {
            super(message);
        }

        BindingFailureError(String message, Throwable cause) {
            super(message, cause);
        }
    }


    /**
     * Finds an {@link AssertionError}/{@link LinkageError} in a failure's
     * cause chain. These signal a broken native binding, not a recoverable
     * connection error.
     *
     * @param t The caught failure
     *
     * @return The fatal binding failure, or {@code null}
     */
    private static Throwable findFatalBindingFailure(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof BindingFailureError) {
                return c;
            }
            if ((c instanceof AssertionError || c instanceof LinkageError) &&
                    isBindingFailureOrigin(c)) {
                return c;
            }
        }
        return null;
    }


    /**
     * Whether an {@link AssertionError}/{@link LinkageError} originated in a
     * native binding rather than in application/protocol code. The generated
     * FFM wrappers throw generic assertions (for example
     * {@code AssertionError("should not reach here")}), so requiring a stack
     * frame from a generated binding class keeps an application or protocol
     * assertion (including one thrown under endpoint or wrapper frames) from
     * being misclassified as a broken native library. Explicit binding
     * failures use {@link BindingFailureError} instead.
     *
     * @param t The throwable to inspect
     *
     * @return {@code true} if the throwable has a native-binding frame
     */
    private static boolean isBindingFailureOrigin(Throwable t) {
        for (StackTraceElement element : t.getStackTrace()) {
            String className = element.getClassName();
            if (className.equals(Ngtcp2Bindings.class.getName()) ||
                    className.equals("org.apache.tomcat.util.net.quic.openssl.QuicBindings") ||
                    className.startsWith("org.apache.tomcat.util.openssl.openssl_h")) {
                return true;
            }
        }
        return false;
    }


    /**
     * Records a fatal binding failure: logs and counts it once per distinct
     * fatal throwable and fails this QUIC generation closed instead of
     * retrying the broken binding at poll rate.
     *
     * @param operation Short description of the failing operation
     * @param t         The caught failure
     *
     * @return The fatal cause, or {@code null} when this is not a binding
     *         failure
     */
    Throwable recordFatalBindingFailure(String operation, Throwable t) {
        Throwable fatal = findFatalBindingFailure(t);
        if (fatal == null) {
            return null;
        }
        synchronized (recordedFatalBindingFailures) {
            if (!recordedFatalBindingFailures.add(fatal)) {
                return fatal;
            }
        }
        fatalBindingFailureCount.incrementAndGet();
        log.error(sm.getString("ngtcp2Endpoint.bindingAssertionFailure", operation),
                fatal);
        markPollLoopFailed();
        return fatal;
    }


    /**
     * Handles a poll-task failure without silently discarding it: binding
     * failures fail the QUIC generation, while other failures are logged at
     * warning level.
     *
     * @param t The poll-task failure
     */
    private void handlePollTaskFailure(Throwable t) {
        Throwable fatal = recordFatalBindingFailure("poll task", t);
        if (fatal != null) {
            // A broken native binding fails the generation closed; rethrow so
            // QuicNativeMailbox.drainPollTasks() aborts promptly instead of
            // running the remaining queued tasks against the broken binding.
            throw (Error) fatal;
        }
        ExceptionUtils.handleThrowable(t);
        log.warn(sm.getString("ngtcp2Endpoint.pollTaskError"), t);
    }


    /**
     * Stops the poll loop after a fatal binding failure. Wakes parked stream
     * waiters so they observe the cleared running flag, and kicks the poll-loop
     * wait so the loop itself re-checks the flag promptly even when a later
     * stop is not immediately run.
     */
    private void markPollLoopFailed() {
        if (!pollLoopMarkedFailed.compareAndSet(false, true)) {
            return;
        }
        running = false;
        failedStopCleanupRequired = true;
        try {
            signalAllStreamWaiters();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug("Error signalling QUIC stream waiters after poll-loop failure", t);
            }
        }
        Ngtcp2Wakeup wakeup = quicWakeup;
        if (wakeup != null) {
            wakeup.kick();
        }
    }


    /*
     * Safety-net reclaim of connections closed JVM-side without a mailbox
     * hop: every current close path runs its teardown on a poll-thread hop
     * or kicks the loop naming this connection when the hop failed, so this
     * scan only bounds a future close path that forgets both. It runs at
     * most once per CLOSED_SCAN_INTERVAL_MS and is a pure JVM flag scan.
     */
    private void scanClosedForTeardown() {
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            if (conn.isClosed() && !conn.isFreed()) {
                // sweepConn() flushes a parked CONNECTION_CLOSE and refuses
                // to tear the connection down while delivery is pending.
                sweepConn(conn);
            }
        }
    }


    // ------------------------------------- Timer deadline index

    /**
     * One heap entry: a connection's timer deadline at the moment it was
     * read, stamped with the connection's sequence number at that moment.
     */
    private static final class TimerEntry {

        final long deadlineMs;
        final int seq;
        final Ngtcp2ConnectionWrapper conn;

        TimerEntry(long deadlineMs, int seq, Ngtcp2ConnectionWrapper conn) {
            this.deadlineMs = deadlineMs;
            this.seq = seq;
            this.conn = conn;
        }
    }


    /**
     * Monotonic millisecond clock used for the timer heap so wall-clock steps
     * cannot desynchronise it from the native ngtcp2 timers (which advance on
     * a monotonic clock).
     *
     * @return A monotonically increasing millisecond value
     */
    private static long monotonicMillis() {
        return System.nanoTime() / 1_000_000L;
    }


    /**
     * Re-reads a swept connection's ngtcp2 timer and pushes its new deadline
     * entry onto the heap, stamping it (which invalidates every entry pushed
     * for the previous read). Callers run it after every poll-thread action
     * that can move the connection's timers: the sweep (on_timeout, recv
     * servicing, send flush) and nothing else - ngtcp2 timers only advance
     * through native calls, and every native call site on this transport
     * either runs inside the sweep or forces a hop pass, whose full sweep
     * refreshes every connection.
     */
    private void refreshTimerDeadline(Ngtcp2ConnectionWrapper conn) {
        long t = Ngtcp2Bindings.ngtcp2_conn_timeout_as_millis(conn.getConn());
        // A locally generated close has a bounded CLOSING window (3 x PTO2)
        // that ngtcp2's own expiry does not track (it would otherwise wait for
        // the much longer idle timeout). Include it so the poll loop wakes to
        // reclaim the connection deterministically.
        long closeDeadline = Ngtcp2Bindings.ngtcp2_conn_close_deadline(conn.getConn());
        if (closeDeadline != 0) {
            long closeRemainingMs = (closeDeadline - System.nanoTime()) / 1_000_000L;
            if (closeRemainingMs < 1) {
                closeRemainingMs = 1;
            }
            if (closeRemainingMs < t) {
                t = closeRemainingMs;
            }
        }
        // A zero-millisecond result can persist after handle_expiry/send for
        // timers whose deadline is already in the past. Re-arming at "now"
        // makes the same connections due on every subsequent poll iteration
        // and burns the poll thread in a tight timer sweep (measured up to
        // ~150k iterations/s on an 8000-connection idle fleet). The poll wait
        // is millisecond-granular anyway, so give such timers a 1 ms floor.
        // A timer whose expiry call failed is left parked instead: it cannot
        // make progress until new input arrives (which clears the flag).
        if (conn.isTimerFailed() && t <= 1) {
            t = Long.MAX_VALUE;
        }
        conn.setTimerDeadline(t < 0 || t == Long.MAX_VALUE ? Long.MAX_VALUE :
                monotonicMillis() + Math.max(1, t));
        timerHeap.add(new TimerEntry(conn.getTimerDeadlineMs(),
                conn.getTimerSeq(), conn));
        if (timerHeap.size() > ((connections.size() + pendingConns.size()) << 2) +
                HEAP_STALE_FLOOR) {
            rebuildTimerHeap();
        }
    }


    /**
     * Peeks the earliest deadline, dropping stale (re-stamped) and
     * freed-connection entries as they surface at the head. Poll thread
     * only.
     */
    private TimerEntry heapPeekFresh() {
        while (!timerHeap.isEmpty()) {
            TimerEntry entry = timerHeap.peek();
            // Closed connections are dropped, not just stale ones: ngtcp2
            // reports a zero timeout for a closed connection forever, and a
            // closed connection whose free is deferred (active handler)
            // would otherwise surface as due on every iteration - a
            // wait-zero spin. Their reclaim is flag-driven (teardown claim,
            // deferred free on handler completion, the closed scan), never
            // timer-driven.
            if (entry.conn.isFreed() || entry.conn.isClosed() ||
                    entry.seq != entry.conn.getTimerSeq()) {
                timerHeap.poll();
            } else {
                return entry;
            }
        }
        return null;
    }


    /**
     * Collects the connections whose cached deadline has passed into
     * {@link #sweepDueConns} for this iteration's sweep (each is refreshed
     * and re-pushed by the sweep itself). Poll thread only.
     */
    private void collectDueTimers(long nowMs) {
        sweepDueConns.clear();
        TimerEntry entry;
        while ((entry = heapPeekFresh()) != null && entry.deadlineMs <= nowMs) {
            timerHeap.poll();
            sweepDueConns.add(entry.conn);
        }
    }


    /**
     * Drops every heap entry and re-pushes one per live connection from the
     * deadlines stored on the wrappers - no native calls. Triggered when the
     * stale-entry backlog grows past four times the live fleet.
     */
    private void rebuildTimerHeap() {
        timerHeap.clear();
        for (Ngtcp2ConnectionWrapper conn : connections.values()) {
            if (!conn.isFreed() && !conn.isClosed()) {
                timerHeap.add(new TimerEntry(conn.getTimerDeadlineMs(),
                        conn.getTimerSeq(), conn));
            }
        }
        for (Ngtcp2ConnectionWrapper conn : pendingConns.values()) {
            if (!conn.isFreed() && !conn.isClosed()) {
                timerHeap.add(new TimerEntry(conn.getTimerDeadlineMs(),
                        conn.getTimerSeq(), conn));
            }
        }
    }


    /**
     * Computes the wait bound: queued work shortens it to the pending-task
     * cadence; otherwise pollTimeoutMs (idle endpoints use the idle
     * cadence), capped by the earliest ngtcp2 timer deadline (the timer-heap
     * head, which includes both established and pending handshake
     * connections) and by the stop-responsiveness cap.
     */
    private long computeWait(boolean recvBudgetExhausted) {
        if (recvBudgetExhausted) {
            return 0;
        }
        long wait = PENDING_TASK_POLL_TIMEOUT_MS;
        if (!mailbox.hasPollTasks()) {
            if (connections.isEmpty() && pendingConns.isEmpty()) {
                // Fully idle endpoint: the socket fd wakes the loop for every
                // datagram, so there is no active connection to service at
                // the configured poll cadence.
                wait = IDLE_POLL_TIMEOUT_MS;
            } else {
                wait = pollTimeoutMs;
            }
        }
        TimerEntry head = heapPeekFresh();
        if (head != null) {
            wait = Math.min(wait, head.deadlineMs - monotonicMillis());
        }
        // Deferred dispatch replays keep the service cadence; pending
        // protocol data is event-driven and must not hold the loop at the
        // service cadence while a peer withholds credit/SETTINGS.
        if (!sweepRetryConns.isEmpty()) {
            wait = Math.min(wait, pollTimeoutMs);
        }
        if (wait > WAIT_CAP_MS) {
            wait = WAIT_CAP_MS;
        }
        if (wait < 0) {
            wait = 0;
        }
        return wait;
    }


    /**
     * Reads datagrams until EAGAIN or the per-iteration budget is used.
     *
     * @param exhaustedOut {@code out[0]} is set {@code true} when the budget
     *                     ran out with the socket still readable
     *
     * @return {@code true} if at least one datagram was delivered
     */
    private boolean recvPass(boolean[] exhaustedOut) {
        if (recvBatchVec != null) {
            return recvPassBatched(exhaustedOut);
        }
        boolean any = false;
        int delivered = 0;
        int eintrRetries = 0;
        while (delivered < RECV_BUDGET) {
            long n = Ngtcp2Bindings.recvDatagram(socketFd, recvBuf, recvBufSize,
                    scratchRecv, saFrom, saTo, toLenOut, groSeg);
            if (n < 0) {
                int err = Ngtcp2Bindings.errno();
                if (err == Ngtcp2Bindings.EINTR) {
                    // A signal interrupted the receive without delivering a
                    // datagram: retry without consuming a budget slot
                    // (charging it would cost one receive per signal). Cap
                    // consecutive retries so a sustained signal storm cannot
                    // pin the poll thread in the receive pass.
                    if (++eintrRetries >= 64) {
                        return any;
                    }
                    continue;
                }
                // EAGAIN/EWOULDBLOCK (and any hard error) end the pass.
                return any;
            }
            eintrRetries = 0;
            any = true;
            if (n > recvBufSize) {
                // Defensive: a kernel reporting the full datagram length for a
                // truncated read (recvmsg(2) man-page semantics) must never
                // make the header parse read past the receive buffer.
                n = recvBufSize;
            }
            int seg = groReceive ? groSeg[0] : 0;
            // Charge GRO-expanded segments, not just syscalls, against the
            // per-iteration fairness budget. A coalesced read is delivered
            // whole, so without a per-read cap a small gso_size could expand
            // one read into hundreds of thousands of header parses.
            int segments = (seg > 0 && n > seg) ?
                    (int) ((n + seg - 1) / seg) : 1;
            // Cap one read's GRO expansion to both the per-read ceiling and
            // the budget remaining in this pass. The whole coalesced batch was
            // already copied out of the kernel, so the tail segments are
            // dropped and recovered by QUIC loss recovery.
            int maxSegments = Math.min(RECV_BUDGET * 4, RECV_BUDGET - delivered);
            if (segments > maxSegments) {
                if (log.isDebugEnabled()) {
                    log.debug("GRO expansion capped: dropping " +
                            (segments - maxSegments) + " of " + segments +
                            " segments from one coalesced read");
                }
                n = (long) maxSegments * seg;
                segments = maxSegments;
            }
            delivered += segments;
            try {
                if (seg > 0 && n > seg) {
                    // Coalesced GRO read: equal-size segments, the last one
                    // possibly short (the kernel splits exactly this way on
                    // the wire for a UDP_SEGMENT batch). Deliver each slice
                    // as its own datagram; saFrom/saTo apply unchanged to
                    // every segment (a merged run is by construction one
                    // flow - same socket, same addresses).
                    for (int off = 0, rem = (int) n; rem > 0; off += seg) {
                        int size = Math.min(seg, rem);
                        curPkt = recvBuf.asSlice(off, size);
                        rem -= size;
                        deliverDatagram(size);
                    }
                } else {
                    curPkt = recvBuf;
                    deliverDatagram((int) n);
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("datagram delivery", t) != null) {
                    return any;
                }
                long now = monotonicMillis();
                if (now - lastDeliverErrorLogMs >=
                        MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                    lastDeliverErrorLogMs = now;
                    log.error(sm.getString("ngtcp2Endpoint.deliverError"), t);
                } else if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.deliverError"), t);
                }
            } finally {
                curPkt = recvBuf;
            }
        }
        exhaustedOut[0] = true;
        return any;
    }


    /**
     * Reads datagrams with recvmmsg until EAGAIN or the receive budget is used:
     * the receive-side counterpart of the sendmmsg send path. One call takes up
     * to RECV_BATCH messages; a message the kernel GRO-merged is split and
     * delivered segment by segment exactly as the single-read path does. Each
     * slot is capped to the budget remaining in this pass. Once the budget is
     * exhausted, unprocessed slots are discarded and can be recovered by QUIC
     * loss recovery. The per-datagram delivery code reads the "last received"
     * state (saFrom/saTo/toLenOut/curPkt), so those point at the slot being
     * delivered for the duration of the batch.
     */
    private boolean recvPassBatched(boolean[] exhaustedOut) {
        boolean any = false;
        int delivered = 0;
        int eintrRetries = 0;
        while (delivered < RECV_BUDGET) {
            int room = Math.min(RECV_BATCH, RECV_BUDGET - delivered);
            for (int i = 0; i < room; i++) {
                // Re-arm the two inputs the kernel consumed (the read-back
                // values overwrote them).
                MemorySegment hdr = recvBatchVec.asSlice(
                        (long) i * Ngtcp2Bindings.MMSGHDR_SIZE,
                        Ngtcp2Bindings.MMSGHDR_SIZE);
                hdr.set(ValueLayout.JAVA_INT, Ngtcp2Bindings.MSGHDR_NAMELEN,
                        Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                hdr.set(ValueLayout.JAVA_LONG, Ngtcp2Bindings.MSGHDR_CONTROLLEN,
                        Ngtcp2Bindings.CMSG_SPACE);
            }
            int got = Ngtcp2Bindings.recvmmsg(socketFd, recvBatchVec, room,
                    Ngtcp2Bindings.MSG_DONTWAIT);
            if (got < 0) {
                int err = Ngtcp2Bindings.errno();
                if (err == Ngtcp2Bindings.EINTR) {
                    // A signal interrupted without delivering messages;
                    // retry without consuming budget (same reasoning as
                    // recvPass), capped against a sustained signal storm.
                    if (++eintrRetries >= 64) {
                        return any;
                    }
                    continue;
                }
                // EAGAIN/EWOULDBLOCK (and any hard error) end the pass.
                return any;
            }
            if (got == 0) {
                // Defensive: a non-blocking recvmmsg either takes at least
                // one message or reports EAGAIN. Zero would spin the loop.
                return any;
            }
            eintrRetries = 0;
            any = true;
            MemorySegment savedFrom = saFrom;
            MemorySegment savedTo = saTo;
            MemorySegment savedToLen = toLenOut;
            try {
                // recvmmsg has already copied the whole batch. Once the
                // budget is exhausted, the remaining slots are discarded;
                // QUIC loss recovery can recover those datagrams.
                for (int i = 0; i < got && delivered < RECV_BUDGET; i++) {
                    MemorySegment hdr = recvBatchVec.asSlice(
                            (long) i * Ngtcp2Bindings.MMSGHDR_SIZE,
                            Ngtcp2Bindings.MMSGHDR_SIZE);
                    saFrom = recvBatchFrom.asSlice(
                            (long) i * Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE,
                            Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                    saTo = recvBatchTo.asSlice(
                            (long) i * Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE,
                            Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                    toLenOut = recvBatchToLen.asSlice(
                            (long) i * ValueLayout.JAVA_INT.byteSize(),
                            ValueLayout.JAVA_INT.byteSize());
                    long controllen = Math.min(
                            hdr.get(ValueLayout.JAVA_LONG,
                                    Ngtcp2Bindings.MSGHDR_CONTROLLEN),
                            Ngtcp2Bindings.CMSG_SPACE);
                    Ngtcp2Bindings.parseRecvCmsgs(recvBatchCmsg.asSlice(
                            (long) i * Ngtcp2Bindings.CMSG_SPACE,
                            Ngtcp2Bindings.CMSG_SPACE),
                            controllen, saTo, toLenOut, groSeg);
                    long n = hdr.get(ValueLayout.JAVA_INT,
                            Ngtcp2Bindings.MMSGHDR_MSGLEN) & 0xFFFFFFFFL;
                    if (n > recvBufSize) {
                        // Defensive clamp against the recvmsg(2) "real size"
                        // truncated-read semantics (see recvPass).
                        n = recvBufSize;
                    }
                    int seg = groReceive ? groSeg[0] : 0;
                    int segments = (seg > 0 && n > seg) ?
                            (int) ((n + seg - 1) / seg) : 1;
                    // Cap one read's GRO expansion to the per-read ceiling and
                    // the budget remaining in this pass (see recvPass).
                    int maxSegments = Math.min(RECV_BUDGET * 4,
                            RECV_BUDGET - delivered);
                    if (segments > maxSegments) {
                        if (log.isDebugEnabled()) {
                            log.debug("GRO expansion capped: dropping " +
                                    (segments - maxSegments) + " of " +
                                    segments +
                                    " segments from one coalesced read");
                        }
                        n = (long) maxSegments * seg;
                        segments = maxSegments;
                    }
                    delivered += segments;
                    MemorySegment slotBuf = recvBatchBuf[i];
                    try {
                        if (seg > 0 && n > seg) {
                            // Coalesced GRO read: equal-size segments, the
                            // last one possibly short. saFrom/saTo apply
                            // unchanged to every segment (a merged run is
                            // by construction one flow).
                            for (int off = 0, rem = (int) n; rem > 0; off += seg) {
                                int size = Math.min(seg, rem);
                                curPkt = slotBuf.asSlice(off, size);
                                rem -= size;
                                deliverDatagram(size);
                            }
                        } else {
                            curPkt = slotBuf;
                            deliverDatagram((int) n);
                        }
                    } catch (Throwable t) {
                        ExceptionUtils.handleThrowable(t);
                        if (recordFatalBindingFailure("datagram delivery", t) != null) {
                            return any;
                        }
                        long now = monotonicMillis();
                        if (now - lastDeliverErrorLogMs >=
                                MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                            lastDeliverErrorLogMs = now;
                            log.error(sm.getString("ngtcp2Endpoint.deliverError"), t);
                        } else if (log.isDebugEnabled()) {
                            log.debug(sm.getString("ngtcp2Endpoint.deliverError"), t);
                        }
                    }
                }
            } finally {
                saFrom = savedFrom;
                saTo = savedTo;
                toLenOut = savedToLen;
                curPkt = recvBuf;
            }
        }
        exhaustedOut[0] = true;
        return any;
    }


    /**
     * Demuxes one received datagram (the segment currently being delivered,
     * {@code curPkt}, {@code len} bytes long) to its connection, creating a
     * connection for an unknown Initial (with version negotiation and
     * capacity/pause rejection handling), and feeds it to
     * {@code ngtcp2_conn_recv()}.
     */
    private void deliverDatagram(int len) {
        if (len < 5) {
            return;
        }
        hdrType.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
        // ngtcp2_header_info treats the *_len outputs as capacity inputs: they
        // must be seeded with the size of the destination buffers.
        hdrScidLen.set(ValueLayout.JAVA_LONG, 0, Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN);
        hdrDcidLen.set(ValueLayout.JAVA_LONG, 0, Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN);
        int rc = Ngtcp2Bindings.ngtcp2_header_info(curPkt, len, SERVER_CID_LEN,
                hdrVersion, hdrType, hdrScid, hdrScidLen, hdrDcid, hdrDcidLen,
                hdrVersionCid);
        int typeByte = hdrType.get(ValueLayout.JAVA_BYTE, 0) & 0xFF;
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
            // A binding invocation failure is not a malformed packet: fail
            // the generation instead of treating the datagram as version
            // negotiation input.
            recordFatalBindingFailure("header parse",
                    new BindingFailureError("ngtcp2_header_info invocation failed"));
            return;
        }
        if (rc < 0) {
            // Either malformed for its version (ngtcp2 rejects, for example,
            // CIDs longer than 20 bytes on a supported version), or parsed
            // but with fields that do not fit the fixed-capacity outputs
            // (return -1): an unsupported-version packet with a CID longer
            // than 20 bytes, or a short-header packet not addressed by a
            // minted CID. RFC 9000 Section 17.2.1: version-specific
            // connection ID rules MUST NOT influence the decision to send a
            // Version Negotiation packet, so the unsupported-version case
            // gets its verdict from the raw datagram here too; everything
            // else is dropped.
            negotiateVersionIfNeeded(len);
            return;
        }
        if (typeByte != Ngtcp2Bindings.FACADE_PKT_SHORT) {
            // Apply the endpoint's v1-only policy to every long-header
            // packet, including packets whose DCID names an existing
            // connection. Short headers have no version field and must not
            // be rejected by this check. Version 0 is a Version Negotiation
            // packet and is always discarded rather than fed to ngtcp2.
            int version = hdrVersion.get(ValueLayout.JAVA_INT, 0);
            if (version == 0 || !Ngtcp2Bindings.ngtcp2_version_is_supported(version)) {
                negotiateVersionIfNeeded(len);
                return;
            }
        }
        if (typeByte == Ngtcp2Bindings.FACADE_PKT_INITIAL &&
                len < MIN_CLIENT_DATAGRAM_SIZE) {
            // RFC 9000 Section 14.1: a server MUST discard an Initial packet
            // carried in a UDP datagram smaller than 1200 bytes. Drop it
            // before any connection state or crypto work is created.
            return;
        }
        long dcidLen = hdrDcidLen.get(ValueLayout.JAVA_LONG, 0);
        CidKey dcidKey = new CidKey(hdrDcid, (int) dcidLen);

        Ngtcp2ConnectionWrapper conn = cidMap.get(dcidKey);
        if (conn != null && typeByte == Ngtcp2Bindings.FACADE_PKT_INITIAL &&
                dcidKey.equals(conn.getOriginalDcidKey())) {
            // The client-chosen ODCID is registered by an existing connection.
            // A first Initial from a different peer that reuses the same ODCID
            // is a different connection attempt (the ODCID is attacker
            // choosable); feeding it into the hit connection would black-hole
            // the new attempt. A retransmission of the hit connection's own
            // Initial comes from the same peer address, so only differing
            // peers are dropped. Migration cannot reach this path: a migrated
            // peer addresses the server-issued CID, not the ODCID.
            InetSocketAddress peer = Ngtcp2Bindings.readSockaddr(saFrom,
                    Ngtcp2Bindings.sockaddrLength(saFrom));
            InetSocketAddress known = conn.getRemoteAddress();
            if (peer != null && known != null && !known.equals(peer)) {
                if (log.isDebugEnabled()) {
                    log.debug("Dropping Initial with colliding ODCID from " +
                            peer + " (registered to " + known + ")");
                }
                return;
            }
        }
        if (conn == null) {
            boolean longHeader = typeByte != Ngtcp2Bindings.FACADE_PKT_SHORT;
            if (!longHeader) {
                // Short-header packet with an unknown DCID: stale or
                // spoofed. Drop. (Emitting a stateless reset for these is
                // not implemented.)
                return;
            }
            boolean initial = typeByte == Ngtcp2Bindings.FACADE_PKT_INITIAL;
            if (!initial || dcidLen < 8) {
                // A connection may be created only from a first Initial
                // (RFC 9000 Section 5.2).
                return;
            }
            if ((curPkt.get(ValueLayout.JAVA_BYTE, 0) & 0x40) == 0) {
                // RFC 9000 Section 17.2: the fixed bit MUST be 1. Reject it
                // before allocating SSL/QUIC state.
                return;
            }
            if (pendingConns.size() >= pendingLimit()) {
                // Bounded pending queue: drop; the client retries or times
                // out (ngtcp2's equivalent of OpenSSL's pending queue).
                return;
            }
            // A negative maxConnections means unlimited (Tomcat convention):
            // the raw comparison would reject every connection because
            // 0 >= -1.
            boolean reject = paused ||
                    (maxConnections >= 0 &&
                            connections.size() + pendingConns.size() +
                                    stoppedBusyConnections.size() >= maxConnections);
            if (reject) {
                if (allowRejectIncoming()) {
                    rejectIncoming(len);
                } else if (log.isDebugEnabled()) {
                    log.debug("Dropping rejected Initial from " +
                            Ngtcp2Bindings.readSockaddr(saFrom,
                                    Ngtcp2Bindings.sockaddrLength(saFrom)) +
                            ": capacity/pause rejection rate limit reached");
                }
                return;
            }
            // No Retry / address validation: the Initial is accepted
            // without demanding a token. This is deliberate - RFC 9000
            // Section 8.1.2 makes Retry optional and ngtcp2_retry is not
            // bound. A spoofed-source first flight is therefore answered
            // with unauthenticated crypto work per datagram, bounded by the
            // pending-handshake limit (configurable, see pendingLimit())
            // rather than gated by a token. The reflected response bytes are
            // bounded to three times the received bytes until the peer's
            // address is validated: ngtcp2 enforces the RFC 9000 Section 8.1
            // anti-amplification limit internally (dcid_tx_left), so this
            // remaining exposure is the RFC-sanctioned one before Retry.
            conn = createConnection();
            if (conn == null) {
                return;
            }
        }
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        feedConnection(conn, len);
        // Handshake-completion promotion, once per connection.
        long addr = conn.getConnAddress();
        if (pendingConns.containsKey(addr)) {
            if (Ngtcp2Bindings.ngtcp2_conn_is_established(conn.getConn())) {
                acceptConnection(conn);
            } else {
                // The feed can have queued handshake output or armed a
                // timer; process this pending connection on this iteration.
                sweepPendingConns.add(conn);
            }
        } else if (!conn.isClosed() && !conn.isFreed()) {
            // Established: the feed can have opened readable/writable edges
            // and moved the timers, so schedule this connection's sweep for
            // this iteration.
            sweepTouchedConns.add(conn);
        }
    }


    /**
     * Sends a Version Negotiation reply for the datagram currently being
     * delivered ({@code curPkt}, {@code len} bytes), if one is due.
     * The decision and the CID echo are parsed from the raw datagram rather
     * than from the {@code ngtcp2_header_info} outputs so they work for
     * packets whose CIDs exceed the fixed parse buffers: RFC 9000
     * Section 17.2.1 ("version-specific rules for the connection ID ...
     * MUST NOT influence a decision about whether to send a Version
     * Negotiation packet"). Two further MUST-level guards: no reply to a
     * Version Negotiation packet (version 0, Section 6.1), and no reply to
     * a datagram smaller than any supported version needs to initiate a
     * connection (Section 5.2.2) - which also keeps the reply
     * non-amplifying (at most ~520 bytes for a 1200-byte input).
     */
    private void negotiateVersionIfNeeded(int len) {
        if (len < MIN_CLIENT_DATAGRAM_SIZE) {
            // RFC 9000 Section 5.2.2: drop unsupported-version datagrams
            // smaller than the minimum any supported version needs.
            return;
        }
        if ((curPkt.get(ValueLayout.JAVA_BYTE, 0) & 0xC0) != 0xC0) {
            // Not a long-header packet with the Fixed Bit set (short header,
            // malformed header, or Version Negotiation packet with Fixed Bit
            // clear): no version negotiation reply.
            return;
        }
        int version = curPkt.get(VERSION_FIELD, 1);
        if (version == 0 || Ngtcp2Bindings.ngtcp2_version_is_supported(version)) {
            // A Version Negotiation packet (never answer one, Section 6.1)
            // or a supported version (the caller routes it).
            return;
        }
        // Long header prefix: flags(1) version(4) dcil(1) dcid scil(1) scid.
        long off = 6;
        long dcidLen = curPkt.get(ValueLayout.JAVA_BYTE, 5) & 0xFF;
        if (off + dcidLen + 1 > len) {
            return;
        }
        long dcidOff = off;
        off += dcidLen;
        long scidLen = curPkt.get(ValueLayout.JAVA_BYTE, off) & 0xFF;
        off++;
        if (off + scidLen > len) {
            return;
        }
        long scidOff = off;
        // negotiate_version writes the reply's DCID from its first argument:
        // RFC 9000 Section 17.2.1 - the reply echoes the client's SCID as the
        // DCID and the client's DCID as the SCID.
        long out = Ngtcp2Bindings.ngtcp2_negotiate_version(
                curPkt.asSlice(scidOff, scidLen), scidLen,
                curPkt.asSlice(dcidOff, dcidLen), dcidLen,
                sendBuf, sendBuf.byteSize());
        if (out > 0) {
            // Pin the reply's source to the address the datagram arrived on.
            // A wildcard/multi-homed bind otherwise lets the kernel pick a
            // different local address, which address-validating clients may
            // discard.
            int pktToLen = toLenOut.get(ValueLayout.JAVA_INT, 0);
            MemorySegment from = pktToLen > 0 ? saTo : MemorySegment.NULL;
            Ngtcp2Bindings.sendDatagram(socketFd, sendBuf, (int) out,
                    saFrom, Ngtcp2Bindings.sockaddrLength(saFrom),
                    from, scratchSend);
        }
    }


    /**
     * Upper bound on the pending-handshake queue. The default is a fixed
     * small bound, further capped by {@code maxConnections} when that is
     * non-negative (a negative value means unlimited, the Tomcat convention);
     * deployments facing handshake floods can set the
     * {@code org.apache.tomcat.util.net.quic.ngtcp2.pendingLimit} system
     * property to another fixed bound (a non-positive value keeps the
     * automatic bound).
     */
    private int pendingLimit() {
        // The system property is operator configuration that cannot change
        // without a restart in practice: resolve it once instead of doing a
        // Properties lookup (with its global lock) on every pending accept.
        Integer cached = pendingLimitOverride;
        if (cached == null) {
            cached = Integer.getInteger(
                    "org.apache.tomcat.util.net.quic.ngtcp2.pendingLimit", -1);
            pendingLimitOverride = cached;
        }
        int override = cached.intValue();
        if (override > 0) {
            return override;
        }
        // Bound the handshake queue independently of a large maxConnections:
        // every pending connection carries native TLS/QUIC state and would
        // otherwise make handshake processing and timer work scale with the
        // full connection limit. A negative maxConnections ("unlimited")
        // still gets the fixed handshake cap.
        long limit = maxConnections >= 0 ?
                Math.min((long) PENDING_LIMIT_FLOOR, (long) maxConnections) :
                PENDING_LIMIT_FLOOR;
        return (int) Math.max(1L, Math.min(Integer.MAX_VALUE, limit));
    }


    /**
     * Registers a connection ID generated by ngtcp2's callback so packets
     * addressed to it demultiplex to the right connection.
     */
    void registerCid(byte[] cid, Ngtcp2ConnectionWrapper conn) {
        if (cid.length > 0) {
            CidKey key = new CidKey(cid);
            Ngtcp2ConnectionWrapper existing = cidMap.putIfAbsent(key, conn);
            if (existing == null) {
                conn.addCid(key);
            } else if (existing != conn) {
                log.warn(sm.getString("ngtcp2Endpoint.cidCollision", key));
            }
        }
    }


    /**
     * Removes a connection ID retired by ngtcp2 from the demux map.
     */
    void removeCid(byte[] cid, Ngtcp2ConnectionWrapper conn) {
        if (cid.length > 0) {
            CidKey key = new CidKey(cid);
            if (cidMap.remove(key, conn)) {
                conn.removeCid(key);
            }
        }
    }


    /*
     * Parses the peer address from the last-received datagram (saFrom),
     * creates the ngtcp2 connection for a new Initial with a freshly minted
     * SCID, and registers it in the demux maps (SCID and ODCID keys).
     */
    private Ngtcp2ConnectionWrapper createConnection() {
        MemorySegment cfg = certManager.getConfig();
        if (cfg.equals(MemorySegment.NULL)) {
            if (log.isTraceEnabled()) {
                log.trace("createConnection: no config");
            }
            return null;
        }
        int peerLen = Ngtcp2Bindings.sockaddrLength(saFrom);
        if (peerLen <= 0) {
            if (log.isTraceEnabled()) {
                log.trace("createConnection: unknown peer family");
            }
            return null;
        }
        long dcidLen = hdrDcidLen.get(ValueLayout.JAVA_LONG, 0);
        InetSocketAddress local = Ngtcp2Bindings.readSockaddr(saTo,
                toLenOut.get(ValueLayout.JAVA_INT, 0));
        if (local == null) {
            local = bindAddress;
        }
        // local already degenerated to bindAddress above when the received
        // destination sockaddr was absent or unparseable, so one fill covers
        // both cases.
        MemorySegment connPtr = acceptWithMintedScid(local, peerLen, cfg);
        if (connPtr.equals(MemorySegment.NULL)) {
            if (log.isTraceEnabled()) {
                log.trace("createConnection: ngtcp2_accept_custom returned NULL (dcidLen=" +
                        dcidLen + " peerLen=" + peerLen +
                        " cfg=0x" + Long.toHexString(cfg.address()) + ")");
            }
            return null;
        }
        // Defensively clear any per-connection certificate-manager state left
        // at this new connection SSL* address by a previous freed connection.
        MemorySegment connSsl = Ngtcp2Bindings.ngtcp2_conn_get_ssl(connPtr);
        if (connSsl != null && !connSsl.equals(MemorySegment.NULL)) {
            certManager.beginConnection(connSsl.address());
        }
        // The SCID minted by acceptWithMintedScid is the one registered
        // here (mintedScid is its buffer; CidKey copies it).
        CidKey scidKey = new CidKey(mintedScid, SERVER_CID_LEN);
        CidKey odcidKey = new CidKey(hdrDcid, (int) dcidLen);
        // Never shadow another connection's CID: fail closed by freeing the
        // freshly accepted native connection and dropping this datagram instead
        // of overwriting the demultiplexing map.
        boolean sameKey = odcidKey.equals(scidKey);
        if (cidMap.containsKey(scidKey) ||
                (!sameKey && cidMap.containsKey(odcidKey))) {
            log.warn(sm.getString("ngtcp2Endpoint.cidCollision",
                    cidMap.containsKey(scidKey) ? scidKey : odcidKey));
            rejectAcceptedConnection(connPtr);
            return null;
        }
        Ngtcp2ConnectionWrapper conn = new Ngtcp2ConnectionWrapper(connPtr,
                certManager.getForgetConnectionCallback());
        conn.setEndpoint(this);
        conn.setRemoteAddress(Ngtcp2Bindings.readSockaddr(saFrom, peerLen));
        conn.setLocalAddress(local);
        cidMap.put(scidKey, conn);
        conn.addCid(scidKey);
        if (sameKey) {
            conn.addCid(odcidKey);
            conn.setOriginalDcidKey(odcidKey);
        } else {
            Ngtcp2ConnectionWrapper existing = cidMap.putIfAbsent(odcidKey, conn);
            if (existing != null) {
                log.warn(sm.getString("ngtcp2Endpoint.cidCollision", odcidKey));
                cidMap.remove(scidKey, conn);
                conn.removeCid(scidKey);
                conn.freeConnOnce();
                return null;
            }
            conn.addCid(odcidKey);
            conn.setOriginalDcidKey(odcidKey);
        }
        pendingConns.put(conn.getConnAddress(), conn);
        // Schedule the pending-connection pass: it runs after deliverDatagram()
        // has fed the creating datagram, so the handshake response/SETTINGS
        // leave on this loop iteration.
        sweepPendingConns.add(conn);
        if (log.isDebugEnabled()) {
            log.debug("Created pending connection 0x" +
                    Long.toHexString(conn.getConnAddress()) + " from " +
                    conn.getRemoteAddress() + " scid=" + scidKey);
        }
        return conn;
    }


    /**
     * Frees a freshly accepted native connection that could not be registered
     * because its CID collided with an existing demux entry.
     */
    private void rejectAcceptedConnection(MemorySegment connPtr) {
        MemorySegment ssl = Ngtcp2Bindings.ngtcp2_conn_get_ssl(connPtr);
        if (ssl != null && !ssl.equals(MemorySegment.NULL)) {
            certManager.forgetConnection(ssl.address());
        }
        Ngtcp2Bindings.ngtcp2_conn_free(connPtr);
    }


    /**
     * Shared accept core of {@link #createConnection()} and
     * {@link #rejectIncoming(int)}: mints a random accept SCID into
     * {@code mintedScid}, fills {@code saBind} with the caller-chosen local
     * address, verifies both sockaddr pairs against the ngtcp2 contract and
     * runs {@code ngtcp2_accept_custom} with the client's DCID as the original
     * destination connection ID. The minted SCID stays in
     * {@code mintedScid} for the caller to register (createConnection) or
     * discard (rejectIncoming); both callers run on the poll thread, so the
     * shared buffers need no extra synchronisation.
     * <p>
     * The original destination connection ID is supplied through
     * {@code ngtcp2_accept_custom}'s {@code originalDcid} parameter and is
     * advertised as the {@code original_destination_connection_id} transport
     * parameter (with {@code original_dcid_present} set). The facade has no
     * separate Retry odcid argument: this endpoint does not implement Retry,
     * and a non-NULL Retry odcid would make ngtcp2 advertise
     * retry_source_connection_id and treat the connection as having answered a
     * Retry packet.
     *
     * @param local   The local address to advertise for the new connection
     *                (createConnection prefers the datagram's PKTINFO local
     *                address and falls back to bindAddress; rejectIncoming
     *                has no handshake state to pin and always uses
     *                bindAddress - the divergence is deliberate)
     * @param peerLen The peer sockaddr length (already validated as a
     *                known family by the caller)
     * @param cfg     The TLS config to accept with
     *
     * @return The raw connection pointer, or {@link MemorySegment#NULL} if
     *         ngtcp2_accept_custom refused the packet
     */
    private MemorySegment acceptWithMintedScid(InetSocketAddress local,
            int peerLen, MemorySegment cfg) {
        byte[] scid = new byte[SERVER_CID_LEN];
        cidRandom.nextBytes(scid);
        mintedScid.asByteBuffer().put(scid, 0, SERVER_CID_LEN);
        Ngtcp2Bindings.fillSockaddr(saBind, local);
        int localLen = Ngtcp2Bindings.sockaddrLength(saBind);
        // Boundary check against ngtcp2's assert-only address memcpy (see
        // the helper): an over-long length corrupts native memory, so the
        // pair is verified before the call rather than trusted.
        Ngtcp2Bindings.requireSockaddrContract(saBind, localLen);
        Ngtcp2Bindings.requireSockaddrContract(saFrom, peerLen);
        int dcidLen = (int) hdrDcidLen.get(ValueLayout.JAVA_LONG, 0);
        int scidLen = (int) hdrScidLen.get(ValueLayout.JAVA_LONG, 0);
        int version = hdrVersion.get(ValueLayout.JAVA_INT, 0);
        // Read the current protocol limits for every accept, not the values
        // captured at bind: the HTTP/3 protocol setters are mutable (JMX),
        // and acceptConnection() already reads the live maxConcurrentStreams
        // for its application-level state. A runtime increase must raise the
        // advertised transport limit for new connections. A decrease is not
        // advertised below the bind-time value: the lower application limit
        // is enforced by canAcceptStream(), and keeping the transport credit
        // at least at its original level lets a new client open requests that
        // the application may reject rather than blocking it below the
        // configured transport capacity.
        long maxStreams = serverMaxStreams;
        long idleTimeoutMs = serverIdleTimeoutMs;
        QuicProtocol protocol = getQuicProtocol();
        if (protocol != null) {
            maxStreams = Math.max(serverMaxStreams,
                    protocol.getMaxConcurrentStreams());
            idleTimeoutMs = protocol.getIdleTimeoutMs();
        }
        return Ngtcp2Bindings.ngtcp2_accept_custom(mintedScid, SERVER_CID_LEN,
                hdrDcid, dcidLen, hdrScid, scidLen, version,
                maxStreams, idleTimeoutMs,
                saBind, localLen, saFrom, peerLen, cfg);
    }


    /**
     * Records a hard socket send failure. Only a failure while the connection
     * is already closing may have dropped the generated CONNECTION_CLOSE, so
     * only then is close delivery marked failed; ordinary data-packet send
     * failures are left to QUIC loss recovery and must not poison close
     * delivery for a later close.
     *
     * @param conn The connection
     * @param err  The errno value
     */
    private void noteSendFailure(Ngtcp2ConnectionWrapper conn, int err) {
        if (conn.isClosing()) {
            conn.setCloseDeliveryFailed();
        }
        gateSendFailed(conn, err);
    }


    /**
     * Logs a hard sendmsg() failure at most once per
     * MAX_CONNECTIONS_LOG_INTERVAL_MS. The failure is peer-influenced (for
     * example a link-local source address the kernel cannot send to, or a
     * firewall REJECT on the response path) and fires once per generated
     * packet for the connection's lifetime, so an unthrottled WARN would be a
     * remotely-induced log flood. Only the diagnostic is throttled.
     *
     * @param conn the connection whose send failed (non-null)
     * @param err  the errno of the failed sendmsg()
     */
    private void gateSendFailed(Ngtcp2ConnectionWrapper conn, int err) {
        long now = monotonicMillis();
        if (now - lastSendFailedLogMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
            lastSendFailedLogMs = now;
            log.warn(sm.getString("ngtcp2Endpoint.sendFailed",
                    Long.toHexString(conn.getConnAddress()),
                    Ngtcp2Bindings.strerror(err)));
        }
    }


    /*
     * Bounds the expensive capacity/pause rejection path to
     * MAX_REJECTS_PER_SECOND. Poll thread only.
     */
    private boolean allowRejectIncoming() {
        long now = monotonicMillis();
        if (now - rejectWindowStartMs >= 1000) {
            rejectWindowStartMs = now;
            rejectWindowCount = 0;
        }
        if (rejectWindowCount >= MAX_REJECTS_PER_SECOND) {
            return false;
        }
        rejectWindowCount++;
        return true;
    }


    /*
     * Accept-and-reject path for capacity/pause: ngtcp2_accept_custom, feed the
     * triggering datagram, queue the rejection CONNECTION_CLOSE, transmit
     * it, free. The handshake cost was already paid by the peer; this is
     * the rejectIncomingConnection analogue, adapted to ngtcp2's
     * synchronous accept.
     * <p>
     * The triggering Initial has to be fed with ngtcp2_conn_recv() before
     * the close is queued, exactly as createConnection()/feedConnection()
     * feed accepted connections: a freshly accepted server connection has
     * not derived its Initial secrets (ngtcp2 derives them only while
     * parsing the first received Initial on the server side) and has
     * processed no packet, so ngtcp2_conn_close() marks it closed
     * outright ("close immediately if no packet was processed") and
     * ngtcp2_conn_send() then emits nothing for it - the refusal would be
     * a silent drop. Feeding the Initial first derives the secrets and
     * keeps the connection open through the queued close, so the refusal
     * CONNECTION_CLOSE is actually transmittable.
     * <p>
     * The close is deliberately a transport-level close (is_app=false) with
     * CONNECTION_REFUSED: the connection is freshly accepted and its
     * handshake is not established, and ngtcp2 silently rewrites an
     * application-level close on such a connection to a transport close
     * with code 0x0c (protocol violation), discarding the requested
     * application error code ({@code getConnectionRejectErrorCode()} cannot
     * reach the peer here). Requesting the transport close explicitly keeps
     * the emitted code intentional rather than an accident of ngtcp2's
     * internal fallback.
     */
    private void rejectIncoming(int len) {
        long now = monotonicMillis();
        if (paused) {
            if (now - lastPausedLogMs > MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                lastPausedLogMs = now;
                if (log.isDebugEnabled()) {
                    log.debug("Endpoint paused - rejecting incoming connection");
                }
            }
        } else if (now - lastMaxConnectionsLogMs > MAX_CONNECTIONS_LOG_INTERVAL_MS) {
            lastMaxConnectionsLogMs = now;
            log.warn(sm.getString("ngtcp2Endpoint.maxConnectionsReached",
                    String.valueOf(maxConnections)));
        }
        MemorySegment cfg = certManager.getConfig();
        if (cfg.equals(MemorySegment.NULL)) {
            return;
        }
        int peerLen = Ngtcp2Bindings.sockaddrLength(saFrom);
        if (peerLen <= 0) {
            return;
        }
        MemorySegment connPtr = acceptWithMintedScid(bindAddress, peerLen, cfg);
        if (connPtr.equals(MemorySegment.NULL)) {
            return;
        }
        try {
            // Feed the triggering datagram first (see the javadoc): without a
            // processed packet the close is never transmittable.
            int pktToLen = toLenOut.get(ValueLayout.JAVA_INT, 0);
            if (pktToLen > 0) {
                recvIntoConn(connPtr, len, saTo, pktToLen);
            } else {
                // The reject path always fills saBind with bindAddress (the
                // helper's local argument), so it is the fallback destination.
                recvIntoConn(connPtr, len, saBind,
                        Ngtcp2Bindings.sockaddrLength(saBind));
            }
            Ngtcp2Bindings.ngtcp2_conn_close(connPtr, false,
                    Ngtcp2Bindings.NGTCP2_TRANSPORT_CONNECTION_REFUSED,
                    MemorySegment.NULL, 0);
            sendLoop(null, connPtr, saFrom, peerLen);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection rejection", t) == null) {
                log.error(sm.getString("ngtcp2Endpoint.connectionError",
                        Long.toHexString(connPtr.address())), t);
            }
        } finally {
            try {
                MemorySegment ssl = Ngtcp2Bindings.ngtcp2_conn_get_ssl(connPtr);
                if (ssl != null && !ssl.equals(MemorySegment.NULL)) {
                    certManager.forgetConnection(ssl.address());
                }
            } finally {
                Ngtcp2Bindings.ngtcp2_conn_free(connPtr);
            }
        }
    }


    /*
     * ngtcp2_conn_recv() one datagram into a known connection, with local
     * error surfacing.
     */
    private void feedConnection(Ngtcp2ConnectionWrapper conn, int len) {
        int pktToLen = toLenOut.get(ValueLayout.JAVA_INT, 0);
        MemorySegment toSeg;
        int toLen;
        if (pktToLen > 0) {
            toSeg = saTo;
            toLen = pktToLen;
        } else {
            Ngtcp2Bindings.fillSockaddr(saBind, conn.getLocalAddress() != null
                    ? conn.getLocalAddress() : bindAddress);
            toSeg = saBind;
            toLen = Ngtcp2Bindings.sockaddrLength(saBind);
        }

        long rc = recvIntoConn(conn.getConn(), len, toSeg, toLen);
        if (rc >= 0) {
            // Successful input can recover a timer whose expiry previously
            // failed; let refreshTimerDeadline() use the native deadline
            // again.
            conn.setTimerFailed(false);
        } else if (rc == Ngtcp2Bindings.NGTCP2_ERR_CLOSING) {
            // RFC 9000 Section 10.2.1: the connection is in CLOSING after a
            // locally generated close; re-send the cached close in response to
            // this packet (rate-limited) instead of tearing the connection
            // down. It is reclaimed when the bounded closing window expires.
            retransmitClose(conn, len, saFrom,
                    Ngtcp2Bindings.sockaddrLength(saFrom), toSeg, toLen);
        } else if (rc != Ngtcp2Bindings.NGTCP2_ERR_DONE) {
            noteConnectionError(conn, rc, "recv");
        }
    }


    /*
     * ngtcp2_conn_recv() the datagram currently being delivered (curPkt,
     * with its peer address in saFrom) into a raw connection pointer, wiring the
     * recv_info struct from the received datagram's addresses. Shared by
     * feedConnection() and the rejectIncoming() feed so both present the
     * identical socket-address context to ngtcp2.
     */
    private long recvIntoConn(MemorySegment connPtr, int len,
            MemorySegment toSeg, int toLen) {
        int fromLen = Ngtcp2Bindings.sockaddrLength(saFrom);
        // Boundary check against ngtcp2's assert-only address memcpy (see the
        // helper): ngtcp2_conn_recv copies both recv_info addresses into
        // fixed-size buffers, so an over-long pair corrupts native memory
        // rather than erroring.
        Ngtcp2Bindings.requireSockaddrContract(saFrom, fromLen);
        Ngtcp2Bindings.requireSockaddrContract(toSeg, toLen);
        recvInfo.set(ValueLayout.ADDRESS, Ngtcp2Bindings.RECV_INFO_FROM, saFrom);
        recvInfo.set(ValueLayout.JAVA_INT, Ngtcp2Bindings.RECV_INFO_FROM_LEN, fromLen);
        recvInfo.set(ValueLayout.ADDRESS, Ngtcp2Bindings.RECV_INFO_TO, toSeg);
        recvInfo.set(ValueLayout.JAVA_INT, Ngtcp2Bindings.RECV_INFO_TO_LEN, toLen);
        return Ngtcp2Bindings.ngtcp2_conn_recv(connPtr, curPkt, len, recvInfo);
    }


    /**
     * Processes one established connection: stream sweeps, timers, protocol
     * data, the send flush and close detection.
     */
    private void processConnection(Ngtcp2ConnectionWrapper conn) {
        try {
            sweepReadable(conn);
            sweepWritable(conn);
            // Unconditional, not gated on is_timed_out(): that flag tracks the
            // idle timeout only, while on_timeout() also expires the draining
            // timer set on a received CONNECTION_CLOSE (ngtcp2's contract is
            // "call on_timeout whenever timeout_as_millis reports zero"; the
            // call is cheap and a no-op when no timer has elapsed).
            int timeoutRc = Ngtcp2Bindings.ngtcp2_conn_on_timeout(conn.getConn());
            if (timeoutRc != 0) {
                // A failed expiry must not be silently swallowed: run the
                // normal local-error path (CONNECTION_CLOSE or teardown) and
                // stop re-arming the broken timer at the 1 ms floor.
                conn.setTimerFailed(true);
                noteConnectionError(conn, timeoutRc, "timeout");
                if (conn.isClosed() || conn.isFreed()) {
                    if (!conn.isFreed()) {
                        detectClose(conn);
                    }
                    return;
                }
            }
            if (conn.isProtocolDataPending()) {
                flushProtocolData(conn);
            }
            // Reclaim closed server unidirectional streams before the send/
            // retry decision: their protocol callback can queue a
            // CONNECTION_CLOSE, which the flush below must transmit (and the
            // retry decision must see).
            handleClosedServerUniStreams(conn);
            if (conn.isFreed()) {
                return;
            }
            if (conn.isClosed()) {
                detectClose(conn);
                return;
            }
            boolean retry = flushSend(conn);
            if (retry || (!conn.isClosed() && !conn.isFreed() &&
                    Ngtcp2Bindings.ngtcp2_conn_has_pending_send(conn.getConn()))) {
                // Congestion or a temporarily empty packet budget can stop
                // the send pass before the queue drains. Keep a cheap retry
                // sweep armed so queued stream data (and especially the FIN)
                // cannot be stranded on a quiet connection.
                sweepRetryConns.add(conn);
            }
            detectClose(conn);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection sweep", t) == null) {
                log.warn(sm.getString("ngtcp2Endpoint.connectionError",
                        Long.toHexString(conn.getConnAddress())), t);
            }
        }
    }


    /*
     * Processes one pending (un-established) connection: its timer, send
     * flush, promotion when the handshake completed and teardown when it
     * closed or timed out before establishing. Runs only on the poll thread.
     */
    private void processPendingConnection(Ngtcp2ConnectionWrapper conn) {
        assertNativeAccess("processPendingConnection");
        long addr = conn.getConnAddress();
        if (!pendingConns.containsKey(addr)) {
            // Accepted by a racing delivery in the same iteration. The
            // membership check must precede the closed check: an accepted
            // wrapper is no longer pending, so a JVM-side closed flag on it
            // belongs to the established teardown path (active handlers,
            // stream shutdown and manager close), not to discardPending().
            if (conn.isClosed() || conn.isFreed()) {
                sweepConn(conn);
            }
            return;
        }
        if (conn.isClosed() || conn.isFreed()) {
            discardPending(conn);
            return;
        }
        try {
            // See processConnection(): unconditional covers draining.
            int timeoutRc = Ngtcp2Bindings.ngtcp2_conn_on_timeout(conn.getConn());
            if (timeoutRc != 0) {
                conn.setTimerFailed(true);
                noteConnectionError(conn, timeoutRc, "timeout");
                if (conn.isFreed()) {
                    return;
                }
                if (conn.isClosed()) {
                    discardPending(conn);
                    return;
                }
            }
            boolean retry = flushSend(conn);
            if (retry) {
                // The socket buffer filled before the handshake response
                // drained; keep the pending connection in the retry sweep so
                // it is not left waiting for an unrelated timer/datagram.
                sweepRetryConns.add(conn);
            }
            if (conn.isFreed()) {
                return;
            }
            // A locally generated close waits for sendLoop() to confirm the
            // packet reached the socket before the connection is reclaimed
            // (the same rule as detectClose()).
            if (Ngtcp2Bindings.ngtcp2_conn_is_closed(conn.getConn()) &&
                    !Ngtcp2Bindings.ngtcp2_conn_close_delivery_pending(
                            conn.getConn())) {
                discardPending(conn);
                return;
            }
            if (Ngtcp2Bindings.ngtcp2_conn_is_established(conn.getConn())) {
                acceptConnection(conn);
                if (!conn.isFreed() && !conn.isClosed()) {
                    // acceptConnection() registered the connection and
                    // queued its first server streams; drive its first pass
                    // now so the handshake response/SETTINGS leave the socket
                    // on this iteration.
                    sweepConn(conn);
                }
                return;
            }
            refreshTimerDeadline(conn);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("pending connection", t) == null &&
                    log.isDebugEnabled()) {
                log.debug("Error processing pending connection", t);
            }
        }
    }


    private void discardPending(Ngtcp2ConnectionWrapper conn) {
        pendingConns.remove(conn.getConnAddress(), conn);
        for (CidKey key : conn.getCids()) {
            cidMap.remove(key, conn);
        }
        conn.getCids().clear();
        conn.setClosed();
        conn.freeConnOnce();
    }


    // ------------------------------------- Connection accept

    /**
     * Promotes an established pending connection to service: reads ALPN and
     * SNI, gates on the served protocol, registers the protocol connection
     * manager and bootstraps the server unidirectional streams. Port of the
     * OpenSSL endpoint's handleIncomingConnection from the handshake-complete
     * point on. Runs once, on the poll thread.
     */
    private void acceptConnection(Ngtcp2ConnectionWrapper conn) {
        if (!pendingConns.remove(conn.getConnAddress(), conn)) {
            // Already accepted (or discarded) by a racing path.
            return;
        }
        try {
            QuicProtocol protocol = getQuicProtocol();
            if (protocol == null) {
                discardPending(conn);
                return;
            }
            String alpn = readAlpnProtocol(conn);
            conn.setNegotiatedProtocol(alpn);
            // Eagerly read (and cache) the SNI host name on the poll thread;
            // the wrapper's own read is the lazy fallback for worker threads.
            conn.getSniHostName();

            if (!isServedProtocol(alpn)) {
                logAlpnNotServed(conn, alpn);
                connections.put(conn.getConnAddress(), conn);
                failConnectionTransport(conn, NO_APPLICATION_PROTOCOL_ERROR,
                        "Negotiated application protocol is not served");
                // failConnectionTransport only queues the CONNECTION_CLOSE;
                // transmitting it needs a sweep of this connection. The
                // caller evaluated pendingConns.containsKey() as true before
                // this method removed the entry, so its "established"
                // else-branch (which would have marked the connection
                // touched) does not run, and the connection is otherwise
                // invisible to the work sets, the timer heap and the
                // flag-only close scan. Schedule the sweep explicitly so the
                // close leaves the socket this iteration (and close detection
                // reclaims the connection) instead of waiting for the peer's
                // next datagram or its own idle timeout - mirroring the
                // served path below.
                sweepTouchedConns.add(conn);
                return;
            }

            QuicConnectionManager connManager = protocol.createQuicConnectionManager();
            conn.setQuicConnectionManager(connManager);
            connManager.connectionOpen(conn);

            QuicConnectionManager.ConnectionState state = connManager.getState(conn);
            long configured = protocol.getMaxConcurrentStreams();
            // With ngtcp2 the advertised initial_max_streams_bidi IS the
            // configured value: the reconciliation degenerates to
            // set-if-configured (no mismatch warning needed, unlike OpenSSL).
            // A configured value of 0 or less means "use the transport
            // default"; ngtcp2's own default is zero streams (which would
            // advertise a limit of no bidirectional streams at all), so the
            // config build floors the advertised value to one — mirror the
            // same floor here to keep enforcement in step with what the peer
            // observes.
            if (state != null) {
                state.setMaxConcurrentStreams(Math.max(configured, 1));
            }

            connections.put(conn.getConnAddress(), conn);
            createServerUniStreams(conn);
            // The freshly established connection has server-uni stream
            // writes (SETTINGS etc.) and possibly the first request already
            // buffered: schedule its sweep for this iteration (and its first
            // timer-heap entry via the sweep's refresh).
            sweepTouchedConns.add(conn);
            if (log.isDebugEnabled()) {
                log.debug("Accepted connection 0x" +
                        Long.toHexString(conn.getConnAddress()) +
                        " alpn=" + sanitizeLogText(alpn) + " from " +
                        conn.getRemoteAddress());
            }
        } catch (Throwable t) {
            // The connection was already removed from pendingConns, so a
            // setup failure would otherwise leave it reachable only through
            // cidMap and the static binding state - never swept, never freed.
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection accept", t) == null) {
                log.error(sm.getString("ngtcp2Endpoint.acceptConnectionError",
                        Long.toHexString(conn.getConnAddress())), t);
            }
            if (!conn.isFreed()) {
                teardownConnection(conn);
            }
        }
    }


    private boolean isServedProtocol(String negotiated) {
        QuicProtocol protocol = getQuicProtocol();
        return protocol != null && protocol.isServedIdentifier(negotiated);
    }


    /*
     * ALPN gate before any stream data is dispatched (port of the OpenSSL
     * ensureServedProtocol): the protocol is read at accept, so this is a
     * cheap re-check for connections accepted before the field was set.
     */
    private boolean ensureServedProtocol(Ngtcp2ConnectionWrapper conn) {
        if (conn == null || conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            return false;
        }
        if (conn.getNegotiatedProtocol() == null) {
            String alpn = readAlpnProtocol(conn);
            if (alpn != null) {
                conn.setNegotiatedProtocol(alpn);
            }
        }
        if (isServedProtocol(conn.getNegotiatedProtocol())) {
            return true;
        }
        logAlpnNotServed(conn, conn.getNegotiatedProtocol());
        failConnectionTransport(conn, NO_APPLICATION_PROTOCOL_ERROR,
                "Negotiated application protocol is not served");
        return false;
    }


    /**
     * Rate-limits the attacker-influenced ALPN-not-served warning. The
     * connection is rejected either way; only the log rate is bounded.
     */
    private void logAlpnNotServed(Ngtcp2ConnectionWrapper conn, String alpn) {
        long now = monotonicMillis();
        if (now - lastAlpnNotServedLogMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
            lastAlpnNotServedLogMs = now;
            log.warn(sm.getString("ngtcp2Endpoint.alpnNotServed",
                    Long.toHexString(conn.getConnAddress()), sanitizeLogText(alpn)));
        } else if (log.isDebugEnabled()) {
            log.debug(sm.getString("ngtcp2Endpoint.alpnNotServed",
                    Long.toHexString(conn.getConnAddress()), sanitizeLogText(alpn)));
        }
    }


    /**
     * Replaces non-printable characters in peer-controlled log text (ALPN
     * bytes, CONNECTION_CLOSE reason phrases) so a peer cannot forge log lines
     * or inject terminal control sequences.
     *
     * @param text The text to sanitize; may be {@code null}
     *
     * @return A single-line printable representation
     */
    private static String sanitizeLogText(String text) {
        if (text == null) {
            return "null";
        }
        StringBuilder result = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            result.append(c >= 0x20 && c < 0x7F ? c : '?');
        }
        return result.toString();
    }


    private String readAlpnProtocol(Ngtcp2ConnectionWrapper conn) {
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment out = localArena.allocate(ValueLayout.ADDRESS);
            MemorySegment outLen = localArena.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
            outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
            Ngtcp2Bindings.ngtcp2_conn_application_proto(conn.getConn(), out, outLen);
            MemorySegment data = out.get(ValueLayout.ADDRESS, 0);
            long len = outLen.get(ValueLayout.JAVA_LONG, 0);
            if (data.equals(MemorySegment.NULL) || len <= 0 || len > 65535) {
                return null;
            }
            byte[] bytes = data.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
            return new String(bytes, java.nio.charset.StandardCharsets.US_ASCII);
        }
    }


    // ------------------------------------- Stream sweeps

    /**
     * Readable sweep: {@code ngtcp2_conn_stream_readable_next()} replaces
     * the OpenSSL poll-set R events. Client-initiated unidirectional streams
     * feed the protocol path; bidirectional streams get the request
     * dispatch.
     */
    private void sweepReadable(Ngtcp2ConnectionWrapper conn) {
        boolean exhausted = true;
        for (int guard = 0; guard < SWEEP_BUDGET; guard++) {
            long id = Ngtcp2Bindings.ngtcp2_conn_stream_readable_next(conn.getConn());
            if (id < 0) {
                exhausted = false;
                break;
            }
            if ((id & 0x02) != 0) {
                if ((id & 0x01) == 0) {
                    readUnidirectionalStream(conn, id);
                } else {
                    // A write-only server stream normally never becomes
                    // readable. If ngtcp2 still reports an edge, record it so
                    // the close is handled instead of silently consuming it.
                    conn.addClosedServerUniStream(id);
                }
            } else {
                processAcceptedBidi(conn, id);
            }
        }
        if (exhausted) {
            // The budget ran out with the readable set possibly non-empty.
            // Do not wait for an unrelated event: force another sweep of this
            // connection on the next iteration.
            sweepRetryConns.add(conn);
        }
        rearmPendingUniStreamDrains(conn);
        rearmReadWaiters(conn);
        rearmPendingReadDispatches(conn);
        rearmBufferedBidiReads(conn);
        rearmPendingRequestStreams(conn);
    }


    /*
     * Level-trigger replay for bidirectional streams that still have data
     * buffered after a bounded per-call drain. The readable edge is consumed
     * by the readable_next pop, and a handler that read its buffer full and
     * returned without latching async interest would otherwise wait for a new
     * network edge even though bytes are already available (a large ignored
     * pre-HEADERS frame is the common case). The processing claim prevents a
     * dispatch from racing the handler that is still running.
     */
    private void rearmBufferedBidiReads(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            // No new application read work after CONNECTION_CLOSE has been
            // queued; the teardown dispatches handle terminal read events.
            return;
        }
        // Scan every live stream. A fixed per-sweep budget that restarted
        // from the start of this (ConcurrentHashMap-ordered) map would
        // permanently starve streams beyond the budget once a connection has
        // more entries than the budget; the map holds only live streams
        // (closed binding states are reclaimed), so a full scan is also
        // bounded by the configured concurrent-stream limit.
        for (Ngtcp2StreamWrapper stream : conn.getStreams().values()) {
            long id = stream.getStreamId();
            if ((id & 0x03) != 0 || stream.isFreed() || stream.isDeregistered()) {
                continue;
            }
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper == null || wrapper.isClosed()) {
                continue;
            }
            boolean ready = wrapper.hasLocalReadReady() ||
                    Ngtcp2Bindings.ngtcp2_conn_stream_readable(conn.getConn(), id);
            if (!ready) {
                continue;
            }
            if (!stream.compareAndSetProcessing(false, true)) {
                // The claim holder may release without scheduling another
                // delivery; keep the connection in the retry sweep so this
                // already-buffered readable edge is replayed after release.
                sweepRetryConns.add(conn);
                continue;
            }
            dispatchToExecutor(wrapper, stream, SocketEvent.OPEN_READ, true);
        }
    }


    /*
     * Re-drives accepted bidirectional streams parked by processAcceptedBidi()
     * while the application protocol was not yet ready for request streams.
     * Their readable edge was consumed by the readable_next pop, so without
     * this replay the request would wait for a later packet. Keeps the retry
     * set armed while the protocol setup completes.
     */
    private void rearmPendingRequestStreams(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        Set<Long> pending = conn.getPendingRequestStreamIds();
        if (pending.isEmpty()) {
            return;
        }
        if (conn.isClosing()) {
            // No parked request stream can be dispatched after CONNECTION_CLOSE
            // has been queued.
            pending.clear();
            return;
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null ||
                !connManager.isReadyForRequestStreams(conn)) {
            // The parked requests are replayed when the protocol readiness
            // transition is observed (server-uni stream creation, a client
            // stream event): do not keep the poll loop at the service cadence
            // while the peer has not yet made the protocol ready.
            return;
        }
        Iterator<Long> iterator = pending.iterator();
        while (iterator.hasNext()) {
            long streamId = iterator.next().longValue();
            iterator.remove();
            processAcceptedBidi(conn, streamId);
            if (conn.isClosed() || conn.isFreed()) {
                return;
            }
        }
    }


    /*
     * Level-trigger re-drain for client unidirectional streams, the uni-side
     * counterpart of rearmReadWaiters/rearmPendingReadDispatches. The
     * readable_next pop consumed the edge and ngtcp2 only re-inserts the
     * stream when new data is buffered, so a stream left readable level-wise
     * by the bounded per-call drain would strand its tail (including the FIN
     * and the terminal handling that rides on it) until unrelated traffic
     * happened to re-fire the edge. Re-drain every tracked stream ngtcp2
     * still reports readable; readUnidirectionalStream re-tracks it if the
     * budget runs out again and clears it once drained or terminal.
     */
    private void rearmPendingUniStreamDrains(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        Set<Ngtcp2StreamWrapper> pending = conn.getPendingUniStreamDrains();
        if (pending.isEmpty()) {
            return;
        }
        if (conn.isClosing()) {
            // No further client-uni data is fed to the protocol after
            // CONNECTION_CLOSE has been queued.
            pending.clear();
            return;
        }
        Iterator<Ngtcp2StreamWrapper> iterator = pending.iterator();
        while (iterator.hasNext()) {
            Ngtcp2StreamWrapper stream = iterator.next();
            if (stream.isDeregistered() || stream.isFreed()) {
                iterator.remove();
                continue;
            }
            if (!Ngtcp2Bindings.ngtcp2_conn_stream_readable(conn.getConn(),
                    stream.getStreamId())) {
                iterator.remove();
                continue;
            }
            readUnidirectionalStream(conn, stream.getStreamId());
        }
    }


    /*
     * Replay of OPEN_READ dispatches that the claim-retry budget dropped.
     * The readable edge was consumed by the readable_next pop before the
     * dispatch was scheduled, and re-registering read interest would not
     * recreate that specific OPEN_READ event, so a dropped event would
     * strand the buffered data on a quiet stream. Re-dispatch when the
     * processing claim has freed; keep the entry otherwise so a later sweep
     * retries. Terminal streams are evicted (their data no longer has a
     * consumer).
     */
    private void rearmPendingReadDispatches(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        Set<Ngtcp2StreamWrapper> pending = conn.getPendingReadDispatches();
        if (pending.isEmpty()) {
            return;
        }
        if (conn.isClosing()) {
            // No new OPEN_READ application dispatch after CONNECTION_CLOSE;
            // teardown will deliver terminal events to live wrappers.
            pending.clear();
            return;
        }
        Iterator<Ngtcp2StreamWrapper> iterator = pending.iterator();
        while (iterator.hasNext()) {
            Ngtcp2StreamWrapper stream = iterator.next();
            if (stream.isDeregistered() || stream.isFreed()) {
                iterator.remove();
                continue;
            }
            if (stream.isProcessing() ||
                    !stream.compareAndSetProcessing(false, true)) {
                // Claim still held: retry on a later sweep.
                continue;
            }
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper == null) {
                // The stream can never get a wrapper again (it was rejected
                // or its wrapper was detached); drop the pending entry so it
                // is not retried on every sweep.
                iterator.remove();
                stream.clearProcessing();
                wakeClaimWaiters(stream, conn);
                continue;
            }
            iterator.remove();
            if (log.isDebugEnabled()) {
                log.debug("Replaying OPEN_READ dispatch for stream " +
                        stream.getStreamId());
            }
            dispatchToExecutor(wrapper, stream, SocketEvent.OPEN_READ, true);
        }
    }


    /*
     * Level-trigger re-arm. The readable_next iterator is edge-driven: a
     * stream is reported when it transitions to readable. When a drain
     * stopped early (stream read buffer full, or the iterator popped the
     * stream before all buffered bytes were consumed) the remainder sits in
     * ngtcp2's buffer with no pending edge, and a worker parked in
     * awaitReadableData would never be signalled until some future packet
     * happened to re-fire the edge (or never, on a quiet stream). Re-signal
     * every bidirectional stream that ngtcp2 reports readable level-wise
     * while a worker is parked on it. Signalling is a no-op cost when there
     * is no waiter.
     */
    private void rearmReadWaiters(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            // No new read dispatch after CONNECTION_CLOSE; teardown signals
            // parked readers with terminal stream/connection state.
            return;
        }
        // Walk the read re-arm index (the parked-reader work set) rather than
        // the live-stream map, so the sweep costs O(interest) not O(streams)
        // (see Ngtcp2ConnectionWrapper.readRearm). A registration that lands
        // after this view is taken is served by the next iteration's walk (the
        // stream is indexed before the waiter parks and the pump kicks the
        // loop), so the guard bounds latency to one iteration rather than
        // losing the signal.
        if (!conn.hasReadRearm()) {
            return;
        }
        for (Ngtcp2StreamWrapper stream : conn.readRearmStreams()) {
            long id = stream.getStreamId();
            // Client-initiated unidirectional streams are processed on the
            // poll thread itself; only bidirectional request streams park
            // workers.
            if ((id & 0x02) != 0) {
                continue;
            }
            if (stream.isDeregistered() || stream.isFreed()) {
                continue;
            }
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper != null && wrapper.hasReadWaiter() &&
                    (wrapper.hasLocalReadReady() ||
                            Ngtcp2Bindings.ngtcp2_conn_stream_readable(
                                    conn.getConn(), id))) {
                wrapper.signalReadWaiter();
            }
        }

        // Async read listeners: a bounded read that left data buffered
        // latches read interest; deliver another OPEN_READ while the stream
        // remains readable and the processing claim is free.
        for (Ngtcp2StreamWrapper stream : conn.readInterestRearmStreams()) {
            if (stream.isDeregistered() || stream.isFreed()) {
                conn.removeReadInterestRearm(stream);
                continue;
            }
            if (!stream.hasReadInterest()) {
                conn.removeReadInterestRearm(stream);
                continue;
            }
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper == null || wrapper.isClosed()) {
                conn.removeReadInterestRearm(stream);
                continue;
            }
            boolean ready = wrapper.hasLocalReadReady() ||
                    Ngtcp2Bindings.ngtcp2_conn_stream_readable(conn.getConn(),
                            stream.getStreamId());
            if (!ready) {
                continue;
            }
            if (!stream.compareAndSetProcessing(false, true)) {
                // The claim holder may release without re-arming this async
                // read interest; retry the delivery on a later sweep.
                sweepRetryConns.add(conn);
                continue;
            }
            stream.clearReadInterest();
            conn.removeReadInterestRearm(stream);
            dispatchToExecutor(wrapper, stream, SocketEvent.OPEN_READ, true);
        }

    }


    /**
     * Writable sweep: buffered server-uni writes get their retry from the
     * per-iteration flush below; bidi wrappers with parked write waiters or
     * latched write interest are served by the level-triggered re-arm.
     */
    private void sweepWritable(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosing()) {
            // No new stream write work after CONNECTION_CLOSE has been
            // queued; the close/finish send paths still run from
            // processConnection().
            return;
        }
        // Server unidirectional streams with buffered data (SETTINGS, GOAWAY,
        // QPACK instructions): retry on every pass; a RETRY that finds no
        // capacity costs one bounded attempt (no spin: writes only become
        // possible after input or time, which wake the loop).
        for (Ngtcp2StreamWrapper stream : conn.getServerUniStreams()) {
            ByteBuffer writeBuf = stream.getWriteBuffer();
            if (writeBuf != null && writeBuf.hasRemaining()) {
                flushServerUniStreamWrite(conn, stream);
            }
        }
        // The level-triggered re-arm below walks only the streams that
        // actually have a parked writer or latched write interest. The
        // former edge-triggered writable_next loop walked every stream for
        // each result, which made a sweep O(streams^2) and dominated the
        // poll thread on wide connections.
        rearmWriteWaiters(conn);
        // Stream credit may have arrived since the previous pass, opening a
        // previously blocked server uni stream. Notify the protocol manager
        // only after its init bytes have been accepted, and let it request the
        // next sequential server stream.
        createServerUniStreams(conn);
    }


    /*
     * Deliver write-readiness for one bidirectional stream to whoever waits
     * for it: wake a worker parked in awaitWritable (a blocking write drains
     * itself; the opportunistic flush helps the would-block retry along) and,
     * for async write listeners, dispatch an OPEN_WRITE event so the protocol
     * path runs serviceWritePossible / onWritePossible (port of the OpenSSL
     * WRITABLE dispatchStreamEvent branch, which the ngtcp2 sweep replaces).
     * The write-interest latch is cleared when the dispatch claim is taken:
     * the handler re-arms it via doWrite() if its writes stall again, and a
     * busy claim keeps it set so the level re-arm retries the delivery.
     */
    private void notifyWriteReady(Ngtcp2SocketWrapper wrapper, Ngtcp2StreamWrapper stream) {
        if (wrapper.hasWriteWaiter()) {
            wrapper.signalWriteWaiter();
        }
        if (!wrapper.isClosed()) {
            try {
                wrapper.flushNonBlocking();
            } catch (IOException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Writable notify flush failed", e);
                }
            }
        }
        if (stream != null && !stream.isFreed() && !stream.isDeregistered() &&
                stream.hasWriteInterest()) {
            if (stream.compareAndSetProcessing(false, true)) {
                if (stream.clearWriteInterest()) {
                    // The true→false transition: match the registration the
                    // latch made in the connection's write re-arm index.
                    stream.getConnection().releaseWriteRearm(stream);
                }
                dispatchToExecutor(wrapper, stream, SocketEvent.OPEN_WRITE, true);
            } else {
                // The claim holder may release without redelivering this
                // latched write event; retry on a later sweep.
                sweepRetryConns.add(stream.getConnection());
            }
        }
    }


    /*
     * Level-trigger re-arm for writes, mirroring rearmReadWaiters. The
     * writable_next iterator is edge-driven, and ngtcp2 only pushes a stream
     * onto the writable queue on stream-level events (SSE, stream MAX_STREAMS
     * window opens): a connection-level MAX_DATA that frees tx credit fires
     * no edge at all, so neither a worker parked in awaitWritable nor an
     * async write listener waiting for its OPEN_WRITE event would ever hear
     * about the recovered capacity. Re-notify every bidirectional stream that
     * ngtcp2 reports writable level-wise (non-zero stream_capacity, which
     * accounts for both the stream and the connection window) while a worker
     * is parked with data buffered or an async write-interest latch is set.
     */
    private void rearmWriteWaiters(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            return;
        }
        // Walk the write re-arm index (the parked-writer + latched-interest
        // work set) rather than the live-stream map, so the sweep costs
        // O(interest) not O(streams) (see Ngtcp2ConnectionWrapper.writeRearm).
        // A registration that lands after this view is taken is served by the
        // next iteration's walk (the stream is indexed before the interest
        // becomes observable and the pump kicks the loop).
        if (!conn.hasWriteRearm()) {
            return;
        }
        for (Ngtcp2StreamWrapper stream : conn.writeRearmStreams().keySet()) {
            long id = stream.getStreamId();
            // Client-initiated unidirectional streams are written on the poll
            // thread itself; only bidirectional response streams park
            // workers or latch write interest.
            if ((id & 0x02) != 0) {
                continue;
            }
            if (stream.isDeregistered() || stream.isFreed()) {
                // A late registerWriteInterest() can add the entry after
                // setDeregistered() released it; nothing else ever clears it.
                conn.removeWriteRearm(stream);
                continue;
            }
            boolean latched = stream.hasWriteInterest();
            Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
            if (wrapper == null) {
                // setDeregistered() already cleared the back-pointer, so this
                // entry can never be served (and has no waiter to notify).
                conn.removeWriteRearm(stream);
                continue;
            }
            boolean parked = wrapper.hasWriteWaiter() && wrapper.hasBufferedWrites();
            if (!latched && !parked) {
                // Self-heal a stale entry left by the register/release race;
                // the quiche sibling removes it instead of keeping it forever.
                conn.removeWriteRearm(stream);
                continue;
            }
            long capacity = Ngtcp2Bindings.ngtcp2_conn_stream_capacity(conn.getConn(), id);
            if (capacity <= 0) {
                if (Ngtcp2Bindings.isTerminalWriteCapacity(capacity) ||
                        Ngtcp2Bindings.ngtcp2_conn_stream_write_terminal(
                                conn.getConn(), id)) {
                    // A peer STOP_SENDING/stream close makes the write side
                    // permanently unusable without producing a positive
                    // capacity. Waiting for capacity would park a blocking
                    // writer until its timeout and never deliver the
                    // terminal event to an async write listener.
                    notifyWriteTerminal(conn, wrapper, stream);
                }
                continue;
            }
            notifyWriteReady(wrapper, stream);
        }
    }


    /*
     * Delivers a terminal write state to a parked blocking writer and/or an
     * async write listener: wake the waiter and dispatch ERROR (the write can
     * never complete) instead of waiting for capacity that will never come.
     * The write-interest latch/rearm entry is released because no later write
     * notification is meaningful for this stream.
     */
    private void notifyWriteTerminal(Ngtcp2ConnectionWrapper conn,
            Ngtcp2SocketWrapper wrapper, Ngtcp2StreamWrapper stream) {
        if (wrapper.hasWriteWaiter()) {
            wrapper.signalWriteWaiter();
        }
        if (stream.clearWriteInterest()) {
            conn.releaseWriteRearm(stream);
        }
        conn.removeWriteRearm(stream);
        if (wrapper.isClosed() || stream.isFreed() || stream.isDeregistered()) {
            return;
        }
        if (stream.compareAndSetProcessing(false, true)) {
            dispatchToExecutor(wrapper, stream, SocketEvent.ERROR, true);
        } else {
            scheduleStreamDispatch(wrapper, stream, SocketEvent.ERROR, true);
        }
    }


    /**
     * Drains a client-initiated unidirectional stream into its read buffer
     * and feeds the protocol manager (port of the OpenSSL
     * readUnidirectionalStream/processUniStreamData/checkClientUniStreamClosed
     * trio). The sweep re-fires a stream while it still holds unread data:
     * {@code readable_next} only pops the transition edge, so the drain
     * re-checks ngtcp2's level-wise readable state after each
     * drain/process round and continues while it holds - bounded per call
     * by {@link #UNI_DRAIN_MAX_ROUNDS} and handed to the connection's
     * pending uni-stream drain set (see
     * {@link #rearmPendingUniStreamDrains}) when the budget runs out with
     * data still buffered.
     */
    private void readUnidirectionalStream(Ngtcp2ConnectionWrapper conn, long streamId) {
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null) {
            return;
        }
        if (conn.isClosing() || conn.isClosed() || conn.isFreed()) {
            // No further client-uni data is fed to the protocol after
            // CONNECTION_CLOSE has been queued.
            return;
        }
        int effectiveReadBufferSize = getReadBufferSize();
        Ngtcp2StreamWrapper stream = conn.getStreams().computeIfAbsent(
                Long.valueOf(streamId),
                id -> new Ngtcp2StreamWrapper(id.longValue(), conn,
                        ByteBuffer.allocate(Math.min(effectiveReadBufferSize,
                                UNI_INITIAL_READ_BUFFER_SIZE))));
        if (stream.isFreed()) {
            return;
        }
        // Whether the last protocol parse retained an incomplete frame/
        // instruction tail (position is nonzero after compact()).
        boolean retainedPartial = false;
        for (int round = 0; round < UNI_DRAIN_MAX_ROUNDS; round++) {
            if (conn.isClosing() || conn.isClosed() || conn.isFreed()) {
                // Processing in the previous round failed the connection; do
                // not feed more client-uni data after CONNECTION_CLOSE queued.
                return;
            }
            drainIntoStreamBuffer(conn, stream);

            ByteBuffer buffer = stream.getReadBuffer();
            // Remember whether the drain filled the buffer before the
            // protocol callback identifies the stream type. Growing before
            // the callback would let an unknown stream force a full-window
            // allocation before it is discarded.
            boolean fullBeforeProcess = buffer.position() == buffer.capacity();
            int avail = buffer.position();
            if (avail > 0) {
                buffer.flip();
                try {
                    connManager.processClientUniStreamData(conn, streamId, buffer);
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    // The buffer is in read mode on entry to the protocol
                    // callback. Restore put mode before failing the connection
                    // so a later sweep that still sees this stream cannot
                    // misinterpret the flipped state.
                    buffer.compact();
                    buffer.limit(buffer.capacity());
                    long code = connManager.getProtocolErrorCode(t);
                    if (code == 0) {
                        code = getDefaultStreamErrorCode();
                    }
                    conn.getPendingUniStreamDrains().remove(stream);
                    failConnection(conn, code, t.toString());
                    return;
                }
                // Restore put mode, retaining the unconsumed tail. The
                // compact MUST happen while the limit is still the flipped
                // read limit: compact copies [position, limit), so widening
                // the limit first would retain the stale buffer tail.
                buffer.compact();
                buffer.limit(buffer.capacity());
                if (connManager.isClientUniStreamDiscarded(conn, streamId) &&
                        buffer.position() == 0 &&
                        buffer.capacity() > UNI_INITIAL_READ_BUFFER_SIZE) {
                    stream.shrinkReadBuffer(UNI_INITIAL_READ_BUFFER_SIZE);
                    buffer = stream.getReadBuffer();
                }
                // Identified control/QPACK streams need the full configured
                // re-assembly window before the protocol inspects a full
                // buffer. Grow only after identification and only when this
                // round filled the buffer; discarded unknown streams stay on
                // the small initial buffer.
                if (!connManager.isClientUniStreamDiscarded(conn, streamId) &&
                        fullBeforeProcess &&
                        buffer.capacity() < effectiveReadBufferSize) {
                    stream.growReadBuffer(effectiveReadBufferSize);
                    buffer = stream.getReadBuffer();
                }
                retainedPartial = buffer.position() > 0;
                // The protocol data the processing queued (QPACK decoder
                // instructions) must reach the peer.
                flushProtocolData(conn);
                // Processing may have advanced the protocol state enough for
                // the next server stream (HTTP/3: QPACK streams after
                // SETTINGS).
                createServerUniStreams(conn);
                if (buffer.position() == buffer.capacity()) {
                    // The protocol consumed nothing and the buffer is full:
                    // no further progress is possible until it can, and new
                    // data re-fires the edge for another attempt.
                    break;
                }
            }
            if (!Ngtcp2Bindings.ngtcp2_conn_stream_readable(conn.getConn(), streamId)) {
                break;
            }
        }

        // RESET_LOCAL is not a terminal state for ngtcp2 client uni streams:
        // ngtcp2 never sets it on the read side of a client-initiated stream
        // (they cannot be locally stopped), so only FIN and peer reset apply.
        boolean terminal = stream.isFinReceived() ||
                stream.getReadState() == QuicStream.ReadState.RESET_REMOTE;
        if (terminal) {
            QuicConnectionManager.ConnectionState state = connManager.getState(conn);
            if (state != null && state.isCriticalClientUniStream(streamId)) {
                long errorCode = state.getClosedCriticalStreamErrorCode();
                // Only a clean FIN can make retained bytes a truncated-final-
                // frame error (RFC 9114 Section 7.1). An abrupt reset may
                // occur anywhere in a frame and must fall through to the
                // critical-stream closure error.
                long truncatedCode = connManager.getTruncatedClientUniStreamErrorCode(
                        conn, streamId, retainedPartial,
                        stream.getReadState() == QuicStream.ReadState.FINISHED);
                if (truncatedCode != 0) {
                    // RFC 9114 Section 7.1: a control stream terminating
                    // cleanly inside a frame is H3_FRAME_ERROR. QPACK stream
                    // closure returns 0 and falls through to the
                    // H3_CLOSED_CRITICAL_STREAM required by RFC 9204
                    // Section 4.2.
                    errorCode = truncatedCode;
                }
                failConnection(conn, errorCode,
                        truncatedCode != 0
                                ? "Truncated critical client unidirectional stream"
                                : "Critical client unidirectional stream closed");
            } else if (state != null) {
                state.clientUniStreamClosed(streamId);
            }
            conn.getStreams().remove(Long.valueOf(streamId));
            conn.getPendingUniStreamDrains().remove(stream);
            stream.setDeregistered();
            // The terminal stream has no consumer left; release the binding's
            // copied receive data and StreamState.
            Ngtcp2Bindings.ngtcp2_conn_discard_stream(conn.getConn(), streamId);
        } else if (Ngtcp2Bindings.ngtcp2_conn_stream_readable(conn.getConn(), streamId)) {
            // The drain budget ran out (or the buffer refilled without
            // protocol consumption) while ngtcp2 still buffers data. The
            // readable_next pop consumed the edge and only new datagrams
            // re-fire it, so track the stream for the next sweep's level
            // re-drain instead of stranding the tail on a quiet stream.
            conn.getPendingUniStreamDrains().add(stream);
            sweepRetryConns.add(conn);
        } else {
            conn.getPendingUniStreamDrains().remove(stream);
        }
    }


    /**
     * Handles a readable bidirectional (request) stream: ALPN gate, stream
     * limit gate, wrapper pair creation, prefetch, and dispatch to the
     * executor (or a read-waiter signal when a handler owns the stream).
     * Port of the OpenSSL processAcceptedStream/dispatchStreamEvent path.
     */
    private void processAcceptedBidi(Ngtcp2ConnectionWrapper conn, long streamId) {
        // Remove any parked request-stream marker before dispatching. The
        // protocol readiness may have changed since the marker was added, and
        // rearmPendingRequestStreams() would otherwise replay this same edge
        // after the direct call already processed it.
        conn.getPendingRequestStreamIds().remove(Long.valueOf(streamId));
        if (conn.isClosing()) {
            // A connection-level error has already queued CONNECTION_CLOSE;
            // do not start new application work in this readable sweep.
            return;
        }
        if (!ensureServedProtocol(conn)) {
            return;
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null) {
            log.trace("processAcceptedBidi: no connManager");
            return;
        }
        QuicConnectionManager.ConnectionState state = connManager.getState(conn);
        if (state == null) {
            log.trace("processAcceptedBidi: no state");
            return;
        }
        if (!connManager.isReadyForRequestStreams(conn)) {
            // The readable edge is already popped from ngtcp2's queue; park
            // the stream ID so rearmPendingRequestStreams() can re-drive it
            // once the protocol's connection setup is ready.
            conn.getPendingRequestStreamIds().add(Long.valueOf(streamId));
            sweepRetryConns.add(conn);
            if (log.isDebugEnabled()) {
                log.debug("Bidirectional stream " + streamId +
                        " parked until the protocol is ready for request streams");
            }
            return;
        }

        boolean known = conn.getStreams().containsKey(Long.valueOf(streamId));
        boolean lateDuplicate = !known &&
                (conn.isDiscardedBidiStream(streamId) ||
                        Ngtcp2Bindings.ngtcp2_conn_stream_discarded(
                                conn.getConn(), streamId));
        if (!known && !lateDuplicate && !state.canAcceptStream(streamId)) {
            // Concurrent stream limit: reject this stream (RFC 9114
            // H3_REQUEST_REJECTED - retryable, before processing began). The
            // READ shutdown below makes the rejection terminal, so a client
            // that keeps opening fresh stream IDs can force one reset per
            // stream. Send the GOAWAY only until one has actually been sent:
            // repeating it for every fresh rejection merely appends identical
            // frames to the control-stream write buffer and can grow unbounded
            // when that stream is flow-control blocked or the peer advertises
            // no server uni-stream limit. The single-slot cache keeps a repeat
            // of the most recent rejection quiet defensively.
            if (streamId != conn.getLastRejectedStreamId()) {
                conn.setLastRejectedStreamId(streamId);
                conn.recordDiscardedBidiStream(streamId);
                if (state.getLastSentGoawayId() < 0) {
                    sendStreamLimitNotification(connManager, state);
                }
                if (Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                        streamId, Ngtcp2Bindings.NGTCP2_SHUTDOWN_WRITE,
                        getStreamRejectErrorCode()) ==
                        Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                    // A binding invocation failure is not a stream-protocol
                    // outcome: fail the native generation closed like every
                    // other shutdown call site instead of continuing as if the
                    // reset had been sent.
                    recordFatalBindingFailure("stream reject",
                            new BindingFailureError(
                                    "ngtcp2_conn_stream_shutdown binding failure"));
                }
                // Shutdown the read direction too: without it the client's
                // continued sending keeps re-firing the readable edge for a
                // stream that nothing will ever own, and every edge repeats
                // the GOAWAY/reset once the single-slot cache below is
                // overwritten by another rejected ID. The READ shutdown
                // drops the buffered data, removes the stream from ngtcp2's
                // readable set and keeps it permanently non-readable, and
                // sends STOP_SENDING so the client stops writing.
                if (Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                        streamId, Ngtcp2Bindings.NGTCP2_SHUTDOWN_READ,
                        getStreamRejectErrorCode()) ==
                        Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                    recordFatalBindingFailure("stream reject read",
                            new BindingFailureError(
                                    "ngtcp2_conn_stream_shutdown binding failure"));
                }
                // The abandoned stream owes the protocol its abandonment
                // bookkeeping (for HTTP/3: a QPACK Stream Cancellation,
                // RFC 9204 Section 2.2.2.2) even though no processor ever
                // read a byte of it.
                connManager.noteStreamRejected(conn, streamId);
                // No wrapper is ever created for a rejected stream, so the
                // binding's copied receive data has no consumer.
                Ngtcp2Bindings.ngtcp2_conn_discard_stream(conn.getConn(),
                        streamId);
            }
            return;
        }

        Ngtcp2StreamWrapper stream = conn.getStreams().computeIfAbsent(
                Long.valueOf(streamId),
                id -> new Ngtcp2StreamWrapper(id.longValue(), conn,
                        ByteBuffer.allocate(STREAM_PRE_READ_BUFFER_SIZE)));
        if (lateDuplicate) {
            // A readable edge for a stream whose request already completed.
            // Mark it so the processor closes it as a duplicate instead of
            // treating an empty stream as a new request; it must not consume
            // an HTTP/3 active-stream slot either.
            stream.setLateDuplicate();
        }
        if (stream.isFreed() || stream.isDeregistered()) {
            return;
        }

        Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
        if (wrapper == null) {
            wrapper = new Ngtcp2SocketWrapper(stream, this);
            // Wire the connector-configured socket timeouts into the wrapper
            // so its blocking reads and writes honour them, as the NIO
            // endpoints do for their stream/socket wrappers.
            wrapper.setReadTimeout(getConnectionTimeout());
            wrapper.setWriteTimeout(getConnectionTimeout());
            // Back-pointer for the dispatch/sweep paths; it replaces the
            // former two-level (connection, stream) wrapper map.
            stream.setSocketWrapper(wrapper);
        }

        if (!known && !lateDuplicate) {
            state.incrementActiveStreams();
            stream.setCountedActiveStream();
            state.setLastProcessedStreamId(streamId);
        }

        // Prefetch so the handler sees the first bytes from the stream's read
        // buffer (parity with the OpenSSL read-immediately path) and - on
        // every readable edge - so the stream's terminal state (FIN observed,
        // or the one-shot ngtcp2 reset error) is captured on the poll thread
        // before the dispatch, not only when the handler eventually reads.
        drainIntoStreamBuffer(conn, stream);

        if (stream.compareAndSetProcessing(false, true)) {
            // Processing was just claimed by the compareAndSet above;
            // pass it on so dispatchToExecutor does not re-claim (and
            // fail its own claim, dropping the task).
            dispatchToExecutor(wrapper, stream, SocketEvent.OPEN_READ, true);
        } else if (wrapper.hasReadWaiter()) {
            wrapper.signalReadWaiter();
        } else {
            // The edge is consumed by the pop and the claim is busy (a
            // running dispatch): the event must not be dropped or an async
            // read waiting for its next OPEN_READ never hears about the
            // buffered data. Re-queue the delivery until the claim frees
            // (abandoning if the handler completes first - the running
            // dispatch drains the data itself and the stream is gone).
            scheduleStreamDispatch(wrapper, stream, SocketEvent.OPEN_READ, true);
        }
    }


    /*
     * Reads from a stream into its put-mode read buffer, up to the drain
     * bound. Stops on would-block, FIN or terminal state; the FIN/terminal
     * observation updates the stream's read state. Runs on the poll thread.
     */
    private void drainIntoStreamBuffer(Ngtcp2ConnectionWrapper conn,
            Ngtcp2StreamWrapper stream) {
        ByteBuffer buffer = stream.getReadBuffer();
        for (int attempt = 0; attempt < READ_DRAIN_MAX_ATTEMPTS; attempt++) {
            int pos = buffer.position();
            // The native read writes into the shared, fixed-size recvBuf, so
            // never ask ngtcp2 for more than that buffer can hold, even when a
            // stream buffer is larger (client unidirectional streams use the
            // configured readBufferSize, capped only by the application's
            // setting).
            int space = Math.min(buffer.capacity() - pos, (int) recvBuf.byteSize());
            if (space == 0) {
                return;
            }
            finFlag.set(ValueLayout.JAVA_BOOLEAN, 0, false);
            errCode.set(ValueLayout.JAVA_LONG, 0, 0L);
            long rc = Ngtcp2Bindings.ngtcp2_conn_stream_recv(conn.getConn(),
                    stream.getStreamId(), recvBuf, space, finFlag, errCode);
            if (rc > 0) {
                int n = (int) Math.min(rc, space);
                buffer.position(pos);
                buffer.put(recvBuf.asSlice(0, n).asByteBuffer());
                if (finFlag.get(ValueLayout.JAVA_BOOLEAN, 0)) {
                    stream.setFinReceived();
                    return;
                }
                continue;
            }
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_STREAM_RESET) {
                // Ngtcp2 surfaces a peer RESET_STREAM as this error exactly
                // once; every later read only reports the stream as finished.
                // Capture the terminal read state here or the drain would
                // silently swallow the reset and the aborted body would read
                // as a clean end of stream.
                stream.setReadState(QuicStream.ReadState.RESET_REMOTE);
                return;
            }
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                Throwable fatal = recordFatalBindingFailure("stream recv",
                        new BindingFailureError(
                                "ngtcp2_conn_stream_recv binding failure"));
                if (fatal != null) {
                    throw (Error) fatal;
                }
            }
            if (rc == 0 && finFlag.get(ValueLayout.JAVA_BOOLEAN, 0)) {
                stream.setFinReceived();
            }
            return;
        }
    }


    // ------------------------------------- Server unidirectional streams

    /**
     * Creates the server-initiated unidirectional streams the protocol
     * requests. The binding lazily opens a local unidirectional stream with
     * {@code ngtcp2_conn_open_uni_stream()}, so the wrapper is registered, its
     * initialization data is handed to ngtcp2, and the protocol manager is
     * notified only once the native stream is open and the init bytes have
     * been accepted. Later protocol indexes are not attempted while an
     * earlier stream is still blocked, because ngtcp2 allocates local
     * unidirectional stream IDs sequentially.
     */
    private void createServerUniStreams(Ngtcp2ConnectionWrapper conn) {
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null || conn.isClosed() || conn.isFreed() ||
                conn.isClosing()) {
            return;
        }
        int index;
        while ((index = connManager.nextServerUniStream(conn)) >= 0) {
            long streamId = 3 + 4L * index;
            Ngtcp2StreamWrapper existing = conn.getServerUniStream(index);
            if (existing != null) {
                if (existing.isServerUniCreationNotified()) {
                    // Already created and announced; a protocol manager that
                    // keeps handing out the same index would spin the loop.
                    break;
                }
                if (!ensureServerUniStreamReady(conn, existing)) {
                    break;
                }
                continue;
            }
            if (index > 0 && !areEarlierServerUniStreamsReady(conn, index)) {
                // Never open a later native stream before the preceding
                // server streams. ngtcp2 assigns local uni stream IDs in
                // order, so opening index N while index N-1 is unopened would
                // return index N-1's ID and trip the binding's ID check.
                break;
            }
            // Server-initiated unidirectional streams are write-only; do not
            // allocate a read buffer that is never used.
            Ngtcp2StreamWrapper stream = new Ngtcp2StreamWrapper(streamId, conn,
                    ByteBuffer.allocate(0));
            conn.registerServerUniStream(index, stream);
            conn.getStreams().put(Long.valueOf(streamId), stream);

            ByteBuffer initData = connManager.getServerUniStreamInitData(index);
            if (initData != null && initData.hasRemaining()) {
                byte[] data = new byte[initData.remaining()];
                initData.get(data);
                stream.setWriteBuffer(ByteBuffer.wrap(data));
                writeBufferedUniStream(conn, stream);
            }
            if (!ensureServerUniStreamReady(conn, stream)) {
                break;
            }
            if (log.isDebugEnabled()) {
                log.debug("Server unidirectional stream created: index=" + index +
                        " id=" + streamId);
            }
        }
    }


    /*
     * Makes sure the native local uni stream is open and the protocol manager
     * has been notified. Returns true when the stream is ready to be used by
     * the protocol (native open plus all initialization bytes accepted).
     * For a stream with no init data, a zero-length send is used to open the
     * native stream without queuing application bytes.
     */
    private boolean ensureServerUniStreamReady(Ngtcp2ConnectionWrapper conn,
            Ngtcp2StreamWrapper stream) {
        if (stream.isServerUniCreationNotified()) {
            return true;
        }
        if (stream.isFreed() || stream.isDeregistered()) {
            return false;
        }
        ByteBuffer writeBuf = stream.getWriteBuffer();
        if (writeBuf != null && writeBuf.hasRemaining()) {
            UniStreamWriteResult result = flushServerUniStreamWrite(conn, stream);
            if (result == UniStreamWriteResult.FAILED) {
                // The failed write cleared the buffer and reported the stream
                // closed; tombstone it so later sweeps do not re-probe it.
                stream.setDeregistered();
                stream.setFreed();
                return false;
            }
            writeBuf = stream.getWriteBuffer();
        }
        if (!Ngtcp2Bindings.ngtcp2_conn_stream_is_open(conn.getConn(),
                stream.getStreamId()) && (writeBuf == null || !writeBuf.hasRemaining())) {
            long rc = Ngtcp2Bindings.ngtcp2_conn_stream_send(conn.getConn(),
                    stream.getStreamId(), null, 0, 0, false);
            if (rc < 0) {
                if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                    recordFatalBindingFailure("server uni stream open",
                            new BindingFailureError(
                                    "ngtcp2_conn_stream_send binding failure"));
                }
                if (log.isDebugEnabled()) {
                    log.debug("Server unidirectional stream " +
                            stream.getStreamId() + " could not be opened: rc=" + rc);
                }
                return false;
            }
        }
        if (!Ngtcp2Bindings.ngtcp2_conn_stream_is_open(conn.getConn(),
                stream.getStreamId())) {
            return false;
        }
        writeBuf = stream.getWriteBuffer();
        if (writeBuf != null && writeBuf.hasRemaining()) {
            // The stream is open, but its SETTINGS/stream-type bytes are still
            // queued behind flow control. Do not tell the protocol it is
            // ready yet: HTTP/3 requires SETTINGS to be the first frame on the
            // control stream, and later server streams must not overtake it.
            return false;
        }
        long streamId = stream.getStreamId();
        if (streamId < 3 || (streamId & 0x03) != 3) {
            return false;
        }
        long index = (streamId - 3) / 4;
        if (index > Integer.MAX_VALUE) {
            return false;
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null) {
            return false;
        }
        connManager.serverUniStreamCreated(conn, (int) index, stream);
        stream.setServerUniCreationNotified();
        if (!conn.getPendingRequestStreamIds().isEmpty()) {
            // Protocol readiness transition: replay parked request streams on
            // the next sweep instead of polling them at the service cadence.
            sweepRetryConns.add(conn);
        }
        return true;
    }


    /*
     * Whether every lower server unidirectional stream index has already been
     * announced to the protocol manager. This keeps native stream ID
     * allocation order in step with the endpoint's assumed 3 + 4*index IDs.
     */
    private boolean areEarlierServerUniStreamsReady(Ngtcp2ConnectionWrapper conn,
            int index) {
        for (int i = 0; i < index; i++) {
            Ngtcp2StreamWrapper earlier = conn.getServerUniStream(i);
            if (earlier == null || !earlier.isServerUniCreationNotified()) {
                return false;
            }
        }
        return true;
    }


    /**
     * Buffered server-uni stream write, bounded retries (port of
     * writeBufferedUniStream). Capacity grows only with input or time, both
     * of which wake the loop, so leaving the data buffered for the next
     * sweep's retry is sufficient.
     *
     * @return the outcome of the last write attempt
     */
    private UniStreamWriteResult writeBufferedUniStream(Ngtcp2ConnectionWrapper conn,
            Ngtcp2StreamWrapper uniStream) {
        UniStreamWriteResult result = UniStreamWriteResult.RETRY;
        for (int retry = 0; retry < STREAM_WRITE_RETRY_ATTEMPTS; retry++) {
            result = flushServerUniStreamWrite(conn, uniStream);
            if (result != UniStreamWriteResult.RETRY) {
                break;
            }
        }
        return result;
    }


    /**
     * Outcome of one buffered server unidirectional stream write attempt.
     */
    private enum UniStreamWriteResult {
        /** Buffer fully delivered (or nothing was buffered). */
        DONE,
        /** Data remains buffered and the stream may still accept it. */
        RETRY,
        /**
         * The stream can no longer accept the data; the buffered write is
         * dropped so the per-iteration writable sweep does not re-attempt it
         * (and re-log the failure) until connection teardown.
         */
        FAILED
    }


    /**
     * Makes one attempt to flush the buffered protocol data (init bytes or a
     * stream limit notification) of a server-initiated unidirectional
     * stream. ngtcp2's partial-write feedback (accepted byte count +
     * stream_capacity) replaces the OpenSSL SSL_get_error dance.
     *
     * @return the outcome of the write attempt
     */
    private UniStreamWriteResult flushServerUniStreamWrite(Ngtcp2ConnectionWrapper conn,
            Ngtcp2StreamWrapper stream) {
        if (conn.isClosed() || conn.isFreed() || stream.isFreed()) {
            if (!conn.isClosed() && !conn.isFreed()) {
                notifyServerUniStreamClosed(conn, stream);
            }
            stream.setWriteBuffer(null);
            stream.setDeregistered();
            stream.setFreed();
            return UniStreamWriteResult.FAILED;
        }
        ByteBuffer writeBuf = stream.getWriteBuffer();
        if (writeBuf == null || !writeBuf.hasRemaining()) {
            return UniStreamWriteResult.DONE;
        }
        int remaining = writeBuf.remaining();
        byte[] data = new byte[remaining];
        // Anchor progress at the current position: a reset to 0 would
        // re-queue bytes a previous partial flush already delivered.
        int savedPos = writeBuf.position();
        writeBuf.get(data);
        writeBuf.position(savedPos);

        long capacity = Ngtcp2Bindings.ngtcp2_conn_stream_capacity(conn.getConn(),
                stream.getStreamId());
        if (Ngtcp2Bindings.isTerminalWriteCapacity(capacity)) {
            log.warn(sm.getString("ngtcp2Endpoint.serverUniStreamWriteFailed",
                    Long.valueOf(stream.getStreamId())) + " rc=" + capacity);
            stream.setWriteBuffer(null);
            notifyServerUniStreamClosed(conn, stream);
            stream.setDeregistered();
            stream.setFreed();
            return UniStreamWriteResult.FAILED;
        }
        if (Ngtcp2Bindings.isWriteBlockedCapacity(capacity)) {
            return UniStreamWriteResult.RETRY;
        }
        int toSend = data.length;
        if (capacity < toSend) {
            toSend = (int) capacity;
        }
        try {
            long written = Ngtcp2Bindings.ngtcp2_conn_stream_send(conn.getConn(),
                    stream.getStreamId(), data, 0, toSend, false);
            if (written > 0) {
                writeBuf.position(savedPos + (int) written);
                if (writeBuf.hasRemaining()) {
                    return UniStreamWriteResult.RETRY;
                }
                stream.setWriteBuffer(null);
                return UniStreamWriteResult.DONE;
            }
            if (written == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                recordFatalBindingFailure("server uni stream write",
                        new BindingFailureError("ngtcp2_conn_stream_send binding failure"));
                stream.setWriteBuffer(null);
                stream.setDeregistered();
                stream.setFreed();
                return UniStreamWriteResult.FAILED;
            }
            if (written == Ngtcp2Bindings.NGTCP2_ERR_STREAM_ID_BLOCKED) {
                // The peer has not granted another server-initiated uni
                // stream yet; it becomes writable again after MAX_STREAMS_UNI,
                // so keep the data buffered.
                return UniStreamWriteResult.RETRY;
            }
            if (written == 0 ||
                    !Ngtcp2Bindings.isTerminalStreamWriteError(written)) {
                // Temporary condition (flow control/empty budget): the
                // stream may accept the data later.
                return UniStreamWriteResult.RETRY;
            }
            log.warn(sm.getString("ngtcp2Endpoint.serverUniStreamWriteFailed",
                    Long.valueOf(stream.getStreamId())) + " rc=" + written);
            // The stream will never accept these bytes; drop the buffered
            // write so the writable sweep's per-iteration retry stops
            // re-attempting and re-warning on this failure.
            stream.setWriteBuffer(null);
            notifyServerUniStreamClosed(conn, stream);
            stream.setDeregistered();
            stream.setFreed();
            return UniStreamWriteResult.FAILED;
        } catch (RuntimeException e) {
            log.warn(sm.getString("ngtcp2Endpoint.serverUniStreamWriteFailed",
                    Long.valueOf(stream.getStreamId())), e);
            stream.setWriteBuffer(null);
            notifyServerUniStreamClosed(conn, stream);
            stream.setDeregistered();
            stream.setFreed();
            return UniStreamWriteResult.FAILED;
        }
    }


    /*
     * Reclaims the server-initiated unidirectional stream wrappers whose
     * native state closed (peer STOP_SENDING/reset or local reset). The
     * native stream_close callback only records the ID, because the callback
     * runs inside ngtcp2 and must not call back into the library. This runs
     * on the poll thread after the sweeps/flush: it drops the endpoint
     * wrapper and binding state and notifies the protocol manager, which
     * fails the connection for HTTP/3's critical control/QPACK streams.
     */
    private void handleClosedServerUniStreams(Ngtcp2ConnectionWrapper conn) {
        Set<Long> closed = conn.getClosedServerUniStreamIds();
        if (closed.isEmpty()) {
            return;
        }
        Iterator<Long> iterator = closed.iterator();
        while (iterator.hasNext()) {
            long streamId = iterator.next().longValue();
            iterator.remove();
            Ngtcp2StreamWrapper stream = conn.getStreams().remove(Long.valueOf(streamId));
            Ngtcp2Bindings.ngtcp2_conn_discard_stream(conn.getConn(), streamId);
            if (stream == null) {
                continue;
            }
            stream.setWriteBuffer(null);
            conn.removeServerUniStream(stream);
            stream.setDeregistered();
            stream.setFreed();
            notifyServerUniStreamClosed(conn, stream);
            if (conn.isClosed() || conn.isFreed()) {
                return;
            }
        }
    }


    private void notifyServerUniStreamClosed(Ngtcp2ConnectionWrapper conn,
            Ngtcp2StreamWrapper stream) {
        if (conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            return;
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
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
        connManager.serverUniStreamClosed(conn, (int) index);
    }


    /**
     * Sends the protocol's stream retirement notification (GOAWAY for
     * HTTP/3) on the primary server unidirectional stream (port of
     * sendStreamLimitNotification). If the frame cannot be written
     * immediately it stays buffered and the writable sweep retries it.
     */
    private void sendStreamLimitNotification(QuicConnectionManager connManager,
            QuicConnectionManager.ConnectionState state) {
        long previousGoawayId = -1L;
        boolean captured = false;
        try {
            Ngtcp2ConnectionWrapper conn = (Ngtcp2ConnectionWrapper) state.getConnection();
            Ngtcp2StreamWrapper primaryStream = conn.getServerUniStream(0);
            if (primaryStream == null) {
                return;
            }
            // getStreamLimitFrame records the identifier in the connection
            // state before returning the frame. Capture the previous value so a
            // notification that is dropped or fails to queue does not suppress
            // the next GOAWAY attempt.
            previousGoawayId = state.getLastSentGoawayId();
            captured = true;
            // getStreamLimitFrame derives the RFC 9114 Section 5.2
            // identifier from the last processed stream ID (a negative
            // one - no request stream ever accepted - becomes identifier
            // 0, "no streams processed") and clamps it against the
            // identifier of any GOAWAY previously sent on the connection.
            ByteBuffer limitFrame = connManager.getStreamLimitFrame(
                    state, state.getLastProcessedStreamId());
            byte[] data = new byte[limitFrame.remaining()];
            limitFrame.get(data);

            ByteBuffer existing = primaryStream.getWriteBuffer();
            if (existing != null && existing.hasRemaining()) {
                if (existing.remaining() + data.length >
                        MAX_CONTROL_STREAM_NOTIFICATION_BUFFER) {
                    // The control stream is not draining (typically because
                    // the peer did not grant server uni-stream flow control).
                    // Drop this notification rather than growing the buffer
                    // without bound; the connection is already being rejected
                    // and the stream reset still reaches the peer. The state
                    // update made by getStreamLimitFrame() would otherwise
                    // suppress every later GOAWAY on this connection.
                    state.setLastSentGoawayId(previousGoawayId);
                    if (log.isDebugEnabled()) {
                        log.debug("Dropping stream limit notification on 0x" +
                                Long.toHexString(conn.getConnAddress()) +
                                ": control-stream buffer would exceed " +
                                MAX_CONTROL_STREAM_NOTIFICATION_BUFFER + " bytes");
                    }
                    return;
                }
                ByteBuffer combined = ByteBuffer.allocate(existing.remaining() + data.length);
                combined.put(existing);
                combined.put(data);
                combined.flip();
                primaryStream.setWriteBuffer(combined);
            } else {
                primaryStream.setWriteBuffer(ByteBuffer.wrap(data));
            }
            UniStreamWriteResult result = writeBufferedUniStream(conn, primaryStream);
            if (result == UniStreamWriteResult.FAILED) {
                // The frame was removed from the stream buffer by the failed
                // write. Keep the previous identifier so a later refusal can
                // attempt a fresh notification.
                state.setLastSentGoawayId(previousGoawayId);
            }
            if (log.isDebugEnabled()) {
                log.debug("Stream limit notification " +
                        (result == UniStreamWriteResult.FAILED ? "failed" :
                                result == UniStreamWriteResult.RETRY ?
                                        "queued (retry pending)" : "sent") +
                        ", lastStreamId=" + state.getLastProcessedStreamId());
            }
        } catch (Throwable t) {
            if (captured) {
                state.setLastSentGoawayId(previousGoawayId);
            }
            Throwable fatal = recordFatalBindingFailure(
                    "stream limit notification", t);
            if (fatal != null) {
                throw (Error) fatal;
            }
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug("Error sending stream limit notification", t);
            }
        }
    }


    /**
     * Flushes any protocol data the connection manager has queued (QPACK
     * decoder instructions) onto its server unidirectional stream. Runs on
     * the poll thread during normal operation, and on the stop/shutdown thread
     * after the poll loop has stopped during shutdown cleanup (matching the
     * manager's {@code flushPendingProtocolData} contract).
     */
    private void flushProtocolData(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosing() || conn.isClosed() || conn.isFreed()) {
            // No new protocol data is flushed after CONNECTION_CLOSE has been
            // queued; the queued data can no longer reach the peer.
            setConnectionProtocolDataPending(conn, false);
            return;
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        if (connManager == null) {
            return;
        }
        try {
            connManager.flushPendingProtocolData(conn);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("protocol data flush", t) != null) {
                return;
            }
            long now = monotonicMillis();
            if (now - lastProtocolDataFlushWarnMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                lastProtocolDataFlushWarnMs = now;
                log.warn(sm.getString("ngtcp2Endpoint.protocolDataFlushError",
                        Long.toHexString(conn.getConnAddress())), t);
            } else if (log.isDebugEnabled()) {
                log.debug(sm.getString("ngtcp2Endpoint.protocolDataFlushError",
                        Long.toHexString(conn.getConnAddress())), t);
            }
            // The flush could not complete and may leave the protocol state
            // inconsistent. Clear the pending mark so the connection is not
            // swept forever, then fail it as the OpenSSL transport does; the
            // queued protocol data cannot be trusted after this failure.
            setConnectionProtocolDataPending(conn, false);
            if (!conn.isClosed() && !conn.isFreed()) {
                failConnection(conn, getDefaultStreamErrorCode(),
                        "Protocol data flush failed: " + t);
            }
        }
    }


    // ------------------------------------- Send flush

    /**
     * Runs one send pass for a connection from a poll-thread hop (used by
     * the socket wrapper after queueing a stream fin, so the fin reaches the
     * wire before the loop's next recv pass can process a peer ACK that would
     * make ngtcp2 collect the stream with the fin still queued).
     */
    void flushConnectionOnce(Ngtcp2ConnectionWrapper conn) {
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        boolean retry = flushSend(conn);
        if (!retry && !conn.isClosed() &&
                Ngtcp2Bindings.ngtcp2_conn_has_pending_send(conn.getConn())) {
            // A close/FIN flush can meet congestion (or a temporarily empty
            // packet budget) before the stream data leaves ngtcp2. There is
            // no network event guaranteed to re-drive it when the peer is
            // waiting for that very FIN, so keep the connection in the retry
            // sweep until the queue drains.
            retry = true;
        }
        if (retry) {
            sweepRetryConns.add(conn);
        }
    }


    /**
     * Transmits everything a connection has queued: {@code ngtcp2_conn_send}
     * until DONE, each packet sent with {@code sendmsg()} honouring the
     * destination (and, via the {@code IP_PKTINFO} cmsg, the source) that
     * ngtcp2 recorded in {@code ngtcp2_send_info} - which keeps client
     * migration send-correct without needing path-event handling.
     *
     * @return {@code true} when the socket buffer filled before the output
     *         drained: the remainder stays queued inside ngtcp2 with no
     *         ngtcp2-side re-drive, so the caller must schedule another
     *         sweep of this connection (the sweep retry set).
     */
    private boolean flushSend(Ngtcp2ConnectionWrapper conn) {
        int fallbackLen = 0;
        if (conn.getRemoteAddress() != null) {
            fallbackLen = Ngtcp2Bindings.fillSockaddr(saSendFallback, conn.getRemoteAddress());
        }
        return sendLoop(conn, conn.getConn(), saSendFallback, fallbackLen);
    }


    /**
     * Flushes a connection until ngtcp2 has no more output for this pass or
     * the deadline passes. A single {@link #flushSend(Ngtcp2ConnectionWrapper)}
     * call stops after its per-connection packet budget even when the pending
     * queue is empty, so shutdown paths must keep calling it until sendLoop
     * reports no pending output (or the deadline passes). The first flush is
     * always attempted, even when the deadline has already passed, allowing
     * callers to share a deadline without starving later connections. Runs on
     * the stop thread after the poll loop has stopped.
     *
     * @param conn         The connection to flush
     * @param deadlineNanos Absolute deadline from {@link System#nanoTime()}
     *
     * @return {@code true} when no output remains; {@code false} when the
     *         deadline passed, the connection was freed, or the caller was
     *         interrupted
     */
    private boolean flushSendDrain(Ngtcp2ConnectionWrapper conn,
            long deadlineNanos) {
        boolean retry = flushSend(conn);
        while (retry && !conn.isFreed() &&
                System.nanoTime() - deadlineNanos < 0) {
            try {
                Thread.sleep(1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (conn.isFreed()) {
                break;
            }
            retry = flushSend(conn);
        }
        return !retry;
    }


    /**
     * Re-sends the cached CONNECTION_CLOSE packet in response to a packet
     * received on a connection in CLOSING (RFC 9000 Section 10.2.1), using the
     * ngtcp2 reference server's close_wait_ anti-amplification accounting. The
     * cached bytes are queued on the connection's pending-send queue so an
     * EAGAIN is retried by the normal sweep and ordering is preserved.
     *
     * @param conn        The connection in CLOSING
     * @param receivedLen The size of the received datagram
     * @param to          The peer address of the received datagram
     * @param toLen       The peer address length
     * @param from        The local address of the received datagram
     * @param fromLen     The local address length
     */
    private void retransmitClose(Ngtcp2ConnectionWrapper conn, int receivedLen,
            MemorySegment to, int toLen, MemorySegment from, int fromLen) {
        byte[] closePacket = Ngtcp2Bindings.ngtcp2_conn_close_retransmit(
                conn.getConn(), receivedLen);
        if (closePacket == null) {
            return;
        }
        byte[] toBytes = new byte[toLen];
        MemorySegment.copy(to, ValueLayout.JAVA_BYTE, 0, toBytes, 0, toLen);
        byte[] fromBytes = null;
        if (from != null && fromLen > 0) {
            fromBytes = new byte[fromLen];
            MemorySegment.copy(from, ValueLayout.JAVA_BYTE, 0, fromBytes, 0, fromLen);
        }
        ArrayDeque<Ngtcp2ConnectionWrapper.PendingSend> pending = conn.pendingSends();
        pending.addLast(new Ngtcp2ConnectionWrapper.PendingSend(closePacket,
                toBytes, toLen, fromBytes));
        while (pending.size() > Ngtcp2ConnectionWrapper.MAX_PENDING_SENDS) {
            pending.pollFirst();
        }
        flushSend(conn);
    }


    /**
     * Core send loop for one connection (or a raw rejection connection,
     * {@code conn == null}): ngtcp2_conn_send until DONE, sending each
     * output datagram - batching runs of equal-size, same-destination
     * packets into one segmented sendmsg (one send syscall per batch) when
     * the kernel passed the UDP GSO probe, and parking a batch that met
     * EAGAIN whole on the connection's pending queue so nothing that left
     * ngtcp2's queue is silently lost and order survives.
     *
     * @param connPtr      the ngtcp2_conn pointer
     * @param fallbackTo   destination sockaddr to use when ngtcp2's
     *                     send_info carries none (peer address known from
     *                     the last received datagram), may be NULL with
     *                     length 0 when unknown
     */
    private boolean sendLoop(Ngtcp2ConnectionWrapper conn, MemorySegment connPtr,
            MemorySegment fallbackTo, int fallbackToLen) {
        boolean retry = sendLoop0(conn, connPtr, fallbackTo, fallbackToLen);
        if (conn != null && !retry && conn.pendingSends().isEmpty() &&
                !conn.isCloseDeliveryFailed()) {
            // Everything this pass pulled from ngtcp2, including a locally
            // generated CONNECTION_CLOSE parked by an earlier EAGAIN, has
            // been accepted by the socket. Only now may close detection
            // reclaim the connection (see ngtcp2_conn_close_delivery_pending).
            // A hard send error that dropped a packet leaves the failure flag
            // set so the close is never declared delivered.
            Ngtcp2Bindings.ngtcp2_conn_mark_close_delivered(connPtr);
        }
        return retry;
    }


    private boolean sendLoop0(Ngtcp2ConnectionWrapper conn, MemorySegment connPtr,
            MemorySegment fallbackTo, int fallbackToLen) {
        // Output-length invariant (checked against ngtcp2 1.16,
        // lib.rs send()): ngtcp2 clamps every packet to
        // min(out.len(), max_send_udp_payload_size), so clamping bufLen to
        // SEND_BUFFER_SIZE here makes NGTCP2_ERR_BUFFER_TOO_SHORT
        // structurally unreachable regardless of the ngtcp2 default or any
        // future max_send_udp_payload_size change - the effective per-packet
        // cap always stays within the staging slots without pinning the
        // config value.
        long maxSend = Ngtcp2Bindings.ngtcp2_conn_max_send_udp_payload_size(connPtr);
        int bufLen = (int) Math.max(1200, Math.min(SEND_BUFFER_SIZE, maxSend));

        // A batch that EAGAIN'd earlier is drained (as single datagrams, in
        // order) before anything new is pulled from ngtcp2: those packets
        // left ngtcp2's queue already, so anything newer must not overtake
        // them. The socket is just as likely full now as then - EAGAIN here
        // keeps the queue intact and asks for a retry sweep.
        ArrayDeque<Ngtcp2ConnectionWrapper.PendingSend> pending =
                conn == null ? null : conn.pendingSends();
        if (pending != null && !pending.isEmpty()) {
            int eintrRetries = 0;
            while (!pending.isEmpty()) {
                Ngtcp2ConnectionWrapper.PendingSend p = pending.peekFirst();
                MemorySegment data = batchSlots.asSlice(0, p.data.length);
                MemorySegment.copy(p.data, 0, data, ValueLayout.JAVA_BYTE, 0,
                        p.data.length);
                MemorySegment.copy(p.to, 0, drainTo, ValueLayout.JAVA_BYTE, 0,
                        p.to.length);
                MemorySegment pinFrom = null;
                if (p.from != null) {
                    MemorySegment.copy(p.from, 0, drainFrom, ValueLayout.JAVA_BYTE, 0,
                            p.from.length);
                    pinFrom = drainFrom;
                }
                long s = Ngtcp2Bindings.sendDatagram(socketFd, data, p.data.length,
                        drainTo, p.toLen, pinFrom, scratchSend);
                if (s >= 0) {
                    pending.pollFirst();
                    eintrRetries = 0;
                    continue;
                }
                int err = Ngtcp2Bindings.errno();
                if (err == Ngtcp2Bindings.EINTR) {
                    if (++eintrRetries >= 64) {
                        return true;
                    }
                    continue;
                }
                eintrRetries = 0;
                if (err == Ngtcp2Bindings.EAGAIN) {
                    return true;
                }
                if (conn != null) {
                    noteSendFailure(conn, err);
                } else if (log.isDebugEnabled()) {
                    log.debug("pending send failed: " + Ngtcp2Bindings.strerror(err));
                }
                pending.pollFirst();
            }
        }

        // carry: a packet already pulled from ngtcp2 that could not join the
        // batch being assembled (different destination, or larger than the
        // batch's segment size); it is parked in the staging slot after the
        // batch slots and becomes the next batch's head.
        boolean carry = false;
        int carryLen = 0;
        boolean retryNeeded = false;
        int packetBudget = 64;
        while (true) {
            if (--packetBudget < 0) {
                // Yield back to the poll loop so incoming ACKs/MAX_DATA are
                // processed and no single connection can monopolise the
                // transport thread with a large send burst. A carried packet
                // left ngtcp2's queue already, so park it before yielding.
                if (carry && pending != null) {
                    enqueuePendingCarry(pending, carryLen, fallbackTo, fallbackToLen);
                }
                return true;
            }
            int n0;
            if (carry) {
                MemorySegment.copy(batchSlots, (long) GSO_MAX_BATCH * SEND_BUFFER_SIZE,
                        batchSlots, 0, carryLen);
                MemorySegment.copy(sendInfoK, 0, sendInfo, 0,
                        Ngtcp2Bindings.SEND_INFO_SIZE);
                n0 = carryLen;
                carry = false;
            } else {
                long n = Ngtcp2Bindings.ngtcp2_conn_send(connPtr,
                        batchSlots.asSlice(0, bufLen), bufLen, sendInfo);
                if (n == Ngtcp2Bindings.NGTCP2_ERR_DONE) {
                    break;
                }
                if (n < 0) {
                    // Defensive: BUFFER_TOO_SHORT cannot occur while the bufLen
                    // invariant above holds; any other negative is terminal for
                    // this pass. The binding already recorded a non-DONE error
                    // in the connection's local-error state, so report it
                    // through the same path as receive failures instead of
                    // silently retrying forever.
                    if (conn != null) {
                        noteConnectionError(conn, n, "send");
                    } else if (log.isDebugEnabled()) {
                        log.debug("ngtcp2_conn_send error " + n);
                    }
                    break;
                }
                n0 = (int) n;
            }
            int toLen = sendInfo.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_TO_LEN);
            MemorySegment to;
            int useLen;
            if (toLen > 0) {
                to = sendInfo.asSlice(Ngtcp2Bindings.SEND_INFO_TO,
                        Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
                useLen = toLen;
            } else if (fallbackToLen > 0) {
                to = fallbackTo;
                useLen = fallbackToLen;
            } else {
                if (conn == null) {
                    if (log.isDebugEnabled()) {
                        log.debug("sendNoDestination: raw connection has no destination");
                    }
                } else {
                    long now = monotonicMillis();
                    if (now - lastNoDestinationLogMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
                        lastNoDestinationLogMs = now;
                        log.warn(sm.getString("ngtcp2Endpoint.sendNoDestination",
                                Long.toHexString(conn.getConnAddress())));
                    }
                }
                continue;
            }
            int fromLen = sendInfo.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_FROM_LEN);
            MemorySegment from = null;
            if (fromLen > 0) {
                from = sendInfo.asSlice(Ngtcp2Bindings.SEND_INFO_FROM,
                        Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
            }

            // Greedily extend the head packet into a same-destination run of
            // equal-size segments (plus one optional short tail, the shape a
            // UDP_SEGMENT batch must have). The head is only sent as a
            // singleton if the run does not reach two packets - so a pure-
            // ack connection never pays the collection, and a bulk response
            // pays one sendmsg per GSO_MAX_BATCH packets.
            int seg = n0;
            int count = 1;
            batchLens[0] = n0;
            while (Ngtcp2Bindings.UDP_GSO_SEND && count < GSO_MAX_BATCH) {
                long nk = Ngtcp2Bindings.ngtcp2_conn_send(connPtr,
                        batchSlots.asSlice((long) count * SEND_BUFFER_SIZE, bufLen),
                        bufLen, sendInfoK);
                if (nk <= 0) {
                    // DONE or error: the batch stands; the next round's head
                    // pull reports it again (cheap - ngtcp2's queue did not
                    // move). A real error must not be swallowed here either.
                    if (nk < 0 && nk != Ngtcp2Bindings.NGTCP2_ERR_DONE &&
                            conn != null) {
                        noteConnectionError(conn, nk, "send");
                    }
                    break;
                }
                if (!sameSendDest(sendInfo, sendInfoK)) {
                    // A batch is one sendmsg to one destination: park this
                    // packet for the next round.
                    MemorySegment.copy(batchSlots, (long) count * SEND_BUFFER_SIZE,
                            batchSlots, (long) GSO_MAX_BATCH * SEND_BUFFER_SIZE,
                            (int) nk);
                    carry = true;
                    carryLen = (int) nk;
                    break;
                }
                if ((int) nk == seg) {
                    batchLens[count++] = (int) nk;
                    continue;
                }
                if ((int) nk < seg) {
                    // Short packet: legal only as the batch's final segment.
                    batchLens[count++] = (int) nk;
                    break;
                }
                // Larger than the segment size (possible when the head is a
                // short packet and ngtcp2 then produced a bigger one): it
                // cannot join as a segment; park it, the next batch starts
                // with its own segment size.
                MemorySegment.copy(batchSlots, (long) count * SEND_BUFFER_SIZE,
                        batchSlots, (long) GSO_MAX_BATCH * SEND_BUFFER_SIZE, (int) nk);
                carry = true;
                carryLen = (int) nk;
                break;
            }

            boolean batchOut = false;
            int eintrRetries = 0;
            while (true) {
                long s;
                if (count == 1) {
                    s = Ngtcp2Bindings.sendDatagram(socketFd, batchSlots, n0, to,
                            useLen, from, scratchSend);
                } else {
                    s = Ngtcp2Bindings.sendSegmentedDatagram(socketFd, batchSlots,
                            batchLens, count, SEND_BUFFER_SIZE, seg, to, useLen,
                            from, batchScratch);
                }
                if (s >= 0) {
                    batchOut = true;
                    eintrRetries = 0;
                    break;
                }
                int err = Ngtcp2Bindings.errno();
                if (err == Ngtcp2Bindings.EINTR) {
                    if (++eintrRetries >= 64) {
                        if (pending != null) {
                            enqueuePending(pending, 0, count, to, useLen, from,
                                    fromLen);
                        }
                        retryNeeded = true;
                        break;
                    }
                    continue;
                }
                eintrRetries = 0;
                if (err == Ngtcp2Bindings.EAGAIN) {
                    // The segmented sendmsg is atomic: nothing of the batch
                    // reached the socket. Park the whole batch on the
                    // connection's pending queue (when there is a queue to
                    // park it on) so a later sweep resends it in order; a
                    // raw rejection path has none, and one dropped
                    // refuse-packet is exactly what the pre-batching code
                    // lost on its first EAGAIN.
                    if (pending != null) {
                        enqueuePending(pending, 0, count, to, useLen, from, fromLen);
                    } else if (log.isDebugEnabled()) {
                        log.debug("send EAGAIN: GSO batch dropped (no pending queue)");
                    }
                    retryNeeded = true;
                    break;
                }
                if (count == 1) {
                    if (conn != null) {
                        noteSendFailure(conn, err);
                    } else if (log.isDebugEnabled()) {
                        log.debug("sendmsg failed: " + Ngtcp2Bindings.strerror(err));
                    }
                }
                if (count > 1) {
                    // Hard error on a batch: fall back to exactly what the
                    // pre-GSO code would have done, packet by packet.
                    int i = 0;
                    boolean abort = false;
                    int eintrRetries1 = 0;
                    while (i < count) {
                        long s1 = Ngtcp2Bindings.sendDatagram(socketFd,
                                batchSlots.asSlice((long) i * SEND_BUFFER_SIZE,
                                        batchLens[i]),
                                batchLens[i], to, useLen, from, scratchSend);
                        if (s1 >= 0) {
                            i++;
                            eintrRetries1 = 0;
                            continue;
                        }
                        int err1 = Ngtcp2Bindings.errno();
                        if (err1 == Ngtcp2Bindings.EINTR) {
                            if (++eintrRetries1 >= 64) {
                                if (pending != null) {
                                    enqueuePending(pending, i, count - i, to,
                                            useLen, from, fromLen);
                                }
                                retryNeeded = true;
                                abort = true;
                                break;
                            }
                            continue;
                        }
                        eintrRetries1 = 0;
                        if (err1 == Ngtcp2Bindings.EAGAIN) {
                            if (pending != null) {
                                enqueuePending(pending, i, count - i, to, useLen,
                                        from, fromLen);
                            }
                            retryNeeded = true;
                            abort = true;
                            break;
                        }
                        if (conn != null) {
                            noteSendFailure(conn, err1);
                        } else if (log.isDebugEnabled()) {
                            log.debug("sendmsg failed: " + Ngtcp2Bindings.strerror(err1));
                        }
                        i++;
                    }
                    batchOut = !abort;
                    break;
                }
                break;
            }
            if (!batchOut) {
                // A carry that is still pending here already left ngtcp2's
                // output queue but never joined a batch that made it onto the
                // socket: the loop is exiting without ever consuming it, so
                // its (method-local) state would be dropped and the datagram
                // silently lost until PTO retransmission - the exact outcome
                // the pending-send queue exists to prevent. Park it (with the
                // send_info recorded when it was pulled, which is why its
                // destination differs from the batch it could not join) and
                // ask for a retry sweep so a later flush drains it in order.
                if (carry && pending != null) {
                    enqueuePendingCarry(pending, carryLen, fallbackTo, fallbackToLen);
                    retryNeeded = true;
                }
                break;
            }
        }
        return retryNeeded;
    }


    /*
     * The two send_info destinations match exactly (address family, length
     * and the same address bytes on both directions) - the precondition for
     * sharing one sendmsg (and one PKTINFO pin) across a GSO batch. Fields
     * ngtcp2 does not apply on this path (timestamps, DSCP) may differ
     * freely; the wire header they would touch is not set here at all.
     */
    private static boolean sameSendDest(MemorySegment a, MemorySegment b) {
        int aToLen = a.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_TO_LEN);
        int bToLen = b.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_TO_LEN);
        if (aToLen != bToLen) {
            return false;
        }
        if (aToLen > 0 && MemorySegment.mismatch(a, Ngtcp2Bindings.SEND_INFO_TO,
                Ngtcp2Bindings.SEND_INFO_TO + aToLen, b, Ngtcp2Bindings.SEND_INFO_TO,
                Ngtcp2Bindings.SEND_INFO_TO + bToLen) != -1) {
            return false;
        }
        int aFromLen = a.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_FROM_LEN);
        int bFromLen = b.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_FROM_LEN);
        if (aFromLen != bFromLen) {
            return false;
        }
        if (aFromLen > 0 && MemorySegment.mismatch(a, Ngtcp2Bindings.SEND_INFO_FROM,
                Ngtcp2Bindings.SEND_INFO_FROM + aFromLen, b,
                Ngtcp2Bindings.SEND_INFO_FROM,
                Ngtcp2Bindings.SEND_INFO_FROM + bFromLen) != -1) {
            return false;
        }
        return true;
    }


    /*
     * Copies an unsent run of staged packets (batch slots from
     * {@code slotBase}, lengths from the matching batchLens entries) onto the
     * connection's pending-send queue, bounding it at the wrapper's cap by
     * dropping its OLDEST entries - the same loss the kernel's socket limit
     * already imposes on everything else.
     */
    private void enqueuePending(ArrayDeque<Ngtcp2ConnectionWrapper.PendingSend> queue,
            int slotBase, int count, MemorySegment to, int toLen, MemorySegment from,
            int fromLen) {
        byte[] toBytes = new byte[toLen];
        MemorySegment.copy(to, ValueLayout.JAVA_BYTE, 0, toBytes, 0, toLen);
        byte[] fromBytes = null;
        if (from != null && fromLen > 0) {
            fromBytes = new byte[fromLen];
            MemorySegment.copy(from, ValueLayout.JAVA_BYTE, 0, fromBytes, 0, fromLen);
        }
        for (int j = 0; j < count; j++) {
            int idx = slotBase + j;
            byte[] data = new byte[batchLens[idx]];
            MemorySegment.copy(batchSlots, ValueLayout.JAVA_BYTE,
                    (long) idx * SEND_BUFFER_SIZE, data, 0, data.length);
            queue.addLast(new Ngtcp2ConnectionWrapper.PendingSend(data, toBytes,
                    toLen, fromBytes));
        }
        while (queue.size() > Ngtcp2ConnectionWrapper.MAX_PENDING_SENDS) {
            queue.pollFirst();
        }
    }


    /*
     * Parks the carried packet (staged in the slot after the batch slots, its
     * send_info left in sendInfoK by the pull that could not join the batch)
     * onto the pending-send queue when the batch it rode with failed to leave
     * the socket. The destination is read from sendInfoK - the packet's own
     * - because that is what made it a carry; it falls back to the caller's
     * fallback destination exactly as the batch head's extraction does, and
     * an undeliverable carry is dropped rather than parked (mirroring the
     * head path's no-destination continue). Appended after the batch packets
     * (it was pulled after them) and bounded oldest-first like enqueuePending.
     */
    private void enqueuePendingCarry(ArrayDeque<Ngtcp2ConnectionWrapper.PendingSend> queue,
            int len, MemorySegment fallbackTo, int fallbackToLen) {
        int toLen = sendInfoK.get(ValueLayout.JAVA_INT, Ngtcp2Bindings.SEND_INFO_TO_LEN);
        MemorySegment to;
        int useLen;
        if (toLen > 0) {
            to = sendInfoK.asSlice(Ngtcp2Bindings.SEND_INFO_TO,
                    Ngtcp2Bindings.SOCKADDR_STORAGE_SIZE);
            useLen = toLen;
        } else if (fallbackToLen > 0) {
            to = fallbackTo;
            useLen = fallbackToLen;
        } else {
            return;
        }
        int fromLen = sendInfoK.get(ValueLayout.JAVA_INT,
                Ngtcp2Bindings.SEND_INFO_FROM_LEN);
        byte[] fromBytes = null;
        if (fromLen > 0) {
            fromBytes = new byte[fromLen];
            MemorySegment.copy(sendInfoK, ValueLayout.JAVA_BYTE,
                    Ngtcp2Bindings.SEND_INFO_FROM, fromBytes, 0, fromLen);
        }
        byte[] toBytes = new byte[useLen];
        MemorySegment.copy(to, ValueLayout.JAVA_BYTE, 0, toBytes, 0, useLen);
        byte[] data = new byte[len];
        MemorySegment.copy(batchSlots, ValueLayout.JAVA_BYTE,
                (long) GSO_MAX_BATCH * SEND_BUFFER_SIZE, data, 0, len);
        queue.addLast(new Ngtcp2ConnectionWrapper.PendingSend(data, toBytes,
                useLen, fromBytes));
        while (queue.size() > Ngtcp2ConnectionWrapper.MAX_PENDING_SENDS) {
            queue.pollFirst();
        }
    }


    // ------------------------------------- Close detection / teardown

    /*
     * Surfaces a negative ngtcp2_conn_recv/send result: read the connection's
     * local error, log it and tear the connection down (the close-detection
     * analogue of the OpenSSL EC/ECD handling).
     */
    private void noteConnectionError(Ngtcp2ConnectionWrapper conn, long rc, String where) {
        boolean hasError;
        String reasonText;
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment isAppSeg = localArena.allocate(ValueLayout.JAVA_BOOLEAN);
            MemorySegment codeSeg = localArena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment reasonSeg = localArena.allocate(ValueLayout.ADDRESS);
            MemorySegment reasonLenSeg = localArena.allocate(ValueLayout.JAVA_LONG);
            // The binding's local-error facade reports only internal ngtcp2
            // errors: is_app is always false and code is the internal error
            // code, not an application error code. The is_app out-value is
            // still written to satisfy the binding API but deliberately
            // ignored here; there is no application-error branch to take.
            hasError = Ngtcp2Bindings.ngtcp2_conn_local_error(conn.getConn(), isAppSeg,
                    codeSeg, reasonSeg, reasonLenSeg);
            if (!hasError) {
                // No local error (e.g. a transient recv parse rejection):
                // log and let the normal close detection decide.
                if (log.isDebugEnabled()) {
                    log.debug("ngtcp2_conn_" + where + " error " + rc +
                            " on 0x" + Long.toHexString(conn.getConnAddress()));
                }
                return;
            }
            reasonText = readReason(reasonSeg, reasonLenSeg);
        }
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
            // A callback/binding failure is fatal for this native generation;
            // no CONNECTION_CLOSE can be trusted to leave through the broken
            // binding. Fail the loop closed and reclaim the connection.
            recordFatalBindingFailure("connection " + where,
                    new BindingFailureError("ngtcp2 reported a callback/binding failure"
                            + (reasonText != null ? ": " + sanitizeLogText(reasonText) : "")));
            if (!conn.isFreed()) {
                teardownConnection(conn);
            }
            return;
        }
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_RETRY) {
            // Deliberate, documented deviation from ngtcp2's Retry contract:
            // the endpoint neither implements Retry/token validation nor
            // advertises settings.token, so ngtcp2 asks for address
            // validation when a reordered Initial arrives before the CRYPTO
            // offset advances. Tearing the connection down here would lose a
            // legitimate connection on reordering; instead drop the
            // triggering datagram and keep the native state, which still
            // holds the buffered reordered CRYPTO data and accepts the
            // client's Initial retransmission on PTO. This is validated
            // against the ABI/runtime gate in Ngtcp2Bindings (1.16.x and
            // 1.26.x); a future ngtcp2 change to ERR_RETRY state semantics
            // must re-check this path. Without Retry the unauthenticated
            // first flight remains bounded by the pending-handshake limit
            // (see deliverDatagram).
            if (log.isDebugEnabled()) {
                log.debug("ngtcp2_conn_" + where + " requested Retry for 0x" +
                        Long.toHexString(conn.getConnAddress()) +
                        "; Retry/token is not implemented, dropping the datagram" +
                        " and retaining the connection for retransmission");
            }
            return;
        }
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CLOSING) {
            // A locally initiated close has produced its CONNECTION_CLOSE and
            // ngtcp2 is now in CLOSING. Keep the connection live: the cached
            // close is retransmitted on incoming packets (feedConnection) and
            // the connection is reclaimed when the bounded closing window
            // expires (RFC 9000 Section 10.2.1).
            if (!conn.isCloseDeliveryFailed() &&
                    Ngtcp2Bindings.ngtcp2_conn_close_delivery_pending(
                            conn.getConn())) {
                if (log.isDebugEnabled()) {
                    log.debug("ngtcp2_conn_" + where + " reported CLOSING on 0x" +
                            Long.toHexString(conn.getConnAddress()) +
                            " with close delivery pending; retaining for send");
                }
                sweepRetryConns.add(conn);
            }
            return;
        }
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_DROP_CONN ||
                rc == Ngtcp2Bindings.NGTCP2_ERR_DRAINING ||
                rc == Ngtcp2Bindings.NGTCP2_ERR_IDLE_CLOSE) {
            // A peer CONNECTION_CLOSE (read_pkt reports DRAINING), an idle
            // teardown, or a dropped connection is not a local failure: the
            // peer's code/reason (captured from ccerr, which is_closed() would
            // not reach on this path) is the useful diagnostic, and a WARN
            // would fire on every normal client close. Report at debug and
            // tear down without fabricating a transport error code.
            Ngtcp2Bindings.ngtcp2_conn_capture_peer_error(conn.getConn());
            logPeerError(conn);
            if (log.isDebugEnabled()) {
                log.debug("ngtcp2_conn_" + where + " lifecycle error " + rc +
                        " on 0x" + Long.toHexString(conn.getConnAddress()));
            }
            teardownConnection(conn);
            return;
        }
        // A CRYPTO failure is a local TLS error, not a QUIC transport code:
        // ngtcp2_err_infer_quic_transport_error_code() would return the
        // generic PROTOCOL_VIOLATION for it, hiding the real TLS detail.
        long transportCode = rc == Ngtcp2Bindings.NGTCP2_ERR_CRYPTO ? 0 :
                Ngtcp2Bindings.ngtcp2_infer_transport_error_code((int) rc);
        long now = monotonicMillis();
        if (now - lastLocalConnectionErrorLogMs >= MAX_CONNECTIONS_LOG_INTERVAL_MS) {
            lastLocalConnectionErrorLogMs = now;
            log.warn(sm.getString("ngtcp2Endpoint.localConnectionErrorDetail",
                    Long.toHexString(conn.getConnAddress()),
                    Long.valueOf(rc), Long.valueOf(transportCode),
                    sanitizeLogText(reasonText)));
        } else if (log.isDebugEnabled()) {
            log.debug(sm.getString("ngtcp2Endpoint.localConnectionErrorDetail",
                    Long.toHexString(conn.getConnAddress()),
                    Long.valueOf(rc), Long.valueOf(transportCode),
                    sanitizeLogText(reasonText)));
        }
        // ngtcp2_conn_read_pkt() documents that for negative errors other
        // than RETRY, DROP_CONN, DRAINING, CLOSING and CRYPTO the application
        // should send a CONNECTION_CLOSE; otherwise the peer waits for its
        // timeout instead of seeing the error. The close is queued and the
        // normal close detection tears the connection down once it leaves.
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CRYPTO) {
            // RFC 9001 Section 4.8: a TLS handshake failure is signalled with
            // a transport CONNECTION_CLOSE carrying the TLS alert as
            // 0x100 + alert. ngtcp2 records the alert from the crypto
            // callback; without it the peer only sees silence until its own
            // handshake timeout.
            int tlsAlert = Ngtcp2Bindings.ngtcp2_conn_get_tls_alert(conn.getConn());
            if (tlsAlert != 0) {
                failConnectionTransport(conn, 0x100L + tlsAlert,
                        reasonText != null ? reasonText :
                                "TLS alert " + tlsAlert);
            } else {
                // No TLS alert was recorded: still signal the failure
                // explicitly with the TLS internal_error alert rather than
                // leaving the peer to wait for its handshake timeout.
                failConnectionTransport(conn, TLS_INTERNAL_ERROR,
                        reasonText != null ? reasonText : "TLS internal error");
            }
            return;
        }
        queueConnectionClose(conn, false, transportCode, reasonText);
    }


    private static String readReason(MemorySegment reasonSeg, MemorySegment reasonLenSeg) {
        MemorySegment data = reasonSeg.get(ValueLayout.ADDRESS, 0);
        long len = reasonLenSeg.get(ValueLayout.JAVA_LONG, 0);
        if (data.equals(MemorySegment.NULL) || len == 0) {
            return null;
        }
        byte[] bytes = data.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }


    /**
     * Close detection (port of the OpenSSL EC→ECD two-phase, collapsed into
     * loop-driven detection): a locally-initiated close stays in the live set
     * until {@code ngtcp2_conn_is_closed()} confirms the close frame left; a
     * peer close / drain / idle timeout tears down on observation.
     */
    private void detectClose(Ngtcp2ConnectionWrapper conn) {
        // No on_timeout() here: processConnection() runs it unconditionally
        // immediately before this method in the same iteration (it also
        // covers the draining timer that is_timed_out() does not track).
        if (conn.isCloseDeliveryFailed() && conn.isClosing()) {
            // A hard send error dropped a packet (possibly the generated
            // CONNECTION_CLOSE). The peer cannot receive the close, so never
            // mark it delivered; reclaim the connection instead of leaving it
            // waiting for close_delivery_pending() forever.
            teardownConnection(conn);
            return;
        }
        if (Ngtcp2Bindings.ngtcp2_conn_close_delivery_pending(conn.getConn())) {
            // The generated close packet is still parked/undelivered: keep
            // the connection live so the send loop can deliver it.
            return;
        }
        // RFC 9000 Section 10.2.1: a locally closed connection stays in
        // CLOSING and retransmits its cached close on incoming packets until
        // the bounded closing window (3 x PTO2) expires. ngtcp2_conn_is_closed()
        // reports true only once draining or the window has elapsed, so this
        // keeps the connection live during CLOSING and reclaims it
        // deterministically.
        if (Ngtcp2Bindings.ngtcp2_conn_is_closed(conn.getConn()) ||
                conn.isClosed()) {
            logPeerError(conn);
            teardownConnection(conn);
        }
    }


    private void logPeerError(Ngtcp2ConnectionWrapper conn) {
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment isAppSeg = localArena.allocate(ValueLayout.JAVA_BOOLEAN);
            MemorySegment codeSeg = localArena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment reasonSeg = localArena.allocate(ValueLayout.ADDRESS);
            MemorySegment reasonLenSeg = localArena.allocate(ValueLayout.JAVA_LONG);
            if (Ngtcp2Bindings.ngtcp2_conn_peer_error(conn.getConn(), isAppSeg, codeSeg,
                    reasonSeg, reasonLenSeg)) {
                log.debug(sm.getString("ngtcp2Endpoint.peerConnectionError",
                        Long.toHexString(conn.getConnAddress()),
                        Long.valueOf(codeSeg.get(ValueLayout.JAVA_LONG, 0)),
                        sanitizeLogText(readReason(reasonSeg, reasonLenSeg))));
            }
        } catch (Throwable t) {
            Throwable fatal = recordFatalBindingFailure(
                    "peer error read", t);
            if (fatal != null) {
                throw (Error) fatal;
            }
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug("Error reading peer connection error", t);
            }
        }
    }


    /**
     * Tears a connection down: remove from all maps, wake parked waiters,
     * terminal-dispatch the bidi stream handlers, deregister the streams,
     * close the protocol manager and free the connection (deferred while
     * handlers are still active). Runs on the poll thread (or the stop
     * thread once the loop is stopped).
     */
    private void teardownConnection(Ngtcp2ConnectionWrapper conn) {
        if (!conn.markTeardownStarted()) {
            // Teardown already ran. The JVM-side closed flag alone is not
            // the dedup key: it can be set by paths that do not tear the
            // connection down (e.g. a worker-side failConnection whose hop
            // to this thread failed), and the loop's sweep of such
            // connections must still be able to reach this method.
            return;
        }
        assertNativeAccess("teardownConnection");
        long addr = conn.getConnAddress();
        connections.remove(addr, conn);
        pendingConns.remove(addr, conn);
        MemorySegment connSsl = conn.getSsl();
        if (connSsl != null && !connSsl.equals(MemorySegment.NULL)) {
            certManager.forgetConnection(connSsl.address());
        }
        for (CidKey key : conn.getCids()) {
            cidMap.remove(key, conn);
        }
        conn.getCids().clear();
        // Protocol data queued when the connection dies can never be
        // flushed (the flush runs only for registered connections), so clear
        // this connection's named mark. There is no endpoint-wide tally or
        // untargeted protocol-data sweep to keep balanced.
        setConnectionProtocolDataPending(conn, false);

        QuicConnectionManager connManager = null;
        try {
            connManager = conn.getQuicConnectionManager();
            QuicConnectionManager.ConnectionState state =
                    (connManager != null) ? connManager.getState(conn) : null;
            for (Ngtcp2StreamWrapper stream : conn.getStreams().values()) {
                Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
                if (wrapper == null) {
                    continue;
                }
                if (state != null && stream.getStreamType() == Ngtcp2StreamWrapper.TYPE_BIDI &&
                        stream.clearCountedActiveStream()) {
                    state.decrementActiveStreams();
                }
                // Mark the stream terminal before signalling so a waiter that
                // starts after the signal still observes the terminal state on
                // its post-registration check.
                stream.setDeregistered();
                wrapper.signalReadWaiter();
                wrapper.signalWriteWaiter();
                // Wake-up (OPEN_READ) plus terminal (ERROR) dispatch for every
                // live wrapper (port of the OpenSSL connection-close
                // dispatches): a pending Read Listener parked on a non-blocking
                // async read holds no processing claim, and gating on it would
                // abandon the listener without onError/onAllDataRead. Completed
                // requests have closed their wrapper and are skipped; a handler
                // that claimed the stream observes the closed stream through its
                // read in flight.
                if (!wrapper.isClosed()) {
                    // Scheduled (claim-retrying) dispatches: a single CAS
                    // attempt would silently drop both events while a slow
                    // dispatch still holds the claim, leaving a pending read
                    // listener with no EOF/error report.
                    scheduleStreamDispatch(wrapper, stream, SocketEvent.OPEN_READ);
                    scheduleStreamDispatch(wrapper, stream, SocketEvent.ERROR);
                }
            }
            conn.closeAllStreams();
            conn.setClosed();
            // Re-clear after setting closed: a worker may have re-marked
            // protocol data in the window between the early clear above and
            // setClosed(). From here on the wrapper ignores new marks for
            // this connection.
            setConnectionProtocolDataPending(conn, false);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (recordFatalBindingFailure("connection teardown", t) == null) {
                log.error(sm.getString("ngtcp2Endpoint.connectionError",
                        Long.toHexString(addr)), t);
            }
        } finally {
            // Teardown must always close the protocol manager and release the
            // native connection: a stream/dispatch/protocol failure above must
            // not strand state after the connection was removed from the
            // endpoint maps. The teardown claim is already set, so this is the
            // only chance to complete the cleanup.
            try {
                if (!conn.isClosed()) {
                    conn.closeAllStreams();
                    conn.setClosed();
                    setConnectionProtocolDataPending(conn, false);
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("connection teardown cleanup", t) == null) {
                    log.error(sm.getString("ngtcp2Endpoint.connectionError",
                            Long.toHexString(addr)), t);
                }
            }
            if (connManager != null) {
                conn.setQuicConnectionManager(null);
                try {
                    connManager.connectionClose(conn);
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (recordFatalBindingFailure("manager close", t) == null) {
                        log.warn(sm.getString("ngtcp2Endpoint.managerCloseError",
                                Long.toHexString(addr)), t);
                    }
                }
            }
            freeConnectionOrDefer(conn);
        }
    }


    /**
     * Removes a stream whose HTTP handler finished (called via the socket
     * wrapper's close path). ngtcp2 streams have no native object to free;
     * an unconcluded stream gets an error-0 RESET_STREAM, the ngtcp2 parity
     * of OpenSSL's SSL_free-on-unconcluded-stream behaviour, and bidirectional
     * streams additionally get an error-0 READ shutdown (STOP_SENDING unless
     * the client already finished) so late client data cannot re-fire the
     * readable edge and re-enter the dispatch path for a finalised stream.
     * Runs on the poll thread.
     */
    void closeStreamByHandler(Ngtcp2StreamWrapper stream) {
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn == null || stream.isFreed() || stream.isDeregistered()) {
            return;
        }
        // Capture the wrapper before setDeregistered() clears the
        // back-pointer, otherwise the waiter signalling below is dead code
        // and a blocked read/write can wait until the stall timeout.
        Ngtcp2SocketWrapper wrapper = stream.getSocketWrapper();
        stream.setDeregistered();
        if (stream.getStreamType() == Ngtcp2StreamWrapper.TYPE_BIDI) {
            // Remember the finalized request ID so a retransmitted FIN edge
            // is recognised as a late duplicate, not a new request.
            conn.recordDiscardedBidiStream(stream.getStreamId());
        }
        conn.getStreams().remove(Long.valueOf(stream.getStreamId()));
        if (wrapper != null) {
            wrapper.signalReadWaiter();
            wrapper.signalWriteWaiter();
        }
        QuicConnectionManager connManager = conn.getQuicConnectionManager();
        QuicConnectionManager.ConnectionState state =
                (connManager != null) ? connManager.getState(conn) : null;
        if (state != null && stream.getStreamType() == Ngtcp2StreamWrapper.TYPE_BIDI) {
            if (stream.clearCountedActiveStream()) {
                state.decrementActiveStreams();
            }
            if (stream.getReadState() == QuicStream.ReadState.RESET_REMOTE) {
                // A peer reset abandons the request stream. If no processor
                // observed the reset (for example the stream was reset before
                // dispatch), the protocol still owes its encoder a QPACK
                // Stream Cancellation (RFC 9204 Section 2.2.2.2).
                connManager.noteStreamAbandoned(conn, stream.getStreamId());
            }
        }
        if (!conn.isClosed() && !conn.isFreed()) {
            if (!stream.isConcluded() &&
                    Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                            stream.getStreamId(), Ngtcp2Bindings.NGTCP2_SHUTDOWN_WRITE,
                            0L) == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                recordFatalBindingFailure("stream close",
                        new BindingFailureError("ngtcp2_conn_stream_shutdown binding failure"));
            }
            if (stream.getStreamType() == Ngtcp2StreamWrapper.TYPE_BIDI) {
                // Quiesce the read direction as well. The bookkeeping removal
                // above is not the end of the stream: a client that is still
                // sending (aborted upload, or a response that completed
                // before the request body arrived) keeps buffering data in
                // ngtcp2, which re-fires the edge-driven readable set and
                // re-enters processAcceptedBidi for a stream the protocol
                // already finalised (duplicate dispatch, or a re-rejection
                // when the limit happens to bite). A READ shutdown drops the
                // buffered data, removes the stream from ngtcp2's readable
                // set and keeps it permanently non-readable, and sends
                // STOP_SENDING unless the client already sent FIN (which is
                // why concluded streams are included here too). The error
                // code matches the RESET_STREAM above.
                if (Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                        stream.getStreamId(), Ngtcp2Bindings.NGTCP2_SHUTDOWN_READ,
                        0L) == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                    recordFatalBindingFailure("stream read close",
                            new BindingFailureError(
                                    "ngtcp2_conn_stream_shutdown binding failure"));
                }
            }
        }
        // No endpoint wrapper remains to read the binding's buffered receive
        // data, so drop it now instead of retaining it until connection free.
        if (!conn.isFreed()) {
            Ngtcp2Bindings.ngtcp2_conn_discard_stream(conn.getConn(),
                    stream.getStreamId());
        }
        stream.setFreed();
    }


    // ------------------------------------- Failure / reset

    /**
     * Fails a connection with an application protocol error: queue the
     * CONNECTION_CLOSE; the packet loop transmits it and the close detection
     * tears the connection down once it has left. Must run on the poll
     * thread (worker entries hop through
     * {@link Ngtcp2ConnectionWrapper#failConnection}).
     *
     * @param conn       The connection
     * @param errorCode  The application protocol error code
     * @param reason     A diagnostic reason phrase
     */
    void failConnection(Ngtcp2ConnectionWrapper conn, long errorCode, String reason) {
        assertNativeAccess("failConnection");
        if (conn.isClosed() || conn.isFreed()) {
            return;
        }
        if (log.isDebugEnabled()) {
            log.debug("Failing connection 0x" + Long.toHexString(conn.getConnAddress()) +
                    " with code " + errorCode + ": " + sanitizeLogText(reason));
        }
        queueConnectionClose(conn, errorCode, reason);
    }


    /**
     * Fails a connection with a transport-level error (for example a TLS
     * alert-derived code such as {@link #NO_APPLICATION_PROTOCOL_ERROR}).
     * Unlike {@link #failConnection(Ngtcp2ConnectionWrapper, long, String)},
     * this always queues a transport CONNECTION_CLOSE, even after the
     * handshake is established. The packet loop transmits it and close
     * detection tears the connection down once it has left.
     *
     * @param conn      The connection
     * @param errorCode The QUIC transport error code
     * @param reason    A diagnostic reason phrase
     */
    private void failConnectionTransport(Ngtcp2ConnectionWrapper conn, long errorCode,
            String reason) {
        assertNativeAccess("failConnectionTransport");
        if (conn.isClosed() || conn.isFreed() || conn.isClosing()) {
            return;
        }
        if (log.isDebugEnabled()) {
            log.debug("Failing connection 0x" + Long.toHexString(conn.getConnAddress()) +
                    " with transport code " + errorCode + ": " + sanitizeLogText(reason));
        }
        conn.setClosing();
        Ngtcp2Bindings.ngtcp2_conn_close(conn.getConn(), false, errorCode,
                MemorySegment.NULL, 0);
    }


    private void queueConnectionClose(Ngtcp2ConnectionWrapper conn, long errorCode,
            String reason) {
        queueConnectionClose(conn, true, errorCode, reason);
    }


    private void queueConnectionClose(Ngtcp2ConnectionWrapper conn, boolean app,
            long errorCode, String reason) {
        if (conn.isClosing()) {
            return;
        }
        conn.setClosing();
        if (Ngtcp2Bindings.ngtcp2_conn_is_established(conn.getConn())) {
            Ngtcp2Bindings.ngtcp2_conn_close(conn.getConn(), app, errorCode,
                    MemorySegment.NULL, 0);
        } else {
            // ngtcp2 discards an application error code when the handshake
            // is not established, rewriting the close to transport error
            // 0x0c (protocol violation). Request an explicit transport close
            // instead so the peer receives an intentional code; the
            // application diagnostic code cannot be carried pre-handshake.
            if (log.isDebugEnabled()) {
                log.debug("Connection 0x" + Long.toHexString(conn.getConnAddress()) +
                        " not established; app error " + errorCode +
                        " (" + sanitizeLogText(reason) + ") cannot be sent, closing with" +
                        " transport CONNECTION_REFUSED");
            }
            Ngtcp2Bindings.ngtcp2_conn_close(conn.getConn(), false,
                    Ngtcp2Bindings.NGTCP2_TRANSPORT_CONNECTION_REFUSED,
                    MemorySegment.NULL, 0);
        }
    }


    /**
     * Resets a stream with the given application protocol error code via
     * {@code ngtcp2_conn_stream_shutdown(WRITE, code)} (RESET_STREAM).
     * Must run on the poll thread.
     *
     * @param stream The stream to reset
     * @param errorCode The application protocol error code
     *
     * @return {@code true} if the reset took effect
     */
    boolean resetStream(Ngtcp2StreamWrapper stream, long errorCode) {
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (stream.isFreed() || stream.isDeregistered() ||
                conn == null || conn.isClosed() || conn.isFreed()) {
            return false;
        }
        int rc = Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                stream.getStreamId(), Ngtcp2Bindings.NGTCP2_SHUTDOWN_WRITE, errorCode);
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
            recordFatalBindingFailure("stream reset",
                    new BindingFailureError("ngtcp2_conn_stream_shutdown binding failure"));
            return false;
        }
        if (rc == 0) {
            return true;
        }
        if (log.isDebugEnabled()) {
            log.debug("Reset of stream " + stream.getStreamId() +
                    " returned " + rc + " (stream may already be gone)");
        }
        return false;
    }


    /**
     * Aborts the read side of a stream with the given application protocol
     * error code via {@code ngtcp2_conn_stream_shutdown(READ, code)}
     * (STOP_SENDING). Must run on the poll thread.
     *
     * @param stream The stream whose read side to abort
     * @param errorCode The application protocol error code
     *
     * @return {@code true} if the read shutdown took effect
     */
    boolean shutdownRead(Ngtcp2StreamWrapper stream, long errorCode) {
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (stream.isFreed() || stream.isDeregistered() ||
                conn == null || conn.isClosed() || conn.isFreed()) {
            return false;
        }
        int rc = Ngtcp2Bindings.ngtcp2_conn_stream_shutdown(conn.getConn(),
                stream.getStreamId(), Ngtcp2Bindings.NGTCP2_SHUTDOWN_READ, errorCode);
        if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
            recordFatalBindingFailure("stream read shutdown",
                    new BindingFailureError("ngtcp2_conn_stream_shutdown binding failure"));
            return false;
        }
        if (rc == 0) {
            // Local read abort: make the terminal state observable to later
            // reads/probes and discard already-prefetched Java bytes.
            QuicStream.ReadState state = stream.getReadState();
            if (state != QuicStream.ReadState.RESET_REMOTE &&
                    state != QuicStream.ReadState.CONN_CLOSED &&
                    state != QuicStream.ReadState.RESET_LOCAL) {
                stream.setReadState(QuicStream.ReadState.RESET_LOCAL);
            }
            stream.clearReadBuffer();
            return true;
        }
        if (log.isDebugEnabled()) {
            log.debug("Read shutdown of stream " + stream.getStreamId() +
                    " returned " + rc + " (stream may already be gone)");
        }
        return false;
    }


    // ------------------------------------- Dispatch machinery

    /**
     * Dispatches the given event for the stream to the protocol executor,
     * optionally taking over ownership of the stream's processing flag from
     * the caller (port of the OpenSSL dispatchToExecutor).
     */
    private void dispatchToExecutor(Ngtcp2SocketWrapper wrapper,
            Ngtcp2StreamWrapper stream, SocketEvent event, boolean flagClaimed) {
        if (!flagClaimed && !stream.compareAndSetProcessing(false, true)) {
            return;
        }
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn != null) {
            conn.incrActiveHandlers();
        }
        if (log.isDebugEnabled()) {
            log.debug("Dispatching stream event: streamId=" + stream.getStreamId()
                    + " event=" + event);
        }
        Runnable dispatch = () -> runStreamDispatch(wrapper, stream, conn, event, true);
        java.util.concurrent.Executor executor = conn != null ? getExecutor() : null;
        Ngtcp2ConnectionWrapper.QueuedDispatch queuedDispatch = null;
        if (executor != null && conn != null) {
            // The active-handler reference above is now held by a queued
            // task. The task and the stop path race on the record's claim:
            // only a task that never starts is balanced by the stop path
            // (see discardQueuedDispatches()).
            try {
                queuedDispatch = conn.incrQueuedDispatch(stream);
            } catch (Error e) {
                // The queued record could not be created. Release the claim
                // and active-handler reference taken above before propagating
                // the Error; no task exists that could own them.
                stream.clearProcessing();
                wakeClaimWaiters(stream, conn);
                finishStreamDispatch(conn);
                throw e;
            }
        }
        if (executor == null) {
            // No executor available (torn down by the shutdown, or a
            // connection-less stream). Inline processing is only safe on
            // the poll thread, where the handler's wrapper I/O runs its
            // native operations directly; any other thread (a stop-path
            // drain running a queued dispatch after shutdownExecutor()
            // tore the executor down) would park the handler in a mailbox
            // hop that nothing services until the hop timeout - the
            // drainer being blocked inside the handler it would have to
            // drain. Drop the dispatch the way a rejecting pool does.
            if (isPollThread()) {
                dispatch.run();
                return;
            }
            log.warn(sm.getString("ngtcp2Endpoint.dispatchNoExecutor",
                    Long.valueOf(stream.getStreamId())));
            stream.clearProcessing();
            wakeClaimWaiters(stream, conn);
            if (conn != null) {
                // Use the shared dispatch-completion accounting: if teardown
                // deferred this connection's free while the dispatch was in
                // flight, this last decrement must complete that free.
                finishStreamDispatch(conn);
                if (!conn.isClosing() && !conn.isClosed()) {
                    failConnection(conn, getConnectionRejectErrorCode(),
                            "No executor available for the dispatch of stream " +
                                    Long.valueOf(stream.getStreamId()));
                }
            }
            return;
        }
        try {
            final Ngtcp2ConnectionWrapper.QueuedDispatch owned = queuedDispatch;
            Runnable queued = () -> {
                if (owned != null && !owned.tryClaim()) {
                    // The stop path claimed the record first and already
                    // balanced this task; it must not run.
                    return;
                }
                if (owned != null && conn != null) {
                    conn.decrQueuedDispatch(owned);
                }
                dispatch.run();
            };
            executor.execute(queued);
        } catch (java.util.concurrent.RejectedExecutionException ree) {
            // A rejecting pool will never run the task; release the claim
            // and the active-handler count. Do NOT run inline (a full
            // request on the poll thread stalls every other connection);
            // treat the overload as fatal for the connection.
            releaseFailedDispatch(stream, conn,
                    sm.getString("ngtcp2Endpoint.dispatchRejected",
                            Long.valueOf(stream.getStreamId())),
                    ree, queuedDispatch);
        } catch (RuntimeException re) {
            // Any other executor failure also means the task was not
            // accepted. Release the same ownership instead of leaving the
            // processing claim/active-handler reference behind.
            releaseFailedDispatch(stream, conn,
                    sm.getString("ngtcp2Endpoint.dispatchFailure",
                            Long.valueOf(stream.getStreamId())),
                    re, queuedDispatch);
        } catch (Error e) {
            // An Error from the executor facade must not leave the claim,
            // active-handler or queued-dispatch accounting behind. The task
            // may or may not have started; the queued claim records which.
            releaseFailedDispatch(stream, conn,
                    sm.getString("ngtcp2Endpoint.dispatchFailure",
                            Long.valueOf(stream.getStreamId())),
                    e, queuedDispatch);
            throw e;
        }
    }


    /**
     * Releases the ownership taken by {@link #dispatchToExecutor()} when the
     * executor did not accept its task.
     *
     * @param stream         The stream whose dispatch failed
     * @param conn           The stream's connection (may be {@code null})
     * @param message        The failure message
     * @param failure        The executor failure
     * @param queuedDispatch The queued-dispatch record, or {@code null} when
     *                       no record was created
     */
    private void releaseFailedDispatch(Ngtcp2StreamWrapper stream,
            Ngtcp2ConnectionWrapper conn, String message, Throwable failure,
            Ngtcp2ConnectionWrapper.QueuedDispatch queuedDispatch) {
        log.warn(message, failure);
        if (queuedDispatch != null && !queuedDispatch.tryClaim()) {
            // The task (or the stop path) already claimed the record and
            // owns the processing claim and active-handler accounting. This
            // catch must not balance the same accounting a second time.
            return;
        }
        stream.clearProcessing();
        wakeClaimWaiters(stream, conn);
        if (conn != null) {
            if (queuedDispatch != null) {
                conn.decrQueuedDispatch(queuedDispatch);
            }
            // Same deferred-free completion as the no-executor branch.
            finishStreamDispatch(conn);
            if (!conn.isClosing() && !conn.isClosed()) {
                failConnection(conn, getConnectionRejectErrorCode(), message);
            }
        }
    }


    /**
     * Runs one dispatch of the HTTP handler for a claimed stream: invokes
     * the handler, releases the processing claim and completes the active-
     * handler accounting. Both dispatch paths funnel through here (port of
     * the OpenSSL runStreamDispatch).
     */
    private void runStreamDispatch(Ngtcp2SocketWrapper wrapper,
            Ngtcp2StreamWrapper stream, Ngtcp2ConnectionWrapper conn,
            SocketEvent event, boolean longRearm) {
        try {
            AbstractEndpoint.Handler.SocketState state = processSocketInline(wrapper, event);
            if (log.isDebugEnabled()) {
                log.debug("processSocketInline returned: streamId=" + stream.getStreamId()
                        + " state=" + state);
            }
            if (longRearm && state == AbstractEndpoint.Handler.SocketState.LONG) {
                // Drain write data the handler may have left in the buffer;
                // doWrite() re-arms write interest itself if data remains.
                try {
                    wrapper.flushNonBlocking();
                } catch (IOException ioe) {
                    if (log.isDebugEnabled()) {
                        log.debug("Pending write flush failed on stream " +
                                stream.getStreamId(), ioe);
                    }
                }
                // Processor wants more I/O: no read re-registration is needed
                // (unlike the OpenSSL original). ngtcp2 owns readiness: the
                // readable sweep re-dispatches when new data arrives, the
                // level re-arm covers a waiter parked on buffered data, and
                // the pending-dispatch replay covers an OPEN_READ that the
                // claim budget dropped while this dispatch was running.
            }
        } finally {
            // Clear the processing flag BEFORE the active-handler count is
            // decremented: once clear, the poll thread may tear the stream
            // down, so no native operation may follow. The claim waiters go
            // through the mailbox (no native operation either), so a
            // dispatch blocked on this claim re-runs promptly on the next
            // poll iteration instead of ever spinning for it.
            stream.clearProcessing();
            wakeClaimWaiters(stream, conn);
            finishStreamDispatch(conn);
        }
    }


    /**
     * Re-runs the parked claim-retry attempts of a stream whose processing
     * claim has just been released (scheduleStreamDispatch parks them
     * here). Each waiter carries its own active-handler reference, which it
     * balances itself when it runs; a waiter that cannot be submitted (the
     * mailbox is closed - the endpoint is stopping) has its reference
     * balanced here, mirroring the scheduling-side handling.
     *
     * @param stream The stream whose waiters to re-run
     * @param conn   The stream's connection (may be {@code null})
     */
    private void wakeClaimWaiters(Ngtcp2StreamWrapper stream,
            Ngtcp2ConnectionWrapper conn) {
        Runnable waiter;
        while ((waiter = stream.pollClaimWaiter()) != null) {
            if (conn == null || !submitConnPollTask(conn, waiter)) {
                finishStreamDispatch(conn);
            }
        }
    }


    /**
     * Balances the executor-dispatch references discarded during shutdown and
     * releases the parked claim-retry waiters those dispatches were blocking.
     * The retry tasks must not be re-submitted here: the executor that would run
     * their eventual dispatch has terminated, so they are dropped and only their
     * active-handler references are balanced. A waiter that is still queued in
     * the mailbox is not registered on the stream yet; the mailbox close/open
     * path releases that reference through its discard listener.
     *
     * @param conn The connection whose discarded dispatches to balance
     */
    private void discardQueuedDispatches(Ngtcp2ConnectionWrapper conn) {
        for (Ngtcp2StreamWrapper stream : conn.discardQueuedDispatches()) {
            stream.clearProcessing();
            while (stream.pollClaimWaiter() != null) {
                finishStreamDispatch(conn);
            }
        }
    }


    /**
     * Completes a stream dispatch: decrements the connection's active handler
     * count and performs the connection free the poll thread deferred while
     * a worker was still running. The OpenSSL original additionally takes the
     * stream and a completed-dispatch flag to finish a deferred stream SSL
     * free there is nothing to mirror on ngtcp2.
     */
    private void finishStreamDispatch(Ngtcp2ConnectionWrapper conn) {
        if (conn == null) {
            return;
        }
        int remaining = conn.decrActiveHandlers();
        if (remaining == 0 && conn.clearPendingFree()) {
            // Last worker on a connection whose free was deferred. The free
            // must run on the poll thread while the loop is alive; if the
            // mailbox has already been closed by a stop, this worker is the
            // only remaining user and no poll thread can touch the connection
            // any more, so the free can run directly.
            DiscardablePollTask freeTask = new DiscardablePollTask() {
                @Override
                public void run() {
                    freeRetainedConnection(conn);
                }


                @Override
                public void onDiscard() {
                    // The mailbox was closed/opened before this task ran.
                    // The handler count reached zero before the task was
                    // submitted, so no handler can still be using it.
                    if (!conn.hasActiveHandlers()) {
                        freeRetainedConnection(conn);
                    }
                }
            };
            if (!submitConnPollTask(conn, freeTask) &&
                    mailbox.isStopped() &&
                    (pollThread == null || !pollThread.isAlive()) &&
                    !conn.hasActiveHandlers()) {
                freeRetainedConnection(conn);
            }
        }
    }


    /**
     * A poll task that holds an active-handler reference from scheduling until
     * it runs; the mailbox notifies it if a stop/open discards it unrun.
     */
    private interface DiscardablePollTask extends Runnable,
            QuicNativeMailbox.DiscardListener {
    }


    /**
     * Re-queues a dispatch whose processing flag is still claimed (port of
     * the OpenSSL scheduleStreamDispatch): the event must not be dropped
     * (async re-dispatch events are not level-triggered), so the attempt
     * parks as a claim waiter on the stream and is re-run by the dispatch
     * that releases the claim, handing the event to the readable sweep's
     * replay (or dropping it, for events without a replay path) once its
     * budget expires without the claim having freed.
     */
    private void scheduleStreamDispatch(Ngtcp2SocketWrapper wrapper,
            Ngtcp2StreamWrapper stream, SocketEvent event) {
        scheduleStreamDispatch(wrapper, stream, event, false);
    }


    /**
     * @param abortIfDeregistered Whether the retry chain gives up once the
     *        stream has been deregistered (handler completion / teardown).
     *        Teardown's own terminal dispatches pass {@code false}: those
     *        are scheduled after the deregistration flag is set.
     */
    private void scheduleStreamDispatch(Ngtcp2SocketWrapper wrapper,
            Ngtcp2StreamWrapper stream, SocketEvent event,
            boolean abortIfDeregistered) {
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn != null) {
            // Hold an active-handler reference from scheduling onwards so the
            // connection cannot be freed before this dispatch (or its
            // give-up) completes.
            conn.incrActiveHandlers();
        }
        long deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(STREAM_CLAIM_BUDGET_MS);
        // One scheduling reference, one attempt chain: a waiter polled by
        // wakeClaimWaiters() while it is still registered is re-submitted as
        // the same task. Exactly one run of that chain may dispatch the event
        // and release the scheduling reference; duplicate runs that find the
        // chain already finished must not dispatch or finish again.
        final AtomicBoolean attemptDone = new AtomicBoolean(false);
        // submitPollTask can fail once the mailbox is closed (endpoint
        // stopping). The active-handler reference taken above is then the
        // only thing left to release: finishStreamDispatch balances the
        // count and, if it drops the last handler of a connection whose
        // free was deferred, submits that free - which is rejected in the
        // same situation. The free then falls to the stop path, whose bulk
        // loop only sees still-registered connections: for one teardown
        // already removed from the map it is left to the
        // Ngtcp2ConnectionWrapper Cleaner (a bounded delay, not a
        // guaranteed stop-path free). Without this the count would stay
        // elevated forever on a wrapper the endpoint has already detached.
        if (!submitConnPollTask(conn, new DiscardablePollTask() {
            @Override
            public void run() {
                if (attemptDone.get()) {
                    // A duplicate submission of this attempt chain. The run
                    // that finished the chain already released the scheduling
                    // reference; drop this copy without dispatching again.
                    stream.removeClaimWaiter(this);
                    return;
                }
                // Register as a claim waiter before touching the claim, and
                // stay registered while this attempt is in flight: the
                // dispatch holding the claim drains the stream's waiters
                // after clearing the flag, so either this attempt wins the
                // freed claim or the release re-runs it. The retry must
                // never resubmit itself from here: a self-resubmitting task
                // re-enters the very mailbox drain that is running it, that
                // drain then never terminates, and the retry runs at drain
                // rate instead of on releases (measured on the cap500
                // 8x190 shape: 381M retry runs for 249 schedules - ~1.5M
                // per chain, the claim essentially never won inside
                // budget, and every other poll-loop job starved).
                stream.addClaimWaiter(this);
                if (abortIfDeregistered && (stream.isDeregistered() || stream.isFreed())) {
                    stream.removeClaimWaiter(this);
                    if (attemptDone.compareAndSet(false, true)) {
                        finishStreamDispatch(conn);
                    }
                    return;
                }
                if (stream.compareAndSetProcessing(false, true)) {
                    stream.removeClaimWaiter(this);
                    if (!attemptDone.compareAndSet(false, true)) {
                        return;
                    }
                    try {
                        dispatchToExecutor(wrapper, stream, event, true);
                    } finally {
                        // Release the scheduling reference even if the
                        // executor facade throws an Error. The executor
                        // dispatch owns its own reference/release, but the
                        // scheduling reference must never leak.
                        finishStreamDispatch(conn);
                    }
                    return;
                }
                if (System.nanoTime() - deadline < 0) {
                    // Claim still held: stay registered and let the
                    // releasing dispatch re-run this attempt.
                    return;
                }
                stream.removeClaimWaiter(this);
                if (!attemptDone.compareAndSet(false, true)) {
                    return;
                }
                if (event == SocketEvent.OPEN_READ && abortIfDeregistered &&
                        conn != null) {
                    // The readable edge was already popped by the readable
                    // sweep. The read-interest latch is an async-listener
                    // mechanism, not a replay of this particular OPEN_READ
                    // dispatch, so dropping the event would strand the
                    // buffered data on a quiet stream. Hand the dispatch to
                    // the readable sweep's replay instead of dropping it.
                    conn.getPendingReadDispatches().add(stream);
                    sweepRetryConns.add(conn);
                    if (log.isDebugEnabled()) {
                        log.debug("Stream " + stream.getStreamId() + " still busy" +
                                " after the claim budget - " + event +
                                " dispatch deferred to the readable sweep replay");
                    }
                } else if (log.isDebugEnabled()) {
                    log.debug("Stream " + stream.getStreamId() + " still busy" +
                            " after the claim budget - " + event +
                            " dispatch dropped");
                }
                finishStreamDispatch(conn);
            }

            @Override
            public void onDiscard() {
                // The mailbox was closed/opened while this attempt was still
                // queued (a late handler submitted it after the stop drain).
                // It never ran, so release the claim-waiter registration and
                // the active-handler reference it owns; otherwise the count
                // stays elevated and stopInternal() retains the connection
                // forever. A duplicate queued copy may also be discarded:
                // only the copy that finishes the chain may balance the
                // single scheduling reference.
                stream.removeClaimWaiter(this);
                if (attemptDone.compareAndSet(false, true)) {
                    finishStreamDispatch(conn);
                }
            }
        })) {
            finishStreamDispatch(conn);
        }
    }


    /**
     * Processes a socket event through the HTTP handler. May run on the poll
     * thread (inline fallback, connection teardown) or on an executor
     * worker; native QUIC operations are hopped to the poll thread by the
     * socket wrapper either way.
     */
    private AbstractEndpoint.Handler.SocketState processSocketInline(
            Ngtcp2SocketWrapper wrapper, SocketEvent event) {
        AbstractEndpoint.Handler.SocketState state = AbstractEndpoint.Handler.SocketState.CLOSED;

        if (wrapper.isClosed()) {
            // Terminal events may be scheduled after an earlier event closed
            // the wrapper. Never invoke the handler on a retired wrapper: the
            // stream is already deregistered, no data can arrive, and a second
            // dispatch would duplicate release/onError handling.
            return state;
        }

        try {
            wrapper.checkError();
        } catch (IOException x) {
            event = SocketEvent.ERROR;
            wrapper.setError(x);
            log.error(sm.getString("ngtcp2Endpoint.socketCheckError"), x);
        }

        Handler<QuicStream> handler = getHandler();
        if (handler != null) {
            try {
                state = handler.process(wrapper, event);
                if (state == AbstractEndpoint.Handler.SocketState.CLOSED) {
                    // SUSPENDED deliberately leaves the wrapper open; the
                    // handler resumes it through the normal async path.
                    wrapper.close();
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (recordFatalBindingFailure("handler process", t) == null) {
                    log.error(sm.getString("ngtcp2Endpoint.handlerProcessError"), t);
                }
                wrapper.close();
                state = AbstractEndpoint.Handler.SocketState.CLOSED;
            }
        }
        return state;
    }


    // ------------------------------------- Protocol error codes

    long getDefaultStreamErrorCode() {
        return errorCode(getQuicProtocol(), QuicProtocol::getDefaultStreamErrorCode);
    }

    private long getConnectionRejectErrorCode() {
        return errorCode(getQuicProtocol(), QuicProtocol::getConnectionRejectErrorCode);
    }

    private long getStreamRejectErrorCode() {
        return errorCode(getQuicProtocol(), QuicProtocol::getStreamRejectErrorCode);
    }

    private long getGracefulShutdownErrorCode() {
        return errorCode(getQuicProtocol(), QuicProtocol::getGracefulShutdownErrorCode);
    }

    /*
     * Shared null-guard for the protocol error-code accessors: without a
     * protocol (not started yet / already stopped) report code 0.
     */
    private static long errorCode(QuicProtocol protocol, ToLongFunction<QuicProtocol> code) {
        return protocol == null ? 0 : code.applyAsLong(protocol);
    }


    // ------------------------------------- Socket Processor

    /*
     * Socket processor used for events that arrive through
     * {@link AbstractEndpoint#processSocket}. The poll loop's own dispatches
     * use {@code dispatchToExecutor()}, but async Servlet completion,
     * dispatch, error and timeout events from {@code AbstractProcessor}
     * reach this class through
     * {@code SocketWrapperBase.processSocket()} ->
     * {@code AbstractEndpoint.processSocket()} ->
     * {@code createSocketProcessor()}. It is therefore a live dispatch path
     * and must keep the same claim, active-handler and requeue accounting as
     * the poll-path dispatch. The OpenSSL endpoint's equivalent processor is
     * live for the same reason.
     */
    private class QuicSocketProcessor extends SocketProcessorBase<QuicStream> {

        private QuicSocketProcessor(SocketWrapperBase<QuicStream> socket,
                SocketEvent event) {
            super(socket, event);
        }


        @Override
        protected void doRun() {
            Ngtcp2StreamWrapper stream = (Ngtcp2StreamWrapper) socketWrapper.getSocket();
            if (stream != null && (stream.isFreed() || stream.isDeregistered())) {
                // Stale async event queued before teardown: do not increment
                // handler accounting or dispatch on destroyed stream state.
                return;
            }
            Ngtcp2ConnectionWrapper conn = (stream != null) ? stream.getConnection() : null;
            if (conn != null && (conn.isClosing() || conn.isClosed() ||
                    conn.isFreed())) {
                return;
            }
            if (conn != null) {
                conn.incrActiveHandlers();
            }
            boolean claimed = false;
            try {
                // Claim the stream for the duration of this dispatch, the
                // same way the poll-path dispatch does in
                // dispatchToExecutor(): concurrent handler execution on the
                // same wrapper is exactly what the flag prevents.
                if (stream != null) {
                    claimed = stream.compareAndSetProcessing(false, true);
                    if (!claimed) {
                        // A poll-path dispatch owns the stream. The event is
                        // not level-triggered, so re-queue it rather than
                        // dropping it.
                        scheduleStreamDispatch(
                                (Ngtcp2SocketWrapper) socketWrapper, stream, event, true);
                        return;
                    }
                    if (stream.isFreed() || stream.isDeregistered()) {
                        // Teardown raced the claim: drop the event without
                        // invoking the handler and release the claim/reference.
                        stream.clearProcessing();
                        wakeClaimWaiters(stream, conn);
                        claimed = false;
                        return;
                    }
                }

                if (stream != null) {
                    // Shared dispatch core with the poll path. No LONG
                    // re-arm: async re-dispatch events do not drive read
                    // interest.
                    runStreamDispatch((Ngtcp2SocketWrapper) socketWrapper,
                            stream, conn, event, false);
                } else {
                    processSocketInline((Ngtcp2SocketWrapper) socketWrapper, event);
                }
            } finally {
                if (!claimed) {
                    finishStreamDispatch(conn);
                }
                // Return the processor to the cache only after this run's
                // cleanup has finished; never push on the re-queued path,
                // whose event is now owned by scheduleStreamDispatch().
                // This endpoint does not cache SocketProcessor instances:
                // processorCache is never initialised for QUIC, so no push is
                // performed here. A future cache implementation must clear
                // socketWrapper/event before pushing to avoid retaining a
                // closed stream wrapper and its connection (the OpenSSL QUIC
                // endpoint documents the same requirement).
            }
        }
    }
}

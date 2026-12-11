# Review: org.apache.tomcat.util.net.quic.quiche.QuicheStreamWrapper

**Role:** Pure-Java bookkeeping wrapper implementing the transport-neutral `QuicStream`
interface for one QUIC stream on the quiche backend. quiche keeps all stream state inside the
parent `quiche_conn` (no per-stream native handle), so this class performs no native calls and
owns no native lifetime: it tracks the stream ID and direction (derived from the RFC 9000
§2.1 ID bits), the put-mode read buffer (growable for identified client unidirectional streams),
the volatile write buffer used for server-initiated unidirectional streams, the read-state/FIN
latch, the `readPending` cross-thread readiness hint, the dispatch processing claim plus its
claim-waiter queue, the concluded flag, the server-uni creation notification, the
deregistered/freed lifecycle flags, and the write/read interest latches. All native I/O and
state transitions are performed by `QuicheEndpoint`, `QuicheSocketWrapper` and
`QuicheConnectionWrapper` on the QUIC poll thread. Verified against the code, not just javadoc.

**Reviewed:** 672 lines (entire file, all lines read). 2026-12-10.

## Issues

No issues found.

The class is a small, self-contained state holder; every method was traced to its actual
callers and contracts (see below). No functional, security, robustness or documentation defect
was substantiated.

### Areas checked (with verification method)

1. **Stream-type derivation (`deriveType`, L214-222)** — RFC 9000 §2.1 bit semantics as seen
   by a server verified: bit 0 = initiator (0 client / 1 server), bit 1 = direction
   (0 bidi / 1 uni). Client-uni → `TYPE_READ`, server-uni → `TYPE_WRITE`, bidi → `TYPE_BIDI`;
   all four ID residues (id&3 == 0,1,2,3) map correctly. Constants 1/2/3 have exact parity with
   `QuicPoll.SSL_STREAM_TYPE_READ/WRITE/BIDI` (openssl/QuicPoll.java:187-195), as the javadoc
   claims. Consumers agree: QuicheEndpoint.java:4432-4438 (sweepReadable raw-bit routing),
   4627, 4710, 4882 (sweep filters), 6409/6516/6531 (active-stream count + READ/WRITE shutdown
   gating on `TYPE_BIDI`), QuicheConnectionWrapper.java:1234 (`TYPE_WRITE` gate in
   `writeToStream`'s DONE handling, whose comment documents the sole production caller).
   Sign-safe for arbitrary `long` IDs (bitwise tests only).

2. **No native surface / no use-after-close possible in this class** — the class makes zero
   native calls and holds no native handle; `setFreed()` (L546-551) is bookkeeping only, exactly
   as the class javadoc (L25-44) states. There is no Cleaner and no free-ordering constraint
   here; the connection Cleaner lives in `QuicheConnectionWrapper.State` (verified,
   QuicheConnectionWrapper.java:1440-1489). Consumers re-check `isFreed()`/`isDeregistered()`
   plus connection liveness before every native operation (`QuicheSocketWrapper.liveStream()`
   L205-215; `QuicheEndpoint.closeStreamByHandler` L6484-6489; `writeChunk` re-check L1118-1121;
   `QuicheConnectionWrapper.writeToStream` L1194-1200), satisfying the `QuicStream.isFreed()`
   advisory contract (QuicStream.java:109-122).

3. **FIN / read-state state machine (`setFinReceived` L348-360, `setReadState` L323-328)** —
   terminal states (RESET_REMOTE/RESET_LOCAL/CONN_CLOSED) are never downgraded to FINISHED and
   the FIN is not latched in that case; consumers rely on this: `fillReadBufferDirect0` checks
   terminal states *before* the FIN cache (QuicheSocketWrapper.java:657-668), and the
   critical-uni-stream truncation detection uses `isFinReceived()` + readState
   (QuicheEndpoint.java:5029-5046). All mutations of `readState`/`finReceived`/`readBuffer`
   occur on the QUIC poll thread — verified every caller: `drainIntoStreamBuffer`
   (QuicheEndpoint.java:5231-5276, poll-thread sweeps/prefetch), `fillReadBufferDirect0`
   (QuicheSocketWrapper.java:613-744, reached only via `onPollThread`),
   `readUnidirectionalStream` (poll thread). No cross-thread writer exists, so the
   check-then-set sequences need no atomics. Write order in `setFinReceived`
   (finReceived → readPending → readState=FINISHED, all volatile) gives any thread that
   observes FINISHED a happens-before guarantee of seeing finReceived=true. `Http3Processor`
   consumes only `getReadState()` (Http3Processor.java:2422-2430, 2612-2614, 2630-2632) —
   consistent.

4. **`readPending` readiness hint cannot be wrongly cleared or strand a reader** —
   `clearReadPendingIfEmpty()` (L379-388) clears only when the pre-read buffer is truly empty
   (put-mode `position == 0`), no FIN and state OK; its only callers are
   QuicheSocketWrapper.java:642/648 inside `fillReadBufferDirect0`, which first passes the
   `liveStream()` guard. The terminal hints set by `setFreed()` (L550) and `setDeregistered()`
   (L573) therefore cannot be cleared, and a parked reader in `awaitReadableData`
   (QuicheSocketWrapper.java:344-355) always observes them and terminates via EOFException
   instead of waiting on an already-consumed native edge. The level-triggered sweeps consume
   the hint as a conservative readiness source (QuicheEndpoint.java:4640, 4663); a hint left
   set on a terminal/dead stream costs at most a redundant signal and the stream is evicted
   from the interest/pending sets (L4654-4660, 4564-4566) or by `closeAllStreams()`
   (QuicheConnectionWrapper.java:1400-1426). No busy-loop path found.

5. **`setDeregistered()` side effects (L568-590)** — idempotent and race-balanced: the
   write/read interest releases are CAS-gated (`clearWriteInterest()`/`clearReadInterest()`),
   so a double invocation (e.g. `closeStreamByHandler` then `closeAllStreams`) cannot
   double-release the connection re-arm index. The documented race with a late
   `registerWriteInterest()` (field javadoc L173-181) is real but handled:
   `QuicheSocketWrapper.registerWriteInterest` L1255-1261 releases its own unit after the add
   when a close raced it, and `rearmWriteWaiters` (QuicheEndpoint.java:4885-4910) self-heals
   stale entries. `connection` is final and non-null at all three production construction
   sites (QuicheEndpoint.java:4953, 5167, 5337), so no NPE path; the `QuicStream` contract
   only permits null connections for the OpenSSL wrapper's defensive construction.
   The `socketWrapper` back-pointer clear window (field javadoc L76-85) was checked against
   every reader: all either gate on deregistered/freed first (QuicheEndpoint.java:4564→4573,
   4630→4633, 4654→4662, 4710→4713, 4885→4892), capture the pointer before deregistering
   (closeStreamByHandler L6490-6494), or null-check (QuicheEndpoint.java:1984-1985,
   3130-3131; QuicheSocketWrapper.java:345-347, where a concurrent clear only degrades to the
   `hasReadPending()` branch, which `setDeregistered` sets before the clear).

6. **Claim-waiter queue (L110-111, L444-470)** — add/remove/poll delegate to a
   ConcurrentLinkedQueue; `removeClaimWaiter` uses identity equality, safe because each waiter
   is a unique anonymous `DiscardablePollTask` instance (QuicheEndpoint.java:7090+). The full
   schedule → park → wake → abort/discard lifecycle was traced across `scheduleStreamDispatch`
   (L7061-7185, including the documented no-self-resubmit rationale and the `attemptDone`
   single-completion CAS), `wakeClaimWaiters` (L6901-6909), `runStreamDispatch` finally
   (L6876-6886), `discardQueuedDispatches` (L6923-6930) and
   `QuicheConnectionWrapper.closeAllStreams` (L1400-1414, which balances exactly the references
   of the waiters it discards). Each parked waiter owns exactly one active-handler reference
   taken at schedule time; no double-decrement or leaked reference attributable to this class.

7. **Buffer growth is bounded — no attacker-driven unbounded buffering via this class** —
   `growReadBuffer()` (L298-304) preserves the put-mode protocol (flip → put → new buffer has
   buffered bytes at [0,position), limit == capacity). Its sole caller
   (QuicheEndpoint.java:4975-4980) grows only when the buffer is full
   (`position == capacity`) and `capacity < readBufferSize`, then re-fetches the buffer
   reference; `readBufferSize` is validated to [1, 1 MiB] (L739-755, MIN/MAX_READ_BUFFER_SIZE
   L139-145), so per-stream heap buffering is bounded by configuration regardless of client
   data. Unknown-type client unidirectional streams are never grown and their payload is
   discarded (`isClientUniStreamDiscarded` gate). Drain loops are separately bounded
   (READ_DRAIN_MAX_ATTEMPTS=20, UNI_DRAIN_MAX_ROUNDS=20, L279-288). Growth happens only for
   identified control/QPACK streams, and the QUIC max-streams limit bounds the stream count.

8. **Write buffer visibility/ownership** — `writeBuffer` is volatile, matching the
   `QuicStream.getWriteBuffer()` contract ("ngtcp2 and quiche use a volatile field",
   QuicStream.java:154-158). All mutations occur on the poll thread (createServerUniStreams,
   flushServerUniStreamWrite, sendStreamLimitNotification with its
   MAX_CONTROL_STREAM_NOTIFICATION_BUFFER cap, QuicheConnectionWrapper.writeToStream); the
   manager-side `getWriteBuffer().hasRemaining()` probe (Http3ConnectionManager.java:1780-1787)
   is a conservative defer hint only, and the endpoint flush respects
   `quiche_conn_stream_capacity` (QuicheEndpoint.java:5478-5483), so no write beyond the QUIC
   window.

9. **Interface contract compliance** — no `equals()`/`hashCode()` overrides (identity semantics
   preserved; required because wrappers key the connection re-arm maps,
   QuicheConnectionWrapper.java:783). `isLateDuplicate()` is not overridden and correctly
   returns the default `false`: quiche's `closeStreamByHandler` issues a READ shutdown that
   drops buffered data and keeps a finalised stream permanently non-readable
   (QuicheEndpoint.java:6472-6479, 6531-6547), so it cannot re-fire a late edge — exactly the
   case QuicStream.java:125-141 says may always return false. The architecture doc
   webapps/docs/architecture/http3/late-duplicate-drain-plan.md (L100-101) confirms
   "OpenSSL and quiche never set the late-duplicate flag". ngtcp2 overrides it because its
   poll model can re-fire; the designs differ but are each contract-compliant.

10. **Untrusted-input review** — the only attacker-influenced values entering this class are
    the stream ID (pure bit arithmetic in `deriveType`, no indexing/allocation) and the
    buffered stream bytes (stored in configuration-bounded buffers, item 7). No NPE, overflow,
    unbounded-allocation, cross-stream-confusion or lifecycle-error path reachable from client
    data was found. Flow-control enforcement itself lives in quiche native code and the
    capacity-gated send paths, not in this class.

11. **Dead code / doc accuracy** — every method is referenced from
    QuicheEndpoint/QuicheConnectionWrapper/QuicheSocketWrapper or the HTTP/3 layer (grep-
    verified: hasReadInterest, hasWriteInterest, setReadPending, isProcessing, getStreamType,
    growReadBuffer, clearReadPendingIfEmpty, all claim-waiter and interest-CAS operations,
    getSocketWrapper/setSocketWrapper, isServerUniCreationNotified/setServerUniCreation
    Notified). The checkable javadoc claims were verified: put-mode protocol (L41-43) matches
    drainIntoStreamBuffer/fillReadBufferDirect0/readUnidirectionalStream;
    `serverUniCreationNotified` "set only once its stream-type/init bytes have been accepted by
    quiche" (L149-156) matches `notifyServerUniStreamCreatedIfReady`
    (QuicheEndpoint.java:5370-5407, refuses while writeBuffer hasRemaining) and the
    tombstone-on-init-failure paths (L5309-5316, 5349-5356); `isConcluded()` "(FIN sent)"
    (L484-491) matches quiche's zero-length FIN send with no reset-substitution path
    (QuicheSocketWrapper.java:1188-1213 — unlike ngtcp2, whose javadoc documents the reset
    substitution); the `deregistered` javadoc's "closeAllStreams() may also set it from the
    stop thread" (L158-164) matches QuicheConnectionWrapper.java:1400-1408.

## Verified non-issues

- **`growReadBuffer()` has no self-validation of `newCapacity`** (the OpenSSL sibling guards
  with `capacity <= current.capacity()` and returns). Breaching the documented precondition
  ("must exceed the current capacity", L296) would throw BufferOverflowException mid-copy and
  leave the old buffer flipped. Dismissed: the sole caller upholds the precondition
  (QuicheEndpoint.java:4976-4979) and re-fetches the buffer afterwards; the only way to break
  it is a concurrent shrink of the admin-configurable `readBufferSize` between the check and
  the grow — a trusted-input scenario with no production caller of `setReadBufferSize` in
  java/ (grep-verified), and the outcome would be a failed connection, not corruption.
- **`setConcluded()` can mark concluded when the FIN hop was silently skipped** because the
  connection was already freed (QuicheSocketWrapper.java:769-775 + the inner task's
  `conn.isFreed()` early return L1194-1196). Dismissed: the only consumer that acts on the
  flag re-checks connection liveness first (`closeStreamByHandler` L6526-6530), and a stream
  on a freed connection is terminal regardless.
- **`readBuffer` is non-volatile while `hasBufferedReadData()` is called from worker threads**
  (L403-413). Dismissed: the javadoc explicitly documents the probe as a "racy but harmless
  hint"; all correctness-critical readers run on the poll thread, the readiness sweeps re-check
  with backstops (native `stream_readable` probe, `readPending` volatile), and the only growth
  path (client unidirectional streams) has no parked workers.
- **`readPending` remains `true` after FIN/terminal states** (never cleared for terminal
  states). Dismissed: intentional — parked readers must observe the terminal condition without
  a new native edge (field javadoc L124-133); dead streams leave the sweep sets and no loop
  consumes the hint repeatedly.
- **`clearReadPendingIfEmpty()`'s null check on `getReadBuffer()`** — `readBuffer` can never
  be null (constructor requires it; all three call sites allocate). Harmless defensiveness.
- **`setReadState()` does not document its `readPending` side effect** in the method javadoc.
  Dismissed: the side effect is documented on the `readPending` field ("terminal read-state
  transitions") and the method javadoc is not contradicted; below the reporting bar.
- **`toString()` prints "QuicStream[id=...]" instead of the concrete class name** — intentional
  transport-neutral convention, identical in Ngtcp2StreamWrapper (L661-665) and the OpenSSL
  wrapper (L775-779).
- **quiche lacks the ngtcp2 `lateDuplicate`/`countedActiveStream` fields** — intentional per
  the QuicStream contract and late-duplicate-drain-plan.md; quiche prevents late edges via the
  READ shutdown in `closeStreamByHandler`, and the active-stream count is incremented/decremented
  endpoint-side with poll-thread serialization (processAcceptedBidi L5195-5198 vs
  closeStreamByHandler L6516-6517, both on the poll thread; teardown decrements only for
  wrappers still in the map, which closeStreamByHandler removes before decrementing).
- **Double active-stream decrement between `closeStreamByHandler` and `teardownConnection`** —
  chased down: both run on the poll thread (serialized), closeStreamByHandler removes the
  wrapper from the endpoint map before decrementing and early-returns on deregistered/freed,
  and teardown only decrements streams still present in the map. No double-decrement path.

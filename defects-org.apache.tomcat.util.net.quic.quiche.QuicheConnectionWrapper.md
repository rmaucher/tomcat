# Review: org.apache.tomcat.util.net.quic.quiche.QuicheConnectionWrapper

**Role:** quiche-backend implementation of the transport-neutral `QuicConnection`
view (verified against code): it owns the native `quiche_conn*` pointer and its
CAS-serialized, Cleaner-protected free state machine (`freeState`/`freeConnOnce`/
`State`), the per-connection bookkeeping (stream maps, CID set, read/write
re-arm indices, pending-send queue, claim/queued-dispatch accounting, timer
deadline cache), the sanitized/cached SNI read, the worker→poll-thread hop for
`failConnection`, and the `writeToStream` contract used by the HTTP/3 QPACK
decoder-instruction flush. All native access is poll-thread confined except the
free path (stop thread after the loop is joined, Cleaner thread); verified
against `QuicheEndpoint` call sites (create/accept/acceptConnection, dispatch
machinery, teardown, stop/start, protocol-data flush, send loop).

**Reviewed:** 1490 actual lines (the task brief estimated ~551; every line was
read, in two chunks). 2026-12-10.

Method: full file read; cross-checked against the `QuicConnection`/`QuicStream`
interfaces, `QuicheEndpoint` (348 KB — all wrapper-interaction paths read),
`QuicheStreamWrapper`, `QuicheSocketWrapper` (re-arm/interest users),
`QuicheBindings` (error constants + signatures), `Http3ConnectionManager` /
`Http3Processor` (protocol-layer users), the OpenSSL and ngtcp2 twin wrappers
and endpoints, `ExceptionUtils`, and `test/org/apache/coyote/http3/` (no
wrapper-specific unit tests exist; functional tests require the native library,
which is not in this repo).

## Issues

## Verified non-issues

- **`failConnection` hop failure/timeout marks closed without a CONNECTION_CLOSE**
  (lines 544-560): documented best-effort (javadoc 527-531); the catch path's
  `setClosed()` + `kickPollLoop()` are reclaimed by `scanClosedForTeardown`
  (QuicheEndpoint.java:3162-3168, ≤1 s cadence) and `sweepConn`'s closed-claim
  (3000-3007); a late-executing hop task skips via the endpoint's own
  `isClosed()` guard (6571-6573). Identical pattern to the ngtcp2 twin
  (Ngtcp2ConnectionWrapper.java:554-577). Peer only waits out its idle timeout
  in the rare 30 s poll-stall scenario.
- **Interrupted `failConnection` hop**: `callOnPollThread` restores the
  interrupt flag before rethrowing (QuicheEndpoint.java:2652-2655); the
  wrapper's catch treats it like any other hop failure — same documented
  trade-off as above.
- **`setProtocolDataPending` race leaving a mark on a torn-down connection**
  (lines 269-284): the mark is only consulted via `isProtocolDataPending()` for
  connections still in the endpoint maps (QuicheEndpoint.java:4034, 1941); a
  torn-down wrapper is unreachable and GC'd, and the endpoint re-checks
  closed/freed before transitioning (2525-2529). Teardown re-clears the mark
  after `setClosed()` (6440, 6450).
- **Double-free / use-after-free of the native conn**: `freeState` CAS
  serializes explicit frees and the Cleaner (729-744, 1463-1487); `isFreed()`
  covers IN_PROGRESS/FAILED/FREED so no caller touches the pointer during or
  after a free; a failed free stays retryable but never "usable". The
  duplicated free logic in `State` is deliberate (State must not reference the
  wrapper; documented, commit 5448134300).
- **`writeScratch` / `pendingSends` thread confinement** (lines 786-804): every
  `writeToStream` caller runs on the poll thread (QuicheEndpoint.java:4034-4036,
  5012) or on the stop thread after `stopInternal` joined the poll loop
  (1583-1607, drain at 1941-1943); `closeAllStreams()`'s `pendingSends.clear()`
  only runs after the send loop stopped or from the last handler worker when
  the poll thread is dead (freeRetainedConnection guard,
  QuicheEndpoint.java:6968-6972).
- **`closeAllStreams()` claim-waiter discard accounting** (1400-1426):
  exactly-once via `ConcurrentLinkedQueue.poll()` racing the schedule task's
  `attemptDone` CAS (QuicheEndpoint.java:7078-7184); `wakeClaimWaiters`
  rebalances references whose re-submission fails (6901-6909); waiters missed by
  the drain self-terminate within the claim budget or on mailbox discard.
- **`discardQueuedDispatches()` decrementing `activeHandlers` directly instead
  of via `finishStreamDispatch`** (1079-1092): the caller invariant is
  documented (1068-1075) and honored — the stop/start paths drive the pending
  free themselves (QuicheEndpoint.java:1455-1497, 1675-1685 + 1729-1739).
- **`getSniHostName()` swallowing a fatal binding `AssertionError`** (429-439):
  unlike the ngtcp2 twin, quiche's hop path records it —
  `DiscardablePollTask.run` calls `recordFatalBindingFailure("poll task", t)`
  before completing the future exceptionally (QuicheEndpoint.java:2625-2630).
  The `isNativeCaller()` direct path (used by the accept-time read at
  4164) swallows without recording, but the same accept already performed the
  ALPN native read first and every subsequent native call funnels through a
  recording catch — an unrecorded window of <1 poll iteration under a broken
  binding only.
- **SNI cached as final `""` (no `sniResolved` re-read like OpenSSL)**: quiche's
  eager read runs only after `quiche_conn_is_established`
  (QuicheEndpoint.java:4095-4096 → 4164), so the ClientHello is parsed and `""`
  is authoritative; the OpenSSL mid-handshake ambiguity does not exist here.
- **`readSniHostName` hardening** (480-519): out params initialized before the
  native call; length bounded to 0..65535 before `reinterpret`; US_ASCII decode
  plus control/non-ASCII rejection prevents CR/LF and ≥0x80 bytes reaching
  logs/cert lookups; `Locale.ENGLISH` lower-casing avoids the Turkish-I trap.
- **`writeToStream` buffer-position contract**: every return path advances the
  position by exactly the accepted count (verified line-by-line, 1180-1292);
  native-call failures restore the position before rethrowing (1285-1291, added
  in commit 5448134300).
- **Unchecked `(QuicheStreamWrapper) stream` cast** (1193): mandated by the
  interface contract (QuicConnection.java:195-198); the only caller passes the
  manager's own decoder stream of the same connection.
- **Client-triggered unbounded growth**: `pendingSends` capped at
  `MAX_PENDING_SENDS`=64 with oldest-first loss (QuicheEndpoint.java:6170-6172,
  6217-6219); the QPACK instruction queue is capped in the manager
  (1705-1716); `pendingReadDispatches`/`pendingUniStreamDrains` are per-stream
  sets; `pendingRequestStreamIds` is bounded by the advertised stream limit;
  the wrapper's own maps are cleared by `closeAllStreams()` on teardown.
- **Unused `errPtr` out-parameter in `writeToStream`** (1224-1227): the native
  side only stores a code there; classification uses the return value, and the
  endpoint's parallel write path does the same (QuicheEndpoint.java:5484-5489)
  or reads it for debug logging only (QuicheSocketWrapper.java:1201-1208).
  Harmless dead weight, not a correctness issue.
- **`addCid` benign race on `connectionId`** (346-351): all CID registration
  runs on the poll thread (QuicheEndpoint.java:3826-3828, 4303); even a
  concurrent double-set would only pick a different (still valid) stable CID.
- **Timer fields `timerDeadlineMs`/`timerSeq`** (151-152): only
  `refreshTimerDeadline`/heap rebuild/peek touch them, all poll-thread
  (QuicheEndpoint.java:3201-3285); `lastRejectedStreamId` likewise
  (5137-5138, poll-thread sweep path).
- **Javadoc accuracy spot-checks**: class javadoc (45-62), `failConnection`
  (522-536), `writeToStream` stop-thread extension claim (1151-1157 — quiche's
  shutdown drain does flush protocol data, QuicheEndpoint.java:1941-1943),
  `closeAllStreams` (1387-1399), `discardQueuedDispatches` caller invariant
  (1058-1078) and the re-arm index docs (747-784) all match the code and the
  callers examined.

# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2ConnectionWrapper

**Role:** The ngtcp2-backend implementation of `QuicConnection` (verified against code and the
`QuicConnection` interface javadoc): it owns the native `ngtcp2_conn*` pointer and its once-only
Cleaner-protected free path (`freed`/`connectionFreeFailed` CAS pair), the per-connection
bookkeeping (stream maps, CID set, read/write re-arm indices, pending-send queue, tombstones,
claim/queued-dispatch accounting), and the `writeToStream` contract used by the HTTP/3 QPACK
decoder-instruction flush; `failConnection` and lazy SNI reads hop native work to the endpoint's
poll thread through the mailbox. All native access is poll-thread confined except the free path
(stop thread after the loop is joined, Cleaner thread) — verified against `Ngtcp2Endpoint`
call sites.

**Reviewed:** 1652 actual lines (the task brief estimated ~591; the file has grown well beyond
that — every line was read). 2026-12-10.

## Issues

## Verified non-issues

- **Double-free via the `freed` CAS rollback in `freeConnOnce()` (lines 772-806):** the
  acknowledged preemption window (javadoc lines 174-186) is safe: `Ngtcp2Bindings.ngtcp2_conn_free`
  removes the `CONN_STATES`/`TOKEN_STATES` entries before any native free
  (Ngtcp2Bindings.java:2406-2430) and returns early for an absent state, so a Cleaner that re-enters
  the free path after a rolled-back `freed` flag is a no-op. The sticky-first ordering
  (`connectionFreeFailed` before `freed.set(false)`) closes the reverse window. Javadoc claim
  verified accurate.
- **`State.run()` making a `get_ssl` failure sticky while `freeConnOnce()` retries it (lines
  1616-1650 vs 783-792):** a real asymmetry, but `ngtcp2_conn_get_ssl` is a ConcurrentHashMap
  lookup plus a field read that can only throw `OutOfMemoryError`; no practical impact. Not reported.
- **Claim-waiter / queued-dispatch double-decrement between `closeAllStreams()` (lines 1550-1576),
  the endpoint's `discardQueuedDispatches()` (Ngtcp2Endpoint.java:7145-7152) and
  `wakeClaimWaiters()` (7123-7131):** `ConcurrentLinkedQueue.poll()` atomicity guarantees exactly
  one consumer per waiter/record; every interleaving I traced (worker polls a waiter concurrently
  with `closeAllStreams`, task re-parks itself after a teardown drain, executor task claiming a
  record the stop path also polls via `QueuedDispatch.tryClaim`, lines 909-930) balances each
  active-handler reference exactly once. The `QueuedDispatch` claim protocol in
  `dispatchToExecutor` (Ngtcp2Endpoint.java:6921-7026) and `releaseFailedDispatch` (7040-7062)
  is consistent with it.
- **`setProtocolDataPending()` `endpoint == null` branch (lines 322-330) diverging the endpoint's
  `protocolDataPendingCount`:** unreachable in production — `setEndpoint(this)` runs immediately
  after construction in `createConnection()` (Ngtcp2Endpoint.java:3958-3960) before the connection
  is exposed anywhere, and the connection manager is registered later at accept (4410).
- **Cross-connection write via `writeToStream`'s unchecked `(Ngtcp2StreamWrapper) stream` cast
  (line 1332):** the `QuicConnection.writeToStream` contract requires a same-connection stream;
  the only caller (Http3ConnectionManager.flushPendingDecoderInstructions:1794-1806) passes
  `state.serverQpackDecoderStream` from its own per-connection state, which the endpoint populates
  only from that connection's own server-uni streams (`ensureServerUniStreamReady` →
  `serverUniStreamCreated`, Ngtcp2Endpoint.java:5481-5489, 626-640). No attacker path.
- **Unbounded per-connection growth from client behaviour:** every client-influenced structure is
  bounded — tombstones 4096 (`MAX_DISCARDED_STREAM_IDS`, eviction verified at lines 1272-1280),
  `pendingSends` 64 with oldest-first loss (cap enforced in the send loop,
  Ngtcp2Endpoint.java:6274/6321), `serverUniStreams` ≤ 3 (protocol-fixed indices), QPACK decoder
  backlog capped by `MAX_PENDING_DECODER_INSTRUCTIONS` before `writeToStream` is reached
  (Http3ConnectionManager.java:1705-1716), `writeScratch` sized by server-side writes (QPACK
  instructions/SETTINGS/GOAWAY — not attacker-controlled), stream maps bounded by ngtcp2 flow
  control and the concurrent-stream limit.
- **`getServerUniStreams()` (lines 1209-1215) adding a `null` if an entry is removed between the
  `TreeSet` copy and the `get()`:** all mutations (`registerServerUniStream`/`removeServerUniStream`)
  and all reads (`sweepWritable`, `flushStagedStreamWritesForShutdown`) happen either on the poll
  thread or on the stop thread after the poll loop has provably stopped; no concurrent mutation
  exists.
- **SNI validation gaps (lines 497-535):** length bounded to [0, 65535] (the binding actually
  caps the scan at 256 bytes, Ngtcp2Bindings.java:2323-2332), non-ASCII and control characters
  rejected, US_ASCII decoding maps bytes ≥ 0x80 to U+FFFD (also rejected), lower-cased with
  `Locale.ENGLISH`; log-injection safe. The `len > 65535` branch is defensive dead code given the
  256-byte binding cap, documented as parity with the sibling readers — not a defect.
- **`failConnection` hop-failure fallback (lines 553-577) stranding a connection:** the
  `setClosed()` + `kickPollLoop()` fallback is covered by `sweepConn`'s closed-connection teardown
  (Ngtcp2Endpoint.java:3094-3112, including the parked-CONNECTION_CLOSE flush) and the
  `scanClosedForTeardown` safety net (3263-3271); a hop task that runs late is guarded by
  `endpoint.failConnection`'s `isClosed()/isFreed()` check (6775-6777) and
  `queueConnectionClose`'s `isClosing()` idempotency (6822-6824). Simultaneous close from two
  workers and worker-close-racing-poll-close are both idempotent.
- **Timer sequence wraparound (`timerSeq`, lines 142-143, 1044-1057):** heap freshness is decided
  by equality (`entry.seq != entry.conn.getTimerSeq()`, Ngtcp2Endpoint.java:3355-3356), not
  ordering, so wraparound can only invalidate stale entries; a false "fresh" match would require
  2^32 refreshes of the same connection, and the heap is rebuilt long before that
  (3333-3336, 3386-3400).
- **Cleaner retaining the endpoint/wrapper (lines 1587-1651):** the `State` captures only the
  shared `AtomicBoolean`s and the forget callback, which captures only the two per-connection
  policy maps — not the manager, endpoint or wrapper (QuicCertificateManager.java:1561-1569) — so
  no strong-reference cycle can prevent the Cleaner from running; the native free still happens on
  every path where no explicit teardown ran.
- **`writeToStream` accepting writes while `closing` (line 1333 checks `isClosed`/`isFreed` but
  not `isClosing`):** correct — stream data written before the queued CONNECTION_CLOSE is still
  deliverable, and the binding's send loop drains stream data ahead of/around the close flag;
  dropping such writes early would corrupt the peer's view of frames sent before the close.
- **`lastRejectedStreamId = -1` sentinel (lines 154-164, 699-712):** client-initiated bidi stream
  IDs are ≥ 0 and never reused on a connection (RFC 9000 §2.1), so -1 cannot collide with a real
  ID; the single-slot suppression plus the READ-shutdown of rejected streams (Ngtcp2Endpoint.java:
  5224-5253) bounds the repeated-GOAWAY growth the field comment describes.
- **`closeAllStreams()` not clearing `queuedDispatchStreams`, `closedServerUniStreamIds`,
  `discardedBidiStreamIds`/`Order`, `cids`, `connectionId`:** all are bounded (≤ 3 server-uni
  stream IDs; ≤ 4096 tombstones; in-flight dispatch records; CIDs cleared by
  `teardownConnection`, Ngtcp2Endpoint.java:6584-6587) and belong to a wrapper that is being torn
  down or retained only until its handlers finish; no unbounded retention.
- **`toString()` exposing the native pointer and protocol (lines 1579-1584):** server-side logging
  only; not attacker-visible. The connection identifier exposed via `getConnectionId()` is the
  minted wire SCID in lowercase hex (CidKey.toString, CidKey.java:77-84), matching the
  `QuicConnection.getConnectionId` contract, stable for the connection lifetime (first CID kept,
  lines 87-93, 1423-1428).
- **Identity semantics requirement:** the wrapper (and `Ngtcp2StreamWrapper`) override neither
  `equals()` nor `hashCode()`, as the `QuicConnection`/`QuicStream` interface javadocs require for
  identity-keyed per-connection maps.

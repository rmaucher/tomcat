# Review: org.apache.tomcat.util.net.quic.openssl.QuicConnectionWrapper

**Role:** OpenSSL-backend connection wrapper: implements the transport-neutral
`QuicConnection` view over a native OpenSSL QUIC connection `SSL*`. It owns the
per-connection bookkeeping (stream map, pending-stream park list, server
unidirectional streams), the sanitized/cached SNI read (shared with the
certificate manager), the worker→poll-thread hop for `failConnection()` and
SNI reads, `writeToStream()` with partial-write / terminal-state / hard-error
semantics, the active-handler + queued-dispatch accounting that defers the
native SSL free until workers finish, `closeAllStreams()` teardown, and a
Cleaner-based deferred native free that is handed to the poll thread.
**Reviewed:** 1701 actual lines (task brief estimated ~610; the file is 1701). 2026-12-10.

Method: full file read; cross-checked against `QuicConnection`/`QuicStream`
interfaces, `QuicOpenSSLEndpoint` (accept, stream accept/registration, dispatch,
teardown, stop, protocol-data sweep, SNI/ALPN checks), `QuicStreamWrapper`,
`QuicCertificateManager`, `QuicOpenSSLSocketWrapper`, `Http3ConnectionManager`,
`Http3Processor`, `AbstractEndpoint.checkSni`, the ngtcp2/quiche twin wrappers,
and `test/org/apache/coyote/http3/`.

## Issues

## Verified non-issues

- `addAcceptedStreams()` non-atomic `+=` on volatile longs (lines 375-378):
  safe — single writer only; both call sites (QuicOpenSSLEndpoint.java:9854,
  9857) are in `acceptStreamsLoop`, poll-thread-confined, and the javadoc
  documents the poll-thread requirement.
- Pending streams leaked by `closeAllStreams()`? No — accepted streams are put
  into the `streams` map before being parked in `pendingStreams`
  (QuicOpenSSLEndpoint.java:10371 vs 10378), and server uni streams are added
  to `streams` too (11064), so the teardown loop sees every stream SSL;
  `closeAllStreams()` also clears all three maps on success (1528-1532).
- `closeAllStreams()` claim-waiter drain + `activeHandlers` decrement
  (1457-1533): accounting closes. Each parked `ClaimWaiter` owns exactly one
  reference (taken at QuicOpenSSLEndpoint.java:8964, released idempotently via
  `handlerRefHeld`); `wakeClaimWaiters` polls the queue entry before
  re-submitting (9162-9187), so a waiter drained here can never also be
  queued; the double-decrement interleaving would require `closeAllStreams`
  to run concurrently with poll-task execution, which the threading model
  excludes (poll thread, or after the loop stopped, or with "no live poll
  thread" per the method javadoc). Identical pattern in both twins
  (Ngtcp2ConnectionWrapper.java:1550-1576, QuicheConnectionWrapper.java:1400-1426).
- `writeToStream()` failing `receiver` (the stream's connection) via `this`
  endpoint's mailbox (1323-1341): only diverges if a stream of a different
  connection is passed, which the `QuicConnection.writeToStream` contract
  (QuicConnection.java:195-198) forbids; the code comment acknowledges this
  explicitly.
- `failConnection()`/`getSniHostName()` `endpoint == null` branches (785-788,
  597-607): unreachable in production — `setEndpoint()` runs in
  `handleIncomingConnection()` (QuicOpenSSLEndpoint.java:7518) before
  `connectionOpen()` and any protocol callback (7542).
- `setProtocolDataPending(true)` late marks after teardown (429-445): the
  endpoint sweep balances closed/closing/freed connections
  (QuicOpenSSLEndpoint.java:5940-5948), `teardownConnection` clears the mark
  (10101) and `stopInternal` does the same per connection (3587); the
  wrapper-side early return is an optimization, not the only defense.
- Cleaner minimal-reachability design (constructor 480-491, `State` 1625-1700,
  `DeferredConnectionFree` 1591-1619): State holds only the shared flags and
  the endpoint queue, never the wrapper; all free paths re-check the sticky
  flags and CAS `freed`, so double-free from explicit-vs-Cleaner races is
  prevented (modulo the failure-path issue reported above).
- SSL-address reuse as poll-set/map key: `teardownConnection` removes the poll
  item only if it is still this connection's item (QuicOpenSSLEndpoint.java:10110-10114);
  `closeAllStreams` checks `pollSet.get(addr) == item` before removing
  (1474-1476).
- `QuicBindings.SSL_get_error(s.getSsl(), 0)` with ret=0 (1293): matches the
  `SSL_write_ex2` 1/0 return convention and is used identically at
  QuicOpenSSLSocketWrapper.java:1325 and QuicOpenSSLEndpoint.java:9626, 12236;
  it is read before any other native call, per the comment at 9621.
- `writeToStream()` terminal/hard-error semantics match the
  `QuicConnection.writeToStream` contract (consume-on-terminal, 0+retry on
  would-block, position restored before throwing): verified against
  `Http3ConnectionManager.flushPendingDecoderInstructions`
  (Http3ConnectionManager.java:1789-1814), which breaks the drain loop on
  no-progress and relies on prefix advancement; the QPACK flush runs on the
  poll thread (periodic sweep) or the stop-thread drain, both permitted by the
  javadoc (1250-1254).
- All four LocalStrings keys used by the class exist
  (openssl/LocalStrings.properties:124, 168, 169, 185); no dead accessors —
  every package-private/public method has a caller (verified by grep, e.g.
  `claimRetentionWarningLog` → QuicOpenSSLEndpoint.java:10196,
  `isStreamLimitGoawaySent` → 10553, cached cipher/certs/session →
  QuicOpenSSLSocketWrapper.java:1837-2055).
- Identity semantics required by `QuicConnection` (no `equals`/`hashCode`
  override): satisfied; `getConnectionId()` is a process-unique opaque hex
  sequence (68, 483-484), permitted by the interface for transports without a
  wire-CID accessor and never derived from a native pointer.
- `getSniHostName()` poll-thread hop blocking: bounded by
  `POLL_TASK_HOP_TIMEOUT_MS` (30 s, QuicOpenSSLEndpoint.java:4490), fails soft
  to "" and never touches native memory when the endpoint is gone or the
  connection is closed/freed; the empty-and-unresolved retry is bounded by
  real stream events (requests cannot dispatch before handshake completion).
- Unbounded per-connection growth from client behaviour: stream maps are
  bounded by the reconciled transport stream limits
  (`applyTransportStreamLimits`, QuicOpenSSLEndpoint.java:8215+; accepted
  counts include rejected streams that consumed credit, 9850-9858), pending
  streams are promoted once the control stream exists, and the dispatch/
  protocol-data queues are bounded by executor/teardown lifecycle.
- `ALPN` value logged by `ensureServedProtocol` is the server-validated
  negotiated protocol (set from `readAlpnProtocol`), not raw client bytes;
  `toString()` exposes only the opaque connection id, stream count and ALPN.

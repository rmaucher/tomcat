# Review: org.apache.tomcat.util.net.quic.openssl.QuicOpenSSLSocketWrapper

**Role:** The OpenSSL-QUIC backend's per-stream `SocketWrapperBase`. It is created only for
client-initiated **bidi request streams** (`QuicOpenSSLEndpoint.addPendingStreamToPollSet`,
QuicOpenSSLEndpoint.java:11136-11168 — server-initiated unidirectional streams get no wrapper) and
is handed to Coyote as the connection's socket. It bridges the generic QUIC view
(`QuicSocketWrapper`) and `SocketWrapperBase` to the native per-stream `SSL*`: every native
operation (`SSL_read_ex`, `SSL_write_ex2`, `SSL_stream_conclude`, `SSL_stream_reset`,
`SSL_handle_events`) is funnelled onto the endpoint's single poll thread through
`onPollThread()`, and the wrapper owns the two staging-buffer locks (`writeLock`/`readLock`), the
write-interest latch that drives the endpoint's poll-loop sweep, the blocking read/write wake-up
machinery, and the `SSLSupport` attribute view.

**Reviewed:** 2156 lines (the whole file; ~1136 non-comment lines, consistent with the estimate).
2026-12-10.

## Issues

No issues found.

Every path I could construct an attack or a correctness failure against was chased to a
refutation. The class is unusually defensively written: the two staging locks, the write-interest
latch, the poll-thread confinement and the buffer arithmetic all hold up under scrutiny. The
detailed evidence for each dismissal is in the next section.

## Verified non-issues

Suspicious things chased down and dismissed, with the evidence that clears them.

### Concurrency / locking

- **Poll-thread deadlock via `writeLock`/`readLock`.** The wrapper takes `writeLock`/`readLock`
  *blocking* in `writeBlocking`/`writeNonBlocking`/`flushBlocking`/`concludeStream`/`resetStream`/
  `doClose` (lines 883, 928, 953, 965, 977, 989, 1001, 1583, 1638), and those bodies block on
  `onPollThread()` (up to `POLL_TASK_HOP_TIMEOUT_MS` = 30 s, QuicOpenSSLEndpoint.java:4490). A
  deadlock would need the poll thread to block on one of those locks. Enumerated every
  endpoint→wrapper call on the poll thread and all are non-blocking or lock-free:
  `flushNonBlockingWithProgress()` and `flushNonBlocking()` use `writeLock.tryLock()` (lines
  1013, 1050), `hasBufferedReadData()`/`hasLocalReadReady()` use `readLock.tryLock()` (lines 457,
  589), the prefetch uses `tryAcquireReadLock()` (QuicOpenSSLEndpoint.java:11499), and
  `clearWriteInterest`/`clearWriteInterestIfUnlatched`/`hasWriteInterest`/`isWriteLocked` take
  only the short `writeInterestLock` (lines 1421, 1439). The only blocking acquisition the poll
  thread could reach is `doClose()`'s — but `doClose()` is only reachable from an executor worker:
  `processSocketInline()` (which calls `wrapper.close()`, QuicOpenSSLEndpoint.java:12015/12021)
  runs on the executor, and the endpoint deliberately never runs `handler.process()` on the poll
  thread (QuicOpenSSLEndpoint.java:12948-12959); `AbstractEndpoint.closeSocket()` is a no-op here
  because `connections` is never populated for QUIC. No cycle exists.
- **Lock-order inversion `writeLock` → `readLock`.** Only `doClose()` nests them (writeLock at
  1583, readLock at 1638, released in reverse order at 1642-1643). No path acquires `readLock`
  and then `writeLock`, so the ordering is consistent everywhere.
- **Handler released mid-use by `doClose()`.** `SocketWrapperBase.close()` CAS-sets `closed`
  *before* `doClose()` (SocketWrapperBase.java:661-675), and `checkNotClosed()` tests both
  `closed.get()` and `socketBufferHandler == null` (QuicSocketWrapper.java:527-531). Every
  read/write entry re-checks under the relevant lock (lines 649/676, 713/728, 548, 955, 967,
  979, 991, 1003), and `doClose()` nulls the handler under `readLock` while still holding
  `writeLock`, so an in-flight read finishes first and a later one sees the closed state. No NPE
  window.
- **Write-interest latch races** (`registerWriteInterest` 1399, `clearWriteInterest` 1420,
  `clearWriteInterestIfUnlatched` 1438). The latch and the endpoint sweep-set insertion are in one
  critical section (`writeInterestLock` + the endpoint's `writeInterestRegistrationLock`,
  QuicOpenSSLEndpoint.java:867-880), so a "latched but not in the set" state cannot survive a
  stop. The stale-entry removal is conditional on the latch, closing the
  register-vs-clear interleaving. `resumeInterest()`'s fire-and-forget task only touches the
  Java-side `QuicPollItem` fields (no native deref), and `QuicNativeMailbox.submitPollTask()`
  returns `false` instead of throwing when the mailbox is closed
  (QuicNativeMailbox.java:220-232), so the unchecked `RejectedExecutionException` I expected to
  escape `registerWriteInterest()` cannot.
- **`acceptedBytes` non-atomic `volatile` RMW** (line 1182). The only writer is `doWrite()`, which
  every caller reaches under `writeLock`; the only reader is `flushNonBlockingWithProgress()`
  (1058-1060), which read it after winning `writeLock.tryLock()`. Correctly serialised, and the
  `tryLock`-failure path deliberately returns "no progress" rather than comparing the counter.
- **`getSslSupport()` unsynchronized lazy init** (1557-1562). The field is `volatile` and
  `QuicSSLSupport` is stateless (a single final wrapper reference), so a duplicate instance is
  interchangeable. The only in-tree caller is `AbstractProtocol.createProcessor()`
  (AbstractProtocol.java:1329), reached once per dispatch and serialised per stream by the
  endpoint's `processing` claim. Benign; already documented at lines 75-81.

### Buffer arithmetic / bounds (untrusted-data surface)

- **`doWrite()` snapshot anchoring** (1137-1248). `startPos` is monotonically non-decreasing
  within one call (progress advances; the would-block/error rewinds go only to the *current*
  iteration start, which is `>= snapshotBase`), so `chunk.position(startPos - snapshotBase)` is
  always in `[0, snapshot.limit()]` and no accepted byte is re-sent or skipped. The snapshot is
  copied once per call (not per retry), so repeated flow-control retries are not O(n²), and an
  abandoned hop reads a task-owned immutable copy rather than caller memory.
  `writeStreamData()` cannot return more than `chunk.remaining()` (`SSL_write_ex2` contract, and
  it clamps with `Math.min(bytesRead, space)` on the read side, QuicOpenSSLEndpoint.java:9595).
- **Read-path clamping.** `populateReadBuffer(handler, b, off, len)` clamps to
  `min(readBuffer.remaining(), len)`; `transferPutMode()` binds the copy to the destination's
  remaining space and restores the source's put-mode invariant in a `finally`
  (QuicStreamWrapper.java:466-491). No length taken from the wire reaches an allocation or a
  native size unchecked in this class. The native read always targets the *stream-owned* buffer,
  never the caller's (lines 800-822), so a hop that outlives the caller's timeout cannot corrupt
  caller memory.
- **`fillReadBufferDirect()` return value.** When the staged buffer still holds bytes it returns
  the transfer count even if the hop reported `-1` (EOF); the next call then finds an empty
  staging buffer and reports the EOF. Verified this cannot lose or duplicate a byte, and that a
  zero result only occurs when the caller's destination is genuinely full.
- **`fillStreamReadBuffer()` full/empty staging buffer** (835-839) returns 0 rather than reading
  when the buffer already has bytes or is full; the hand-over to the caller happens in
  `fillReadBufferDirect()`. Verified both branches.
- **`read()`'s zero-length short-circuit** (641-648) is required: without it a zero-length
  blocking read would block and consume data. The `ByteBuffer` overload already had it in the
  base contract.

### Termination / liveness

- **Blocking `read()` always makes progress.** `hasLocalReadReady()` returns true only when the
  socket read buffer is non-empty (→ `populateReadBuffer` copies > 0) or the read state is
  non-OK (→ `fillStreamReadBuffer` throws `EOFException` or returns -1). So the
  `awaitReadableData()`-true / `read()`-0 spin I looked for cannot occur inside this class.
  The only external `awaitReadableData()` caller is `Http3Processor.readWithPump()`
  (Http3Processor.java:2271-2297), which refills its destination with room via
  `refillInputBuffer()`'s `compact()`/`clear()` (Http3Processor.java:2395-2399).
- **`doWrite()` cannot busy-spin on a zero-accept.** `writeStreamData()` returning 0 with
  `rc == 1` falls into the `written >= 0` branch and parks in `awaitWritable()` (block) or
  re-arms interest and returns (non-block); the would-block branch is `-1` only.
- **Deadline overflow.** `System.nanoTime() + toNanos(blockingReadTimeoutMs())` (665, 719, 1130)
  has no saturation guard, unlike `Http3Processor.deadlineFromNow()`. Not reachable: the timeout
  comes from `AbstractEndpoint.getConnectionTimeout()` → `socketProperties.getSoTimeout()`, an
  `int` (AbstractEndpoint.java:1474), so the maximum is ~2.1e15 ns — far from overflow — and the
  same expression is used unchanged by the ngtcp2 backend (Ngtcp2SocketWrapper.java:1140).
- **Terminal write state after a would-block** (1225-1227) is re-checked on the poll thread via
  `getStreamWriteState()`, so a stream that died mid-loop is reported, not retried to the
  deadline.

### Native-resource handling

- **Use-after-free guards.** `liveStream()` (222-238) and `requireLiveSsl()` (1292-1307) reject a
  freed/deregistered stream, a connection with a sticky `SSL_free()` failure, and a NULL `SSL*`;
  both are re-evaluated *inside* the poll-thread hop (`fillStreamReadBuffer` 830, `writeChunk`
  1270, `concludeStream` 1378), closing the check-then-hop window. `liveStream()` deliberately
  omits the connection closed/freed test that the endpoint's `isStreamLive()` has
  (QuicOpenSSLEndpoint.java:10023-10030); that split is documented (209-217) and safe because
  every wrapper native call is serialised with `teardownConnection()` on the poll thread.
- **`i2d_X509` DER buffers** (1915-1937, 1951-1976) are all freed with `CRYPTO_free` in a
  `finally`, NULL chain/leaf and `derLen <= 0` are handled, and the error queue is cleared on the
  handled-native-failure paths. The peer-certs cache is cloned on both store and read
  (QuicConnectionWrapper.java:328-341), so a caller cannot mutate another stream's view.
- **`getSessionId()`** uses the correct generated descriptor
  (`C_POINTER, C_POINTER` for `SSL_SESSION_get_id`, openssl_h.java:6102-6109) and a zeroed
  `JAVA_INT` out-param; a negative/absurd `len` would be caught by the surrounding
  `catch (Throwable)` and reported as `null`, not crash.
- **Per-thread error queue.** `throwIfHardWriteError()` (1324-1342) runs inside the poll-thread
  hop immediately after the failed write, as its contract requires, and drains the queue on the
  terminal-state path so a handled `SSL_R_STREAM_*` cannot be misattributed to a later accept.
- **Confined arenas** everywhere (`writeChunk` 1271, `concludeStream`/`resetStream`/diagnostics);
  no arena escapes its call.

### Contract / API correctness

- **`conclude` flag** (1146-1149): verified no in-tree caller passes `conclude == true` — the only
  entry points are `doWrite(block, buffer)` → `doWrite(block, buffer, false)` (1090-1092) and
  `writeFromBuffer` (1692). The branch is correctly labelled a reserved hook and kept in sync with
  the public `concludeStream()`.
- **`sendfile` fail-closed claim** (1514-1528): verified `AbstractHttp3Protocol` calls
  `endpoint.setUseSendfile(false)` (AbstractHttp3Protocol.java:234).
- **Vectored-I/O stubs.** `needSemaphores() == true` matches the base constructor that allocates
  the semaphores (SocketWrapperBase.java:159); `hasAsyncIO() == false` correctly suppresses the
  async path; `QuicOperationState.run()` fails the operation through
  `VectoredIOCompletionHandler.failed()`, which releases the semaphore and sets a terminal state
  (SocketWrapperBase.java:1385-1424), so no PENDING-forever/leaked-semaphore state. `completion`
  is always non-null at the `newOperationState()` call site (SocketWrapperBase.java:1688-1690).
- **`QuicSSLSupport.getPeerCertificateChain()`** captures the outer `conn` while re-deriving `c`
  inside the task — checked for an NPE when `conn == null`. `QuicStreamWrapper.connection` is
  `final` (QuicStreamWrapper.java:69), so `connection()` is deterministic; with `conn == null`
  `liveConnectionSsl()` returns null and the method returns before reaching `setCachedPeerCerts`.
  No NPE.
- **`getProtocol()`'s "QUICv1" → "TLSv1.3" mapping** matches OpenSSL's documented
  `SSL_get_version()` behaviour for QUIC connections and RFC 9001 §4.2; the
  `getRequestedProtocols()` ALPN deviation is documented and identical in `QuicheSocketWrapper`.
  `getKeySize()` returning null is accurate — no cipher-bits symbol is bound in `openssl_h`.
- **Resource keys.** All 17 `socketWrapper.*` / `quicEndpoint.bindingAssertionFailure` keys used
  by the class exist in
  `java/org/apache/tomcat/util/net/quic/openssl/LocalStrings.properties` (lines 124, 198-213)
  with matching placeholder counts.
- **Javadoc links and claims.** Every `{@link}` target in the file resolves
  (`QuicOpenSSLEndpoint#addWriteInterest/#callOnPollThread/#resetStream`,
  `QuicSocketWrapper`, `QuicStreamWrapper`, `#clearWriteInterestIfUnlatched`,
  `#tryAcquireReadLock`, `SendfileState#ERROR`, …). The two concurrency-comment claims I checked
  are accurate: the poll-thread prefetch really does use `tryAcquireReadLock()` and skip
  (QuicOpenSSLEndpoint.java:11499-11505), and the LONG-state flush really does run in
  `runStreamDispatch` (QuicOpenSSLEndpoint.java:11743).
- **Coverage.** All 2156 lines read; every method enumerated and accounted for. No unused import,
  no `TODO`/`FIXME`, no dead private method (each package-private helper —
  `tryAcquireReadLock`, `releaseReadLock`, `clearWriteInterest`,
  `clearWriteInterestIfUnlatched`, `hasWriteInterest`, `isWriteLocked`,
  `flushNonBlockingWithProgress` — has an endpoint caller).
- **`shutdownRead()`** is not overridden and returns `false`; that is the documented base default
  for this transport (QuicSocketWrapper.java:228-244) and `Http3Processor.abortRequestRead()`
  handles the `false` by logging (Http3Processor.java:5239-5249).

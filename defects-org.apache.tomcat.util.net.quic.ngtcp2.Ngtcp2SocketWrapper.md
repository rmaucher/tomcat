# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2SocketWrapper

**Role:** Per-stream socket wrapper for the ngtcp2 QUIC transport: it adapts one
server-side QUIC stream (`Ngtcp2StreamWrapper` on its `Ngtcp2ConnectionWrapper`) to the
`SocketWrapperBase`/`QuicSocketWrapper` view that `AbstractHttp3Protocol`/`Http3Processor`
drives. It owns the blocking-read/write wait machinery (park/unpark waiters, read/write
interest latches), the staging buffers, the ngtcp2-specific held-back FIN tail
(`finTail`, 128 B) that lets the FIN ride the final data-bearing frame, all native
`ngtcp2_conn_stream_recv/send/capacity/shutdown` calls (hopped to the endpoint poll thread
via `Ngtcp2Endpoint.callOnPollThreadChecked`), stream conclusion/reset/STOP_SENDING, and the
`Ngtcp2SSLSupport` cipher/cert/session accessors. It does NOT touch the UDP socket or do
packet I/O/GSO — that lives in `Ngtcp2Endpoint`/`Ngtcp2Bindings`.
**Reviewed:** 2154 lines (entire file, read in 5 chunks: 1-500, 501-1000, 1001-1500,
1501-2000, 2001-2154). 2026-12-10.

Context: an earlier review round of this same file (reports committed in
`b1cda03012`, `9d5efc3f83`, `d87069f9f0`, later removed in `9168376f32`) concluded "no
functional or security defects" and fixed three doc claims, the
`DIRECT_READ_STAGING_LIMIT` rationale and `hasAsyncIO()`. This review re-derived all of
that independently (plus the flush/write-buffer/overload-resolution and probe-race areas
the earlier round did not cover) and confirms its functional conclusions; the two DOC
findings below are new.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

Suspicious things chased down and dismissed, with the verification that cleared them:

1. **finTail ordering / loss across doWrite, releaseFinTail, flush and conclude**
   (lines 320-343, 846-866, 947-1109, 1123-1274, 1286-1314, 1415-1473, 1629-1700).
   `doWrite()` releases any held tail *before* staging new data (line 1147), so stream
   byte order is preserved across the staging write buffer, `nonBlockingWriteBuffer` and
   `finTail` in every interleaving I traced (including the blocking
   `writeBlocking(byte[])` staging loop, where the base loop's `off += thisTime`
   bookkeeping is unaffected because the tail is held from the write-buffer side and the
   buffer position is advanced past it at line 1189). Every exit that can leave data in
   `finTail` is covered: `hasDataToWrite()`/`hasBufferedWrites()` include it;
   `flushNonBlockingLocked()` drains it (lines 1093-1107) and returns `dataLeft`
   correctly when the non-blocking release would-blocks; `flushBlocking()` releases it
   after `super.flushBlocking()` (the base drain itself re-holds a tail, which is why the
   extra release exists); `concludeStream()` sends it with the FIN or resets the stream on
   give-up; `doClose()` drops it only under the close-without-flush contract. The tail is
   only installed when `finTail` is provably null (released or early-returned at line
   1147), so no tail is ever overwritten. `Http3Processor` always flushes before
   concluding (`sendFinIfPossible` gates on `outputBuffer.hasPendingData()`, and
   `Http3OutputBuffer.flushBlocking/flushNonBlockingLocked` end with `wrapper.flush()`),
   and a flushed-then-concluded stream correctly falls back to the zero-length FIN send
   (lines 1463-1470).
2. **doWrite snapshot/offset arithmetic and caller-buffer mutation** (lines 1157-1273).
   The snapshot is copied once per call; each retry slices `[iterPos - startPos,
   +remaining)` where the slice end is always `endLimit - keep - startPos`, within the
   snapshot. The limit truncation (`buffer.limit(endLimit - keep)`) is restored in the
   `finally` on every exit path including timeouts and terminal states. The mutation of
   the caller's buffer limit is safe for all current callers: `Http3Processor` frames are
   `ByteBuffer.allocate(...)` heap buffers (no `asReadOnlyBuffer()` anywhere in the
   processor), and `WriteBuffer` holder buffers are likewise writable.
3. **Poll-thread hop deadlocks (readLock/writeLock vs. hops).** `doClose()` holds
   writeLock across a blocking hop and then takes readLock (lines 1634-1699); a worker
   holding readLock while blocked on a poll-thread hop would stall it — but the poll
   thread can only reach `doClose()` for a wrapper via `processSocketInline`, which runs
   under the stream processing claim, so it cannot overlap a worker dispatch on the same
   wrapper; and any residual cycle self-recovers via the 30 s hop timeout
   (`POLL_TASK_HOP_TIMEOUT_MS`, Ngtcp2Endpoint.java:298). The poll thread never blocks on
   writeLock (all poll-thread flush paths use `tryLock`: lines 1034, 1060, 1866) and never
   blocks on readLock except via the dormant vectored-operation path (item 4).
4. **runPendingReadOperation/runPendingWriteOperation → QuicOperationState** (lines
   1548-1565, 1754-1931). Unreachable in the current tree: `readOperation`/`writeOperation`
   are only ever set by `SocketWrapperBase.vectoredOperation()` (SocketWrapperBase.java:
   1692), whose public entry points are used only by the HTTP/2 async classes (on NIO
   sockets, never QUIC wrappers); `hasAsyncIO()` returns false (lines 1506-1511, fixed in
   `d87069f9f0`) and `Http3Processor` reads via `read(false, inputBuffer)` only. Note for
   the future: if vectored I/O were ever enabled, `QuicOperationState.run()`'s read path
   calls `read(false, buffer)` (blocking `readLock.lock()`) from the poll-thread sweep
   (Ngtcp2Endpoint.java:4814/4842/4916), which could stall the poll loop behind a worker
   holding readLock in a hop — the quiche/OpenSSL twins avoid this by failing vectored
   operations with `UnsupportedOperationException` outright. Not reportable as a defect
   while dormant.
5. **Abandoned-hop buffer mutation.** A timed-out hop task can still execute on the poll
   thread (the future is cancelled, the task is not). The read direct path fills a fresh
   staging buffer instead of the caller's (lines 683-695, documented at 665-682); the
   write path uses an immutable per-call snapshot (lines 1160-1202). No caller-owned
   buffer is retained by a hop task; the handler-buffer fill path
   (`fillReadBufferDirect0` into `socketBufferHandler.getReadBuffer()`) only mutates a
   wrapper-owned buffer, and an abandoned task writing into it after close is harmless
   (the buffer object outlives the nulled field).
6. **fillReadBufferDirect0 error/EOF mapping vs. the binding facade** (lines 698-828 vs.
   Ngtcp2Bindings.java:1685-1771). Pre-read put-mode protocol (flip → limited put →
   limit restore → compact) is correct for partial copies (lines 711-726); terminal
   states are checked before the FIN cache so a FIN cannot mask a later reset (lines
   735-743, matching `Ngtcp2StreamWrapper.setFinReceived()`'s no-downgrade rule,
   Ngtcp2StreamWrapper.java:352-363); `DONE` → 0 or EOF via `isFinReceived()`/
   `ngtcp2_conn_stream_finished()`; `STREAM_RESET` → RESET_REMOTE + EOFException;
   `INVALID_STREAM_STATE` on a collected stream → stable EOF; the absent
   `NGTCP2_ERR_STREAM_STOPPED` branch is correct for the facade (its recv path can only
   surface Done/data/StreamReset — the comment at lines 802-806 is accurate; quiche's
   recv can surface StreamStopped, which is why the quiche twin has that branch).
   Native reads are bounded by `buffer.remaining()`; `actualLen = (int) Math.min(rc,
   remaining)` cannot truncate (the facade returns ≤ destLen).
7. **hasBufferedReadData / hasLocalReadReady probe races** (lines 202-214, 475-503).
   The probes read the stream's non-volatile prefetch-buffer position from threads other
   than the poll thread that mutates it. The dangerous direction for the HTTP/3 clean-FIN
   probe (`Http3Processor.isRequestStreamCleanlyFinished`, lines 3751-3810) — observing
   0 bytes while the state already reads FINISHED — is excluded by publication ordering:
   `drainIntoStreamBuffer` writes the buffer position *before* the volatile
   `readState = FINISHED` write (Ngtcp2Endpoint.java:5342-5346), so a probe that sees
   FINISHED also sees the position. Stale-positive answers only disable the fast path
   (safe direction), and `hasLocalReadReady` additionally falls back to
   `ngtcp2_conn_stream_readable` in the sweep. This matches the base contract's
   "non-blocking probe answering from safely observable data" (QuicSocketWrapper.java:
   163-172) and the OpenSSL twin's documented "racy hint" (QuicOpenSSLSocketWrapper.java:
   582-636).
8. **Re-arm accounting and interest-latch races.** `awaitReadableData`/`awaitWritable`
   register the re-arm entry and waiter before pumping and unregister in `finally`
   (lines 373-408, 426-449); `addWriteRearm`/`releaseWriteRearm` are counted
   (Ngtcp2ConnectionWrapper.java:996-1009) and `setDeregistered()` balances abandoned
   latches (Ngtcp2StreamWrapper.java:566-584). `registerWriteInterest()` removes its own
   entry when a close raced it (lines 1523-1529); `registerReadInterest()` relies on the
   sweep removing stale entries (lines 1491-1496) — verified the sweep does exactly that
   (Ngtcp2Endpoint.java:4822-4834) and `closeAllStreams()` clears the sets
   (Ngtcp2ConnectionWrapper.java:1570-1572). No leak or unbalanced-index path found.
9. **WriteBuffer overload resolution / flush paths.** In `flushNonBlockingLocked`,
   `nonBlockingWriteBuffer.write(this, false)` resolves to the public `write(Sink,
   boolean)` (the `write(SocketWrapperBase, boolean)` overload is package-private in
   `org.apache.tomcat.util.net` and not visible from the quic packages) → `writeFromBuffer`
   → `doWrite`, all under the held writeLock. In `super.flushBlocking()` the same call
   resolves to the SocketWrapperBase overload → `writeBlocking(buf)` → the ngtcp2
   override (reentrant lock). Both preserve ordering (finTail released before newer data,
   verified per holder in item 1).
10. **concludeStream FIN semantics** (lines 846-866, 1415-1473). The fin-flagged send
    only queues the FIN when the whole tail was accepted: `writeBytes` pre-checks
    `capacity >= payloadLen` for `fin` (lines 1363-1373) and the binding sets `finQueued`
    only when `fin && accepted == len` (Ngtcp2Bindings.java:1885-1887); capacity and
    admission are computed by the same `admissionCapacity()` within one poll-thread task,
    so no silent truncation. The give-up path resets the stream (signalling truncation to
    the peer) instead of delivering a short body, and `setConcluded()` after a reset is
    documented in both this class and `QuicSocketWrapper.isStreamConcluded()`. The final
    flush hop re-checks `conn == null || conn.isFreed()` on the poll thread (lines
    1456-1462). Liveness: a blocked conclude is woken by `notifyWriteTerminal` on terminal
    write state (Ngtcp2Endpoint.java:5010-5027) or times out via the write deadline.
11. **Untrusted-input handling (remote attacker surface).** No allocation is driven by
    received stream bytes: native reads are bounded by the caller's/staging capacity
    (≤ 16 KiB direct staging, ≤ configured read buffer staged), `finTail` is bounded by
    `FIN_TAIL_SIZE`, and the processor's 64 KiB input buffer bounds the direct path. The
    SSL accessors run on the poll thread with NULL checks; cipher name is read via a
    128-byte bounded reinterpret; the peer-chain parse cost is linear in the peer-sent
    chain size (bounded by the handshake/flow-control limits — no non-linear
    amplification); `i2d_X509` DER buffers are freed in `finally` and the OpenSSL error
    queue is cleared on failure (lines 2062-2087), matching the OpenSSL transport pattern;
    a malformed peer certificate yields `CertificateException` → translated to IOException
    by `callOnPollThreadChecked` → logged by `populateSslRequestAttributes` (no crash).
    `ngtcp2_conn_stream_send` copies application bytes into transport-owned chunks, so no
    caller array is retained by the binding.
12. **Degenerate `appReadBufSize=0` configuration.** With a zero-size handler read
    buffer the byte[] `read()` overload could not make progress (fillReadBuffer always
    returns 0 → retry loop → timeout). Dismissed: HTTP/3 only ever calls
    `read(false, ByteBuffer)` (Http3Processor.java:2246/2288/2354), whose direct path
    (`to.remaining() >= getReadBufferSize()` is trivially true) bypasses the handler
    buffer entirely and stays correct; the byte[] overload has no caller on QUIC
    wrappers; and a zero read buffer is equally degenerate for the NIO/openssl/quiche
    transports (a configuration error, not an ngtcp2 defect).
13. **Constructor address handling** (lines 156-177). `unmapIpv4Mapped` is null-safe and
    only rewrites true v4-mapped addresses (QuicEndpoint.java:148-174); the listener-port
    restore is guarded by `localPort > 0` and a non-null address; `stream.getConnection()`
    is a final non-null field, so the unguarded `conn.addReadInterestRearm()`/
    `addWriteRearm()` calls cannot NPE (and `conn.getEndpoint()` is null-checked at
    lines 1497-1500/1534-1537).
14. **doClose error handling and post-close contract** (lines 1629-1700). Fatal binding
    failures rethrow as `Error`; interrupts and shutdown rejections are demoted to debug
    (expected shutdown noise — `stopInternal()` owns cleanup); other failures are logged
    unconditionally; `socketBufferHandler` is nulled under readLock in the `finally`, and
    every read path null-checks via `checkNotClosed()` (QuicSocketWrapper.java:527-531)
    under the same lock, so no NPE and no use of a cleared handler. `finTail` is cleared
    under writeLock. An abandoned `closeStreamByHandler` hop executing later is safe (it
    only touches endpoint/stream bookkeeping and signals waiters).
15. **Message keys and bindings referenced by this class.** All `socketWrapper.*` keys
    used exist in `quic/ngtcp2/LocalStrings.properties` (lines 21-33); every `openssl_h`
    entry point used by `Ngtcp2SSLSupport` exists and is used elsewhere in the tree.
16. **`DIRECT_READ_STAGING_LIMIT` "~64x" multiplier wording** (lines 77-87). The claim
    "inflate the transient per-read allocation by up to ~64x" is loosely grounded (64 KiB
    uncapped vs. 16 KiB capped is 4x; ~64x only makes sense against typical small actual
    reads), but the sentence was deliberately reworded and kept by the dedicated
    documentation-fix commit `9d5efc3f83`; re-reporting it would churn an intentional
    wording decision. Dismissed as a nitpick.

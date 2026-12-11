# Review: org.apache.tomcat.util.net.quic.quiche.QuicheSocketWrapper

**Role:** The quiche-backend stream socket wrapper: adapts one peer-initiated bidirectional QUIC
request stream to the `SocketWrapperBase`/`QuicSocketWrapper` view consumed by
`AbstractHttp3Protocol`/`Http3Processor`. It owns the read/write staging buffers, marshals every
native `quiche_conn_stream_recv/send/capacity/shutdown` call onto the endpoint's single poll thread
via `QuicheEndpoint.callOnPollThreadChecked`, implements the event-driven wake-up of blocked
readers/writers, stream conclusion (empty FIN), reset/STOP_SENDING, and close bookkeeping. It is a
port of `QuicOpenSSLSocketWrapper` (verified by side-by-side reading; the differences that remain are
quiche-semantics-driven and, with one doc exception below, sound).

**Reviewed:** 1636 actual lines (file is larger than the ~905 estimate in the task). 2026-12-10.
Context read in full or in relevant part: `QuicSocketWrapper` (parent, 532 lines),
`QuicheStreamWrapper` (672 lines), `QuicheEndpoint` (hop machinery, sweeps, dispatch, close,
prefetch), `QuicheConnectionWrapper` (`writeToStream`, re-arm indexes, conn lifetime),
`QuicheBindings` (FFI descriptors + error constants), `SocketWrapperBase`, `SocketBufferHandler`,
`WriteBuffer`, `Http3Processor` (read/write/flush/FIN-ordering contracts), the ngtcp2 and OpenSSL
sibling wrappers, `quiche/LocalStrings.properties`, and upstream quiche source for the
zero-length-FIN semantics question.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

Things chased down during the review and dismissed, with the reason:

- **`concludeStream()` swallows a negative native FIN-send rc (diverges from OpenSSL port, which
  throws `IOException`)** — `concludeStream(QuicheStreamWrapper)` (lines 1188-1213) only debug-logs
  `rc < 0` from `quiche_conn_stream_send(conn, id, buf, 0, true, err)` and the public
  `concludeStream()` (lines 759-776) then sets `stream.setConcluded()` unconditionally, so
  `Http3Processor.sendFinIfPossible` (line 6211) can never see a "failed conclusion" and take its
  reset-with-`H3_INTERNAL_ERROR` path. Dismissed after checking upstream quiche: for a **0-length**
  buffer, `stream_do_send` returns `Ok(0)` even when the send capacity is zero ("When the cap is
  zero, the method returns Ok(0) *only* when the passed buffer is empty. We return Error::Done
  otherwise." — quiche lib.rs), so the DONE-under-congestion trap that `QuicheConnectionWrapper.
  writeToStream` (lines 1204-1207, 1233-1251) carefully gates on cannot drop an empty FIN. The
  remaining `rc < 0` outcomes (INVALID_STREAM_STATE/STREAM_RESET/FINAL_SIZE) mean the stream is
  already gone or already concluded — the peer has necessarily observed the end state, so marking
  concluded is correct. The conn-freed early return is likewise benign (the peer sees the
  connection close). Note the class's own `writeChunk` treats send-DONE as retryable would-block
  (line 1161-1163), which is consistent because that path sends non-zero payloads.
- **`writeChunk` maps *any* negative `quiche_conn_stream_capacity` to `WRITE_TERMINAL` (lines
  1124-1134)** — consistent with the endpoint's own writable sweep (`QuicheEndpoint.
  rearmWriteWaiters` lines 4911-4918 treats `capacity < 0` as terminal) and with ngtcp2
  (`Ngtcp2SocketWrapper.writeBytes` lines 1344-1358, `Ngtcp2Bindings.isTerminalWriteCapacity`).
  The one documented non-terminal negative case — lazy creation of *local server-initiated*
  streams (capacity reports INVALID_STREAM_STATE until the first send, per
  `QuicheConnectionWrapper.writeToStream` lines 1212-1217) — cannot reach this wrapper: the only
  `new QuicheSocketWrapper` site is `processAcceptedBidi` (QuicheEndpoint line 5177-5193), i.e.
  peer-initiated bidirectional streams that always exist in quiche's stream map; server-uni
  streams are written exclusively through `writeToStream`.
- **`doWrite` can throw `SocketTimeoutException` after partial progress, contrary to
  `SocketWrapperBase.doWrite`'s "Partial blocking writes will not occur" javadoc (lines 1065-1070,
  1087-1093)** — identical documented deviation in the OpenSSL sibling (lines 1207-1211,
  1241-1246); the buffer position is rewound to the iteration anchor so state is consistent, and
  every in-tree caller (Http3Processor) treats any write IOException as a stream failure and
  resets the stream, so partial data can never be continued or misframed.
- **No bounds validation of `off`/`len` against `b.length` in `read(boolean, byte[], off, len)`
  (lines 466-516)** — matches the OpenSSL port (lines 640-705) and the Tomcat-internal wrapper
  contract (`SocketWrapperBase.write` likewise does not validate); the only HTTP/3 read caller uses
  the ByteBuffer overload via `readWithPump` (Http3Processor lines 2242-2299). Not attacker
  reachable.
- **`doClose()` clearing `socketBufferHandler = null` racing in-flight reads (lines 1389-1400)** —
  safe by construction: `SocketWrapperBase.close()` sets `closed` *before* `doClose()` runs
  (lines 661-675), the clear happens under `readLock` (and `writeLock`), and every read path
  re-checks `checkNotClosed()` (which tests `closed.get() || socketBufferHandler == null`,
  QuicSocketWrapper lines 527-531) under `readLock` before touching the handler. A read either
  completes before the clear or observes closed/null and gets `EOFException`. The
  `nonBlockingWriteBuffer` left un-cleared is documented (lines 1401-1407) and verified: no
  post-close path reads it (`hasBufferedWrites` short-circuits on the null handler,
  `flushNonBlockingLocked` null-checks, `flushForShutdown` skips closed wrappers).
- **Deadlock: worker holds `writeLock` while hopping to the poll thread (`doClose`, `writeChunk`,
  `concludeStream`, `resetStream`, `shutdownRead`, blocking writes) while the poll thread needs
  `writeLock`** — the poll thread only takes `writeLock` via `tryLock` (`flushNonBlocking` line
  916, `flushForShutdown` line 942 — both called from the poll/stop threads at QuicheEndpoint
  lines 4818, 6862, 1992) or through claim-serialized handler execution (`processSocketInline` →
  `wrapper.close()` lines 7227/7234). Handler execution for a stream is serialized by the
  `processing` claim, `processSocketInline` returns early when `wrapper.isClosed()` (line 7198),
  and `close()`'s CAS makes `doClose()` single-entry; any residual theoretical cycle is broken by
  the 30 s `POLL_TASK_HOP_TIMEOUT_MS` (QuicheEndpoint line 291) on the waiting hop. No unbounded
  deadlock found.
- **`fillReadBufferDirect0` pre-read buffer juggling (lines 629-645): flip/limit/compact sequence**
  — verified to preserve the put-mode protocol (bytes in `[0..position)`, `limit == capacity`) for
  full and partial consumption (`toCopy = min(available, remaining)`; limit restored before
  `compact()`; unread tail shifted to the front). All mutations of the stream read buffer happen on
  the poll thread (this method only runs via `onPollThread`, or inline when already on it), the same
  thread as the endpoint prefetch (`drainIntoStreamBuffer`) and `growReadBuffer`, so they are
  serialized; worker threads only read `position` as a documented racy hint
  (QuicheStreamWrapper lines 402-413).
- **Abandoned poll-thread hops touching caller-owned buffers (lines 583-591, 1013-1018)** —
  `DiscardablePollTask.run` returns without executing when `future.isDone()` (QuicheEndpoint lines
  2617-2624), `future.cancel(false)` is called on timeout/interrupt (lines 2649-2655), reads stage
  into a per-call buffer and writes into an immutable snapshot, so a late-running task can only
  mutate memory nobody reads again.
- **Integer truncation/overflow on native results** — `(int) Math.min(rc, remaining)` (line 686)
  and `(int) Math.min(capacity, snapshot.remaining())` (line 1141) are both bounded by int-sized
  remainders; `written ≤ toSend`; `buffer.position(iterPos + written)` cannot exceed the original
  end (snapshot covers all bytes from `snapshotBase`). Deadline arithmetic
  (`System.nanoTime() + toNanos(int-ms timeout)`) cannot overflow for any configured timeout.
- **Info leakage / buffer reuse between connections** — staging buffers are per-call or
  per-wrapper; the stream pre-read buffer is per-stream; the endpoint's shared native `recvBuf` is
  only ever copied out immediately on the poll thread. `fillReadBufferDirect0` copies exactly
  `actualLen ≤ rc` bytes that quiche itself wrote (`rc ≥ 0` ⇒ quiche filled `rc` bytes); the
  zero-length FIN send passes a 1-byte uninitialized allocation but `len=0`, so nothing is read or
  sent.
- **`registerReadInterest`/`registerWriteInterest` racing `setDeregistered()`** — the write side has
  an explicit post-add deregistered/freed check that removes its own entry (lines 1255-1261); the
  read side relies on (and documents) sweep self-heal: `rearmReadWaiters` evicts entries whose
  stream is deregistered/freed or whose latch is clear (QuicheEndpoint lines 4653-4660). The
  `writeRearm` counted map (`merge`/`compute` decrement, QuicheConnectionWrapper lines 937-950) is
  balanced across `awaitWritable`, `registerWriteInterest`, `notifyWriteReady` and
  `setDeregistered` in every interleaving I traced.
- **FIN-before-staged-data ordering** — `Http3OutputBuffer.hasPendingData()` (lines 9172-9189)
  reflects both its own queue and `wrapper.flush(false)` results (`dataLeft`, lines 9056-9077), and
  `sendFinIfPossible` defers the FIN while pending data exists (lines 6185-6188); response writes
  all originate from the single handler thread, while the poll thread only drains
  (`flushNonBlocking`). No path queues the FIN ahead of undelivered stream bytes.
- **`hasBufferedReadData()` reading the non-volatile `readBuffer.position()` from workers (lines
  178-190)** — documented as a "racy but harmless hint" (QuicheStreamWrapper lines 402-413); the
  authoritative signal is the volatile `readPending`, and the clean-FIN probe's worst case (missing
  buffered bytes) is covered by the after-response scan that always runs afterwards (Http3Processor
  lines 3736-3746, 3782-3794).
- **`getSslSupport()` unsynchronized lazy init (lines 1322-1328)** — `QuicheSSLSupport` is
  immutable apart from its final `wrapper` reference; a duplicate instance under a benign race is
  behaviorally identical.
- **Missing resource bundles** — all twelve `socketWrapper.*` keys used by this class exist in
  `quiche/LocalStrings.properties` (lines 21-32); no `MissingResourceException` path.
- **FFI signatures** — `quiche_conn_stream_recv/send/capacity/finished/peer_cert/is_closed`
  descriptors match the documented C prototypes (ssize_t/uint64_t/size_t/bool/uint64_t* —
  QuicheBindings lines 894-1403); error constants match the quiche enum (-1 DONE … -23, lines
  164-189), and the read/write error branches cover DONE, STREAM_RESET, STREAM_STOPPED,
  INVALID_STREAM_STATE, FINAL_SIZE, FLOW_CONTROL with the connection-closed fallback.
- **`unRead()` NPE after close** — `SocketWrapperBase.unRead` dereferences the handler without a
  closed check, but it is unreachable for HTTP/3 (only `AbstractProtocol` upgrade handling and
  `Http2AsyncParser` call it).
- **`growReadBuffer()` reassigning the stream read buffer under a wrapper** — only called for
  client-initiated *unidirectional* streams (QuicheEndpoint line 4979 inside the uni-stream
  drain), which never get a `QuicheSocketWrapper`.
- **`processSendfile` / vectored I/O surfaces** — `processSendfile` fails closed with
  `SendfileState.ERROR` (HTTP/3 disables sendfile; raw bytes would lack DATA framing),
  `hasAsyncIO()` returns false and `QuicOperationState.run()` completes the operation with
  `UnsupportedOperationException` instead of hanging — verified intentional and safe.
- **Blocking-read/write timeouts** — `blockingReadTimeoutMs()`/`blockingWriteTimeoutMs()` fall back
  to the 30 s `STALL_TIMEOUT_MS` when unconfigured; the endpoint wires `connectionTimeout` at
  wrapper creation (QuicheEndpoint lines 5184-5185). A stalled peer cannot pin a worker forever.

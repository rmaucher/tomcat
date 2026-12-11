# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint

**Role:** The ngtcp2-backed QUIC endpoint: it owns the UDP socket and the single
poll thread that demultiplexes every datagram by destination connection ID
(CidKey/cidMap), creates/accepts/frees `ngtcp2_conn` objects through
`Ngtcp2Bindings`, drives timers (deadline heap), stream readiness sweeps,
QPACK-protocol-data flushes and the GSO/GRO packet I/O, wires TLS/ALPN/SNI via
`Ngtcp2CertificateManager`, and implements the endpoint half of the stop/start
lifecycle (mailbox hops, retained-busy connections, failed-stop recovery) for
the HTTP/3 stack (`QuicProtocol`/`QuicConnectionManager`).
**Reviewed:** 7505 actual lines (the task brief estimated ~4286; `wc -l` reports
7505 — the whole file was read sequentially in ~500-700 line chunks). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- **`struct mmsghdr`/`recvmmsg` layout (msg_len at offset 56, 64-byte slots):**
  verified against Linux kernel `include/linux/socket.h` at v4.19 and master —
  `struct mmsghdr { struct user_msghdr msg_hdr; unsigned int msg_len; }` with
  `sizeof(user_msghdr) == 56` on LP64, so `MMSGHDR_SIZE = 64` /
  `MMSGHDR_MSGLEN = 56` in `Ngtcp2Bindings` are correct.
- **GRO split out-of-bounds read:** the kernel's `udp_recvmsg()` returns the
  *copied* length (capped by the user buffer) unless `MSG_TRUNC` is passed;
  the endpoint passes only `MSG_DONTWAIT` (`recvDatagram`/`recvmmsg`), so
  `n <= 65536 = MAX_DATAGRAM_SIZE` always and every `curPkt = recvBuf.asSlice(off, size)`
  stays in bounds. A truncated coalesced run yields one garbage tail segment,
  which ngtcp2 rejects (decryption/length failure) — self-DoS only, bounded.
- **Version negotiation correctness/amplification:** raw re-parse is
  bounds-checked (`off + dcidLen + 1 > len`, `off + scidLen > len`), gated at
  >= 1200 bytes, never answers Version Negotiation packets or short headers,
  and the reply (<= 1500-byte `sendBuf`, ngtcp2 clamps to `destLen`) stays
  under the 3x anti-amplification ratio for >= 1200-byte inputs; v2-only
  clients correctly get a VN reply (RFC 9369/9000 17.2.1).
- **Initial packet gates:** >= 1200-byte datagram check (RFC 9000 5.2.2/17.2),
  DCID >= 8 for new connections, and the long-header fixed-bit check are all
  present before any state/crypto allocation (lines 3680-3735).
- **ODCID collision handling (lines 3691-3711):** dropping a different-peer
  Initial that reuses a registered ODCID is sound; same-peer retransmissions
  pass; the residual off-path attack surface is the documented, RFC-sanctioned
  no-Retry design (bounded by `pendingLimit()`/`maxConnections`), not a new
  defect.
- **Unauthenticated crypto work per Initial:** linear in datagrams, bounded by
  the pending-handshake cap (min(1024, maxConnections), system-property
  overridable), the connection cap and the 16/s reject rate limit — not the
  non-linear consumption pattern the security model flags.
- **sockaddr contract:** `requireSockaddrContract()` runs before every ngtcp2
  call that copies addresses (`acceptWithMintedScid`, `recvIntoConn`), closing
  ngtcp2's assert-only `memcpy` overflow.
- **CidKey bounds:** both constructors enforce 0..20; `dcidLen` reaching
  `new CidKey(hdrDcid, ...)` is capped at `NGTCP2_MAX_CONN_ID_LEN` (20) by
  `ngtcp2_header_info`'s capacity check.
- **GSO batch staging bounds:** `batchSlots` is `(GSO_MAX_BATCH+1) *
  SEND_BUFFER_SIZE`; the greedy loop writes slots `< GSO_MAX_BATCH` with
  `bufLen <= SEND_BUFFER_SIZE`; the carry slot and `batchLens[8]` indexing are
  in range; `bufLen = max(1200, min(1500, maxSend))` keeps
  `NGTCP2_ERR_BUFFER_TOO_SHORT` unreachable.
- **Pending-send queue:** bounded at 64 packets oldest-first;
  `mark_close_delivered` only fires when the queue is empty, no retry is
  pending and no hard send error occurred, so close detection cannot declare
  an undelivered close delivered.
- **`protocolDataPendingCount` accounting:** the transition + rollback CAS
  sequence in `setConnectionProtocolDataPending()` (lines 2541-2576) is
  balanced under every interleaving traced against teardown/start/stop clears;
  start/stop paths re-balance retained connections explicitly.
- **`callOnPollThread()` timeout race:** the `future.isDone()` check-then-act
  leaves a nanosecond-scale window where a task can run after the caller
  gave up, but it requires a 30 s poll-thread stall, the captured buffers are
  wrapper-local (never reused across streams/requests), and the mitigation is
  documented in place — not actionable.
- **Connection free lifecycle:** `activeHandlers`/`pendingFree`/
  `stoppedBusyConnections`/Cleaner/`QuicNativeMailbox` discard accounting is
  balanced across stop, start, rebind and worker-completion paths; no
  use-after-free path found (frees are deferred while handlers are active;
  retained connections are swept at start/rebind; `ngtcp2_conn_free` is
  idempotent per the binding's state-removal-before-free).
- **Stop-path ordering:** `shutdownThread` is published before the first
  mailbox drain; handler waits run before `shutdownExecutor()` (so
  `shutdownNow()` interrupts cannot cut the wait short); staged certificate
  generations are claimed exactly once (poll task vs stop vs bind cleanup);
  `failedStopCleanupRequired` recovery is re-run by bind/start/unbind.
- **Bind/start guards:** live-poll-thread refusal, failed-stop recovery, and
  retained-handler refusal all precede any replacement of socket/arena/wakeup/
  config state; `releaseBindResources()` is idempotent and ordering-safe
  (socket → wakeup → configs → arena).
- **String manager keys:** every `sm.getString`/`baseSm.getString` key used by
  the class exists in the ngtcp2 package `LocalStrings.properties` or
  `org/apache/tomcat/util/net/LocalStrings.properties` (scripted check).
- **Log injection:** all attacker-influenced log strings (ALPN, close reasons,
  SNI-adjacent text) pass through `sanitizeLogText()`; `readReason`/
  `capturePeerError` decode bounded, non-NUL-terminated regions leniently.
- **Fixed-16-byte SCID demux assumption:** documented in the class javadoc;
  the `get_new_connection_id` binding honors whatever `cidlen` ngtcp2 requests
  and registers it at its actual length; the server SCID at accept is 16
  bytes, and the 672-test ngtcp2 suite (per the branch history) exercises the
  transport — no evidence ngtcp2 requests other lengths here.
- **`setSocketOptions()` returning false / `serverSocketAccept()` throwing /
  `startAcceptorThread()`/`unlockAccept()`/`destroySocket()` no-ops:**
  consistent with the OpenSSL and quiche QUIC endpoints; the base-class accept
  paths that consume them are unreachable for QUIC.
- **`initialiseSsl()`/`reloadCertificates()` staged-generation lifecycle:**
  build-off-poll-thread + AtomicReference claim + discard-on-rejection paths
  verified leak-free and race-free (including the `super.initialiseSsl()`
  failure unwind and the mailbox-closed reclaim).
- **Stream-limit rejection path (lines 5213-5255):** GOAWAY is sent at most
  once per rejection episode (single-slot `lastRejectedStreamId` cache +
  `getLastSentGoawayId()` check), both WRITE and READ shutdowns are issued,
  the QPACK stream cancellation is notified, and the binding's copied receive
  data is discarded — bounded, no unbounded control-stream growth.
- **`readUnidirectionalStream()` buffer protocol:** flip → protocol consume →
  compact/limit matches the `QuicConnectionManager.processClientUniStreamData`
  contract and the wrapper's put-mode read-buffer protocol; the
  clean-FIN vs abrupt-reset mapping for truncated critical streams matches
  RFC 9114 7.1 / RFC 9204.
- **`detectClose()` / close-delivery state machine:** teardown waits for
  `close_delivery_pending` to clear, treats draining-period connections as
  live, and reclaims `closeDeliveryFailed` connections immediately — no path
  frees a connection with an undelivered generated close or leaks one in
  CLOSING forever.
- **`rejectIncoming()`:** feeds the triggering Initial before queueing the
  close (so the refusal is transmittable), uses an explicit transport
  CONNECTION_REFUSED, is rate-limited, and frees the raw connection in a
  `finally` — verified against the binding's `closeQueued`/send semantics.
- **`pendingLimit()` / `maxConnections` enforcement:** the `-1` unlimited
  sentinel is handled (no `0 >= -1` rejection bug), the pending cap is
  independent of a large `maxConnections`, and the count includes retained
  stopped-busy connections.
- **`registerCid`/`removeCid` callbacks:** run on the poll/stop thread inside
  ngtcp2 calls (serialized with teardown); `cidMap` is concurrent and teardown
  uses two-arg `remove(key, conn)` so a stale retire cannot evict another
  connection's entry.

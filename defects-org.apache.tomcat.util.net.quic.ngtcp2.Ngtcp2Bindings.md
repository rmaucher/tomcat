# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings

**Role:** FFM (Java 22+ `java.lang.foreign`) bridge to the native ngtcp2 /
libngtcp2_crypto_ossl QUIC libraries: downcall handles for the ngtcp2 1.16
versioned API, upcall stubs for the ngtcp2 callback table (stream data,
stream open/close/reset, CID minting/removal, rand, conn-ref), fixed struct
layouts for ngtcp2 settings/transport-params/callbacks/ccerr/path/cid, the
per-connection `ConnState`/`StreamState` bookkeeping (send-chunk arenas,
readable/send work queues, flow-control credit return), a quiche-shaped
facade (`ngtcp2_accept_custom`, `ngtcp2_conn_recv/send`,
`ngtcp2_conn_stream_recv/send/...`) used by `Ngtcp2Endpoint`, and the Linux
libc/datagram helpers (socket/recvmsg/sendmsg/GSO/GRO probe, eventfd, poll).
Verified against the installed ngtcp2 1.16.0 headers (`/usr/include/ngtcp2`)
and the ngtcp2 v1.16.0 source (`/home/opencode/ngtcp2` git checkout).

**Reviewed:** 4233 actual lines (task brief estimated ~2838; the file has
grown). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

Items chased down and dismissed, with the reason (coverage evidence):

1. **Timestamp units (ns vs µs):** `now()` = `System.nanoTime()` (nanoseconds)
   fed to ngtcp2 as `ngtcp2_tstamp`. Verified against the installed 1.16.0
   header: `ngtcp2_tstamp` is "a timestamp with nanosecond resolution" and
   `NGTCP2_NANOSECONDS == 1`; the idle-timeout conversion
   `idleTimeoutMs * 1_000_000L` (line 1164) is ms→ns, and
   `ngtcp2_conn_timeout_as_millis()` divides by 1e6 (line 2112). Consistent.
   (Older ngtcp2 used µs — this would have been a critical bug; 1.16 does
   not.)
2. **All struct layouts:** verified field-by-field by compiling
   `offsetof`/`sizeof` probes against `/usr/include/ngtcp2` (1.16.0):
   settings 200/initial_ts@16/max_tx@40; params 344/original_dcid@96/
   192-232/idle@240/acil@256/odcid_present@290/grease@310; callbacks 328 with
   every CB_* offset (8/16/24/40/48/56/64/72/80/88/128/136/144/152/176/232/
   240/272/280/288); cid 32 (datalen@0, data@8); vec 16; path 40 (includes
   the `user_data` member — binding's over-allocation is exact); version_cid
   40; ccerr 40 (type@0, error_code@8, frame_type@16, reason@24,
   reasonlen@32 — the binding's REASON/REASONLEN offsets are correct);
   MAX_CIDLEN=20, STATELESS_RESET_TOKENLEN=16; slice versions
   CALLBACKS=2/SETTINGS=3/PARAMS=1/PKT_INFO=1 all match the constants passed
   to the versioned entry points.
3. **The 1.26.x acceptance gate:** verified against the v1.26.0-136 checkout
   at `/home/opencode/ngtcp2`: the V2 callbacks slice is exactly 328 bytes
   (`begin_path_validation` end), the V3 settings slice exactly 200 bytes
   (`glitch_ratelim_rate` end), transport-params/cid/vec/path/ccerr/version_cid
   unchanged, and all binding-used callback offsets identical — new 1.26
   fields are appended after the slices, so the library's slice-limited
   reads/writes stay inside the binding's allocations. The class doc's
   "runtime-gate policy" caveat is accurate but now externally confirmed.
4. **All native function signatures:** `ngtcp2_conn_server_new_versioned`
   (13 args incl. `mem`), `read_pkt/write_pkt/writev_stream/
   write_connection_close_versioned`, `pkt_decode_version_cid`,
   `pkt_write_version_negotiation`, `conn_open_uni_stream` (int64 out-param),
   `shutdown_stream_read/write`, `extend_max_offset/streams_bidi/uni` (void)
   vs `extend_max_stream_offset` (int), `handle_expiry/get_expiry/
   update_pkt_tx_time`, `get_tls_alert` (uint8, masked with `& 0xFF`),
   `err_infer_quic_transport_error_code`, `strerror`, `version` (returns
   `ngtcp2_info*`: age@0, version_num@4, version_str@8 — binding reads
   @4/@8 correctly), crypto-ossl init/ctx_new/ctx_del/configure_server_session
   — all match the 1.16.0 header exactly.
5. **Native error constants:** -206/-208/-213/-219/-220/-223/-224/-231/-232/
   -238/-502 all match `ngtcp2.h`; facade codes -1..-5 cannot collide (native
   codes are ≤ -201 or ≤ -500). `NGTCP2_ERR_STREAM_ID_BLOCKED` (-206) is what
   `ngtcp2_conn_open_uni_stream` returns when the peer's server-uni limit is
   exhausted — matches the endpoint's RETRY handling.
6. **SSL ex_data index 0 vs app_data:** the binding stores the
   `ngtcp2_crypto_conn_ref` via `SSL_set_ex_data(ssl, 0, connRef)`;
   libngtcp2_crypto_ossl retrieves it with `SSL_get_app_data(ssl)`
   (`crypto/ossl/ossl.c:1008` etc.), and OpenSSL defines app_data as ex_data
   index 0. The app_data slot is cleared before `SSL_free` in both
   `ngtcp2_conn_free()` (2419) and the accept error path (1253), as
   `ngtcp2_crypto_ossl_configure_server_session`'s doc requires.
7. **Free-order double-free:** `ngtcp2_crypto_ossl_ctx_del()` frees only the
   ctx struct/buffers, not the SSL (verified `crypto/ossl/ossl.c:390-405`),
   so ctxDel → SSL_free → connDel → arena.close ordering in
   `ngtcp2_conn_free()` (2406-2430) and the accept error paths is correct.
8. **CID length consistency:** ngtcp2 requests minted CIDs with
   `cidlen = conn->oscid.datalen` = the accept-time SCID length =
   `SERVER_CID_LEN` (16) (ngtcp2 `conn_enqueue_new_connection_id`,
   `lib/ngtcp2_conn.c:3201`); `getNewConnectionId` writes exactly `cidlen`
   (ngtcp2 rejects a mismatched `cid.datalen`), and short-header demux uses
   the same 16. No demux mismatch possible.
9. **Data re-buffering on discarded streams:** after `shutdown(READ)`
   (STOP_SENDING), ngtcp2 discards incoming stream data *without* invoking
   `recv_stream_data` (`lib/ngtcp2_conn.c:7487-7489` and the reordering
   guard at 7508), and compensates connection credit itself — so the
   binding's `recvStreamData` not checking `readShutdown`/`discarded` cannot
   re-buffer data for discarded streams.
10. **`stream_stop_sending` no-op:** verified the callback fires when ngtcp2
    *emits* STOP_SENDING (local read shutdown) during packet write
    (`lib/ngtcp2_conn.c:3834-3845`), matching the binding's comment; the
    write side must stay usable, so the no-op is correct.
11. **Reentrancy of `extend_max_streams_*` from `streamClose`:**
    `ngtcp2_conn_extend_max_streams_bidi/uni` are plain counter updates
    (`handle_max_remote_streams_extension`, `lib/ngtcp2_conn.c:12922-12927`)
    — safe to call from inside a callback during read/write processing.
12. **FIN-only `writev_stream` with `datavcnt == 0`:** ngtcp2 handles it
    (`datalen == 0` + FIN flag still builds the vmsg,
    `lib/ngtcp2_conn.c` `ngtcp2_conn_writev_stream_versioned`), and the
    binding pre-sets `*pdatalen = -1` like ngtcp2 does; `accepted >= 0`
    handling is correct.
13. **Path lifetime / dangling pointers:** `read_pkt` deep-copies addresses
    into ngtcp2's inline path storage (`ngtcp2_path_storage_init2`,
    `lib/ngtcp2_path.c:64-69`); write APIs deep-copy the current path back
    into the binding's 128-byte sockaddr_storage buffers
    (`ngtcp2_path_copy(path, &conn->dcid.current.ps.path)`,
    `lib/ngtcp2_conn.c:5101` etc.); `unbind()` closes the loop arena only
    after the poll thread is joined, and retained connections get
    `ngtcp2_conn_reset_path()` at start (Ngtcp2Endpoint.java:1401-1414)
    before the new generation's poll thread starts (1472-1480). No UAF window
    found.
14. **`SymbolLookup.loaderLookup()` fallback:** empirically verified with
    jshell + a real libngtcp2: symbols from runtime-loaded libraries are
    found, so the crypto lookup fallback (349-351) works after a successful
    `System.loadLibrary("ngtcp2_crypto_ossl")`.
15. **`parseRecvCmsgs` bounds:** kernel-generated cmsgs always have
    `cmsg_len ≥ 16` and fit the buffer; `controllen` is clamped to
    `CMSG_SPACE` (96); the loop's `off + cmsgLen > controllen` break and
    8-byte alignment step are correct for IP_PKTINFO (28B), IPV6_PKTINFO
    (36B) and UDP_GRO (20/18B) — the only options this endpoint enables.
16. **`sendSegmentedDatagram`/scratch sizing:** count/segSize/lens/stride/
    slot-fit all validated; BATCH_SCRATCH layout (msg@0, iovs@56, cmsg@184,
    total 280) and SCRATCH layout (0/56/72, total 168) match the allocation
    sizes exactly; cmsg writes (pktinfo ≤ 40B + UDP_SEGMENT 24B = 64B) fit
    the 96B control buffer.
17. **`recvStreamData` heap exposure:** received data is copied to Java heap
    but bounded by the advertised 16 MiB connection / 16 MiB per-stream
    windows (lines 117-127), which ngtcp2 enforces against the peer
    (flow-control violations close the connection). Linear, documented —
    known non-finding per the security model.
18. **Send-queue admission control:** `admissionCapacity()` (1641-1651)
    subtracts queued-but-unsent bytes from native credit, so unacked queued
    data is bounded by the flow-control window; `ackedStreamData` compaction
    keeps `sendVecIndex ≥ ackIndex` invariant (sent ⊇ acked).
19. **Control-stream direction:** RFC 9114 §6.2.1 — "Each side MUST initiate
    a single control stream" — so the server opening its control/QPACK streams
    as server-initiated uni streams (indices 0/1/2 → IDs 3/7/11,
    `Http3ConnectionManager.java:521-563`) is correct, and the binding's
    `INITIAL_MAX_STREAMS_UNI = 16` comment (client-side control + 2 QPACK
    streams) is accurate.
20. **`ngtcp2_addr_copy` comment (1123-1129):** the function exists in
    ngtcp2 1.16 (`lib/ngtcp2_addr.c:39`, internal) with the described
    semantics; comment accurate.
21. **Static-init ordering:** libc handles (3245+) are created after the
    first `NGTCP2_AVAILABLE` computation (694) but the final block (4221-4232)
    re-checks `MISSING_SYMBOLS` and clears availability; the GSO/GRO probe
    (4123-4210) runs before that re-check but catches all Throwables and
    closes its sockets in a finally — a missing libc symbol degrades features,
    never crashes class init. `NGTCP2_AVAILABLE`'s non-volatile write is
    safely published via class-initialization happens-before.
22. **`-502` on wrapper-backed connections:** `TOKEN_STATES` is always
    registered (in the wrapper constructor) before any native call can fire
    callbacks for that connection (accept → constructor → feed ordering in
    `createConnection`, Ngtcp2Endpoint.java:3949-3977), so the reject-path
    issue above cannot occur on normal connections.
23. **Close-error reason handling:** `capturePeerError` (2201-2242) bounds
    the peer reason by ngtcp2's own 1024-byte truncation, decodes leniently
    (no NUL assumption), sets the flag before decoding; `writeReason`
    (2390-2404) clamps to the 1024-byte reused buffers; endpoint log text is
    sanitized (`sanitizeLogText`). No unbounded peer-controlled allocation or
    log injection.
24. **LocalStrings:** all seven `ngtcp2Bindings.*` keys used exist in
    `LocalStrings.properties` with matching argument order.
25. **`rejectIncoming` close delivery after -502:** verified the close packet
    is still producible (Initial tx keys installed at first-Initial parse;
    no sticky internal-error flag exists in ngtcp2 1.16), so the rejection
    reaches the client despite issue 2 — the reason issue 2 is MEDIUM rather
    than HIGH.
26. **`streamClose` terminal-edge re-arm for request streams (2674-2684):**
    deliberate, measured trade-off (documented ~11% throughput regression
    when suppressed); the endpoint recognises the resulting late duplicate
    via `recordDiscardedBidiStream`/`ngtcp2_conn_stream_discarded` and does
    not double-count active streams.
27. **`ngtcp2_conn_free` idempotency:** state-map removal precedes the native
    frees (2411-2412), and the wrapper's `freed` CAS plus the
    `connectionFreeFailed` sticky flag prevent concurrent/duplicate frees;
    the Cleaner-vs-explicit-free race window documented at
    Ngtcp2ConnectionWrapper.java:174-186 is covered (the Cleaner only runs
    when the wrapper is unreachable, i.e., no caller can be mid-operation).
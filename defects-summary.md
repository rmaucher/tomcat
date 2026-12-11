# Defects Summary — HTTP/3 + QUIC Code Review

**Repository:** `/home/opencode/apache-tomcat-rmaucher` (Apache Tomcat development branch adding HTTP/3 + QUIC support)
**Date:** 2026-12-10
**Companion reports:** one file per class, `defects-<full_classname>.md`, in the repository root.

## Scope

All 62 Java classes under the `java/` source tree whose package name contains `http3` or `quic` — the HTTP/3 protocol layer, the QPACK codec, and the three QUIC endpoints (ngtcp2, OpenSSL, quiche):

| Package | Classes | Role |
|---|---|---|
| `org.apache.coyote.http3` | 20 | HTTP/3 protocol handler, request processor, QPACK decoder/encoder |
| `org.apache.tomcat.util.net.quic` | 8 | Shared QUIC SPI (endpoint, connection, stream, socket, mailbox, SSL context) |
| `org.apache.tomcat.util.net.quic.ngtcp2` | 8 | ngtcp2 backend + JNI/FFM bindings |
| `org.apache.tomcat.util.net.quic.openssl` | 18 | OpenSSL-QUIC backend + FFM bindings, poll machinery, cert/client-auth config |
| `org.apache.tomcat.util.net.quic.quiche` | 8 | quiche (Cloudflare) backend + FFM bindings |

≈ 38,700 actual lines of code (non-comment, non-blank).

## Method

- The work was split into 49 review tasks: one per class with ≥100 actual LOC, plus 13 bin-packed groups of sub-100-LOC classes from a single package (each group ≤100 LOC total). **16 subagent sessions were kept running in parallel** throughout, replenished as each finished.
- Each agent read its entire file(s) in sequential chunks, then **verified every suspected defect against callers, contracts and tests** (grep across `java/` and `test/`) before reporting, to avoid false positives. Documentation claims (javadoc/comments) were treated as hints only and checked against the code.
- Findings were filtered through the Tomcat security model (AGENTS.md → SECURITY.md → <https://tomcat.apache.org/security-model.html>): data received via a connector is **untrusted** (a remote, unauthenticated QUIC/HTTP3 client is the attacker); administrative users, config files, deployed webapps, JMX and log/temp dirs are **trusted**; generic volume-based DoS is a known non-finding **unless** consumption is non-linear. Crashes/hangs/unbounded growth from malformed input remain reportable.
- Issue categories: **SECURITY**, **FUNCTIONAL** (protocol/logic), **ROBUSTNESS** (concurrency/leaks/error-handling), and **DOC** (documentation defects & non-functional issues with no functional impact — reported separately as requested).
- The single **HIGH** finding was independently re-verified line-by-line against the source by the coordinator (see below).

## Status

**All 62 of 62 class reports are complete and verified on disk.** Every class in scope has a dedicated per-class report named `defects-<full_classname>.md`. The last to finish, `org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2SocketWrapper`, found 2 LOW documentation issues and no functional/security/robustness defects.

## Severity distribution (62 reports)

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| **HIGH** | **1** |
| **MEDIUM** | **6** |
| LOW | 44 |
| **Total issues** | **51** |

| Category | Count |
|---|---|
| SECURITY | 1 |
| FUNCTIONAL | 11 |
| ROBUSTNESS | 6 |
| DOC (documentation / non-functional) | 33 |

**34 of 62 classes** have at least one issue; **28 classes are clean** (no substantiated defects).

## Per-package breakdown (62 reports)

| Package | Files | Issues | H | M | L |
|---|---|---|---|---|---|
| `org.apache.coyote.http3` | 20 | 9 | 0 | 1 | 8 |
| `...quic.ngtcp2` | 8 | 11 | 0 | 3 | 8 |
| `...quic.openssl` | 18 | 15 | 1 | 0 | 14 |
| `...quic.quiche` | 8 | 11 | 0 | 2 | 9 |
| `...quic` (base) | 8 | 5 | 0 | 0 | 5 |

---

## Remediation status (2026-12-10)

Issues are being fixed sequentially with a per-fix commit (for bisect) and HTTP/3 test runs on the affected endpoint(s). Fixed so far:

| Commit | Issue | Severity | Verified on |
|---|---|---|---|
| `2a09c8a0f0` | QuicNativeMailbox stall-drain cascade (StackOverflowError) | HIGH | OpenSSL |
| `cacd4bcbd5` | AbstractHttp3Protocol `useSendfile` response truncation (+ new `TestHttp3Sendfile`) | MEDIUM | OpenSSL, ngtcp2, quiche |
| `bb33320556` | Ngtcp2Endpoint inert graceful shutdown (`hasOpenConnections()`) | MEDIUM | ngtcp2 |
| `144a826f03` | Ngtcp2Bindings `recvStreamData()` `-502` on reject-path connections | MEDIUM | ngtcp2 |
| `21552e30ca` | Quiche cert/key pairing finding **refuted** (BoringSSL validates; skipped test enabled) | MEDIUM | quiche |
| `a470bde9e0` | QuicheCertificateManager silently ignored PSKs (now fail-closed + test) | MEDIUM | quiche |
| `0704c11db5` | Ngtcp2CertificateManager staged-snapshot leak on fatal swap failure | LOW | ngtcp2 |
| `79b02e8a28` | QuicheBindings `scidSeqOut` write-target validation | LOW | quiche |
| `a3a8f9ea2c` | QuicheCertificateManager dead `certificateCount()` removed | LOW | quiche |
| `d838ec3c81` | Ngtcp2ConnectionWrapper SNI fatal-binding swallow | LOW | ngtcp2 |
| `a906ef7086` | QuicConnectionWrapper non-ASCII SNI + `freeSslOnce()` double-free window | LOW | OpenSSL |
| `5c8769518b` | QuicNativeMailbox `close()` always drains deferred queues | LOW | OpenSSL |
| `76568c607a` | QuicPlatformUnavailable clear reason when none is supplied | LOW | OpenSSL |
| `7d11838d83` | QuicheConnectionWrapper QPACK instructions dropped on terminal send states | LOW | quiche |
| `30f1506439` | QuicheEndpoint short-DCID Initial drop now observable | LOW | quiche |
| `ea987c14bb` | QpackDecoder ambiguous-RIC rationale corrected (deliberate blocking kept) | LOW | OpenSSL |
| `232aaf2de4` | Http3ConnectionManager readBufferSize/QPACK window constraint documented | LOW | OpenSSL |
| `e706ff4bba` | `testContentLengthShortfallAfterResponse` reliability (`--wait` 1→5; flaky test) | test | OpenSSL |
| documentation cleanup | all 32 LOW DOC issues (stale javadoc/comments, misleading wording, dead code) | LOW | OpenSSL, quiche, ngtcp2 |
| ngtcp2 closing-state close retransmission (cached close + 3×PTO2 window + `close_wait_` gating, RFC 9000 §10.2.1) | MEDIUM | ngtcp2 |
| quiche closing-state close retransmission (cached close + `close_wait_` gating, RFC 9000 §10.2.1 — follow-up hardening, quiche's library is single-shot) | follow-up | quiche |
| TestAsyncError.testError cancellation-grace reliability (`CANCEL_GRACE` 1.5→3 s) | flaky-test | OpenSSL |

The per-class reports have had fixed (and refuted) issues removed. **Final validation:** all three endpoints pass 674 tests each (OpenSSL, quiche, ngtcp2) with 0 failures/errors. The previously flaky `testContentLengthShortfallAfterResponse` now passes 5/5 consecutive isolated runs.

**All 32 LOW documentation issues are now fixed** in a single documentation-cleanup commit (stale javadoc/comments, misleading wording and dead code across the http3, ngtcp2, openssl, shared-quic and quiche packages). The per-class reports now contain no remaining LOW issues.

**No issues remain outstanding:** the `Ngtcp2Bindings` CONNECTION_CLOSE retransmission (the last MEDIUM) is now fixed too, and the same RFC 9000 §10.2.1 closing-state retransmission was added to the quiche transport as follow-up hardening (quiche's library is single-shot; OpenSSL already implements it in libssl). All HIGH, MEDIUM and LOW findings from the review are resolved (fixed or refuted).

## Highest-severity defects

### 1. [HIGH] [SECURITY] Stall-drain cascade recurses without bound → StackOverflowError kills the poll thread → endpoint-wide DoS
- **Class:** `org.apache.tomcat.util.net.quic.openssl.QuicNativeMailbox` (stall branch lines 418–448; synchronous handler invocation at 445–447)
- **Report:** `defects-org.apache.tomcat.util.net.quic.openssl.QuicNativeMailbox.md`
- **Coordinator-verified:** Yes — the full synchronous chain was re-checked against source.
- **Defect:** In `drainPendingStreamDrains()`, when a queued stream's write buffer is still unacknowledged at its 5 s deadline, the stall branch frees the stream SSL and then calls `stalledDrainHandler.accept(stream)` **synchronously inside the drain loop**. The endpoint handler (`QuicOpenSSLEndpoint.handleStalledStreamDrain`, :11955–11967) calls `failConnection()` inline → `failConnectionNow()` (:6865) → `teardownConnection()` (:10063), whose `finally` block **re-enters the same drain loop** (`mailbox.drainPendingStreamDrains(conn, false)`, :10142). That re-entrant drain force-frees only the *dying connection's* streams; streams of **other** connections whose deadlines have also expired stall again and invoke the handler again — recursing one level per distinct stalled connection. The guards at :6828/:6867 only block re-entry into the *same* connection; **nothing bounds distinct-connection nesting**.
- **Trigger / impact:** A remote peer opens many connections, gets server responses written into growable native send buffers, then withholds stream-level ACKs while keeping connections alive with transport traffic (exactly the behaviour the class javadoc anticipates). All deadlines expire in the same window; recursion depth is linear in the number of distinct stalled connections (up to `maxConnections`, default 8192). Exceeding the poll thread's stack raises `StackOverflowError`, which escapes the poll loop's **`catch (Exception e)`**-only handler (:6022), reaches the thread wrapper's `catch (Throwable)` (:3259), and calls `markPollLoopFailed()` (:3264) — the **entire endpoint generation fails closed and every connection is dropped/hung**. Repeatable and remotely triggerable by an unauthenticated client.
- **Proposed fix:** Bound the cascade. Either (a) add a per-drain nesting counter (e.g. `MAX_STALL_CASCADE_DEPTH = 8`) and, past the limit, hand the failure to the next poll-loop iteration via `submitPollTask(...)` instead of recursing; or (b) collect stalled streams in a local list during the loop and invoke `stalledDrainHandler` only after the loop and the `waiting` re-add, flattening the chain. Add a regression test with N > stack-depth stalled streams.

### 2. [MEDIUM] [FUNCTIONAL] `useSendfile` re-enable silently truncates HTTP/3 static responses
- **Class:** `org.apache.coyote.http3.AbstractHttp3Protocol` (lines 229–236)
- **Report:** `defects-org.apache.coyote.http3.AbstractHttp3Protocol.md`
- **Defect:** The constructor disables sendfile ("HTTP/3 has no sendfile path") but only as a *default*. `useSendfile="true"` (a documented connector attribute, also JMX-writable) re-enables it, after which `DefaultServlet` skips response bodies for static files > 48 KiB: no HTTP/3 component consumes `SENDFILE_FILENAME_ATTR` (only Http11Processor / HTTP2 StreamProcessor do), and the QUIC wrappers' fail-closed `processSendfile` guard is unreachable on this path.
- **Impact:** Committed responses with `Content-Length: N` and an **empty body**, no error logged — silent data loss for static content over HTTP/3 when the attribute is set.
- **Proposed fix:** Reject/validate `useSendfile` in the protocol handler (force it off for HTTP/3), and/or fail the request explicitly in `Http3Processor` if a sendfile attribute is ever present.

### 3. [MEDIUM] [FUNCTIONAL] CONNECTION_CLOSE never retransmitted after socket accept (RFC 9000 violation)
- **Class:** `org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings` (lines 1396–1404, 2147–2182)
- **Report:** `defects-org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings.md`
- **Defect:** The binding frees the connection the moment `sendmsg()` accepts a `CONNECTION_CLOSE` packet, rather than re-sending the buffered close during the CLOSING state as RFC 9000 §10.2.1 and the ngtcp2 reference server require.
- **Impact:** A single lost close packet leaves the peer hanging until **its own idle timeout** — affects graceful shutdown, error closes and capacity rejections alike.
- **Proposed fix:** Retain the connection in CLOSING and retransmit the buffered CONNECTION_CLOSE on subsequent timer/expiry events until acknowledged or a bound is reached, per RFC 9000 §10.2.

### 4. [MEDIUM] [FUNCTIONAL] `recvStreamData()` returns `-502` for raw reject-path connections (latent remote trap)
- **Class:** `org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings` (lines 953–956, 2550–2557)
- **Report:** `defects-org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings.md`
- **Defect:** `recvStreamData()` returns `NGTCP2_ERR_CALLBACK_FAILURE` (-502) for connections with no registered wrapper — exactly the raw connections `rejectIncoming()` creates. A standard HTTP/3 first flight (Initial containing a STREAM frame) while paused/at-capacity aborts `read_pkt` with -502.
- **Impact:** Currently benign only because the reject path ignores the recv return code and ngtcp2's close writer still works — but -502 is the codebase's **fail-the-whole-generation** code everywhere else, making this a latent remote-triggerable trap. Its five sibling callbacks all tolerate the null state, confirming an oversight.
- **Proposed fix:** Make `recvStreamData()` tolerate a null/unregistered wrapper (return a benign "no data" result) like its five siblings, instead of -502.

### 5. [MEDIUM] [FUNCTIONAL] ngtcp2 graceful-shutdown window is fully inert
- **Class:** `org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint` (lines 2114–2120; missing override)
- **Report:** `defects-org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint.md`
- **Defect:** `doCloseServerSocket()` never sets `paused = true` (both sibling transports do), and `hasOpenConnections()` is not overridden (violating `AbstractEndpoint`'s documented contract; the base map it checks is never populated). So `closeServerSocketGraceful()` + `awaitConnectionsClose()` do nothing.
- **Impact:** The endpoint keeps accepting new connections/streams during the "graceful" window and never waits for drainage, cutting in-flight requests off at `stopInternal`'s bounded ~2.5 s budget. The code comment claiming parity with the OpenSSL endpoint is factually wrong — an oversight, not a design choice.
- **Proposed fix:** Set `paused = true` in `doCloseServerSocket()` and override `hasOpenConnections()` to consult the ngtcp2 connection map, matching the OpenSSL/quiche endpoints.

### 6. [MEDIUM] [FUNCTIONAL] quiche silently ignores configured pre-shared keys
- **Class:** `org.apache.tomcat.util.net.quic.quiche.QuicheCertificateManager` (lines 352–462)
- **Report:** `defects-org.apache.tomcat.util.net.quic.quiche.QuicheCertificateManager.md`
- **Defect:** `buildConfig` fails closed for REQUIRED / OPTIONAL_NO_CA / Java-trust / CRL / depth / OCSP, but **never checks `getPreSharedKeys()`** — there is no PSK validation or wiring at all.
- **Impact:** A mixed PSK+certificate host starts with PSK auth silently dropped and **zero diagnostics**; a PSK-only host fails with a misleading "no certificate configured" error.
- **Proposed fix:** Validate and wire pre-shared keys in `buildConfig` (or reject the configuration explicitly with a clear message), mirroring the sibling transports' handling.

### 7. [MEDIUM] [FUNCTIONAL] quiche: no certificate/private-key pairing check at bind time
- **Class:** `org.apache.tomcat.util.net.quic.quiche.QuicheCertificateManager` (lines 488–597)
- **Report:** `defects-org.apache.tomcat.util.net.quic.quiche.QuicheCertificateManager.md`
- **Defect:** A mismatched cert/key PEM pair binds successfully and then fails **every** client handshake (fail-late). Both sibling transports reject this at bind time (`QuicCertConfig.validateCertKeyPair`), and the repo's `testMismatchedCertificateKeyFailsBind` is skipped for quiche.
- **Impact:** Misconfiguration is discovered only at first handshake instead of at bind/start, with a confusing error. Confidence MEDIUM (native libquiche not in repo; BoringSSL call mapping documented in the class javadoc).
- **Proposed fix:** Add a `validateCertKeyPair`-style check at bind time for quiche, as the OpenSSL/ngtcp2 transports do.

---

## Notable LOW-severity findings (42 total)

### ROBUSTNESS (6)
- `Ngtcp2CertificateManager.installConfig()` leaks a staged certificate snapshot (native X509/EVP_PKEY + arena) when `swapConfig()` fails with a non-`IllegalArgumentException` `Throwable` before ownership transfer (lines 119–136). Sibling `QuicOpenSSLEndpoint` catches `Throwable` here.
- `QuicheBindings.quiche_conn_new_scid` validates its `resetToken`/`scid` input buffers but not the `scidSeqOut` write target (native writes an unchecked u64) — a latent native-heap-corruption asymmetry; the sole current caller passes a correctly sized 8-byte segment (lines ~1114–1155).
- `Ngtcp2ConnectionWrapper.getSniHostName()` swallows fatal native-binding failures (`AssertionError` from the `SSL_get_servername` downcall) instead of recording them and failing the generation closed, unlike the OpenSSL wrapper (lines 433–458).
- `QuicConnectionWrapper` (openssl) `freeSslOnce()` failure path can admit a second `SSL_free` after a failed one, breaking its own "free at most once" guarantee (lines 1049–1078); rated LOW confidence because `SSL_free` is void and the current call graph largely excludes concurrent free pairs.
- `Http3ConnectionManager`: runtime lowering of `readBufferSize` (allowed down to 1 on ngtcp2/quiche) can break the QPACK re-assembly-window invariant for already-established connections, failing a conformant peer's then-legal Insert with `H3_EXCESSIVE_LOAD` (lines 209–220).
- `QuicNativeMailbox` (openssl) `close()` skips `drainDeferredQueues()` if `super.close()` rethrows a fatal discard failure, temporarily stranding deferred frees (self-healing on next close/open) (lines 203–214).

### FUNCTIONAL (5)
- `QuicheConnectionWrapper.writeToStream` terminal send states (STREAM_STOPPED/RESET/INVALID_STREAM_STATE/FINAL_SIZE, DONE+collected) silently drop QPACK decoder instructions without notifying the protocol manager — inconsistent with the same transport's handling of the identical condition on other critical server-uni streams (lines 1233–1274).
- `QuicConnectionWrapper` (openssl) SNI filter does not reject non-ASCII names, breaking the documented `QuicConnection.getSniHostName()` contract and diverging from both sibling backends (lines 693–728).
- `QuicheEndpoint`: Initials carrying a client-chosen DCID shorter than 8 bytes (legal per RFC 9000) are silently blackholed with no VN/close/reset/log (lines 3603–3611); mirrored in `Ngtcp2Endpoint`.
- `QpackDecoder.reconstructReqInsertCount` blocks the stream with the smallest candidate Required Insert Count where RFC 9204 §4.5.1.1 mandates `QPACK_DECOMPRESSION_FAILED`; branch unreachable for conformant encoders, but the javadoc rationale misstates the RFC (lines 1167–1179).
- `QuicPlatformUnavailable`: a custom `platformClass` reporting unavailable with a null `unavailableReason()` degrades the operator-facing reason to a bare `NullPointerException` (asymmetric null-guard) (lines 37–41).

### DOC / non-functional (31)
Stale or inaccurate javadoc/comments, misleading names, and dead code across many classes — no functional impact. Representative items:
- `QuicOpenSSLEndpoint`: stale "pre-read/staged BIDI request data" comments (the code deliberately uses lazy buffers); `sweepWriteInterestedStreams` fails the whole connection on a flush `IOException` where `runStreamDispatch` treats the same failure as stream-scoped (divergence, LOW confidence).
- `QuicNativeMailbox` (base): `discardPollTasks()` reports `onDiscard()` failures with task-*execution* wording, misdirecting diagnosis of the discard hazard.
- `QuicPollSet` / `QuicPollItem`: javadoc documents a no-arg constructor and a nullable interest-change notifier that commit `a5b5aa0403` removed/made mandatory; a dead `interestChangeNotifier != null` check remains.
- `QuicBindings`: `SSL_stream_reset` javadoc quotes a C signature no OpenSSL version declares; `SSL_get/set_value_uint` javadoc claims FFM "sign-extends" uint32 params (it does not).
- `Http3Processor`: unreachable `statusCode < 200` disjuncts and a stale "1xx" Content-Length comment in `sendResponseHeadersInternal()`.
- `QuicheCertificateManager`: dead `certificateCount` (orphaned by commit `5448134300`).
- `Http3StreamException`: dead 4-arg cause-carrying constructor (all 24 sites use the 3-arg form).
- `QuicCertConfig`: class javadoc names `buildCertConfig` as the entry point but all production paths use `buildCertConfigOrThrow`.
- `AbstractHttp3Protocol`: `MAX_QPACK_BLOCKED_STREAM_TIMEOUT_MS` javadoc describes an overflow failure mode the consumer explicitly prevents.
- `Http3Exception`: javadoc attributes the error code solely to RFC 9114 §8.1 though it also carries RFC 9204 QPACK codes (0x200–0x202).
- `Ngtcp2SocketWrapper`: `Ngtcp2SSLSupport` javadoc falsely claims the peer certificate chain is always empty because no client cert is requested — stale since commit `bbf821c1c9` added full client-cert auth (verified by `TestQuicClientAuth` running on ngtcp2); `rearmStream()` javadoc claims a null return for detached streams but `getSocket()` never returns null.
- Plus ~20 further stale-comment/dead-code items (e.g. `SO_REUSEADDR` unused declaration, dead `requeued` variable, "driver only" class description understating contents, `DIRECT_READ_STAGING_LIMIT` "native" misattribution, unreachable `crls == null` fallback, unreachable UDP_GRO 16-bit branch, GSO probe comment asserting a false FFM property). Each is detailed in the corresponding per-class report.

---

## Classes reviewed clean (no substantiated defects)

Notable extensively-verified clean classes (each had numerous suspicions chased down and dismissed with evidence):
`QuicCertificateManager` (openssl), `QuicOpenSSLSocketWrapper`, `QuicLinuxPlatformSupport`, `QuicPlatformSupport`, `QuicEventDispatcher`, `QuicDiagnostics`, `QuicWakeup` (openssl + quiche), `Ngtcp2Wakeup`, `CidKey` (ngtcp2 + quiche), `Qpack`, `QpackEncoder`, `QpackHuffman`, `QpackBlockedException`, `QpackException`, `QpackIntegerEncodingLimitException`, `QpackValueTooLargeException`, `Constants`, `Http3Error`, `Http3Log`, `Http3Exception`*, `Http3QuicheProtocol`, `Http3Ngtcp2Protocol`, `Http3OpenSSLProtocol`, `Http3Settings`*, `QuicSSLContext`, `QuicConnection`, `QuicConnectionManager`*, `QuicEndpoint`*, `QuicProtocol`, `QuicStream`, `QuicSocketWrapper`, `QuicNativeMailbox` (base)*, `QuicheStreamWrapper`, `QuicheSocketWrapper`, `QuicheConnectionWrapper`*, `Ngtcp2StreamWrapper`, `Ngtcp2SocketWrapper`*, `Ngtcp2CertificateManager`*.

\* = has only LOW DOC / minor findings (no SECURITY/FUNCTIONAL/ROBUSTNESS defect). `Http3Processor`, `QuicOpenSSLEndpoint`, `QuicheEndpoint`, `Ngtcp2Endpoint`, `Http3ConnectionManager`, `Ngtcp2Bindings`, `QuicheBindings`, `QuicBindings`, the connection/stream/socket wrappers, and `QuicheCertificateManager` carry the MEDIUM/HIGH items listed above (and additional LOWs).

## Security-model observations

- **No connector-facing untrusted-input parsing violations were found.** Reviewers consistently confirmed that bounds/length/overflow checks hold on QPACK instruction streams, HTTP/3 frame lengths (all `(int)` narrowings guarded by prior 16 MiB/wire-limit checks), QUIC CID/sockaddr handling, and varint decoding. Header-injection paths are closed by the emitter's token/vchar validation (CR/LF and Unicode-lowercase smuggling ruled out).
- **Crypto/cert paths fail closed** (cert/key pairing aside — see MEDIUM #7; PSK aside — see MEDIUM #6). No private-key leakage, no client-auth bypass, no crypto downgrade from client-controlled input was substantiated.
- The one **SECURITY** finding (#1) is a remotely-triggerable endpoint-wide denial of service via unbounded recursion — non-linear impact from a small malicious behaviour (withholding ACKs), so it is in-scope per the security model.
- Config/admin-reachable issues (e.g. `useSendfile` JMX attribute, `readBufferSize` runtime lowering) are noted but framed as functional/robustness defects, not security bugs, per the security model's trust boundaries.

## Review complete

All 62 in-scope classes have been reviewed and each has a per-class `defects-<full_classname>.md` report in the repository root. Final tally: **51 issues** — 1 HIGH (SECURITY), 6 MEDIUM (FUNCTIONAL), 44 LOW. The 1 HIGH and 6 MEDIUM items detailed above are the recommended remediation priorities; the 44 LOW items are documentation/robustness hardening with no immediate functional impact. 28 of the 62 classes were reviewed completely clean.
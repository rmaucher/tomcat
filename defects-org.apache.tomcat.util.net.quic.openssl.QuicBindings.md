# Review: org.apache.tomcat.util.net.quic.openssl.QuicBindings

**Role:** FFM (java.lang.foreign / Panama) downcall-binding layer for the OpenSSL QUIC
server/stream API: ~60 `MethodHandle`s with `FunctionDescriptor`s for libssl/libcrypto
symbols, a fail-closed `QUIC_AVAILABLE` symbol probe computed in the trailing static
block, error-code decoding helpers (`isStreamCountLimitedError`), and small convenience
wrappers (stream write-buffer statistics over `SSL_get_value_uint`, `BIO_ADDR_*` peer
address accessors, min/max proto version via `SSL_CTX_ctrl`). Consumed by
`QuicOpenSSLEndpoint`, `QuicCertificateManager`, `QuicClientAuthConfig`,
`QuicConnectionWrapper`, `QuicNativeMailbox` and `QuicPoll`. Note: the task brief
described this class as a JNI bridge with native method declarations and GlobalRefs;
verified against code it contains none — it is pure FFM, so the JNI-specific concerns
(GlobalRef leaks, exceptions through native frames) do not apply; the analogous FFM
concerns (descriptor/ABI correctness, pointer/size handling, native memory lifetime,
error mapping) were reviewed instead.
**Reviewed:** 2072 total lines, 782 actual code lines (1118 comment, 173 blank). 2026-12-10.

Verification method: every line read in full; every `FunctionDescriptor` and every
hard-coded constant cross-checked against the branch's OpenSSL target tree
(`/home/opencode/openssl-master`, plus GitHub `master`, `openssl-3.5`, `openssl-4.0`,
`openssl-4.1` headers: `ssl.h.in`, `err.h.in`, `bio.h.in`, `tls1.h`, `quic.h`,
`x509.h.in`, `x509_vfy.h.in`, `stack.h`, `crypto/stack/stack.c`,
`crypto/bio/bio_addr.c`, `ssl/ssl_lib.c`); every public method's callers read
(QuicOpenSSLEndpoint.java, QuicCertificateManager.java, QuicClientAuthConfig.java,
QuicConnectionWrapper.java, QuicNativeMailbox.java, QuicPoll.java,
QuicDiagnostics.java, QuicOpenSSLSocketWrapper.java); `OPENSSL_sk_push` semantics
additionally verified empirically against the locally installed OpenSSL 4.2.0-dev
library via ctypes.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- **`SSL_get_peer_addr` is a required symbol but only exists in OpenSSL 4.0+** —
  intentional and documented: `QuicOpenSSLEndpoint` class javadoc (lines 67-79) states
  the probe requires every bound symbol "including `SSL_get_peer_addr()`, which neither
  stock OpenSSL 3.5 nor stock 3.6 exports, so those libraries are rejected at
  initialization". The symbol is real (OpenSSL commit `beec4e146a`, 2025-09-28;
  `ssl/ssl_lib.c:8533` on master; man page HISTORY "added in OpenSSL 4.0"); it is
  absent from the locally installed 4.2.0-dev snapshot but present in the branch's
  target tree. Sole caller `QuicOpenSSLEndpoint.populatePeerAddress` (7123-7183)
  NULL-checks `BIO_ADDR_new`, frees in `finally`, sizes the raw-address buffer 4/16 by
  family and validates the copied length — fail-closed (accept rejects the connection
  at line 7499-7503 if resolution fails).
- **`OPENSSL_sk_push` NULL-stack return contract** — the current javadoc (lines
  1429-1437: ">= 1 on success, 0 on failure, including when the stack is NULL") is
  correct: `crypto/stack/stack.c` on `openssl-3.5` (:398-403), `openssl-4.0`
  (:422-427), `openssl-4.1` (:445-450) and master (:445-450) all read `if (st == NULL)
  return 0;`, and the local OpenSSL 4.2.0-dev library empirically returns 0 for a NULL
  stack (ctypes test; also returns new element count 1, 2 on success). The older "-1
  for NULL stack" claim (OpenSSL issue #22462 era) is obsolete; commit `e9939d9cec`
  fixed the javadoc in the right direction. Both callers also NULL-guard the stack
  before pushing anyway (`QuicCertificateManager.java:1468-1474`,
  `QuicClientAuthConfig.java:756-760`) and test `== 0` as failure, which is correct
  for the real contract.
- **`SSL_get_stream_write_buf_stat` clears the whole error queue on handled failure
  (lines 734-754)** — `ERR_clear_error()` also discards any pre-existing entries, which
  slightly overstates the internal comment's "protect older root causes" rationale
  (lines 743-749); however OpenSSL offers no pop-only-newest API, the method-level
  javadoc (728-732) states the behaviour accurately, the poll loop drains handled
  failures everywhere else so the queue is normally empty here, and the impact is
  diagnostics-only (the -1 result is handled by the caller: keep stream until the
  bounded drain deadline, warn once — `QuicNativeMailbox.java:418-467`). Intentional,
  documented, bounded.
- **`SSL_get_quic_ready_channels` returns 0 for both "API unavailable" and "error"** —
  the only caller path is gated by `hasQuicReadyChannelsApi()` /
  `READY_CHANNELS_AVAILABLE` (`QuicOpenSSLEndpoint.java:1370-1378`,
  `5507-5513`), the wrapper null-guards the handle (QuicBindings.java:1744-1755), the
  do-while terminates on 0, and the class javadoc (1706-1718) openly documents the
  binding as forward-compatibility scaffolding that no released OpenSSL provides
  (confirmed: not declared in any header checked, absent from local 4.2.0-dev; the
  branch ships `openssl-quic-poll-ready-channels.patch` for a patched target tree).
- **Per-thread confined scratch leak potential** — `SSL_get_stream_write_buf_stat` is
  public and uses `QuicPoll.getValueScratch()` (thread-confined arena; a thread that
  never calls `releaseThreadScratch()` keeps it for the process lifetime). The
  contract is documented at lines 735-739; the sole production caller runs on the poll
  thread or a stopped-loop worker, and all four off-poll paths release the scratch in
  `finally` blocks (`QuicOpenSSLEndpoint.java:3744, 4805, 4882, 6044`); the poll loop
  releases at exit (6044).
- **`isStreamCountLimitedError` bit decoding (lines 1960-1966)** — matches OpenSSL
  `err.h.in` exactly: `ERR_LIB_OFFSET 23` / `ERR_LIB_MASK 0xFF` / `ERR_REASON_MASK
  0x7FFFFF` (master err.h.in:211-215, same in 3.x), `ERR_LIB_SSL 20` (err.h.in:72),
  `SSL_R_STREAM_COUNT_LIMITED 411` (sslerr.h:287 in vendored 3.x headers; documented
  in `SSL_new_stream(3)`). System error codes (bit 31 set) decode to lib 0, never 20,
  so no false positives; the 4.x reason-flag bits (18-22) cannot perturb the
  comparison because the reason is raised without rflags.
- **`BIO_ADDR_rawport` byte-order contract (lines 976-1003)** — `BIO_ADDR_rawport`
  returns the raw network-order port field with no internal `ntohs`
  (`crypto/bio/bio_addr.c:210-219`; consumers such as `addr_strings` apply `ntohs`
  at :274/:287), so the javadoc ("byte-swapped on little-endian, mask and byteswap
  yourself") is accurate; the wrapper masks with `& 0xFFFF` (line 999) and
  `QuicLinuxPlatformSupport.decodePeerPort` (522-525) performs the correct 16-bit
  byteswap on little-endian only.
- **Static-initialisation order and failure handling** — `MISSING_OPENSSL_SYMBOLS`,
  `FAILED_OPENSSL_BINDINGS` (141, 149) and `ABI` (155-156) are declared before all
  `createHandle` call sites, and `QUIC_AVAILABLE` is assigned in the trailing static
  block (2049-2071) after every handle initialiser; no earlier field reads it. No
  class-init cycle: `QuicPlatformSupport`/`QuicLinuxPlatformSupport`/
  `QuicPlatformUnavailable` never reference `QuicBindings`. `createHandle`/
  `createOptionalHandle` route fatal VM errors through `ExceptionUtils.handleThrowable`
  (rethrows only `VirtualMachineError`; `ExceptionInInitializerError` from a failed
  `openssl_h` load is swallowed), and `QuicOpenSSLEndpoint.probeQuicAvailable`
  (1351-1361) turns any class-init failure into a clean `false`.
- **Descriptor/constant audit (all ~60 handles)** — every `FunctionDescriptor` matches
  the target OpenSSL declarations, including the easy-to-miss ones: `SSL_poll`
  `(C_INT, C_POINTER, sizeT, sizeT, C_POINTER, JAVA_LONG, C_POINTER)` vs ssl.h.in:2565-2570;
  `SSL_write_ex2` `(C_INT, C_POINTER, C_POINTER, sizeT, JAVA_LONG, C_POINTER)` vs
  ssl.h.in:2042-2044; `SSL_get_stream_id` returning `JAVA_LONG` for `uint64_t`
  (ssl.h.in:2371); `SSL_get_value_uint`/`SSL_set_value_uint` (ssl.h.in:2484-2485);
  `BIO_ADDR_rawport` returning `C_SHORT` for `unsigned short` (bio.h.in:844);
  `ERR_get_error`/`ERR_peek_error` returning `cLong` for `unsigned long`
  (err.h.in:380, 391). All constants verified: SSL_CTRL_MODE=33,
  SSL_CTRL_SET_TLSEXT_SERVERNAME_CB=53, SSL_CTRL_CHAIN=88, SSL_CTRL_CHAIN_CERT=89,
  SSL_CTRL_SET_VERIFY_CERT_STORE=106, SSL_CTRL_SET/MAX_PROTO_VERSION=123/124 (the
  `SSL_CTX_set_min/max_proto_version` helpers at 1859-1874 reproduce the OpenSSL 4.x
  macros exactly, ssl.h.in:1545-1547), SSL_MODE bits 0x1/0x2, SSL_OP_ALLOW_NO_DHE_KEX
  = 1<<10 (`SSL_OP_BIT(10)`, ssl.h.in:328, 347), SSL_SHUTDOWN_FLAG_RAPID/NO_STREAM_FLUSH/
  NO_BLOCK = 1<<0/1<<1/1<<2 (ssl.h.in:2407-2409), all SSL_VALUE_CLASS/ID constants
  (ssl.h.in:2453-2482, incl. MAX_PENDING_CONNS=16 and event-handling modes 0/1/2),
  SSL_ERROR_WANT_READ/WRITE/ZERO_RETURN=2/3/6 (ssl.h.in:1248-1253),
  SSL_TLSEXT_ERR_*=0-3 (tls1.h:350-353), TLSEXT_NAMETYPE_host_name=0 (tls1.h:179),
  SSL_AD_INTERNAL_ERROR=80 (tls1.h:66 `TLS1_AD_INTERNAL_ERROR`), SSL_VERIFY_*=0/1/2
  (ssl.h.in:1162-1164), X509_FILETYPE_PEM=1 (x509.h.in:70), X509_L_FILE_LOAD=1 /
  X509_L_ADD_DIR=2 (x509_vfy.h.in:186-187), SSL_DEFAULT_STREAM_MODE_NONE=0 and
  SSL_INCOMING_STREAM_POLICY_ACCEPT=1 (ssl.h.in:2374, 2385), and the
  SSL_ACCEPT_STREAM_UNI/BIDI values referenced by the `SSL_accept_stream` javadoc
  (ssl.h.in:2390-2391; correctly documented as 3.6+ additions — absent from 3.5).
- **`SSL_STREAM_RESET_ARGS` / `SSL_SHUTDOWN_EX_ARGS` sizes** — single `uint64_t` (8
  bytes) and `uint64_t + const char *` (16 bytes LP64) per ssl.h.in:2402-2424; caller
  allocations match (`QuicOpenSSLEndpoint.java:357-360, 7023-7028, 12589-12590`), and
  the confined arenas are safe because OpenSSL consumes the args during the call.
- **`SSL_shutdown_ex` return-value javadoc (lines 634-646)** — matches `SSL_shutdown(3)`
  (0 = not yet complete, 1 = complete, negative = failure; "call until it returns 1"
  in nonblocking mode); endpoint handling is consistent (`sendConnectionCloseFrame`
  treats rc != 1 as in-progress at 7000-7007, `completeConnectionShutdown` checks
  rc < 0 at 7067-7072) and repeats the original error code on the completing call.
- **`SSL_get_servername` borrowed-pointer lifetime** — the sole caller copies
  immediately via `getString(0)` and never retains the segment
  (`QuicConnectionWrapper.readSniHostNameNative`, 693-728); the javadoc's "read it
  before the SSL object is freed and do not retain the segment" warning (1559-1562) is
  present and accurate.
- **Duplicated handles alongside generated `openssl_h`** — `ERR_get_error` and
  `ERR_error_string_n` are also bound in `openssl_h` (openssl_h.java:8476-8482,
  8682-8688); descriptors are consistent (`openssl_h.C_LONG` = `JAVA_LONG`,
  openssl_h.java:108; `ABI.cLong()`/`ABI.sizeT()` = `JAVA_LONG` on the only supported
  platform, QuicLinuxPlatformSupport.java:135-137), and the class javadoc (43-47)
  explicitly documents the duplication requirement. `SSL_get0_alpn_selected` is
  delegated, not duplicated (1587-1590), and the delegation is safe because
  `QUIC_AVAILABLE == true` implies `openssl_h` initialised.
- **Blocking-mode hazard on accept paths** — `SSL_accept_connection(listener, 0)` /
  `SSL_accept_stream(conn, flags)` would block on an empty queue only in blocking
  mode; the endpoint sets the listener and every accepted connection non-blocking with
  rc checks (`QuicOpenSSLEndpoint.java:2884-2888, 7648-7652`), so no poll-thread stall
  is reachable through these bindings.
- **LocalStrings keys** — `quicBindings.optionalSymbolMissing`,
  `quicPlatform.unsupportedAbi`, `quicEndpoint.quicBindingsMissingSymbols`,
  `quicEndpoint.quicBindingsBindingFailed` all exist
  (`LocalStrings.properties:32, 37-39`); no `MissingResourceException` possible from
  the static block or `createOptionalHandle`.
- **Unused constants** — `SSL_VALUE_EVENT_HANDLING_MODE_INHERIT`,
  `SSL_VALUE_STREAM_WRITE_BUF_SIZE/_AVAIL`, `SSL_TLSEXT_ERR_ALERT_WARNING/_NOACK` have
  no in-repo users, but they are part of the deliberately complete constants surface
  ("the individual fields are the authoritative list", class javadoc 49-50) and
  `SIZE/_AVAIL` are referenced by the `SSL_get_stream_write_buf_stat` `@param`
  javadoc (725-727). Not a defect.
- **`SSL_read_ex`/`SSL_write_ex2` buffer pass-through** — the bindings allocate
  nothing and add no native-side length checks of their own; buffer sizing/validity is
  the caller's (owned, FFM-allocated segments in `QuicOpenSSLSocketWrapper`), and the
  out-params (`readbytes`, `written`, `v`, `lenPtr`) are always caller-allocated 8-byte
  segments sized with `ABI.sizeT()`/`JAVA_LONG` at the call sites checked.

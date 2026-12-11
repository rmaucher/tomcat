# Review: org.apache.tomcat.util.net.quic.openssl.QuicCertificateManager

**Role:** Owns the TLS side of an OpenSSL-QUIC (and ngtcp2) endpoint: creates the native `SSL_CTX` (TLS 1.3-only,
tickets disabled, write-mode/partial-write controls), installs the FFM upcall stubs for ALPN select, SNI
certificate selection, TLS 1.3 PSK find-session and the three client-cert verify paths, holds the immutable
`QuicCertConfig` snapshot (swapped on the poll thread via `swapConfig`), applies per-host certificate material and
client-auth policy to each connection, and owns the lifecycle (initialize/swapConfig/release) plus the per-connection
client-auth/verdict maps. Verified against `QuicOpenSSLEndpoint`, `Ngtcp2CertificateManager`, `QuicCertConfig`,
`QuicClientAuthConfig`, `QuicBindings`, `CertificateLoader` and the http3 test suite.

**Reviewed:** File is 2144 total lines (~1000 non-comment code lines; the whole file was read in chunks, lines 1-2144). 2026-12-10.

## Issues

No issues found.

Every suspected defect below was chased down and substantiated as correct behavior (or unreachable/defensive code);
nothing remained that could be reported as a genuine SECURITY, FUNCTIONAL, ROBUSTNESS or DOC defect.

## Verified non-issues

1. **ALPN callback writes `out`/`outlen` without `reinterpret` (lines 954-958)** — Dismissed: the upcall descriptor
   uses `openssl_h.C_POINTER` = `ADDRESS.withTargetLayout(sequenceLayout(Long.MAX_VALUE, JAVA_BYTE))`
   (`openssl_h.java:106-107`), and per the `Linker.upcallStub` javadoc an upcall argument segment's size equals the
   target layout's byte size, so the delivered segments are writable (only bare `ADDRESS` delivers zero-length).
   The in-code comment at lines 906-916 states this correctly; the `in.reinterpret(inlen, ...)` is indeed only a
   bound-limiting defence. The TCP engine's equivalent (`OpenSSLContext.ALpnSelectCallback`, lines 827-832) reinterprets
   defensively but uses the same `C_POINTER` descriptor.
2. **ALPN scan bounds (lines 937-962)** — Dismissed: `protoLen == 0` breaks, `protoLen > inlen - (offset + 1)` breaks
   before any read past `inlen`, and `matchesAlpnIdentifier` reads are covered by that check; `inlen` cannot exceed
   65535 (16-bit extension length field), so no int overflow. Malformed lists fall through to `ALERT_FATAL`.
3. **`cipherSuites` passed to `SSL_CTX_set_ciphersuites` (lines 619-639)** — Dismissed: `QuicCertConfig.cipherSuites`
   is a `String` (QuicCertConfig.java:142), `Arena.allocateFrom(String)` produces a NUL-terminated `char*`, matching
   the C signature `int SSL_CTX_set_ciphersuites(SSL_CTX*, const char*)`; rc != 1 fails the configuration instead of
   silently keeping the default list.
4. **`SSL_ctrl(SSL_CTRL_SET_VERIFY_CERT_STORE, larg=1/0)` store attach/detach (lines 1382-1440)** — Dismissed:
   verified against OpenSSL 4.2 headers (`/usr/include/openssl/ssl.h:1361,1480-1486`) and OpenSSL's
   `ssl_cert_set_cert_store()`: larg=1 does `X509_STORE_up_ref` and frees the previously installed store, so
   in-flight connections keep their store across snapshot frees (no UAF, no leak on reload); larg=0/NULL drops the
   per-SSL reference and falls back to the (empty) CTX store. Constant 106 matches the header.
5. **`SSL_set_verify(ssl, mode, NULL)` not clearing a previous callback (lines 1302-1321, 1342-1364)** — Dismissed
   as a non-issue because the code handles it: OpenSSL 4.x `SSL_set_verify` only overwrites the callback when
   non-NULL (verified in OpenSSL `ssl_lib.c`), and `applyClientAuth` installs a pass-through
   `nativeVerifyCallback`/mode-specific callback for *every* mode, so a HelloRetryRequest re-invocation of the SNI
   callback can never leave a previous mode's callback active.
6. **Chain replace-then-append in `applyCertEntries` (lines 1965-2000)** — Dismissed: `SSL_ctrl(SSL_CTRL_CHAIN, 0,
   NULL)` is exactly `SSL_clear_chain_certs()` and `SSL_ctrl(SSL_CTRL_CHAIN_CERT, 1, x)` is `SSL_add1_chain_cert()`
   (verified in `/usr/include/openssl/ssl.h:1463-1474`); the sequence is idempotent across the PSK-callback + SNI
   double application and prevents chain accumulation on re-application.
7. **Stale Java-trust verdict / client-auth policy on reused `SSL*` addresses** — Dismissed (this was the previously
   reported High defect, fixed in commit b2021d60b6): `getForgetConnectionCallback()` now clears both maps
   (lines 1561-1569), `forgetConnection()` clears both (lines 1542-1545), `applyClientAuth` drops any stale verdict
   for the address before capturing the new policy (lines 1367-1378), `release()` clears both (lines 743-744), and
   the verify callback can only run after the SNI callback on the same SSL. Regression coverage exists in
   `test/org/apache/coyote/http3/TestQuicCertificateManager.java`.
8. **`reportFatalFailure(t)` invoked for ordinary exceptions in upcalls (lines 323-335, 971, 1201, 1653, 1739, 2002,
   2140)** — Dismissed: the endpoint handler is `recordFatalBindingFailure` (QuicOpenSSLEndpoint.java:4405-4414),
   which only marks the generation failed when the cause chain contains a generated-binding `AssertionError` or
   `LinkageError`; ordinary failures (e.g. `verifyStoreAttachFailed` ISE) are logged and ignored, and the handshake
   is rejected fail-closed either way.
9. **`swapConfig`/`initialize` ownership protocol and null handling (lines 356-386, 690-732)** — Dismissed: both
   callers never pass null (`QuicOpenSSLEndpoint.reloadCertificatesLocked` rejects null builds at lines 2503-2511;
   `Ngtcp2CertificateManager.installConfig` returns early on null at lines 120-122); the ownership flag is set
   atomically before fallible cleanup; a rejected cipher policy leaves the caller owning `newConfig` and the previous
   snapshot active; the same-object retry guard in `initialize` prevents freeing the snapshot being installed.
10. **Snapshot freed while connections in flight (`swapConfig` lines 715-723)** — Dismissed: applied certificates/keys
    are reference-counted by `SSL_use_certificate`/`SSL_use_PrivateKey`/`SSL_add1_chain_cert`; attached verify stores
    hold an up_ref (item 4); client CA names are duplicated per connection (`applyClientCaNames`, lines 1454-1503,
    with correct partial-copy cleanup); the captured `QuicClientAuthConfig` is only used for Java-side fields
    (mode flags, trust manager) after SNI time. `QuicCertConfig.free()` is idempotent per entry.
11. **Thread confinement / races (fields at lines 103-256)** — Dismissed: `certConfig` and `pskOptionMisaligned` are
    volatile; `initialize`/`swapConfig`/`release`/`getSslCtx` are synchronized; the rate-limit counters and callback
    stub fields are poll-thread-confined (all upcalls run on the poll thread); both endpoints run the swap on the poll
    thread or only when no poll loop is running (QuicOpenSSLEndpoint.java:2516-2580;
    Ngtcp2Endpoint.java:2353-2421), so `oldConfig.free()` cannot race an SNI/PSK callback.
12. **SNI host resolution (lines 1859-1927)** — Dismissed: exact → `*`+first-dot-suffix wildcard → default matches
    `AbstractEndpoint.getSSLHostConfig` (AbstractEndpoint.java:951-976) exactly; malformed SNI (empty, trailing dot,
    control/format/bidi chars via `INVALID_SNI`) is rejected fail-closed instead of falling back to the default
    identity (`QuicConnectionWrapper.readSniHostNameNative`, lines 693-728); the hostResolver result is accepted only
    when present in the snapshot, closing the reload-window mismatch; wildcard/PSK-only/default-host edge cases are
    consistent between `resolveCertEntries` and `resolveClientAuth` (both maps carry identical keys, built in
    `QuicCertConfig.buildCertConfigInternal`).
13. **Client-auth mode handling (lines 1333-1420)** — Dismissed: all four `CertificateVerification` modes plus a
    fail-closed `default` branch; `NONE` still installs a callback (item 5); REQUIRED sets
    `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`; missing policy throws ISE (fail-closed); depth and CA names are re-applied per
    SNI invocation; tests `TestQuicClientAuth` pin accept/reject per mode including expired certs, revoked certs,
    fail-closed CRLs, per-SNI policies and reloads.
14. **`optionalNoCaVerifyCallback` error list (lines 1602-1660)** — Dismissed: identical to the TCP panama engine's
    list (`OpenSSLEngine.VerifyCallback`, OpenSSLEngine.java:1176-1179); expiry/not-yet-valid and CRL errors are not
    in the optional set and stay rejected (test `testOptionalNoCa` asserts handshake failure for an expired cert);
    the omitted TCP OCSP/UNABLE_TO_GET_CRL soft-fail branches are correctly unreachable for this mode (documented at
    lines 1635-1645).
15. **Java-trust path delegating the verdict to the trust manager, incl. expired certs accepted by a custom manager
    that skips validity checks (lines 1675-1746)** — Dismissed as designed: the custom trust manager "owns the whole
    trust decision" (documented in `QuicClientAuthConfig` class javadoc and enforced by the build rejecting CRL+custom
    manager); the built-in PKIX path checks validity via the JDK manager and CRLs via the fail-closed
    `LocalCrlTrustManager`; tests pin custom-manager authority (`testCustomTrustManager`) and expired-cert rejection.
    The FALSE-verdict memoization only caches `CertificateException` rejections; other failures return 0 without
    caching (fail-closed, no state corruption).
16. **`resolvePskSelector` side-effect certificate application + `pskOptionMisaligned` fail-closed (lines 2095-2143)**
    — Dismissed: applying entries in find-session is required for the OpenSSL 4.0 unresolvable-identity fallback
    (documented), is idempotent with the later SNI application, and cert-apply failure suppresses the PSK identity so
    a cert host can never downgrade to PSK auth; `pskOptionMisaligned` (ngtcp2 no-DHE option alignment failure) also
    suppresses PSK offers; the QUIC method never sets the option (masked for QUIC connections) and warns once.
17. **Session resumption/tickets (lines 445-458)** — Dismissed as a non-issue: tickets are disabled
    (`SSL_CTX_set_num_tickets(0)` checked + `SSL_OP_NO_TICKET`), preventing cross-host TLS 1.3 ticket resumption that
    could bypass a host's PSK policy; the rationale is documented and correct.
18. **`initialize(null)` freeing `previousConfig` (lines 371-384)** — Dismissed: no caller can pass null (both build
    configs with throw-on-failure semantics before calling); the path only triggers after a failed `initialize`
    (sslCtx NULL), when no connections exist. Defensive-only, not reportable.
19. **String bundle completeness** — Dismissed: every `quicEndpoint.*` key used by the class exists in
    `java/org/apache/tomcat/util/net/quic/openssl/LocalStrings.properties` (incl. `fatalFailureHandlerError`:250,
    `alpnIdentifierRejected`:251, `certificateManagerAlreadyInitialized`:109, `certificateManagerReleased`:110,
    `pskOnlyOptionRejected`:127, etc.); the shared `QuicOpenSSLEndpoint` StringManager resolves to the same bundle.
20. **Native constants** — Dismissed: `SSL_CTRL_MODE`=33, `SSL_CTRL_SET_TLSEXT_SERVERNAME_CB`=53,
    `SSL_CTRL_CHAIN`=88, `SSL_CTRL_CHAIN_CERT`=89, `SSL_CTRL_SET_VERIFY_CERT_STORE`=106,
    `SSL_OP_ALLOW_NO_DHE_KEX`=1<<10, `SSL_AD_INTERNAL_ERROR`=80, `SSL_VERIFY_*`, `SSL_TLSEXT_ERR_OK/ALERT_FATAL`
    all verified against `/usr/include/openssl` (OpenSSL 4.2) and `QuicBindings`.
21. **Javadoc accuracy (DOC category)** — Dismissed: class-level claims (ngtcp2 reuse, PSK-DHE/no-DHE behaviour, four
    client-auth modes, CRL-only/OCSP-rejected, poll-thread swap serialization) each verified against
    `Ngtcp2CertificateManager`, `applyPskOnlyOptions`, `QuicClientAuthConfig.build`, `QuicCertConfig` and the
    endpoints; method javadocs (ownership contracts, `applyClientAuth` `@throws`, `resolvePskSelector` fallback
    semantics, `getForgetConnectionCallback` map-only capture) match the code; no stale javadoc, dead code or
    misleading names found (all rate-limit fields and warn-once flags are read/written; `SNI_MISSING_LOG_INTERVAL_MS`
    and `CERT_APPLY_FAILURE_LOG_INTERVAL_MS` are both used).
22. **Upcall throwable safety** — Dismissed: ALPN, SNI, all three verify callbacks and the PSK resolver are guarded
    down to `Throwable` and reject fail-closed (ALERT_FATAL / return 0); the PSK find-session wrapper
    (`CertificateLoader.FindSessionCallback`, lines 1093-1109) also catches everything and returns 0, so the rethrow
    in `resolvePskSelector` cannot escape the native boundary.

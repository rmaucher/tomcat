# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2CertificateManager

**Role:** Package-private adapter that owns the TLS side of the ngtcp2 HTTP/3
endpoint. Verified against code: it constructs the shared OpenSSL
`QuicCertificateManager` delegate with `openssl_h.TLS_server_method()` (a
regular TLS 1.3 context, not `OSSL_QUIC_server_method()`), which ngtcp2
consumes per connection via `SSL_new(sslCtx)` +
`ngtcp2_crypto_ossl_ctx_new`/`configure_server_session`
(`Ngtcp2Bindings.ngtcp2_accept_custom`, Ngtcp2Bindings.java:1183-1228). All
certificate/chain/PSK/client-auth loading is delegated to
`QuicCertConfig.buildCertConfigOrThrow` + the delegate; the adapter adds only
the ngtcp2 SSL method, the initialize/prepareConfig/installConfig/
discardPrepared snapshot-generation lifecycle, error wrapping/logging, and
pass-throughs for `getConfig`/`forgetConnection`/`release`/`parseChain`/
`setFatalFailureHandler`. Sole user: `Ngtcp2Endpoint` (class is package
private; all call sites verified).

**Reviewed:** 209 lines (entire file, incl. license header). 2026-12-10.

## Issues

## Verified non-issues

- `initialize()` ISE branch frees the snapshot (lines 85-96): correct — the
  delegate's "already initialized" check is its first statement, before
  `certConfig = initialConfig` (QuicCertificateManager.java:356-364), and its
  javadoc (lines 349-351) states ownership stays with the caller; no
  double-free, no leak. The try/finally around free()/arena close was the
  fix applied in commit d87069f9f0.
- `initialize()` IOException/Exception branches do not free: correct — after
  `certConfig = initialConfig` (QuicCertificateManager.java:371-372) the
  delegate owns the snapshot on any non-ISE failure and frees it via
  `release()` (QuicCertificateManager.java:761-769); the endpoint runs
  `releaseBindResources()`→`certManager.release()` on bind failure/unbind
  (Ngtcp2Endpoint.java:920-924, 2109).
- `installConfig()` does not catch the delegate's `IllegalStateException`
  (manager released): correct — swapConfig frees the snapshot itself before
  throwing (QuicCertificateManager.java:692-704); catching-and-discarding
  would double-free.
- The `ownershipTransferred` guard on the IAE path is redundant per contract
  (IAE is documented as never transferring ownership) but harmless
  defense-in-depth.
- `build()` catch-Throwable + `ExceptionUtils.handleThrowable` (lines 160-184):
  VirtualMachineError rethrows unwrapped (deliberate "never swallow"),
  StackOverflowError is swallowed then logged, everything else is logged with
  cause and wrapped in IOException with the real reason. Both message keys
  exist in the ngtcp2 bundle with matching arg counts
  (LocalStrings.properties:98-99: `certificateLoadFailed` {0},{1};
  `certificateReloadFailed` {0}); `StringManager.getManager(Class)` only reads
  the package name (StringManager.java:190-191), so the StringManagerHolder
  comment (lines 196-200) is accurate and no class-init cycle exists.
- `build()` never returns null (comment on lines 83/114): verified —
  `buildCertConfigOrThrow` throws on every failure path and frees partially
  loaded native entries/arena before throwing (QuicCertConfig.java:541-566,
  586-597); the non-throwing variant's null return is not used here.
- Eager `openssl_h.TLS_server_method()` in the constructor (line 65): if
  libssl is missing, the failure surfaces as ExceptionInInitializerError /
  UnsatisfiedLinkError during endpoint construction and is wrapped with an
  actionable message by `AbstractHttp3Protocol.createQuicEndpoint`
  (AbstractHttp3Protocol.java:257-270, catches `Exception | LinkageError`),
  matching the Http3Ngtcp2Protocol javadoc (lines 26-31).
- `parseChain()` returning null on read failure is safe:
  `CertificateLoader.getCertificateChain` catches Exception and returns null
  (CertificateLoader.java:894-908); `QuicSSLContext` accepts a null chain and
  warns (QuicSSLContext.java:76-83). It is only used for JMX/Manager
  reporting (Ngtcp2Endpoint.java:2259-2260).
- Staged-generation protocol (prepareConfig → stagedCertConfig claim →
  installConfig/discardPrepared) claims the snapshot exactly once across all
  six claim sites (Ngtcp2Endpoint.java:822-878, 920-923, 1787-1790,
  2354-2388, 2416-2421); racing reloads cannot double-install or leak.
- Concurrency: delegate initialize/swapConfig/getSslCtx/release are
  synchronized; the SSL_CTX is stable across reloads (only the volatile
  `certConfig` snapshot is swapped), accepts read `getConfig()` on the poll
  thread, and `release()` cannot race an accept because unbind refuses while
  the poll thread is alive (Ngtcp2Endpoint.java:2087-2092).
- Class javadoc claims verified: ngtcp2 uses a regular TLS_server_method
  context through ngtcp2_crypto_ossl (Ngtcp2Bindings.java:1183-1228);
  client-auth modes/trust/CRL are identical to the OpenSSL endpoint because
  the whole delegate is shared (QuicCertificateManager.java:86,
  1333-1379); the same-libssl deployment prerequisite matches
  Ngtcp2Endpoint.java:95-107. `setFatalFailureHandler` javadoc matches the
  delegate's four FFM upcall paths (ALPN/SNI/PSK/verify).
- PSK-only endpoints on ngtcp2: the delegate enables
  `SSL_OP_ALLOW_NO_DHE_KEX` on the regular TLS stack and refuses to offer PSK
  when the option state is unknown (QuicCertificateManager.java:561-608,
  2120-2126); covered by TestHttp3Psk (only quiche excluded,
  TestHttp3Psk.java:61-70).
- No dead code: every adapter method has a call site in Ngtcp2Endpoint
  (setFatalFailureHandler:127, initialize:831, getConfig:3926/4119,
  parseChain:2260, prepareConfig:823/2356/2394, installConfig:2393/2419,
  discardPrepared:828/856/874/922/1789/2378/2386, forgetConnection:6582,
  getForgetConnectionCallback:3959, release:924). All imports used.
- Test coverage of intended behavior: TestQuicCertificates
  (mismatched key fails bind, SNI selection, multi-key-type, chain file,
  PKCS#12, encrypted key, strict SNI, reload, default-host failure fails
  startup), TestQuicBindFailure.testInvalidCipherSuitesFailBind (exercises
  the applyCipherSuites IAE → bind-failure path through this adapter),
  TestQuicClientAuth, TestQuicConnectorCiphers — all run against the ngtcp2
  endpoint via Http3TestBase's transport selection (Http3TestBase.java:126-162,
  385-412).

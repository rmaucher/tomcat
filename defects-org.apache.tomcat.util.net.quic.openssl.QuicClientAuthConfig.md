# Review: org.apache.tomcat.util.net.quic.openssl.QuicClientAuthConfig

**Role:** Immutable, transport-neutral snapshot of one `SSLHostConfig`'s client-certificate
(mutual-TLS) authentication configuration for the OpenSSL QUIC backend. `build()` validates the
configuration, rejects unsupported combinations (OCSP, `revocationEnabled` without a CRL source,
`REQUIRED` without a trust source, mixed/ambiguous trust sources), then materialises exactly one
trust source: either a native OpenSSL `X509_STORE` (from `caCertificateFile`/`caCertificatePath`,
or the OpenSSL default verify paths) optionally loaded with CRLs and `X509_V_FLAG_CRL_CHECK[_ALL]`,
or a Java `X509TrustManager` (PKIX truststore with revocation delegated to a local-CRL wrapper, or a
custom class). It also pre-builds the `STACK_OF(X509_NAME)` of client CA names advertised to peers.
The object owns the native `verifyStore`/`clientCaNames` and releases them in `free()`. The actual
handshake-time verification callbacks live in `QuicCertificateManager`; this class only prepares and
owns the trust material.

**Reviewed:** 631 actual code lines (930 total file lines; the file is larger than the ~631 estimate
because of extensive javadoc). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

The following suspicious-looking areas were chased down and dismissed. Where relevant, OpenSSL
behaviour was verified against the real C sources (OpenSSL 3.0.0 and 1.1.1w), not assumed.

- **`build()` validation is fail-closed and complete.** All four `CertificateVerification` values
  (`NONE`, `OPTIONAL_NO_CA`, `OPTIONAL`, `REQUIRED`; `SSLHostConfig.java:1664-1680`) are handled.
  OCSP is rejected (lines 257-263); ambiguous native+Java trust (323-326), `crlPath` with Java trust
  (327-333), CRL with a custom trust manager (334-340), `revocationEnabled` without a CRL source
  (341-344), and `REQUIRED` without any trust source (345-349) all throw. No mode silently weakens
  client authentication. Tests: `TestQuicClientAuth.testOcspRejected`, `testRevocationWithoutCrlRejected`,
  `testRequiredWithoutTrustRejected`, `testCrlPathWithJavaTrustRejected`,
  `testAmbiguousInMemoryKeyStoreAndCaFileRejected`.

- **No client-auth bypass in the enforcement path.** `REQUIRED` maps to
  `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT` and `OPTIONAL` to `SSL_VERIFY_PEER`
  (`QuicCertificateManager.applyPeerVerification`, lines 1382-1420); an untrusted/expired presented
  certificate fails the handshake (tests `testOptionalUntrustedClientCert`, `testOptionalExpiredClientCert`,
  `testRequired`). `OPTIONAL_NO_CA` only waives self-signed/untrusted/unknown-issuer errors and still
  rejects expiry/not-yet-valid (`optionalNoCaVerifyCallback`, lines 1602-1660; test `testOptionalNoCa`).

- **Native resource management has no leaks or double-frees.** `build()` initialises
  `store`/`clientCaNames` to `MemorySegment.NULL` and frees them on every failure path
  (`catch IllegalStateException`/`catch Throwable`, lines 381-392, plus the constructor-OOM guard at
  403-409). `createNativeStore` frees its own store on failure before rethrowing (465-472);
  `loadNativeClientCaNames`/`loadJavaClientCaNames` free their local name stacks in `finally` when
  `!success` (543-547, 808-812). Because the outer `clientCaNames` is only assigned on normal return,
  a throwing helper frees its own stack exactly once and the outer `freeQuietly` sees NULL — no
  double-free. `free()` is idempotent via the `freed` flag (829-833).

- **`X509_STORE_set_default_paths` best-effort claim is accurate.** The class/createNativeStore javadoc
  states the default-path load "ignores a missing or unreadable default CA file/directory ... and
  reports failure only for allocation failures". Verified against OpenSSL `crypto/x509/x509_d2.c`:
  `X509_STORE_set_default_paths_ex()` ignores the individual `X509_LOOKUP_load_file/add_dir/add_store`
  results, clears errors, and returns 0 only if `X509_STORE_add_lookup` fails. Same in 1.1.1w. So the
  `!= 1` check is genuinely defensive and the endpoint still starts with an empty store (presented
  certs then rejected). This was the subject of commit `bde64d24db`; the current wording is correct.

- **Native CRL loading is correct and matches the TCP engine.** `loadNativeCrl` (`X509_L_FILE_LOAD`
  + `X509_FILETYPE_PEM`) and `loadNativeCrlDirectory` (`X509_L_ADD_DIR`) mirror
  `openssl/panama/OpenSSLContext.java:1232-1261`. Verified in OpenSSL `by_file.c`/`by_dir.c` that
  `X509_L_FILE_LOAD` adds parsed certs/CRLs directly to the shared `X509_STORE` (so reusing the same
  `X509_LOOKUP_file` for the CA file and the CRL file is safe — both land in the store), and that an
  empty/unreadable CRL *file* yields `X509_R_NO_CERTIFICATE_OR_CRL_FOUND` -> `!= 1` -> build failure
  (fail-closed, test `testMissingCrlFailsClosed`). `X509_V_FLAG_CRL_CHECK|CRL_CHECK_ALL` (4|8) is set
  only when a CRL source loaded (456-463).

- **CRL flags actually reach verification.** `X509_STORE_set_flags` writes the store's verify param;
  `X509_STORE_CTX_init` inherits it via `X509_VERIFY_PARAM_inherit`, and `ssl_verify_cert_chain`'s
  `X509_VERIFY_PARAM_set1(param, s->param)` uses `dest->flags |= src->flags` (OR, not replace), so the
  CRL flags survive into the per-handshake context. Confirmed in `x509_vfy.c`/`x509_vpm.c`.

- **Store reference counting is sound (no use-after-free on reload).** Attaching with
  `SSL_ctrl(SSL_CTRL_SET_VERIFY_CERT_STORE, 1L, store)` maps to `ssl_cert_set_cert_store(..., ref=1)`
  which `X509_STORE_up_ref`s the store; detaching with `larg=0, NULL` frees the SSL's reference. So
  `free()` on a displaced/reloaded snapshot only decrements the snapshot's own reference and live
  connections keep their store. Client CA names are duplicated per connection
  (`applyClientCaNames`, `QuicCertificateManager:1454-1503`) before the snapshot can be freed. The
  free()-timing coordination itself is `QuicCertificateManager`'s responsibility (out of scope here),
  but the mechanisms this class provides are correct.

- **`LocalCrlTrustManager.checkRevocation` is fail-closed.** A non-self-signed certificate is accepted
  only when a currently-valid CRL (`thisUpdate <= now <= nextUpdate`, null bounds treated as
  unbounded) from the configured file matches its issuer DN; missing or expired coverage throws
  `crlNotCovered`; a serial match throws `certificateRevoked` (733-742). Multiple CRLs from one issuer
  are handled correctly (any valid CRL listing the serial revokes it). The self-signed `continue`
  (692-698) only skips certificates that are themselves trust anchors; it is not a practical bypass
  (the PKIX delegate would only have accepted such a chain if that self-signed cert is a configured
  trust anchor), and it is documented. CRL signature verification is deliberately skipped because the
  CRL file is trusted administrator configuration — consistent with the project security model
  (server configuration is trusted); the native path gets signature checks from OpenSSL's `check_crl`
  incidentally, the Java path does not, but neither is a vulnerability under the trusted-config model.

- **PKIX revocation is correctly kept off the network.** `params.setRevocationEnabled(false)` (615)
  prevents the JDK's CRL/OCSP distribution-point fetches on the QUIC poll thread; the configured CRL
  is enforced locally by `LocalCrlTrustManager` instead. Regression-tested by
  `testJavaTruststoreCrlDistributionPointNotFetched` (asserts no socket connection to a planted CRLDP
  listener) and `testJavaTruststoreCrlFile`. `getCRLs` uses `ConfigFileLoader` exactly like
  `SSLUtilBase.getCRLs` (734-742). A configured CRL is enforced even when `revocationEnabled` is
  false, matching `SSLUtilBase.getParameters` (690-720) which also forces revocation on when a CRL
  file is present.

- **`loadJavaClientCaNames` FFM/arena usage is safe.** `d2i_X509(NULL, &ptr, len)` is given a correct
  `const unsigned char **` (an `ADDRESS` slot holding the encoded-bytes segment address); the decoded
  `X509` is freed in `finally`, and only `X509_NAME_dup` copies (independent of the arena) are pushed
  to the stack, so no dangling pointers survive the confined arena's close. `OPENSSL_sk_push` returns
  the new count (>=1) on success and 0/-1 on failure, so the `== 0` failure check is correct
  (verified in OpenSSL `crypto/stack/stack.c`).

- **Concurrency is sound.** All fields except `freed` are `final`; `freed` is only touched inside the
  `synchronized free()`. The object is safely published through the immutable `QuicCertConfig`
  snapshot. `verificationDepth` is consumed by the manager for every mode
  (`SSL_set_verify_depth`, `QuicCertificateManager:1365`); the "diagnostic-only" fields
  (`nativeTrust`, `crlCheckEnabled`, `revocationEnabled`, and the locator strings) are confirmed by
  grep to be unread by the transport, matching their javadoc.

- **`truststorePassword` is never read or logged.** Grep over `quic/` shows it is only stored in the
  snapshot field; no QUIC code reads or logs it (the comment at 118-125 is accurate). It is retained
  purely as a faithful host-config snapshot, mirroring `SSLHostConfig`'s own getter.

- **Empty/blank `truststoreFile` edge case fails closed and matches TCP JSSE.** `trimToNull` makes a
  blank `truststoreFile` null in `build()`, so `hasInMemoryTrustStore()` calls
  `SSLHostConfig.getTruststore()`. For `""`, `SSLUtilBase.getStore` skips the stream (`path.isEmpty()`,
  line 230) and loads an empty KeyStore (trusts nothing -> all client certs rejected); for a
  whitespace path it attempts a load and throws, which `hasInMemoryTrustStore` converts to
  `IllegalStateException`. Both are fail-closed and consistent with the JSSE engine. The comment at
  913-915 is slightly imprecise (the caller short-circuits on the *trimmed* value while `getTruststore`
  checks the *raw* one), but the outcome is safe; not a defect.

- **Javadoc accuracy.** The class javadoc (modes, single-trust-source rule, CRL fail-closed semantics,
  synchronous custom trust manager on the poll thread, multiple `checkClientTrusted` invocations per
  `X509_verify_cert`, native-resource ownership) was checked against `build()`,
  `QuicCertificateManager` and the OpenSSL verify-callback implementation (`verify_cb_cert` error
  notifications plus the per-depth `ctx->verify_cb(1, ctx)` success signals in `internal_verify`) and
  is accurate. The `createNativeStore`, `LocalCrlTrustManager`, `freeClientCaNames` and field comments
  are also accurate. No stale or misleading documentation found beyond the minor points noted above.

- **Bindings exist and signatures match.** `QuicBindings`/`openssl_h` provide
  `X509_STORE_new/free/load_locations/set_default_paths`, `X509_STORE_add_lookup`,
  `X509_LOOKUP_file/hash_dir/ctrl`, `X509_STORE_set_flags`, `SSL_add_file_cert_subjects_to_stack`
  (`openssl_h`) / `SSL_add_dir_cert_subjects_to_stack` (`QuicBindings`), `d2i_X509`,
  `X509_get_subject_name`, `X509_NAME_dup/free`, `X509_free`, `OPENSSL_sk_*`. The mixed
  `openssl_h`/`QuicBindings`/`openssl_h_Compatibility` usage is safe because the QUIC backend only
  activates when OpenSSL QUIC symbols (`OSSL_QUIC_server_method`, `QuicBindings.QUIC_AVAILABLE`) are
  present, i.e. real OpenSSL (not LibreSSL), for which the direct `OPENSSL_sk_value` binding is valid.

**Overall:** No SECURITY, FUNCTIONAL or ROBUSTNESS defects found. The class is thoroughly hardened
(fail-closed validation, careful native-memory ownership, documented and correct CRL/trust handling).
The single finding is a LOW-severity DOC observation (unreachable defensive guard).
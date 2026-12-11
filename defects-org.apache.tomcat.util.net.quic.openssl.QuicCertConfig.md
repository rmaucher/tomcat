# Review: org.apache.tomcat.util.net.quic.openssl.QuicCertConfig

**Role:** Immutable, structurally-safe snapshot of the per-host server-certificate
material (`CertificateEntry` leaf/key/chain), TLS 1.3 pre-shared-key selectors and
per-host client-auth snapshots (`QuicClientAuthConfig`), plus the default host's
cipher-suite string and the staging `Arena`, built once per bind/reload by the
static builder and consumed field-by-field by `QuicCertificateManager` (SNI,
ALPN-adjacent PSK and verify callbacks) for both the OpenSSL QUIC endpoint and
the ngtcp2 transport adapter. It also validates configuration fail-closed
(cert/key pairing, PSK-vs-client-auth combinations, hosts without usable
material) and redacts URI credentials from log messages. Note: the mission's
role hint (generic TLS config holder incl. protocols/ciphers/curves fields) is
stale — the class stores only certificates, PSK selectors, client-auth
snapshots and the `cipherSuites` string; protocols/ciphers/groups are validated
with warnings at build time but not retained.
**Reviewed:** 863 lines (mission estimated ~408; the file has grown — every line
read). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- **Field consumption / javadoc accuracy of the public fields:** every public
  field (`defaultHostName`, `defaultCerts`, `certsByHost`, `pskByHost`,
  `defaultPskSelector`, `clientAuthByHost`, `defaultClientAuth`, `pskOnly`,
  `cipherSuites`, `arena`) is consumed exactly as documented by
  `QuicCertificateManager` (`resolveServingHostKey` 1859-1902,
  `resolveCertEntries` 1250-1280, `resolvePskSelector` 2095-2143,
  `resolveClientAuth` 1294-1298, `applyPskOnlyOptions` 561-608,
  `applyCipherSuites` 619-639) and by the callers that close `arena`
  (`QuicCertificateManager.initialize/swapConfig/release`,
  `QuicOpenSSLEndpoint.initialiseSslLocked` 1585-1591 and
  `reloadCertificatesLocked` 2512-2515, `Ngtcp2CertificateManager`
  91-95/127-146). No unused or unread field found.
- **Constructor immutability:** collections are defensively copied and wrapped
  unmodifiable (lines 199-210); `CertificateEntry` objects are shared between
  `defaultCerts` and `certsByHost` but `free()` de-duplicates by identity via
  `freedEntries` (lines 608-642), and shared `QuicClientAuthConfig` instances
  are safe to free twice because `QuicClientAuthConfig.free()` is
  synchronized+idempotent (`QuicClientAuthConfig.java:829-857`).
- **Failure-path release exactly-once:** `failBuild` releases only when not
  throwing; the outer `catch (IllegalStateException)`/`catch (Throwable)`
  (lines 541-565) owns release on the throwing path and rethrows, so every
  native X509/EVP_PKEY object, client-auth store and the arena are released
  exactly once. The mismatched-pair entry is freed directly before `failBuild`
  and was never added to `loaded` (lines 389-406); displaced duplicate-host
  entries/client-auths/PSK selectors are released or dropped during the loop
  (lines 372-382, 436-444, 488-512).
- **PSK bypassing client auth:** a host with PSKs and any verification mode
  other than NONE fails the whole build (`quicClientAuth.pskWithClientAuth`,
  lines 424-435) — fail-closed; the message exists in
  `LocalStrings.properties:247`.
- **Silent downgrade to PSK-only:** a host configured with both certificates
  and PSKs whose certificates all fail to load fails the build
  (`certificateLoader.mixedAuthCertificateLoadFailed`, lines 447-461); a host
  with neither loadable certificates nor PSKs fails the build (lines 473-484);
  PSK-only hosts map to an empty cert list so the SNI callback never falls back
  to the default host's identity (lines 462-472, enforced in
  `QuicCertificateManager.resolveCertEntries` 1250-1280). Covered by
  `TestQuicCertificates.testPkcs12CertificateFileWrongPassword` and
  `testDefaultHostCertificateFailureFailsStartup`.
- **Cert/key pairing validation:** `validateCertKeyPair` (lines 810-837)
  mirrors the TCP engine's `SSL_CTX_check_private_key()` check
  (`OpenSSLContext.applyCertEntry` at `OpenSSLContext.java:1274-1301`, verified
  to exist); the fail-open-on-SSL_CTX_new-failure behaviour matches the
  documented `@return` contract ("or the check could not be run") and the real
  application path reports its own errors. Covered by
  `TestQuicCertificates.testMismatchedCertificateKeyFailsBind`.
- **Protocols warning false positive on default config:** `SSLHostConfig()`'s
  constructor calls `setProtocols("all")` (`SSLHostConfig.java:313-316`), so
  the default protocol set contains TLSv1.3 (`SSL_PROTO_ALL_SET`,
  `SSLHostConfig.java:87-91`) and the warning at lines 335-352 only fires for
  explicitly TLS-1.3-less configurations, as the comment states.
- **Null-safety of config getters used in checks:** `getCiphers()` and
  `getCipherSuites()` never return null (they fall back to
  `DEFAULT_TLS_CIPHERS_12`/`DEFAULT_TLS_CIPHERS_13`, `SSLHostConfig.java:794-799,
  894-899`), `getProtocols()` returns a final non-null set, and
  `getGroups()` may be null but is null-checked (lines 318-334). The
  JVM-default groups detection matches how `SSLHostConfig.groups` is
  initialised from `jdk.tls.namedGroups` (`SSLHostConfig.java:275`).
- **Credential leakage in logs:** `certificateFileForLog` +
  `redactUriUserInfo` + `stripUserInfoFallback` (lines 708-787) were checked
  against scheme-less paths, opaque URIs, missing-host authorities, '@' in
  paths, and unparseable locators; the fallback's authority bounds
  (`lastIndexOf('@', authorityEnd - 1)` with the `at < authorityStart` guard)
  cannot strip or expose text outside the authority component. Keystore/key
  passwords are never logged; `SSLHostConfigPreSharedKey` key material is not
  touched by this class.
- **Duplicate host names:** unreachable via the endpoint's public API
  (`AbstractEndpoint.addSslHostConfig` lower-cases the key and rejects or
  replaces, `AbstractEndpoint.java:470-503`); the builder's case-differing
  duplicate guard fails closed (lines 289-311) and exact-duplicate displacement
  releases the displaced client-auth/entries and drops a stale PSK selector
  (lines 372-382, 436-444, 488-512), verified by
  `TestQuicClientAuth.testDuplicateHostDropsStalePskSelector`.
- **Default-host presence:** `findSslHostConfigs()` returns all map values
  including the default host (`AbstractEndpoint.java:573-574`) and the
  endpoint resolves the default config from the same map
  (`QuicOpenSSLEndpoint.java:2016-2026`), so the `defaultClientAuth == null`
  guard (lines 522-528) is defensive-only. (Its message reuses
  `certificateLoader.certificateLoadFailed`/"noCertificateOrPsk", which would
  be slightly misleading if a direct public-API caller ever passed a
  `hostConfigs` array omitting the default host — but the build still fails
  safely; not reported as an issue.)
- **PSK live-read limitation documented accurately:** `OpenSSLPreSharedKeySelector`
  copies only the identity→object map and reads `getKeyInternal()`/
  `getDigestInternal()` live (`OpenSSLPreSharedKeySelector.java:57-104`);
  `SSLHostConfigPreSharedKey` has no JMX annotations and non-volatile fields,
  matching the class javadoc's "no JMX write path ... not guaranteed to be
  visible" statement (lines 52-58).
- **Thread safety:** all fields final, maps/lists unmodifiable copies,
  `free()` synchronized with identity-based `freedEntries` guard; the
  poll-thread serialization of `free()` vs. the SNI callback is the documented
  contract of `QuicCertificateManager.swapConfig` (lines 642-651, 690-732),
  and in-flight connections hold their own OpenSSL references
  (`SSL_ctrl(SSL_CTRL_SET_VERIFY_CERT_STORE, 1)` + per-connection CA-name
  duplication in `QuicCertificateManager.applyPeerVerification/applyClientCaNames`),
  so freeing the snapshot on reload cannot use-after-free live connections.
- **Message keys:** every `sm.getString` key used by the class exists in
  `org/apache/tomcat/util/net/quic/openssl/LocalStrings.properties` (verified
  individually, e.g. lines 16-24, 95-99, 247, 253 of that file).
- **`ERR_clear_error()` in `validateCertKeyPair`'s finally:** clears the whole
  thread error queue, not only this call's errors; chased down as a potential
  lost-diagnostic issue but dismissed — the build runs on a bind/management
  thread, the comment documents the intent (avoid surfacing the temporary
  context's errors as later bind/reload diagnostics), and no concrete harm
  path was substantiated.

# Review: org.apache.coyote.http3.AbstractHttp3Protocol

**Role:** Abstract base class of the three HTTP/3 protocol handlers
(`Http3OpenSSLProtocol`, `Http3Ngtcp2Protocol`, `Http3QuicheProtocol`, each of
which reflectively instantiates exactly one QUIC endpoint and passes it to
`super(...)`). It extends `AbstractProtocol<QuicStream>` and implements
`QuicProtocol`, so it owns all connector-level HTTP/3 configuration (QPACK
limits, concurrent-stream / field-section / trailer / swallow limits, Extended
CONNECT policy, idle timeout, Server/Alt-Svc/relaxed-chars/compression
settings), registers itself as the endpoint's `QuicProtocol`
(`AbstractHttp3Protocol.java:229-236`), and supplies the endpoint with the
per-connection manager factory, ALPN identifiers and application error codes
(`AbstractHttp3Protocol.java:1240-1307`). It is the configuration/wiring hub
between the Coyote `Connector`/`ProtocolHandler` plumbing and the QUIC
endpoint + `Http3ConnectionManager`/`Http3Processor` layers.

**Reviewed:** 1517 lines (task brief estimated ~456; the whole file was read
in full, plus subclasses, `QuicProtocol`/`QuicEndpoint`, `AbstractProtocol`,
`Http3ConnectionManager`, `Http3Settings`, relevant `Http3Processor` call
sites, the three QUIC endpoints' consumption points, tests
(`TestHttp3Jmx`, `TestHttp3Limits`, `TestQuicBindFailure`,
`TestQuicCertificates`) and the architecture docs). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- `getNegotiatedProtocol()`/`getUpgradeProtocol()` returning `null` and
  `createUpgradeProcessor()` always throwing (lines 1378-1418): consistent
  with the real dispatch path — QUIC stream wrappers never set
  `SocketWrapperBase.negotiatedProtocol` (only the per-connection wrappers
  hold the ALPN result, e.g. `Ngtcp2Endpoint.java:4383`), so the negotiated-
  protocol branch in `AbstractProtocol.ConnectionHandler.process`
  (`AbstractProtocol.java:1281-1313`) is never taken for h3 streams; upgrade
  requests are rejected earlier (501 for unsupported extended CONNECT,
  `Http3Processor.java:1007-1016`).
- `getNegotiatedProtocol` javadoc reference to "QuicOpenSSLEndpoint"
  performing the ALPN check: verified — `QuicOpenSSLEndpoint.java:1899` /
  `isServedProtocol` (line 1789) check the negotiated name against
  `getAlpnIdentifiers()`; not stale.
- Relaxed path/query chars parser rebuild race (lines 808-844): a concurrent
  `setRelaxedPathChars`/`setRelaxedQueryChars` can leave `httpParser` briefly
  built from a mixed pair; acknowledged in the code comment as benign and
  self-healing, config-time only, and HTTP/1.1 keeps the same two fields
  without any atomicity (`AbstractHttp11Protocol.java:231-254`). Not a
  defect.
- `getAlpnIdentifiers()` returning the shared static array (lines 88-93,
  1256-1259): all consumers are read-only (`QuicheCertificateManager.java:646`
  encodeAlpn, `QuicCertificateManager.java:904` ALPN select callback,
  `QuicProtocol.isServedIdentifier`), and the no-modification contract is
  documented on the interface (`QuicProtocol.java:122-127`). The "on every
  poll event" phrasing is loose (the gate runs on handshake/accept paths),
  but the caching rationale holds; not reported.
- `isTrailerHeaderAllowed(null)` would NPE (line 927-929): the only caller
  passes decoded, non-null trailer names (`Http3Processor.java:6811`);
  identical to `AbstractHttp11Protocol`. Not a defect.
- `setAllowedTrailerHeaders` incremental update (lines 872-902): correct, and
  deliberately stricter than the HTTP/1.1 version
  (`AbstractHttp11Protocol.java:756-774`) — blank tokens are skipped and
  all-blank/empty input means "allow none" instead of storing an empty header
  name.
- Setter validation bounds (QPACK capacity/timeout, concurrent streams, idle
  timeout): match `TestHttp3Limits.testConfigurationBoundsAreValidated`
  (`TestHttp3Limits.java:843-947`) exactly; `MAX_IDLE_TIMEOUT_MS` matches the
  actual `×1,000,000` ms→ns conversion in `Ngtcp2Bindings.java:1163-1164`,
  and the "nanosecond resolution" javadoc claim is consistent with the
  binding (the "microsecond" wording in the test comment at
  `TestHttp3Limits.java:915` is the outlier, not this class).
- `protocolConfigurationChanged()` calls from `setMaxConcurrentStreams` /
  `setIdleTimeoutMs` (lines 542, 757): quiche rebuilds its native config
  safely, including before bind (`QuicheEndpoint.java:2254-2258,
  2316-2324`); OpenSSL and ngtcp2 re-read the protocol on every
  handshake/accept instead (`QuicOpenSSLEndpoint.java:7787, 7838`;
  `Ngtcp2Endpoint.java:836-837, 4046-4050`), so the no-op default is
  correct for them; runtime-increase behaviour is covered by
  `TestHttp3Limits.testMaxConcurrentStreamsRuntimeIncrease`.
- "HTTP/3 requires TLS, non-TLS rejected at bind time" claims (lines
  1312-1331, 1432-1435): verified for all three endpoints —
  `initialiseSsl()` throws when `!isSSLEnabled()` and is called from `bind()`
  (`QuicOpenSSLEndpoint.java:1499, 1556`; `QuicheEndpoint.java:820, 841`;
  `Ngtcp2Endpoint.java:784, 807`).
- JMX naming: `getNamePrefix()` = `"https-quic-<impl>"` plus `isUdp()=true`
  produce distinct ObjectNames for TCP/UDP connectors sharing a port —
  verified by `TestHttp3Jmx.java:60-83` and the `transport=UDP` suffix logic
  (`AbstractProtocol.java:922-924`, `Connector.java:1256-1258`).
- `getQpackMaxTableCapacity` javadoc's clamping/warning claim (lines
  285-298): implemented in `Http3ConnectionManager.java:198-220` (clamp to
  the read-buffer re-assembly window + `qpackCapacityClamped` warning); with
  default settings (endpoint `readBufferSize` 16384 → window 4395 ≥ default
  capacity 4096) no clamp/warning occurs, so defaults are clean.
- `createQuicEndpoint` catching `Exception | LinkageError` (lines 257-270):
  covers reflective instantiation failures and FFM linking/static-init
  errors; `VirtualMachineError` correctly propagates. Bind-failure retry
  behaviour is covered by `TestQuicBindFailure`.
- `checkSni` delegation (lines 1501-1516): identical pattern to
  `AbstractHttp11Protocol.checkSni` (`AbstractHttp11Protocol.java:1166`),
  `AbstractEndpoint.checkSni` applies the strictSni rules, and the processor
  enforces it per request (`Http3Processor.java:5594`); strictSni is
  exercised by `TestQuicCertificates.java:311`.
- `maxSwallowSize` default "matches HTTP/1.1: 2 MiB" (lines 178-185):
  verified — `AbstractHttp11Protocol.java:699` uses the same
  `2 * 1024 * 1024`.
- `configureDecoder` comment (lines 1344-1367) about instance limits being
  scaffolding rather than production enforcement: accurate — production
  decodes use the four-argument `QpackDecoder.decodeHeaderBlock` overload
  (`QpackDecoder.java:720-729`, per-call limits with restore; called from
  `Http3Processor.java:4783-4784, 4989, 5005`), and the three construction
  sites named in the comment all call `configureDecoder`
  (`AbstractHttp3Protocol.java:1340, 1364-1367`; `Http3Processor.java:7455`;
  `Http3ConnectionManager.java:242`).
- Graceful-shutdown error code javadoc (lines 1295-1307): the endpoints send
  GOAWAY first and then queue `CONNECTION_CLOSE` with
  `getGracefulShutdownErrorCode()` (e.g. `QuicOpenSSLEndpoint.java:3365,
  3440, 4041-4055`), matching the documented H3_NO_ERROR-after-GOAWAY
  behaviour.
- Constructor `this`-escape via `endpoint.setQuicProtocol(this)` (line 235):
  the endpoint stores it in a volatile field only and its constructor
  (`AbstractEndpoint()`) starts no threads and calls no protocol methods; the
  endpoint javadoc explicitly supports late configuration
  (`QuicEndpoint.java:57-65`).
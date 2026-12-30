# HTTP/3 QUIC endpoint scalability: OpenSSL vs quiche vs ngtcp2

Tomcat's HTTP/3 connector has three interchangeable QUIC transports. All
three implement the same Coyote HTTP/3 processor and connector contract;
they differ in the native library, TLS configuration surface and scaling
behaviour.

## 1. The three endpoints

| Endpoint | Connector protocol | Native library | Selection |
|---|---|---|---|
| OpenSSL QUIC | `org.apache.coyote.http3.Http3OpenSSLProtocol` | OpenSSL 4.x QUIC API (`libssl.so.4`) through FFM | Default backend |
| quiche | `org.apache.coyote.http3.Http3QuicheProtocol` | Cloudflare quiche 0.30.1 (`libquiche.so`) through FFM | Opt-in |
| ngtcp2 | `org.apache.coyote.http3.Http3Ngtcp2Protocol` | ngtcp2 1.16 plus `libngtcp2_crypto_ossl` through FFM, backed by the system OpenSSL 3.5+ TLS stack | Opt-in |

- **OpenSSL** uses the server-side QUIC API in OpenSSL 4.x:
  `SSL_new_listener()`, `SSL_accept_connection()`, `SSL_accept_stream()`,
  `SSL_poll()` and the per-stream `SSL_read_ex()`/`SSL_write_ex2()` calls.
  It supports SNI, multiple certificate configurations and PSK
  configuration. One listener owns one shared QUIC engine, so one engine
  tick walks all channels of that engine and an idle fleet has a
  super-linear cost at large connection counts.
- **quiche** uses a Rust QUIC implementation with TLS inside
  `libquiche`. Its phase-1 configuration is a single PEM certificate source,
  so SNI, multiple hosts and the Java keystore/PKCS#12/JKS paths are not
  available on this backend. Client certificate authentication is not
  supported; `required` verification cannot be honoured and fails the
  endpoint at bind/start time. Its poll loop is event-gated and its idle cost
  is the lowest of the three. quiche 0.30.1 also bounds the number of sent
  packets tracked for loss detection (22,000 by default); the
  `maxOutstandingSentPackets` connector attribute can raise, lower or disable
  that bound.
- **ngtcp2** uses `libngtcp2` for QUIC and `libngtcp2_crypto_ossl` for TLS
  with the system OpenSSL. It preserves the full certificate surface
  (SNI, multiple hosts, PEM/PKCS#12/JKS, PSK) without requiring OpenSSL 4
  QUIC support. Request throughput is slightly below OpenSSL; idle cost sits
  between quiche and OpenSSL.

All three support the Servlet asynchronous non-blocking write path
(`WriteListener`/`isReady()`). quiche and ngtcp2 expose stream write
capacity directly. OpenSSL exposes the native stream write-buffer
statistics; the endpoint keeps a stream SSL alive until that buffer drains
and re-drives latched write interest level-wise because `SSL_poll()` does
not report W while the send buffer is full even after flow-control credit
reopens.

## 2. Measurement method

- Tree: current working tree at the time of measurement, JDK 26.0.2,
  quiche 0.30.0 release build (the endpoint now requires 0.30.1; these
  measurements predate the upgrade), OpenSSL 4.x in-tree build, system ngtcp2
  1.16.
- Server: `output/build` package, connector `maxThreads=150`,
  HTTP/3 UDP connector on port 8444 with the default concurrent-stream
  cap of 100. The connector's default `maxConnections` is 8192; runs
  beyond 8000 connections raised it to 200000.
- Clients: aioquic on loopback, `../h3bench` (`bench.py`, `merge.py`,
  `run_case.sh`).
- Load mode: `connections x streams` sequential-pipelined GET workers on
  `/h3test.html` (70 B), 3 s warm-up, 12 s measurement window. A JVM-warming
  `1x32` run precedes each batch.
- Idle mode: a settled connection fleet (35 s settle) held with a 12 s
  client PING over a 40 s poller sample, past the 30 s idle timeout.
- Poller CPU: utime+stime delta of the endpoint's `*-Poller` LWP, as a
  percentage of one core. `us/req` is poller-seconds per completed request.
- Raw shards: `/home/opencode/h3bench/out.perf-*` and `out.ab-*`.

The benchmark host was shared with an unrelated local model server
consuming about 430 % CPU. The load runs were taken with a load average
of 20-24; the idle-limit runs were taken later at a load average of
roughly 3.5-5.5. Absolute rps was therefore noisy: repeated OpenSSL
`32x32` runs ranged from 75.6k to 92.3k rps and from 10.7 to 13.1 us/req.
The tables below are one representative run; use `us/req` and the relative
ordering for comparison, not absolute rps against a quiet host. `cc` marks
rows where the client process, rather than the server poller, is the
limiting factor.

## 3. Idle fleet and connection limit

Poller cost as a percentage of one core for a settled keepalive fleet,
with the number of connection-establishment retries in parentheses:

| idle connections | OpenSSL | quiche | ngtcp2 |
|---|---|---|---|
| 1000 | 2.50 (0) | 0.60 (0) | 1.30 (0) |
| 4000 | 32.25 (0) | 1.35 (0) | 3.67 (0) |
| 8000 | 79.9-81.2 (1,893-1,974) | 1.65-1.87 (0) | 15.9-16.0 (166-294) |

quiche is effectively flat per connection. ngtcp2 grows linearly and
remains well below OpenSSL at 8000 connections. OpenSSL's shared-engine
tick is the dominant cost at large fleets: every arriving datagram and
every due engine timer walks every channel of the listener. The OpenSSL
8000-connection row is already past its churn-free limit: the client still
establishes the full fleet, but only after roughly two thousand retries.

The measured idle scalability limit is the largest settled fleet that
completed without material connection-establishment churn. Beyond that,
the endpoints still accept connections, but the client retry/error count
rises sharply; the limit is therefore a handshake/ramp limit rather than a
hard connection cap.

| endpoint | churn-free limit | first material churn | poller at limit |
|---|---|---|---|
| OpenSSL | 4000 | 5000 (61 retries, 54.8 %) | 32.25 % |
| quiche | 12000 (2 retries) | 14000 (108 retries, 3.4 %) | 6.37 % |
| ngtcp2 | 6000 | 7000 (18 retries, 14.8 %) | 9.87 % |

OpenSSL reaches 6000 connections with 564 retries at 67.2 % poller and
8000 connections with about 1,900 retries at about 80 % poller. ngtcp2
reaches 8000 connections with 166-294 retries at about 16 % poller and
12000 with 3366 retries at 22.8 % poller. quiche reaches 16000
connections with 819 retries while the poller remains around 3.3 %; its
limit is therefore client handshake churn, not endpoint CPU. Under the
default `maxConnections=8192`, quiche is capped at 8192 connections even
though its idle cost would allow more.

## 4. Request load

### OpenSSL

| shape | rps | p50 ms | p99 ms | poller % | us/req | errs |
|---|---|---|---|---|---|---|
| 1x1 | 280.1 | 4.41 | 5.57 | 4.33 | 154.7 | 0 |
| 1x32 (cc) | 18,307.9 | 2.11 | 3.74 | 24.92 | 13.6 | 0 |
| 8x25 | 98,144.8 | 2.44 | 4.78 | 99.25 | 10.1 | 0 |
| 32x32 | 82,386.6 | 6.94 | 92.49 | 98.41 | 11.9 | 0 |

### quiche

| shape | rps | p50 ms | p99 ms | poller % | us/req | errs |
|---|---|---|---|---|---|---|
| 1x1 (cc) | 7,246.2 | 0.15 | 0.37 | 20.50 | 28.3 | 0 |
| 1x32 (cc) | 7,730.0 | 5.18 | 5.38 | 20.50 | 26.5 | 0 |
| 8x25 | 93,910.0 | 2.62 | 3.72 | 99.08 | 10.6 | 0 |
| 32x32 | 93,240.5 | 10.70 | 43.63 | 99.08 | 10.6 | 0 |

### ngtcp2

| shape | rps | p50 ms | p99 ms | poller % | us/req | errs |
|---|---|---|---|---|---|---|
| 1x1 (cc) | 6,384.8 | 0.18 | 0.39 | 24.50 | 38.4 | 0 |
| 1x32 (cc) | 7,101.6 | 5.64 | 5.87 | 71.25 | 100.3 | 0 |
| 8x25 | 85,233.9 | 2.85 | 4.14 | 99.17 | 11.6 | 0 |
| 32x32 | 77,700.1 | 11.77 | 50.64 | 99.00 | 12.7 | 0 |

## 5. Observations

- The wide shapes (`8x25`, `32x32`) are poller-saturated on all three
  backends. OpenSSL leads `8x25` at about 98k rps / 10.1 us/req; quiche
  leads the measured `32x32` run at about 93k rps / 10.6 us/req; ngtcp2
  reaches about 85k / 11.6 and 78k / 12.7 respectively.
- The `1x1` shape is a sequential request/response latency workload, not a
  throughput ceiling. quiche serves it fastest (about 7.2k rps, p50
  0.15 ms). OpenSSL's `1x1` is latency-bound (280 rps, p50 4.41 ms) with
  most of the core idle; ngtcp2 is client-capped at about 6.4k rps.
- The `1x32` shape is client-capped for all three backends. OpenSSL still
  serves the highest rate (18.3k rps / 13.6 us/req) because its per-request
  poller cost is lower than the other two on this shape.
- Idle cost ranking is quiche < ngtcp2 < OpenSSL. At 8000 connections
  quiche uses about 1.7 % of a core, ngtcp2 about 16 %, and OpenSSL about
  80 %. The churn-free idle connection limit ranks the same way: quiche
  reaches about 12,000 connections, ngtcp2 about 6000, and OpenSSL about
  4000 before connection-establishment retries rise sharply. quiche's
  limit is client handshake churn, not endpoint CPU; the default
  `maxConnections=8192` is the practical cap on that backend unless the
  connector limit is raised.
- No performance regression was found in the OpenSSL non-blocking-write
  work. An A/B run against the parent tree measured the same `32x32` and
  `8x25` shapes within the run-to-run spread, and a JFR poller profile
  showed the new stream-drain/close path below sampling visibility
  (`drainPendingStreamDrains` had zero poller samples, while stream
  acceptance dominated). The quiche and ngtcp2 endpoint code was unchanged.

## 6. Reproduction

With the benchmark base and libraries already configured, a load case is:

```sh
./run_case.sh <tag> load 8 25 8 12
```

and an idle case is:

```sh
./run_case.sh <tag> idle 1000 0 2 40 --stagger 0.004 --settle 35 --keepalive 12
./run_case.sh <tag> idle 8000 0 8 40 --stagger 0.004 --settle 35 \
    --keepalive 12 --ramp-timeout 300
```

The endpoint is selected by the `protocol` class on the 8444 connector
(`Http3OpenSSLProtocol`, `Http3QuicheProtocol` or `Http3Ngtcp2Protocol`)
and confirmed by the `QUIC endpoint ... bound ... using ...` log line. Use
`LD_LIBRARY_PATH` for the OpenSSL 4 build, quiche build or system ngtcp2
libraries as appropriate; do not mix the OpenSSL 4 build with the system
OpenSSL that ngtcp2's crypto helper links against.

## 7. Post-review performance check (2026-11-13)

A quick re-check after the HTTP/3 review fixes used the same benchmark base
and the `8x25` shape (`./run_case.sh <tag> load 8 25 8 12`). The host load
average was about 22, within the shared-host caveat in Section 2. The
current HTTP/3 classes were run against the benchmark tree's unchanged
native endpoint code.

| endpoint | current rps | current us/req | earlier report rps | earlier us/req |
|---|---:|---:|---:|---:|
| OpenSSL | 96,823.5 | 10.2 | 98,144.8 | 10.1 |
| quiche | 93,643.3 | 10.6 | 93,910.0 | 10.6 |
| ngtcp2 | 83,411.8 | 11.9 | 85,233.9 | 11.6 |

OpenSSL and quiche are within run-to-run noise of the report; ngtcp2 is
about 2% lower, also within the host-noise band. The first run of the
current classes showed a reproducible quiche regression (73.8-77.1k rps /
12.7-13.3 us/req against a 90.9-92.9k / 10.6-10.9 baseline). The cause was
that the current processor deferred the response FIN to the completion path
after the after-response request-stream scan, while the earlier processor
concluded the stream in `finishResponse()` before that scan. On quiche the
extra scan latency directly reduced sequential request throughput.

Diagnostic A/B runs isolated the cause:

| variant | quiche rps | quiche us/req |
|---|---:|---:|
| baseline HTTP/3 classes | 92,863.5 | 10.6 |
| current classes, FIN deferred after scan | 73,813.7-77,104.1 | 12.7-13.3 |
| scan bypassed, FIN still deferred | 83,070.9 | 12.0 |
| FIN sent in `finishResponse()` unconditionally | 92,772.9 | 10.7 |
| conditional early FIN (final fix) | 93,643.3 | 10.6 |

The final fix in `Http3Processor.finishResponse()` concludes early only when
the request stream has already ended cleanly at a frame boundary and has no
buffered trailer, partial DATA, ignored-frame skip, body-frame error or
Content-Length shortfall. All other cases keep the deferred FIN so a
malformed trailing request frame can still be reset at stream scope first.
This preserves the review correctness fix while restoring quiche throughput.
The new `QpackEncoder` validation is measurable in profiles but is not the
primary cause: replacing only the encoder with the baseline encoder still
measured 76.2k rps. The full HTTP/3 suites pass on all three endpoints
after the change (445 tests, 0 failures; 2/20/6 skipped for
OpenSSL/quiche/ngtcp2 respectively).

## 8. Post-fix A/B performance check (2026-11-13)

A later quick re-check covered the complete HTTP/3 review-fix series. The
method was the same `8x25` load case (`connections=8`, `streams=25`,
`procs=8`, 3 s warm-up, 12 s window) after a `1x32` JVM-warming run. Each
endpoint was measured on the final tree and on its parent commit
(`03d8816a87`) with only `tomcat-coyote.jar` and `tomcat-coyote-ffm.jar`
swapped into the same benchmark base. The host load average ranged from
about 13.7 to 21.2, within the shared-host caveat in Section 2.

| endpoint | final tree rps (mean of runs) | parent rps (mean) | final us/req | parent us/req |
|---|---:|---:|---:|---:|
| OpenSSL | 92,405.1 (2 runs) | 91,855.3 (2 runs) | 10.68 | 10.77 |
| quiche | 90,404.3 (2 runs) | 90,798.6 (2 runs) | 10.94 | 10.89 |
| ngtcp2 | 76,170.3 (5 runs) | 78,727.7 (5 runs) | 13.06 | 12.64 |

OpenSSL is marginally faster and quiche is within noise. The ngtcp2 mean is
about 3% lower, but its run-to-run standard deviation was 2,346 rps on the
final tree and 3,458 rps on the parent, with overlapping ranges
(73.4-79.0k versus 73.0-82.0k). The JVM CPU per request was effectively
unchanged (47.6 versus 47.9 us/req), so the difference is not protocol CPU
cost. Replacing only the new `QpackEncoder` validation with the parent
encoder did not recover throughput (73.8k rps mean), ruling out the most
obvious new per-request Java work. No regression attributable to the review
fixes was found; the lower absolute rps than Section 7 reflects the current
shared-host state, since the parent tree measured at the same time shows the
same level. The final full HTTP/3 suites pass on all three endpoints (465
tests, 0 failures; 2/20/6 skipped for OpenSSL/quiche/ngtcp2).

## 9. Post-review follow-up performance check (2026-11-15)

A final quick check re-ran the documented `8x25` load case (`connections=8`,
`streams=25`, `procs=8`, 3 s warm-up, 12 s window) after a `1x32` JVM-warming
run for all three endpoints. The benchmark base and its native endpoint code
were held fixed; only `tomcat-coyote.jar` and, where noted, the OpenSSL
transport classes from `tomcat-coyote-ffm.jar` were swapped. The host load
average ranged from about 7.8 to 26.2, within the shared-host caveat in
Section 2, so absolute numbers and sub-2% differences should be read with the
usual noise margin.

| endpoint | current rps (mean) | current us/req | Section 8 rps | Section 8 us/req |
|---|---:|---:|---:|---:|
| OpenSSL | 91,502.3 (2 runs, after fix) | 10.85 | 92,405.1 | 10.68 |
| quiche | 91,062.9 (2 runs) | 10.85 | 90,404.3 | 10.94 |
| ngtcp2 | 84,097.6 (2 runs) | 11.85 | 76,170.3 | 13.06 |

quiche is within noise of the report and ngtcp2 is faster (the difference is
host-state noise, not a protocol change). The first OpenSSL run of the final
tree was low, at 87,480.7 rps / 11.3 us/req, so the regression was
investigated before accepting the result.

### 9.1 Cause and bisection

A direct rebuild of the Section 8 final tree (`13f7f32cef`) measured
96,832.1 rps / 10.2 us/req; the later `e890bbf569` tree measured
90,013.4 / 11.0. Bisecting the 57 commits between them, with the benchmark
endpoint jar and only `tomcat-coyote.jar` swapped, isolated the change:

| tree / commit | rps | us/req |
|---|---:|---:|
| `13f7f32cef` (Section 8 tree) | 96,832.1 | 10.2 |
| `404785a168` (before the regression) | 96,301.3 | 10.3 |
| `03acca2245` (parent of the regression) | 96,500.6 | 10.3 |
| `5ca4a358b4` (peek transport data before fast-path FIN) | 89,749.6 | 11.0 |

Commit `5ca4a358b4` added a `getSocketWrapper().isReadyForRead()` probe to
`isRequestStreamCleanlyFinished()`, which runs on every response before the
fast-path FIN. On OpenSSL, `QuicOpenSSLSocketWrapper.isReadyForRead()` calls
`fillReadBuffer()` when the wrapper buffer is empty. That performs an
`SSL_read_ex()` through `onPollThread()` even when the stream read state is
already `FINISHED`, where the native read can only return zero; the
poll-thread hop and native round trip added about 0.5-0.7 us/req to the
per-response path. quiche and ngtcp2 were not affected because their
readiness checks do not take that native path in this state.

### 9.2 Fix

`QuicOpenSSLSocketWrapper.isReadyForRead()` now checks the stream pre-read
buffer directly when the transport read state is `FINISHED`, and only falls
back to `fillReadBuffer()` for other states. Trailing bytes still defer the
fast-path FIN, so the correctness intent of `5ca4a358b4` is preserved without
the per-response native read. After the fix OpenSSL measured 92,313.1 and
90,691.5 rps (10.8 and 10.9 us/req); the doc tree measured 92,505.4 / 10.7
with the same fixed endpoint jar, within the host-noise band.

The full HTTP/3 suite passes on OpenSSL after the fix (520 tests, 0 failures,
2 skipped). The fix changes only the OpenSSL transport wrapper, so the quiche
and ngtcp2 numbers above are unaffected.

## 10. ngtcp2 optimization follow-up (2026-11-15)

The ngtcp2 endpoint was profiled with JFR and temporary poll-loop counters on
the same benchmark base. The goal was to reduce both the idle keepalive cost
and the per-request cost. The documented `8x25` load case and the documented
idle cases (`4000`/`8000` connections, `--stagger 0.004 --settle 35
--keepalive 12`) were used; the host load average ranged from about 1 to 19.

### 10.1 Idle poll performance

| idle connections | before | after | Section 3 report |
|---|---:|---:|---:|
| 4000 | 3.80 % | 1.45 % | 3.67 % |
| 8000 | 14.02-14.67 % | 2.90 % | 15.9-16.0 % |

Two causes dominated the before numbers:

- **Zero-millisecond timer storm.** Poll-loop counters showed that
  `ngtcp2_conn_timeout_as_millis()` can keep returning `0` after
  `ngtcp2_conn_handle_expiry()`/`ngtcp2_conn_send()` for a timer whose
  deadline is already in the past. Re-arming the deadline at "now" made the
  same connections due on every iteration: an 8000-connection idle fleet
  reached about 150,000 poll iterations/s, with JFR showing most poll-thread
  Java samples in timer-heap/set iteration. Giving zero-millisecond results a
  1 ms floor drops this to a normal millisecond cadence.
- **O(fleet) CID cleanup.** Connection teardown removed its CIDs with
  `cidMap.values().removeIf(...)`, scanning the entire fleet-sized map for
  every close. Each connection now tracks its own CID keys and teardown removes
  only those entries, making cleanup O(owned CIDs) instead of O(connections).
  This matters for connection churn and idle-fleet ramp/close.

### 10.2 Request throughput

The `8x25` load case was measured on the unmodified tree and on the optimized
tree with the same native endpoint jar base and the same coyote jar.
Host-noise dominates the small request-path effects, so these results are
reported as a check for regression rather than as a throughput claim:

| tree | rps (mean of 2 runs) | us/req |
|---|---:|---:|
| before optimization | 84,045.5 | 11.8 |
| after optimization | 82,891.9 | 11.95 |

The profile-guided request-path changes removed per-request work but stayed
inside the shared-host run-to-run band:

- The QUIC wrappers selected the direct-read path by calling
  `socketBufferHandler.getReadBuffer().capacity()`, which lazily allocated the
  8 KiB read buffer even when the caller's buffer was used directly. The
  configured size is now exposed and used instead.
- The ngtcp2 blocking write path now forwards an empty staged queue directly
  to `doWrite()` instead of copying the caller's buffer through the socket
  write buffer.
- QPACK response encoding skips `String.toLowerCase()` when the field name is
  already lowercase and no longer scans an already-validated value twice.

The JFR load profile also identified the next candidates: mailbox/eventfd hops
for worker reads/writes and the remaining per-header QPACK encoding work.
Coalescing eventfd kicks was tried and measured within noise, so it was not
retained.

All three HTTP/3 test suites pass after the changes: 520 tests, 0 failures,
with 2/20/6 skipped for OpenSSL/quiche/ngtcp2.

## 11. Post-defect-fix ngtcp2 performance check (2026-11-17)

A quick regression check covered the later ngtcp2 correctness fixes. The
documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`,
3 s warm-up, 12 s window) was run after a `1x32` JVM-warming run. The
benchmark base and server configuration were held fixed; only
`tomcat-coyote.jar` and `tomcat-coyote-ffm.jar` were swapped. The host load
average ranged from about 9 to 14, within the shared-host caveat in Section 2.

| tree | rps (mean) | us/req |
|---|---:|---:|
| parent tree (`bb46787c41`, before the fixes) | 83,400 (3 runs) | 11.9 |
| fixes before this performance correction | 70,262 (3 runs) | 14.0 |
| corrected tree | 82,397 (3 runs) | 12.0 |
| Section 10.2 after-optimization report | 82,891.9 | 11.95 |

The initial fixes showed a reproducible ~15% regression. Bisecting the
fix series with only the coyote jars swapped isolated two interacting
changes on the request-stream completion path:

- Closing a late readable edge for an already completed request directly on
  the poll thread moved the remaining stream drain/close work there. The
  poller is already saturated in this shape; the previous wrapper dispatch
  performed that cleanup on executor workers, which kept per-request poller
  cost lower.
- Suppressing the terminal FIN edge for request streams removed the later
  drain that returned connection flow-control credit for bytes sent after the
  response. It also let the binding tombstone disappear earlier, so some
  late edges were reclassified as new requests and allocated a fresh wrapper.

The correction keeps a bounded tombstone of recently finalized client
bidirectional stream IDs so late edges stay on the duplicate path without
touching the HTTP/3 active-stream count. Request streams keep the terminal
FIN edge (and the wrapper dispatch, which runs the cleanup on workers);
client- and server-initiated unidirectional streams keep the earlier
suppression, since their cleanup is handled directly. The corrected tree is
within run-to-run noise of both the parent tree and the Section 10.2 report.

The ngtcp2 HTTP/3 suite passes after the correction (586 tests, 0 failures,
6 skipped).
## 12. Post-defect-fix OpenSSL performance check (2026-11-18)

A quick regression check covered the final OpenSSL QUIC fixes on top of the
`efea20486f` review tree. The documented `8x25` load case (`connections=8`,
`streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run after a `1x32`
JVM-warming run. The benchmark base was `/home/opencode/tomcat-http3`; only
`tomcat-coyote.jar` and `tomcat-coyote-ffm.jar` were swapped, and the server
was restarted between variants. Host load average ranged from about 10.9 to
24.1, within the shared-host caveat in Section 2.

| tree | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| final fixed tree | 92,192.9 / 92,529.6 / 88,976.1 | 91,232.9 | 10.8 |
| parent tree (`efea20486f`) | 90,545.7 / 92,936.4 / 92,474.3 | 91,985.5 | 10.7 |
| Section 9 report (final fixed tree) | 91,502.3 | 91,502.3 | 10.85 |
| older benchmark-base jar | 97,640.7 / 98,650.5 | 98,145.6 | 10.05 |

The final tree is within the shared-host spread of the parent tree (about
0.8% lower mean rps, 0.1 us/req higher) and matches the Section 9 report
(about 0.8% higher rps, 1.4% lower us/req). No regression attributable to the
defect fixes was measurable in this shape.

The older benchmark-base jar is faster in this run but is not a comparison
baseline for the current tree: its class files predate current code (for
example, it has no `writeInterestedWrappers` or retained `listenerPollItem`
fields), matching an earlier tree rather than the review parent. The
parent-versus-fixed A/B above isolates the unpushed changes and shows no
measurable regression.

## 10. Post-review quick performance check (2026-11-18)

A quick check of the current OpenSSL QUIC tree used the same `8x25` load case
(`./run_case.sh <tag> load 8 25 8 12`) after a `1x32` warm-up. The shared-host
load average ranged from about 5.8 to 17.2 during the runs, so absolute rps and
sub-10% differences are noisy; `us/req` and the relative ordering are the useful
signals.

| tree | shape | rps | us/req | poller % | errs |
|---|---|---:|---:|---:|---:|
| current (HEAD before ABI cache) | 8x25 | 92,234.6 | 10.7 | 98.91 | 0 |
| current (ABI cache) | 8x25 | 91,617.3 | 10.8 | 99.16 | 0 |
| parent `e0ab41a5ef` | 8x25 | 89,608.9-90,849.6 | 10.9-11.0 | 98.83-98.91 | 0 |
| `5a60708ad4` (before platform abstraction) | 8x25 | 91,855.8-93,108.4 | 10.6-10.8 | 98.91-99.00 | 0 |
| current (HEAD before ABI cache) | 32x32 | 71,142.9 | 13.9 | 98.74 | 0 |
| current (ABI cache) | 32x32 | 74,552.0 | 13.2 | 98.49 | 0 |
| parent `e0ab41a5ef` | 32x32 | 75,812.3 | 13.1 | 99.25 | 0 |

The current `8x25` numbers match the Section 9 current-tree result
(91,502.3 rps / 10.85 us/req) and the pre-platform tree within the host-noise
band. No reproducible regression attributable to the review fixes was found:
the parent and current measurements overlap, and the `32x32` spread follows the
host load (the same current classes measured 71.1k at load ~8.5 and 74.6k at
load ~10.6).

The older benchmark-base jar measured 99.1k / 10.0 us/req for `8x25` and
79.6k / 12.2 for `32x32` on the same host window, but it is a different source
tree: its `tomcat-coyote-ffm.jar` contains 29 OpenSSL QUIC classes versus 44 in
the current/platform tree. It is therefore not an A/B of the current branch,
and the absolute difference is not evidence of a review regression.

One hot-path cleanup was identified during the investigation:
`QuicOpenSSLEndpoint` called the abstract `PLATFORM.abi()` accessor repeatedly
for every native read/write size/layout access. Caching the immutable ABI
record in a static field reduced the `32x32` poller cost in the back-to-back
pair above (71.1k to 74.6k; `8x25` stayed within noise).

## 13. Unpushed-fix OpenSSL regression check (2026-11-19)

A quick regression check covered the uncommitted review fixes on top of the
`b8a200c6ed` parent (`Remove defects`). The documented `8x25` and `32x32`
load cases (`connections x streams`, `procs=8`, 3 s warm-up, 12 s window)
were run after a `1x32` JVM-warming run. The benchmark base was
`/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, and the server was restarted between
variants. The two `tomcat-coyote.jar` files are byte-identical between the
trees; only `tomcat-coyote-ffm.jar` differs, so the A/B isolates the OpenSSL
QUIC changes. Host load average ranged from about 11 to 16, within the
shared-host caveat in Section 2.

| tree | shape | runs (rps) | mean rps | us/req |
|---|---|---:|---:|---:|
| current fixed tree | 8x25 | 89,786.2 / 90,383.0 | 90,084.6 | 10.6 |
| parent `b8a200c6ed` | 8x25 | 89,118.1 / 90,196.9 | 89,657.5 | 10.7 / 10.6 |
| Section 9 current tree | 8x25 | — | 91,502.3 | 10.85 |
| current fixed tree | 32x32 | 77,980.3 / 72,453.6 / 72,448.9 | 74,294.3 | 12.7 / 13.7 / 13.7 |
| parent `b8a200c6ed` | 32x32 | 78,836.0 / 95,758.6 / 72,888.5 | 82,494.4 | 12.4 / 9.7 / 13.6 |
| Section 10 current tree | 32x32 | — | 71,142.9–74,552.0 | 13.9 / 13.2 |

The current `8x25` mean is 0.5% faster than the parent and 1.5% below the
Section 9 current-tree report while using 0.2 us/req less, all inside the
shared-host spread. The `32x32` parent and current ranges overlap: the
parent's 95.8k / 9.7 run and the current 72.4k / 13.7 runs were taken at
the same host load, and a clean parent rerun measured 72.9k / 13.6. No
reproducible regression attributable to the unpushed fixes was found. The
fixes touch teardown, error and liveness paths rather than steady-state
request processing; the two added liveness checks are volatile reads on
existing hot paths and were not measurable in this shape.

## 14. Unpushed-fix OpenSSL regression check (2026-11-20)

A quick check covered the later OpenSSL QUIC fixes on top of `a986be69ca`.
The benchmark base was `/home/opencode/tomcat-http3`; only
`tomcat-coyote.jar` and `tomcat-coyote-ffm.jar` were swapped, and the
server was restarted between variants. `tomcat-coyote.jar` was
byte-identical between the trees, so the A/B isolates the OpenSSL changes.
The documented `8x25` and `32x32` load cases (`connections x streams`,
`procs=8`, 3 s warm-up, 12 s window) were run after a `1x32` JVM-warming
run. Host load average ranged from about 8 to 22, within the shared-host
caveat in Section 2.

| tree | shape | runs (rps) | mean rps | us/req |
|---|---|---:|---:|---:|
| current before optimization | 8x25 | 87,145.4 / 90,258.6 | 88,702.0 | 11.0 / 10.6 |
| parent `a986be69ca` | 8x25 | 89,592.2 / 90,642.6 | 90,117.4 | 10.7 / 10.5 |
| current after optimization | 8x25 | 89,248.5 / 90,085.4 / 90,671.8 | 90,001.9 | 10.6 / 10.6 / 10.5 |
| Section 13 current tree | 8x25 | — | 90,084.6 | 10.6 |
| current before optimization | 32x32 | 95,141.1 / 70,995.6 | 83,068.4 | 10.4 / 13.9 |
| parent `a986be69ca` | 32x32 | 78,083.4 / 73,302.5 | 75,692.9 | 12.7 / 13.5 |
| current after optimization | 32x32 | 84,572.6 / 78,082.4 | 81,327.5 | 11.7 / 12.7 |
| Section 13 current tree | 32x32 | — | 74,294.3 | 12.7 |

The first current run was about 1.6% below the parent and the Section 13
report on `8x25`, so the difference was investigated before being
accepted as noise. The cause was the D-06 error-queue fix: it called
`QuicDiagnostics.clearErrorQueue()` immediately before every
`SSL_accept_connection()`/`SSL_accept_stream()`. In the steady `8x25`
shape each request-stream event runs a UNI accept pass (normally no
stream) and a BIDI accept pass (one accepted stream), so the fix added
two native `ERR_clear_error()` downcalls per request. That was enough to
cost about 0.2 us/req against a 10.6 us/req request path.

The correction clears any residual error-queue entries once per
event-bearing poll iteration, before the item scan, instead of per
accept call. Handled non-fatal failures continue to clear their own
entries, so the D-06 intent is preserved: an accept still sees only
errors raised in the current iteration, while steady-state stream
acceptance no longer pays a native clear per stream. The optimized tree
returns to the parent/report level (90.0k rps / 10.6 us/req on `8x25`);
`32x32` also remains within the host-noise spread. The full HTTP/3
OpenSSL suite passes (588 tests, 0 failures, 2 skipped). Raw shards are
`/home/opencode/h3bench/out.perf-cur-*`, `out.perf-par-*` and
`out.perf-opt-*`.

## 15. Unpushed-change OpenSSL regression check (2026-11-21)

A quick check covered the unpushed tree at `d7e29013dd` (the final
defect fixes plus the test-timing changes). The documented `8x25` load
case (`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s
window) was run after a `1x32` JVM-warming run. The benchmark base was
`/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, and the server was restarted
between variants. Host load average ranged from about 9 to 19, within
the shared-host caveat in Section 2.

| tree | runs | mean rps | us/req |
|---|---:|---:|---:|
| current `d7e29013dd` | 80,624.1-87,317.4 | 83,891.2 | 11.1 |
| parent `2bf850a793` (before the final fixes) | 81,513.3 / 83,183.3 / 83,240.1 | 82,645.6 | 11.2 |
| Section 14 optimized current tree | — | 90,001.9 | 10.6 |

The final fixes are about 1.5% faster than their parent on the same
host, so the last defect-fix series is not the source of the gap. The
current tree is about 6.8% below the Section 14 report in rps and 4.7%
above it in `us/req`. Bisecting the unpushed history with built jars
and only the coyote/ffm jars swapped isolated the cause.

| tree / commit | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| `b8bbb345a5` | 92,875.6 / 94,876.2 / 93,371.8 / 91,112.4 / 91,130.2 | 92,673.2 | 10.1 |
| `4515c02089` (parent of the regression) | 91,519.0 / 93,615.6 | 92,567.3 | 10.2 |
| `6e4de9f388` (cancel timed-out poll hops and isolate buffers) | 81,643.9 / 80,577.5 | 81,110.7 | 11.4 |
| current `d7e29013dd` | see above | 83,891.2 | 11.1 |

Commit `6e4de9f388` (an earlier unpushed correctness fix, before the
defect-fix series) introduced the regression. It changed the worker
read/write hops from passing the caller buffer to the poll thread to
copying it into a task-owned buffer first:

* `QuicOpenSSLSocketWrapper.fillReadBufferDirect()` now allocates a
  scratch `ByteBuffer` per worker read and copies the bytes into the
  caller buffer.
* `QuicOpenSSLSocketWrapper.writeChunk()` now allocates a `byte[]` per
  worker write, copies the caller bytes into it, and wraps that copy
  for the native hop.

The copies are required to keep a timed-out hop from touching a
caller-owned buffer, but they add allocation and copy work to every
worker read and write hop. The JVM CPU cost at the same request rate
rose from about 500% of one core (`b8bbb`/`4515c0`) to about 620% on
`6e4de9` and the current tree, while poller CPU stayed around 92-94%.
The regression is therefore server-side Java work, not a change in
native QUIC cost. The current tree's remaining gap to the Section 14
report is consistent with this single commit: the report predates it.

A dirty poll-item write experiment (copying only changed structs into
the compact subset) and a slot-based replacement for the poll-item
membership guard were measured during the investigation; neither
recovered the lost throughput, because the buffer snapshots dominate
the `8x25` request path. Both were reverted rather than committed.

The correct mitigation is to keep the timed-out-hop isolation while
avoiding a fresh allocation/copy on every hop, for example a pooled
task-owned buffer with explicit ownership transfer on completion or
cancellation, or a start/cancel handshake that lets a hop use the
caller buffer when the caller promises not to reuse it. That requires a
separate ownership design change.

The buffer-snapshot commit `6e4de9f388` was therefore reverted. The
read and write hops again hand the caller's live buffer to the poll
thread (with the caller blocked in the hop until it completes), and the
per-hop cancellation/discard API introduced by that commit was removed;
the one later caller that relied on its cleanup (the certificate-reload
swap) again handles rejection itself and does not free a snapshot whose
queued task may still run. Re-measured after the revert with the same
`8x25` case: 93,760.0 / 94,747.2 / 95,887.7 rps and 10.1 / 9.9 / 9.9
`us/req`, recovering above the Section 14 report and matching the
pre-regression trees. The full OpenSSL HTTP/3 suite passes after the
revert (588 tests, 0 failures, 2 skipped).

## 16. Final OpenSSL defect-fix regression check (2026-11-23)

A quick regression check covered the complete OpenSSL QUIC defect-fix
series on top of parent `b356608c9c`. The benchmark base was
`/home/opencode/tomcat-http3`. Its existing `tomcat-coyote.jar` predated
the current `SSLHostConfigCertificate.setSslContextGenerated()` API and
was incompatible with the current QUIC classes, so the current tree's
`tomcat-coyote.jar` was installed on the base for both variants. That jar
is byte-identical between the current and parent trees, so the A/B
isolates the `tomcat-coyote-ffm.jar` differences. The server was
restarted between variants and a `1x32` run preceded each batch. The
documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`,
3 s warm-up, 12 s window) was used. Host load average ranged from about
9 to 20; the poller was at about 94 % in every run and all runs had zero
errors.

| tree | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| current defect-fix tree | 91,997.7 / 94,179.2 / 94,703.7 / 92,282.4 | 93,290.8 | 10.15 |
| parent `b356608c9c` | 92,030.2 / 93,574.3 / 94,539.4 / 94,496.6 | 93,660.1 | 10.08 |
| Section 15 after-revert report | 93,760.0 / 94,747.2 / 95,887.7 | 94,798.3 | 9.97 |

The current tree is 0.4 % below the parent in mean rps and 0.07 µs/req
above it; both are well inside the shared-host run-to-run spread. The
current low-load runs (94,179 and 94,704 rps, 10.0–10.1 µs/req) overlap
the Section 15 range (93.8–95.9k rps, 9.9–10.1 µs/req). The parent is
also about 1.2 % below the Section 15 mean in this window, so the
remaining gap is host-state noise rather than a transport change.

No regression attributable to the defect fixes was measurable. Reviewed
hot-path deltas are limited to the occasional `running` check in blocking
read/write waits, volatile reads of lifecycle fields, and a `freed` read
on deferred stream cleanup; none adds a Java allocation or a native hop
to a normal request. Poller and JVM CPU were effectively unchanged
between the variants (about 94 % and 500–518 % respectively). No
code-path cause was found, and the benchmark base's original
`tomcat-coyote-ffm.jar` was restored afterwards.

## 17. Final review-fix regression check (2026-11-25)

A quick check covered the complete OpenSSL QUIC review-fix series on top of
`c9ca6766bc` (`Remvoe defects`). The benchmark base was
`/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, and the server was restarted between
variants. The parent jars were built from `c9ca6766bc` in a separate worktree.
The documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`,
3 s warm-up, 12 s window) was run after a `1x32` JVM-warming run. Host load
average was 4.4-13.5 during the runs, with a shared host; absolute rps is
therefore noisy, but the A/B variants were interleaved on the same host window.

| tree | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| current review-fix tree | 92,143.6 / 92,728.8 / 92,218.6 | 92,363.7 | 10.1 |
| parent `c9ca6766bc` | 88,252.6 / 92,534.0 / 93,961.1 | 91,582.6 | 10.4 |
| Section 16 current defect-fix tree | — | 93,290.8 | 10.15 |

The current tree is about 0.9 % faster than its parent and about 1.0 % below
the Section 16 report, with 0.05 µs/req lower poller cost; all differences are
inside the shared-host spread. JVM CPU was 503 % versus 498 % on the parent,
and poller CPU was 93 % in both. The extra cost of the review fixes is limited
to the added volatile/connection-liveness checks on existing wrapper native
paths; no allocation or extra native hop was added to the steady-state request
path.

The `32x32` shape was also run for context, but was not a reliable A/B in
this window: the current tree measured 75.8-82.3k rps / 11.8-13.0 µs/req
(within the 74.3-81.3k range reported in Sections 13-14), while one parent run
measured 88.3k / 9.5 and another was client-bound at 101.0k / 4.2 (poller
42.8 %, client 99.9 %). The parent `32x32` spread is therefore host/client
scheduling noise, not a transport regression. No measurable regression was
found, and the benchmark base's original jars were restored afterwards.


## 18. Unpushed-fix endpoint regression check (2026-11-27)

A quick regression check covered the sequential HTTP/3 defect fixes applied on
top of parent `dc7f5c7ca8` (`Remove defects`). The benchmark base was
`/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` was swapped, and the
server was restarted between variants. The `tomcat-coyote-ffm.jar` files built
from the current and parent trees are byte-identical (neither tree changed the
FFM transport code), so the A/B isolates the current `org.apache.coyote.http3`
changes. The documented `8x25` load case (`connections=8`, `streams=25`,
`procs=8`, 3 s warm-up, 12 s window) was run after a `1x32` JVM-warming run,
with the current and parent variants interleaved on the same host window.
Host load average was about 12-20 during the runs, within the shared-host
caveat in Section 2.

The fixes are documentation plus cold-path code: SETTINGS ordering/flag
publication, a read-stall abort classification, the reserved-identifier check
order, a snapshot getter clamp, the encoder size-estimate type and a debug
message. None adds work to the steady-state request path beyond a branch in
the snapshot getter.

| endpoint | variant | runs (rps) | mean rps | us/req |
|---|---|---:|---:|---:|
| OpenSSL | current | 92,165.9 / 91,722.1 | 91,944.0 | 10.3 |
| OpenSSL | parent | 92,431.0 / 92,163.7 | 92,297.4 | 10.25 |
| quiche | current | 90,630.5 / 90,782.6 | 90,706.6 | 10.9 |
| quiche | parent | 89,790.1 / 90,743.0 | 90,266.6 | 10.95 |
| ngtcp2 | current | 79,527.2 / 77,960.1 / 78,349.6 / 82,321.1 | 79,539.5 | 12.4 |
| ngtcp2 | parent | 82,881.8 / 78,095.8 / 80,402.9 / 75,622.1 | 79,250.7 | 12.475 |

All runs had zero errors. On the same host window the current tree is within
0.4-0.5% of its parent on OpenSSL and quiche and 0.4% faster on ngtcp2; the
ngtcp2 ranges overlap heavily (75.6-82.9k on the parent, 78.0-82.3k on the
current tree), matching the run-to-run spread reported in Section 8.

Against the report, the current OpenSSL result is about 0.5% below Section 17
(92,363.7 / 10.1) and 1.4% below Section 16 (93,290.8 / 10.15), but the parent
measured in the same window is also about 0.1% below Section 17, so the gap is
host state rather than the unpushed changes. quiche matches Section 8/9
(90,404.3-91,062.9 / 10.85-10.94). ngtcp2 sits inside the documented spread
(Sections 8-11 range 76.2-84.1k / 11.85-13.06) with the same absolute level as
its parent.

No measurable regression attributable to the unpushed fixes was found. The
full HTTP/3 suite is green on all three endpoints (595 tests, 0 failures;
2/21/6 skipped for OpenSSL/quiche/ngtcp2). Repeated runs of the timing-sensitive
classes (`TestAsyncError`, `TestHttp3RequestStatistics`, `TestAsyncTimeout`,
`TestHttp3QpackBlockedStreams`, `TestAsync`, `TestHttp3Limits`,
`TestHttp3ReplayBody`) showed no intermittent failure. The benchmark base's
original jar and connector configuration were restored afterwards.

## 19. Post-fix all-endpoint performance check (2026-11-27)

A final quick check covered the HTTP/3 fixes applied on top of parent
`ea6182185e`. The benchmark base was `/home/opencode/tomcat-http3`; only
`tomcat-coyote.jar` was swapped, and the server was restarted between
variants. The base's OpenSSL/quiche/ngtcp2 native transport jars were held
fixed, so the A/B isolates the changes in `org.apache.coyote.http3`.

The parent jar was built from `ea6182185e` in a separate worktree. Comparing
the two jars shows differences only in the `org.apache.coyote.http3` classes,
as expected: `Http3Processor`, `Http3Settings`, `QpackDecoder`, `QpackEncoder`
and `LocalStrings.properties`. There is no transport or AJP/HTTP/2 delta.

The documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`,
3 s warm-up, 12 s window) was run after a `1x32` JVM-warming run. Current and
parent variants were run in adjacent windows with the server restarted between
them. Host load average was about 11-25 during the runs; the poller was
98.6-99.0 % on every load row and all runs had zero errors.

| endpoint | variant | runs (rps) | mean rps | us/req |
|---|---|---:|---:|---:|
| OpenSSL | current | 98,910.8 / 99,705.8 | 99,308.3 | 10.0 / 9.9 |
| OpenSSL | parent `ea6182185e` | 98,257.8 / 99,743.3 | 99,000.6 | 10.1 / 9.9 |
| quiche | current | 90,348.0 / 90,741.4 | 90,544.7 | 10.9 / 10.9 |
| quiche | parent `ea6182185e` | 90,125.9 / 90,755.2 | 90,440.6 | 11.0 / 10.9 |
| ngtcp2 | current | 83,566.9 / 83,360.5 | 83,463.7 | 11.8 / 11.8 |
| ngtcp2 | parent `ea6182185e` | 83,611.7 / 78,420.5 | 81,016.1 | 11.8 / 12.6 |

On the same host window the current tree is 0.3 % faster than its parent on
OpenSSL and 0.1 % faster on quiche, with 0.05-0.1 µs/req lower poller cost.
ngtcp2 is 3 % faster in mean rps, but the parent's 78.4k / 12.6 run explains
that difference; the current and parent low-noise runs are identical at
83.5-83.6k / 11.8 µs/req, matching the documented ngtcp2 spread.

Against the report, quiche matches Section 18 exactly (90.5k / 10.9). OpenSSL
is about 8 % above Section 18 in rps and 0.3 µs/req lower; ngtcp2 is about
5 % above in rps and 0.6 µs/req lower. The host load was lower in this window
than the Section 18 runs, so those absolute differences are host state, not a
code effect; the interleaved parent A/B is the regression check.

No measurable regression attributable to the unpushed fixes was found, so no
source bisection was required. The only steady-state request-path addition is
the `isStreamAborted()` guard on the after-response scans (two volatile reads
per completed request); the other fixes are cold-path or diagnostic. Raw
shards are `/home/opencode/h3bench/out.perf2-*.json`. The benchmark base's
original jar and connector configuration were restored afterwards.

## 20. ngtcp2 defect-fix regression check (2026-11-27)

A quick regression check covered the ngtcp2 transport fixes on top of the
`4ad988462c` parent (`Merge branch 'apache:main' into main`). The benchmark base
was `/home/opencode/tomcat-http3`; only `tomcat-coyote-ffm.jar` was swapped, and
the server was restarted between variants. The current `tomcat-coyote.jar` was
held fixed for both variants (its source differs from the parent only in
documentation), so the A/B isolates the ngtcp2 transport classes. The
documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`, 3 s
warm-up, 12 s window) was run after a `1x32` JVM-warming run. Host load average
ranged from about 14 to 26 during the runs, within the shared-host caveat in
Section 2, and the unrelated local model server was still consuming about
980 % CPU on a 24-core host. All runs had zero errors.

| tree | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| parent `4ad988462c` | 82,012.2 / 81,479.5 / 82,753.4 / 80,453.7 | 81,674.7 | 12.0 / 12.1 / 11.9 / 12.2 |
| current before correction (`bfc19963b1`) | 72,980.4 / 72,416.7 / 72,379.3 / 72,506.1 | 72,570.6 | 13.3 / 13.5 / 13.4 / 13.4 |
| diagnostic: HEAD with only the M2 change reverted | 82,789.4 / 80,389.7 | 81,589.6 | 11.9 / 12.3 |
| current corrected (`b8867b50b8`) | 81,552.3 / 80,045.2 / 81,017.3 / 83,860.1 | 81,618.7 | 12.1 / 12.3 / 12.2 / 11.8 |

The first current runs were reproducibly about 11 % below the parent
(72.6k vs 81.7k mean rps, 13.4 vs 12.05 µs/req). Bisecting with built jars
showed that the M2 change in `Ngtcp2Bindings.streamClose()` was responsible:
it suppressed the synthetic terminal FIN edge for client bidirectional request
streams after the handler discarded the wrapper, so the worker-side cleanup no
longer drained trailing bytes and returned their connection flow-control
credit. This is the same interaction described for an earlier regression in
Section 11 (2026-11-17). Reverting only that guard on top of HEAD recovered
throughput to the parent level, confirming the cause.

The correction (`b8867b50b8`) keeps the request-stream terminal edge while
retaining the `readReported` clear, so the later terminal edge is still
delivered. The endpoint's existing tombstone and counted-active-stream flag
recognise the resulting late duplicate and do not count it as a new request.
After the correction the current mean is within 0.1 % of the parent (81.62k vs
81.67k rps) and 0.05 µs/req of it; the four current runs overlap the parent
range. Against the report, the corrected tree sits inside the documented
ngtcp2 `8x25` spread (Sections 8-11 and 18-19: roughly 76.2-84.1k rps /
11.8-13.1 µs/req), while the parent measured in the same window is at the same
level. No measurable regression remains after the correction.

The full ngtcp2 HTTP/3 suite passes after the correction (603 tests, 0
failures, 6 skipped). Raw shards are `/home/opencode/h3bench/out.cur*`,
`out.par*`, `out.fix*` and `out.m2*`. The benchmark base's original jars and
connector configuration were restored afterwards.

## 21. Post-defect-fix ngtcp2 performance check (2026-11-28)

A quick regression check covered the sequential ngtcp2 defect fixes applied
on top of `cc631de3a6` (the Section 20 corrected tree). The benchmark base
was `/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, the connector was changed to
`Http3Ngtcp2Protocol`, and the server was restarted between the benchmark
configuration and the restored baseline. Host load average was about
16-20 during the runs, within the shared-host caveat in Section 2, and all
runs had zero errors. The documented `8x25` load case (`connections=8`,
`streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run after a `1x32`
JVM-warming run.

| shape | runs (rps) | mean rps | us/req | poller % |
|---|---:|---:|---:|---:|
| 8x25 | 84,219.4 / 81,601.6 | 82,910.5 | 11.7 / 12.1 | 98.67 |
| 32x32 | 76,097.5 | 76,097.5 | 13.0 | 99.00 |

The current `8x25` mean matches the Section 10.2 after-optimization result
(82,891.9 / 11.95) and sits inside the documented ngtcp2 spread from
Sections 8-11 and 18-20 (about 76.2-84.1k rps / 11.8-13.1 µs/req). The
`32x32` result is within the 74.3-81.3k rps / 11.7-12.7 µs/req range
reported for that shape in Sections 13-14. The warm-up `1x32` run was
client-limited (11,584.3 rps / 20.7 µs/req, client 99.7 %), so it is not a
server comparison.

No measurable regression attributable to the defect fixes was found, so no
source bisection was required. The benchmark base's original jars and
connector configuration were restored afterwards.

## 22. Unpushed-fix quiche regression check (2026-11-30)

A quick regression check covered the sequential quiche transport fixes applied
on top of parent `eb12ca05a4` (the tree before the F1-F12 defect fixes, now at
`6ad90c647b`). The benchmark base was `/home/opencode/tomcat-http3`; only
`tomcat-coyote-ffm.jar` was swapped (the `tomcat-coyote.jar` files built from
the current and parent trees are byte-identical), the connector was changed to
`Http3QuicheProtocol`, and the server was restarted between variants. The
documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`, 3 s
warm-up, 12 s window) and a `32x32` context run were started after a `1x32`
JVM-warming run. Host load average was about 13.6-14.3 during the runs, within
the shared-host caveat in Section 2, and all runs had zero errors.

| shape | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| 8x25 | current quiche fixes | 90,967.2 / 91,163.3 | 91,065.3 | 10.9 / 10.9 | 99.00 / 98.92 |
| 8x25 | parent `eb12ca05a4` | 91,043.6 | 91,043.6 | 10.9 | 99.25 |
| 32x32 | current quiche fixes | 87,663.8 | 87,663.8 | 11.3 | 98.91 |
| 32x32 | parent `eb12ca05a4` | 87,510.2 | 87,510.2 | 11.3 | 99.16 |

The current `8x25` mean is within 0.03 % of its parent (91.07k versus 91.04k
rps) and matches the recent quiche report (Sections 18-19: 90.5-90.7k rps /
10.9 us/req) inside the host-noise band. The current `32x32` result is 0.18 %
above the parent measured in the same host window; both are below the older
Section 4 quiche `32x32` number (93.2k / 10.6 us/req), but the parent shows the
same level, so that absolute difference is host state rather than a transport
change.

No measurable regression attributable to the quiche defect fixes was found, so
no source bisection was required. The only steady-state additions are the
eventfd counter restore in the poll-loop consume path, the off-thread
protocol-data kick, and narrow close/teardown liveness guards; poller and JVM
CPU stayed at the parent level in both shapes. Raw shards are
`/home/opencode/h3bench/out.cur*` and `out.par*`. The benchmark base's original
jars and connector configuration were restored afterwards.

## 23. Post-sequential-fix quiche performance check (2026-11-30)

A quick regression check covered the second round of sequential quiche fixes
(the D1-D12 and L1-L8 series) applied after the Section 22 tree. The benchmark
base was `/home/opencode/tomcat-http3`; both `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped because the fixes include Java HTTP/3
changes as well as quiche transport changes. The connector was changed to
`Http3QuicheProtocol`, and the server was restarted between the current tree
and the saved pre-change jars. The documented `8x25` load case
(`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run
after a `1x32` JVM-warming run. Host load average ranged from about 8.8 to
26.6 during the runs, within the shared-host caveat in Section 2, and all
measured runs had zero errors.

| shape | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| 8x25 | current sequential-fix tree | 90,809.2 / 90,424.0 | 90,616.6 | 10.9 / 11.0 | 98.92 / 99.08 |
| 8x25 | saved pre-change jars | 91,678.3 / 90,222.0 | 90,950.2 | 10.8 / 10.9 | 98.92 / 98.67 |
| 1x32 | current sequential-fix tree | 5,620.3 / 6,432.1 | client-limited | 35.7 / 37.2 | 20.08 / 23.92 |
| 32x32 | current sequential-fix tree | 16,306.8 | client-limited | 20.7 | 33.75 |

The current `8x25` mean is 0.37 % below the saved pre-change baseline on the
same host (90.62k versus 90.95k rps) and 0.9 % above it in µs/req (10.95
versus 10.85); poller CPU is identical at about 99 %. This is inside the
run-to-run noise band and matches the Section 22 A/B (91.07k current versus
91.04k parent). The absolute difference from the older Section 4 `8x25`
number (93.91k / 10.6 µs/req) is host state, not a transport change: the saved
pre-change jars measured at the same 90.2-91.7k / 10.8-10.9 level in this
window.

The `1x32` runs were client-limited (93-100 % client CPU) and therefore not a
server comparison. The `32x32` run was heavily client-limited (client 29.8 %,
poller 33.75 %) under the high host load and is likewise not usable as a
server regression measurement; the server-bound `8x25` shape is the
comparison of record here.

No measurable regression attributable to the sequential fixes was found, so
no source bisection was required. The only steady-state additions are the
read-buffer synchronization, interest/terminal-capacity retry bookkeeping,
endpoint-running checks in blocking waits, and the receive-flags diagnostic;
the reduced-copy stream write is a performance improvement. Poller and JVM
CPU did not increase at the server-bound shape. Raw shards are
`/home/opencode/h3bench/out.curquiche*`, `out.cur2quiche*` and
`out.basequiche*`. The benchmark base's original jars and connector
configuration were restored afterwards.

## 24. Final review-fix quiche performance check (2026-11-30)

A final quick check covered the six code fixes and documentation/security fixes
from the current `defects_quiche.md` review series (DQ-01 through DQ-06, the
documentation corrections, and the actionable log/key-materialization
hardening) on top of parent `78e59ece28` (`Remove defects`). The benchmark base
was `/home/opencode/tomcat-http3`; the current and parent jars were built from
their respective trees, only `tomcat-coyote-ffm.jar` was swapped between
variants (the current `tomcat-coyote.jar` was held fixed; the review changes
touch only the quiche FFM classes), the connector was changed to
`Http3QuicheProtocol`, and the server was restarted between variants. The
documented `8x25` load case (`connections=8`, `streams=25`, `procs=8`, 3 s
warm-up, 12 s window) was run after a `1x32` JVM-warming run. Host load average
was about 15.7-21.3, within the shared-host caveat in Section 2, and all runs
had zero errors.

| shape | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| 8x25 | current review-fix tree | 91,651.5 / 91,404.5 | 91,528.0 | 10.8 / 10.8 | 98.92 / 98.92 |
| 8x25 | parent `78e59ece28` | 91,479.0 / 90,849.2 | 91,164.1 | 10.8 / 10.9 | 99.17 / 99.17 |
| 8x25 | Section 23 current sequential-fix tree | — | 90,616.6 | 10.95 | 98.92-99.08 |

The current mean is 0.4 % above its parent on the same host window and 1.0 %
above the Section 23 current-tree report, with 0.05-0.15 µs/req lower poller
cost; the parent is also below the Section 23 number in this window. The
absolute difference from the older Section 4 quiche `8x25` result
(93,910.0 / 10.6 µs/req) remains host-state noise: the parent measured in the
same window is at the same 90.8-91.5k level. The small current-tree advantage
is inside the shared-host run-to-run spread, not a claimed optimization.

No measurable regression attributable to the review fixes was found, so no
source bisection was required. Reviewed steady-state deltas are limited to the
EOF readiness return, the write-lock check placement, the partial-capacity
stream-write branch, a larger GRO receive buffer, and log sanitization on
error/ALPN paths; none adds a per-request allocation or native hop to the
normal success path. Poller CPU stayed at about 99 % and JVM CPU at about
334-338 % for both variants. Raw shards are
`/home/opencode/h3bench/out.cur01*`, `out.cur02*`, `out.par01*` and
`out.par02*`. The benchmark base's original jars and connector configuration
were restored afterwards.

## 25. ngtcp2 review-fix regression check (2026-12-01)

A quick regression check covered the sequential ngtcp2 defect fixes applied on
top of parent `59e121727e` (`Remove defects`). The benchmark base was
`/home/opencode/tomcat-http3`; only `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, the connector was changed to
`Http3Ngtcp2Protocol`, and the server was restarted between variants. The
`tomcat-coyote.jar` files built from the current and parent trees are
byte-identical; only the FFM jar differs, so the A/B isolates the ngtcp2
transport changes. The documented `8x25` load case (`connections=8`,
`streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run after a `1x32`
JVM-warming run; a `32x32` context run was added for each variant. Host load
average ranged from about 12 to 22 during the runs, within the shared-host
caveat in Section 2, and all runs had zero errors. The server used a clean
`LD_LIBRARY_PATH` (system OpenSSL), avoiding the documented OpenSSL 4 /
system-libssl mix that crashes ngtcp2's crypto helper.

| shape | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| 8x25 | current review-fix tree | 83,582.1 / 84,619.7 / 83,571.4 | 83,924.4 | 11.8 / 11.7 / 11.8 | 98.58 / 98.92 / 98.58 |
| 8x25 | parent `59e121727e` | 84,271.8 / 85,143.6 / 83,814.5 | 84,410.0 | 11.7 / 11.6 / 11.8 | 98.58 / 98.83 / 98.50 |
| 8x25 | Section 21 report | — | 82,910.5 | 11.7-12.1 | — |
| 32x32 | current review-fix tree | 76,795.3 | 76,795.3 | 12.9 | 98.91 |
| 32x32 | parent `59e121727e` | 76,640.5 | 76,640.5 | 12.9 | 98.67 |
| 32x32 | Section 21 report | 76,097.5 | 76,097.5 | 13.0 | 99.00 |

The current `8x25` mean is 0.6 % below its parent over three runs, but the
ranges overlap (83.57-84.62k versus 83.81-85.14k) and the adjacent third runs
measured 83.57k versus 83.81k, a 0.3 % difference. The `32x32` current run is
0.2 % above its parent. Against the report, current `8x25` is 1.2 % above the
Section 21 mean and `32x32` is 0.9 % above it; the parent measured in the same
window is also at or above the report, so the absolute difference is host
state rather than a code effect.

No measurable regression attributable to the sequential fixes was found, so no
source bisection was required. The steady-state additions are volatile
liveness/closed checks on existing wrapper and dispatch paths (the
`isClosing()` request-dispatch guard, the deregistered-stream read, and the
binding closed checks); poller CPU stayed at 98.5-98.9 % for both variants and
JVM CPU was 425-433 % on current versus 425-441 % on the parent, within
run-to-run variation. Raw shards are `/home/opencode/h3bench/out.cur*` and
`out.par*`. The benchmark base's original jars and connector configuration
were restored afterwards.

## 26. Unpushed HTTP/3 fix all-endpoint regression check (2026-12-02)

A quick regression check covered the HTTP/3 defect fixes applied after the
Section 25 tree, on top of parent `1b90a2454d`. The benchmark base was
`/home/opencode/tomcat-http3`; current and parent `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were built from their respective trees, swapped into
the base, and the server was restarted between variants. The connector was
changed to each endpoint in turn. The documented `8x25` load case
(`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run
after a `1x32` JVM-warming run. Current and parent variants were interleaved
on the same shared-host window; host load average was about 12-15 during the
runs. All measured runs had zero errors.

| endpoint | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| OpenSSL | current | 90,501.2 / 92,934.9 | 91,718.1 | 10.5 / 10.3 | 95.08 / 95.50 |
| OpenSSL | parent `1b90a2454d` | 90,583.3 / 90,753.4 | 90,668.4 | 10.5 / 10.5 | 95.25 / 95.00 |
| quiche | current | 90,986.2 / 91,163.7 | 91,075.0 | 10.9 / 10.9 | 99.17 / 99.17 |
| quiche | parent `1b90a2454d` | 90,028.4 / 90,674.6 | 90,351.5 | 11.0 / 11.0 | 99.33 / 99.42 |
| ngtcp2 | current | 83,565.8 / 84,831.5 | 84,198.7 | 11.8 / 11.6 | 98.33 / 98.50 |
| ngtcp2 | parent `1b90a2454d` | 83,994.7 / 84,712.7 | 84,353.7 | 11.7 / 11.6 | 98.42 / 98.42 |

The current tree is 1.2 % faster than its parent on OpenSSL, 0.8 % faster on
quiche and 0.2 % slower on ngtcp2; all differences are inside the same-window
run-to-run spread.

Against the report, OpenSSL is about 7.6 % below the Section 19 number
(99,308.3 / 10.0), but the parent measured in the same window is 8.7 % below
that report and only 1.2 % below the current tree. The absolute difference is
therefore shared-host state, not an effect of the unpushed fixes. quiche is
0.5 % below Section 24 (91,528.0 / 10.8); the parent is 1.3 % below that number
in the same window. ngtcp2 is 0.3 % above Section 25 (83,924.4 / 11.8), while
the parent is 0.5 % above it. No measurable regression attributable to the
unpushed fixes was found, so no source bisection was required.

The only steady-state additions are small per-request branches: the null-name
checks in the response field-section path, the live-listener mode selection in
the output buffer, the `responseConcluded` guards, the atomic Stream
Cancellation read, and the read-side abort check after the response scan. None
adds an allocation or native hop to a normal successful request; the measured
poller and JVM CPU levels match the parent variants.

The benchmark base's original `tomcat-coyote.jar`, `tomcat-coyote-ffm.jar` and
`conf/server.xml` were restored afterwards. Raw shards are
`/home/opencode/h3bench/out.ab-cur-*.json` and `out.ab-par-*.json`.

## 27. OpenSSL security/documentation-fix performance check (2026-12-04)

A quick regression check covered the OpenSSL QUIC security and documentation
fixes applied after parent `2f260dae6a` (`Drop test that uses FFM`). The
benchmark base was `/home/opencode/tomcat-http3`; both `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were swapped, and the server was restarted between
variants. The documented `8x25` load case (`connections=8`, `streams=25`,
`procs=8`, 3 s warm-up, 12 s window) was run after a `1x32` JVM-warming run;
`32x32` context runs were also taken. Host load average was about 9.6-17.0
during the runs, with an unrelated local model server using roughly 1,200 % of
a 24-core host, and all runs had zero errors.

| shape | variant | runs (rps) | mean rps | us/req | poller % | JVM % |
|---|---|---:|---:|---:|---:|---:|
| 8x25 | current `a9d7cdb19a` | 101,089.8 / 103,786.7 / 103,715.4 / 100,209.4 / 102,809.2 / 98,170.2 / 100,058.1 / 102,504.8 | 101,543.0 | 9.66 | 99.2 | 408 |
| 8x25 | parent `2f260dae6a` | 88,733.7 / 93,141.0 / 91,080.3 | 90,985.0 | 10.43 | 94.9 | 477 |
| 8x25 | Section 26 report | — | 91,718.1 | 10.5 | 95.1-95.5 | — |
| 8x25 | Section 19 report | — | 99,308.3 | 10.0 | 98.6-99.0 | — |
| 32x32 | current `a9d7cdb19a` | 84,115.3 / 89,677.1 | 86,896.2 | 11.35 | 98.7 | 397 |
| 32x32 | parent `2f260dae6a` | 77,949.9 / 79,400.8 | 78,675.4 | 12.60 | 99.0 | 418 |

The current `8x25` mean is 11.6 % above its parent on the same host window and
10.7 % above the Section 26 report; it also exceeds the Section 19 report by
2.3 %, while its `32x32` mean is above the previously reported 74.3-82.3k
range. There is no measurable regression.

Because the current tree is faster rather than slower, a diagnostic A/B was
run against the immediate pre-security-fix tree `60db925a4d` with only the
FFM jar swapped. That tree predates the lazy BIDI read-buffer change; it
measured 92,169.2 / 93,214.5 / 93,794.0 rps (mean 93,059.2, 10.0 us/req,
JVM 502 %) and 93,279.2 rps in a later adjacent run. The current tree
measured 100,058.1 / 102,504.8 rps and 101,479.8 rps in the adjacent windows
after it. The improvement tracks the lazy-allocation change: accepted BIDI
streams no longer allocate a full read buffer or dispatch their worker before
request data arrives, so the steady-state request path performs less Java work
per stream. The pre-fix baseline's JVM CPU was about 500 % versus about 408 %
on the current tree at the same request rate; poller CPU was unchanged at
about 93-99 %.

No regression attributable to the unpushed fixes was measurable, so no source
bisection for a regression was required. The benchmark base's original jars
were restored afterwards. Raw shards are `/home/opencode/h3bench/out.cur*.json`,
`out.par*.json`, `out.pre*.json`, `out.cur32-*.json` and `out.par32-*.json`.

## 28. Unpushed-change all-endpoint regression check and ngtcp2 regression bisection (2026-12-09)

A quick regression check covered the unpushed review/fix commits on top of
parent `5f82ec6d6a`, at tree `be97768e03`. The benchmark base was
`/home/opencode/tomcat-http3`; current and parent `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were built from their respective trees (parent in a
clean worktree), swapped into the base, and the server was restarted between
variants. The connector was changed to each endpoint in turn. The documented
`8x25` load case (`connections=8`, `streams=25`, `procs=8`, 3 s warm-up,
12 s window) was run after a `1x32` JVM-warming run; a third current ngtcp2
run was taken in the same window. Host load average was about 12-19 during
the runs, with the unrelated `maya-ds4` process at about 320 % CPU, within
the shared-host caveat in Section 2. All measured runs had zero errors.

| endpoint | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---|---:|---:|---:|
| OpenSSL | current `be97768e03` | 118,218.1 / 119,833.4 | 119,025.8 | 8.4 / 8.3 | 99.17 / 99.08 |
| OpenSSL | parent `5f82ec6d6a` | 120,786.7 | 120,786.7 | 8.2 | 99.25 |
| OpenSSL | Section 27 report | — | 101,543.0 | 9.66 | 99.2 |
| quiche | current | 91,074.9 / 91,342.5 | 91,208.7 | 10.9 / 10.9 | 99.00 / 99.17 |
| quiche | parent | 90,932.2 | 90,932.2 | 10.9 | 99.25 |
| quiche | Section 24 report | — | 91,528.0 | 10.8 | 98.92 |
| ngtcp2 | current | 71,834.2 / 68,618.7 / 70,916.2 | 70,456.4 | 13.7 / 14.4 / 13.9 | 98.25 / 98.50 / 98.25 |
| ngtcp2 | parent | 71,125.7 / 68,937.7 | 71,031.7 | 13.8 / 14.3 | 98.17 / 98.67 |
| ngtcp2 | Section 25 report | — | 83,924.4 | 11.8 | 98.58 |

The unpushed tree is within the same-window spread of its parent on all three
endpoints (OpenSSL about 1.5 % lower on a single parent run, quiche equal,
ngtcp2 equal within overlapping ranges), and OpenSSL/quiche are at or above
their report numbers. No regression attributable to the unpushed changes was
found. The ngtcp2 absolute level is about 15 % below the Section 25 report,
but the parent measured in the same window shows the same level, so the gap
is not caused by the unpushed changes. A bisection with built jars on the same
host window isolated it to an earlier, already-committed change.

### 28.1 ngtcp2 regression bisection

Trees were built from their commits and only the coyote/ffm jars were
swapped into the same benchmark base and server configuration; each tree was
measured with the documented `8x25` case (two runs unless noted).

| tree / commit | runs (rps) | us/req |
|---|---:|---:|
| `59e121727e` (Section 25 tree) | 84,324.7 / 80,523.5 | 11.7 / 12.3 |
| `0ac0cdc512` | 82,926.1 / 79,687.0 | 11.9 / 12.4 |
| `62a2d8c8e1` | 82,813.7 / 81,435.7 | 11.9 / 12.1 |
| `ca5849989a` | 84,339.8 / 83,620.9 | 11.7 / 11.8 |
| `beb202fa40` | 81,436.9 / 81,470.8 | 12.1 / 12.1 |
| `82f772c782` | 79,558.6 / 77,428.4 | 12.4 / 12.8 |
| `8090f75c7e` | 84,693.0 / 84,288.9 | 11.7 / 11.7 |
| `7d52a27d72` | 69,875.0 / 68,588.0 | 14.1 / 14.4 |
| `5f82ec6d6a` (parent) | 71,125.7 / 68,937.7 | 13.8 / 14.3 |
| current `be97768e03` | 71,834.2 / 68,618.7 / 70,916.2 | 13.7 / 14.4 / 13.9 |

An interleaved A/B of `8090f75c7e` and `7d52a27d72` in the same window
confirmed the cliff: `8090` measured 83,189.5 and 83,823.8 rps (11.9 us/req),
`7d52` measured 70,214.5 and 71,322.0 rps (14.0 / 13.8 us/req).

The regression is introduced by `7d52a27d72` ("Close late-duplicate request
streams before frame parsing"), which adds an early close in
`Http3Processor.service()` for a readable edge on a request stream that
already completed. The check itself is a volatile boolean read; the cost is
behavioural. Closing the late-duplicate stream before the worker drains its
prefetched/trailing data skips the worker-side finalisation: the subsequent
close runs through `Ngtcp2SocketWrapper.doClose()` →
`onPollThreadVoid(closeStreamByHandler)` and performs ngtcp2 stream
shutdown(s) and tombstone bookkeeping on the poll thread that the previous
drain/EOF path avoided. Poller cost rises from about 11.7 to 13.9 us/req
while JVM CPU per request stays flat or lower, which is consistent with the
cleanup moving from the worker to the poll thread. This is the same
late-duplicate/tombstone interaction documented for earlier ngtcp2
regressions in Sections 11 and 20.

OpenSSL and quiche are not measurably affected by the same commit: their close
paths do not perform the same ngtcp2 shutdown work, and both measured at or
above their report levels.

No source change was made for this pre-existing regression in this quick
check. A proposed mitigation is to detect the late duplicate in
`Ngtcp2Endpoint.processAcceptedBidi()` and drain/close the stream directly on
the poll thread before creating a wrapper and dispatching it, or to drain the
prefetched buffer (skipping only frame parsing) before the early close, so
the worker-side finalisation and its lower poller cost are preserved.

Raw shards are `/home/opencode/h3bench/out.cur-*`, `out.par-*`,
`out.59e1-*`, `out.0ac0-*`, `out.62a2-*`, `out.ca58-*`, `out.beb2-*`,
`out.82f7-*`, `out.8090-*`, `out.7d52-*` and `out.ab-*`. The benchmark base's
original jars and connector configuration were restored afterwards.

### 28.2 Proposed mitigation attempt (2026-12-09)

The proposed endpoint-side mitigation was tried: detect the late duplicate in
`Ngtcp2Endpoint.processAcceptedBidi()` and discard/close the stream on the poll
thread before creating a socket wrapper and dispatching a handler. Measured
with the same `8x25` case, benchmark base and host window, alternating with a
`8090f75c7e` control (only the coyote/ffm jars swapped):

| variant | rps | us/req |
|---|---:|---:|
| control `8090f75c7e` | 82,325.8 / 82,159.2 / 81,764.2 | 11.9-12.1 |
| pre-mitigation current `be97768e03` (ffm only, 8090 coyote) | 81,813.6 / 79,144.5 | 12.1-12.5 |
| mitigation: discard on poll thread, no wrapper/dispatch | 69,697.7 | 13.9 |
| mitigation variant: prefetch+drain, discard, remove, no dispatch | 67,456.3 / 66,441.3 | 14.6-14.7 |
| mitigation variant: early return only | 64,484.3 / 66,131.1 | 15.1-14.7 |
| processor helper variant (check moved to a helper method) | 71,668.2 / 67,766.3 | 13.7-14.5 |

The endpoint fast path did not recover throughput, and the other early-close
variants were equally slow. Instrumentation showed why: with this pipelined
sequential-request workload the transport produces a terminal readable edge
for essentially **every** completed request (about 460,000 late-duplicate
markers for about 468,000 completed requests in a 5 s run). The late-duplicate
edge therefore carries per-request work, and the previous worker-side
drain/close of that edge is load-bearing: the normal path runs the frame loop
to EOF and performs the after-response drain (returning connection-level
flow-control credit) before closing. Every variant that closes the late
duplicate *before* that drain loses the finalization: poller cost rises to
13.9-15.1 us/req even though less Java work is performed (JVM CPU per request
falls), while variants that keep the worker-side finalization measure
11.9-12.5 us/req. Removing the `7d52a27d72` hunk entirely restores the
`8090f75c7e` level, which confirms the early close is the trigger, but that
reopens the trailing-complete-frame correctness issue the hunk was added to
fix, so it is not a valid fix on its own.

A correct follow-up needs to keep the per-request drain/finalization while
skipping only the frame *parsing*: for example, extend the frame loop's
EOF/drain branch to close a late-duplicate stream at the top of the loop
after the existing after-response scan has run, or reproduce that scan's
flow-control accounting in the early-close path. The experimental endpoint
changes were reverted; the tree is back at `be97768e03` and the benchmark base
was restored. No mitigation was retained.

### 28.3 Implemented late-duplicate drain (2026-12-09)

The correct-direction refactor described in Section 28.2 was implemented in
`d323a6137d`: `Http3Processor.readFrame()` now detects a pre-headers late
duplicate and drains the terminal stream state through the normal socket read
path, discarding the bytes without parsing frames (64 KiB resumable cap); the
`service()` EOF branch checks the late-duplicate marker before the
FIN/reset/incomplete handling. The endpoint and transport are unchanged.

The documented `8x25` case was measured with the jar-swap method in an
interleaved window against the pre-regression control; host load was about
12-15 and all runs had zero errors.

| variant | runs (rps) | us/req | poller % |
|---|---:|---:|---:|
| fixed tree (drain) | 82,629.0 / 80,835.7 | 11.9 / 12.2 | 98.58 / 98.83 |
| control `8090f75c7e` | 82,613.4 / 81,645.7 | 12.0 / 12.1 | 98.75 / 98.75 |

The fixed tree is within the run-to-run spread of the control (means about
81.7k versus 82.1k rps; overlapping ranges) and recovers the ~15 % lost by
`7d52a27d72` while keeping its trailing-frame correctness intent. The full
HTTP/3 suites pass on all three endpoints (666/0/0 each), including the
existing late-reset, second-HEADERS-after-response and after-response-scan
tests.

## 29. Post-remediation all-endpoint performance check (2026-12-14)

A quick regression check covered the complete HTTP/3 review/fix series on
top of parent `0414bb04a2` (the upstream merge before the unpushed review,
defect and Tier 1/Tier 2 fixes). Current and parent `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were built from their respective trees (parent in a
clean worktree), swapped into the `/home/opencode/tomcat-http3` benchmark
base, and the server was restarted between variants. The documented `8x25`
load case (`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s
window) was run after a `1x32` JVM-warming run; one explicit current run was
also taken without the warm-up. Host load average ranged from about 20 to 39
during the runs, with the unrelated `maya-ds4` model server at about
1,490 % CPU (roughly 15 cores of the 24-core host), well inside the
shared-host caveat in Section 2. All measured runs had zero errors.

Fast-generation results (the slow-mode generations discussed below are host
state, not a variant result):

| endpoint | variant | runs (rps) | us/req | report |
|---|---|---:|---:|---|
| OpenSSL | current | 116,754.2 / 118,261.3 | 8.5 / 8.4 | Section 28 current 119,025.8 / 8.4 |
| OpenSSL | parent `0414bb04a2` | 118,600.8 / 119,120.5 | 8.4 / 8.3 | Section 28 parent 120,786.7 / 8.2 |
| quiche | current | 91,594.1 / 91,739.9 | 10.8 / 10.8 | Section 24 91,528.0 / 10.8 |
| quiche | parent `0414bb04a2` | 91,134.7 / 91,731.6 | 10.9 / 10.8 | Section 28 91,208.7 / 10.9 |
| ngtcp2 | current | 84,282.1 / 81,278.8 | 11.7 / 12.2 | Section 25 83,924.4 / 11.8 |
| ngtcp2 | parent `0414bb04a2` | 82,643.2 / 82,351.7 | 12.0 / 12.0 | Section 28.3 fixed ~81.7k / 12.05 |

The current tree is within 0.2-1 % of its parent on OpenSSL, 0.4 % faster
on quiche and 0.3 % faster in mean rps on ngtcp2 (0.05-0.1 µs/req lower),
all inside the shared-host run-to-run spread. Against the report, OpenSSL is
about 1-2 % below the Section 28 current number but the parent measured in
the same window is also 1.4 % below it; quiche matches Sections 24/28 and
ngtcp2 sits inside the documented 81.7-83.9k / 11.8-12.1 spread. No
measurable regression attributable to the unpushed changes was found.

### 29.1 Host slow-mode diagnosis

Several fresh server generations measured 11-13k rps / 16-17 ms p50 with
poller CPU around 29 %, JVM CPU around 65 % and client CPU around 14 %:
both client and server were idle while each request waited about 15 ms.
That mode hit **both variants**, including the parent (`par-2` measured
11,822.3 rps / 16.14 ms), so it is not a code effect. The same current jars
later measured 116.8k / 8.5 and 118.3k / 8.4, and the parent 118.6-119.1k /
8.3-8.4 in adjacent windows. The slow windows coincide with the
`maya-ds4` model server saturating about 15 cores; the endpoints' single
poller thread and the client processes are periodically descheduled by the
shared host, producing the uniform ~15 ms latency. Two generations also
failed the harness's poller-thread discovery (`poller thread not found`) and
produced no result; that is a benchmark-harness startup/stop race, not a
server failure.

The benchmark base's original `tomcat-coyote.jar`, `tomcat-coyote-ffm.jar`
and `conf/server.xml` were restored afterwards. Raw shards are in
`/home/opencode/h3bench/` (`out.*` for the runs above) and the run logs are
`/tmp/opencode/h3-perf.log`, `h3-ossl-recheck.log` and `h3-gen-sample.log`.

## 30. Post-remediation all-endpoint regression check (2026-12-15)

A quick regression check covered the unpushed remediation commits applied on top of
parent `df77c7eaef` (`Remove defects`). Current and parent `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were built from their respective trees (parent in a clean
worktree), swapped into the `/home/opencode/tomcat-http3` benchmark base, and the
server was restarted between variants. The documented `8x25` load case
(`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s window) was run after
a `1x32` JVM-warming run; current and parent variants were interleaved per
endpoint. Host load average ranged from about 8 to 36 during the runs, with the
unrelated `maya-ds4` model server at about 1,800 % CPU (roughly 18 cores of the
24-core host) at the start, within the shared-host caveat in Section 2. All
retained runs had zero errors.

| endpoint | variant | runs (rps) | mean rps | us/req | poller % |
|---|---|---:|---:|---:|---:|
| OpenSSL | current | 118,219.9 / 118,105.4 | 118,162.7 | 8.4 / 8.4 | 99.17 / 99.00 |
| OpenSSL | parent `df77c7eaef` | 117,293.7 / 118,226.4 / 118,001.8 | 117,840.6 | 8.5 / 8.4 / 8.4 | 99.33 / 98.92 / 99.08 |
| quiche | current | 91,574.4 / 91,414.5 | 91,494.5 | 10.9 / 10.8 | 99.67 / 99.17 |
| quiche | parent `df77c7eaef` | 91,812.3 / 91,617.8 | 91,715.1 | 10.8 / 10.8 | 99.17 / 99.17 |
| ngtcp2 | current | 83,495.4 / 83,805.2 | 83,650.3 | 11.8 / 11.8 | 98.83 / 99.17 |
| ngtcp2 | parent `df77c7eaef` | 83,710.1 / 84,809.3 | 84,259.7 | 11.8 / 11.7 | 98.75 / 98.92 |

The current tree is within 0.3 % of its parent on OpenSSL (mean rps 118.16k versus
117.84k, 0.03 us/req lower), 0.24 % below on quiche (91.49k versus 91.72k, 0.05
us/req higher) and 0.7 % below on ngtcp2 (83.65k versus 84.26k) with identical
us/req (11.8 versus 11.75); the ngtcp2 ranges overlap (83.5-83.8k current versus
83.7-84.8k parent) and sit inside the documented spread (Sections 8-11 and 18-29:
about 81.7-84.3k rps / 11.7-12.2 us/req). Against the report, OpenSSL matches
Sections 28/29 (117-119k / 8.3-8.5), quiche matches Sections 24/28/29 (91.2-91.7k
/ 10.8) and ngtcp2 sits inside its documented range. No measurable regression
attributable to the unpushed commits was found.

Two OpenSSL current runs were discarded as host state rather than variant results:
one measured the documented Section 29.1 slow mode (12,684.3 rps / 23.8 us/req,
poller 30.16 %, client 14.7 %, p50 14.85 ms) and one ran during a load spike to
about 36 (97,126.0 rps / 10.0 us/req, p99 17.51 ms versus 3.5-4.0 ms on the
adjacent parent runs). The clean interleaved pairs above, taken at comparable
load, show parity. A few generations also failed the harness's poller-thread
discovery (`poller thread not found`) — the benchmark-harness startup/stop race
noted in Section 29.1, not a server failure; the recheck waits for the poller
thread after bind, and all retained runs are clean.

The unpushed commits add no steady-state request-path work on any transport. The
OpenSSL changes are the closed-mailbox stream-free lock (shutdown only), the
peer-certificate cache publication ordering (TLS attribute reads only), the
close(2) diagnostic (per socket close), and fatal-error rethrow in syscall catch
paths. The ngtcp2 changes add a branch per coalesced-chunk drain plus a defensive
append bound in the receive path (the 70-byte benchmark responses fill and drain
each chunk, so the in-place compaction is not taken), the poll-thread TLS
parse/cache (TLS attribute reads only) and the `writeToStream` catch-all (error
path only). The quiche changes are a debug log when the GRO cap binds and
dead-code/comment removal. Poller and JVM CPU match the parent variants at the
server-bound shape (poller about 99 %, JVM about 460-470 %). Raw shards are
`/home/opencode/h3bench/out.openssl-*`, `out.quiche-*`, `out.ngtcp2-*` and
`out.ossl-*`; run logs are `/tmp/opencode/h3-regression.log`,
`h3-ossl-recheck2.log` and `h3-ossl-ab3.log`. The benchmark base's original jars
and connector configuration were restored afterwards.

## 31. Post-Info/hardening all-endpoint regression check (2026-12-17)

A quick regression check covered the final HTTP/3 Info/hardening fixes on the
current tree (`ec76e3a095`). Current `tomcat-coyote.jar` and
`tomcat-coyote-ffm.jar` were built from the working tree and swapped into the
`/home/opencode/tomcat-http3` benchmark base; the server was restarted between
endpoints and the connector was switched between `Http3OpenSSLProtocol`,
`Http3QuicheProtocol` and `Http3Ngtcp2Protocol`. The documented `8x25` load
case (`connections=8`, `streams=25`, `procs=8`, 3 s warm-up, 12 s window) was
run after a `1x32` JVM-warming run, with two measured runs per endpoint. Host
load average ranged from about 2.7 to 7.2 during the runs (quieter than the
8-36 window in Section 30), and all runs had zero errors.

| endpoint | runs (rps) | mean rps | us/req | poller % | Section 30 mean rps | Section 30 us/req |
|---|---:|---:|---:|---:|---:|---:|
| OpenSSL | 118,451.9 / 119,793.2 | 119,122.6 | 8.4 / 8.3 | 99.16 / 99.16 | 118,162.7 | 8.4 |
| quiche | 91,737.3 / 92,543.3 | 92,140.3 | 10.8 / 10.7 | 99.17 / 99.25 | 91,494.5 | 10.8-10.9 |
| ngtcp2 | 89,474.4 / 90,147.8 | 89,811.1 | 11.1 / 11.0 | 98.92 / 98.92 | 83,650.3 | 11.8 |

All three endpoints measured at or above the Section 30 report (OpenSSL and
quiche about 0.7-0.8 % higher mean rps and 0.05-0.1 us/req lower; ngtcp2 about
7 % higher mean rps and 0.7-0.8 us/req lower, consistent with the quieter host
window). No measurable regression attributable to the unpushed Info/hardening
changes was found, so no source bisection or cause investigation was required.
The unpushed changes add small branches to existing per-request paths (response
field-section encodability checks, SNI resolved-flag ordering, connection
liveness checks in wrappers and conclude-stream hops) and the QPACK UNDERFLOW
pre-check optimization, with no new allocation or native hop on the normal
success path. Raw shards are `/home/opencode/h3bench/out.v12-*`. The benchmark
base's original jars and connector configuration were restored afterwards.

## 32. Post-defect-fix all-endpoint check and OpenSSL drain optimization (2026-12-30)

A quick check covered the pre-optimization defect-fix tree against parent
`9c72a4261a` using the documented `8x25` load case (`connections=8`, `streams=25`,
`procs=8`, 3 s warm-up, 12 s window) after a `1x32` JVM-warming run. The
benchmark base and native libraries were held fixed for each endpoint. The
following are means of the clean measured runs; ranges are included because the
host remained shared. All retained measured runs had zero errors. A few
warm-up generations hit the documented startup race and were not used for the
performance conclusions.

| endpoint | current rps, mean (range) | current us/req | parent rps, mean (range) | parent us/req |
|---|---:|---:|---:|---:|
| OpenSSL | 115.36k (114.65-116.04k) | 8.55-8.66 | 117.36k (116.07-118.19k) | 8.39-8.54 |
| quiche | 91.38k (91.13-91.63k) | 10.81-10.87 | 90.40k (89.81-90.99k) | 10.90-11.04 |
| ngtcp2 | 88.83k (88.71-88.95k) | 11.09-11.12 | 87.65k (86.76-88.53k) | 11.16-11.36 |

OpenSSL was about 1.7 % below its parent in this window (8.60 versus 8.46
us/req on average), while quiche and ngtcp2 were at or above their parents.
Because the OpenSSL difference was small and host-sensitive, rps alone was not
used to attribute it to a commit. Steady-state JFR profiles pointed to the
per-query confined arena in `SSL_get_stream_write_buf_stat()`; the earlier
OpenSSL poll/bindings changes had replaced the earlier reusable value scratch
with an arena for each statistic query. Targeted A/B runs confirmed that sharing
scratch within a drain pass recovered the lost throughput.

The retained optimization lazily allocates one confined
eight-byte value segment per non-empty drain pass and closes it on every exit.
Allocation is inside the existing per-stream catch path, so allocation failures
retain the established drain error handling. Passes that do not query a write
statistic do not allocate an arena, and the public single-query binding remains
call-scoped. The final pre-optimization/optimized A/B was:

| variant | runs (rps) | mean rps | us/req |
|---|---:|---:|---:|
| pre-optimization defect-fix tree | 116,367.8 / 115,610.2 | 115,989.0 | 8.5 / 8.6 |
| optimized tree | 117,008.7 / 118,549.8 | 117,779.3 | 8.5 / 8.3 |

The optimized mean is about 1.5 % higher and is back within the parent and
Section 31 host-noise range. No quiche or ngtcp2 source path was changed by this
optimization.

The full HTTP/3 suites pass after the change: default/OpenSSL, `--quiche`, and
`--ngtcp2` each ran 742 tests with 0 failures and 0 errors (18, 47, and 28
skipped respectively). Raw shards are `/home/opencode/h3bench/out.strict-*`,
`out.current-*`, `out.parent-*`, and `out.ab-*`; steady-state profiles are
`/tmp/opencode/jfr2-current.jfr` and `/tmp/opencode/jfr2-parent.jfr`. The
benchmark base's original jars and connector configuration were restored
afterwards.

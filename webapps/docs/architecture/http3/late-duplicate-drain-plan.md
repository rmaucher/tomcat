# Late-duplicate request-stream finalization plan (ngtcp2 8x25 regression)

Status: implemented in commit `d323a6137d`. This document analyses the changes that were needed
to fix the ~15 % ngtcp2 `8x25` throughput regression introduced by commit
`7d52a27d72` ("Close late-duplicate request streams before frame parsing")
without reopening the correctness issue that commit fixed. It follows the
measurements in `h3_scalability.md` Sections 28, 28.1 and 28.2.

## 1. Problem statement

Commit `7d52a27d72` added an early close in `Http3Processor.service()`:

```java
if (!headersReceived && socketWrapper.getSocket() instanceof QuicStream
        quicStream && quicStream.isLateDuplicate()) {
    return SocketState.CLOSED;
}
```

The intent is correct: a readable edge for a request stream that already
completed must not parse a trailing frame as a second request head. But the
early close skips the request-stream read that the normal late-duplicate path
performs. Measured on the documented `8x25` shape:

- pre-regression `8090f75c7e`: 82.3-84.7k rps / 11.8-12.1 us/req
- `7d52a27d72` (and every later tree, including the parent and the current
  tree): 69-71k rps / 13.8-14.4 us/req
- removing only the `7d52` hunk restores 84k / 11.7-11.8 us/req, but reopens
  the trailing-complete-frame correctness issue.

Instrumentation showed that the transport produces a terminal readable edge
for essentially **every** completed request: about 460,000 late-duplicate
markers for about 468,000 completed requests in a 5 s run. The late-duplicate
edge therefore carries per-request work, and the early-close variants are all
slow (processor hunk, helper-method variant, endpoint discard/close, endpoint
drain+discard, endpoint return-only: 64-72k rps).

## 2. Why the early close loses throughput

The pre-`7d52` normal path for a late duplicate is:

1. Poll thread (`Ngtcp2Endpoint.processAcceptedBidi`): detect `lateDuplicate`
   (`!known && (tombstone || ngtcp2_conn_stream_discarded())`), create the
   wrapper, mark `setLateDuplicate()`, prefetch with `drainIntoStreamBuffer()`
   (native receive into the stream pre-read buffer, returning stream and
   connection flow-control credit), then dispatch the wrapper to the executor.
2. Worker (`Http3Processor.service()`): `readFrame()` ->
   `parseFrameHeaderWithRefill()` -> `refillInputBuffer()` ->
   `socketWrapper.read(false, inputBuffer)` -> `Ngtcp2SocketWrapper.read()` ->
   `fillReadBufferDirect()` -> **`onPollThread()` mailbox hop** ->
   `fillReadBufferDirect0()`, which serves the pre-read buffer and reports
   the cached terminal FIN/reset. `readFrame()` returns `HEADER_ENDED`, and
   the EOF branch closes the processor without `H3_REQUEST_INCOMPLETE`.
3. The worker close (`doClose()` -> poll-thread `closeStreamByHandler()`)
   performs the final native shutdown/bookkeeping.

The `7d52` early close returns `CLOSED` before step 2's read. The endpoint
fast-path variants return before step 2 entirely. Both remove the per-request
worker read (a second mailbox submit + poll-loop wake) and the final read of
the terminal stream state; the measured poller cost rises while JVM CPU per
request falls, i.e. the cheap worker read/finalization is not a net cost.

Working hypothesis to validate during implementation: the extra per-request
poll-thread hop/kick from the late-duplicate read is load-bearing for the
steady-state engine cadence (it re-drives send/ACK/timer processing at the
request rate). If so, a minimal fix is to keep that read/hop and skip only
the frame parsing; if a temporary explicit kick in a slow variant already
recovers throughput, the refactor can be even smaller.

## 3. Proposed refactor (protocol layer only; endpoint unchanged)

The fix keeps the normal request-stream read path and its finalization, and
skips only the frame parsing. No transport changes are required beyond
reverting the experimental endpoint fast path.

### 3.1 Files and methods

- `java/org/apache/coyote/http3/Http3Processor.java`
  - `service()`: remove the early late-duplicate block. Move the late-duplicate
    check to the **top** of the `if (requestStreamEof || payloadEof)` branch
    (before `isStreamFin()`, `hasPartialFrameData()`/`H3_FRAME_ERROR`, and
    `noteStreamAbandoned()`), so both FIN and reset late duplicates close
    cleanly.
  - `readFrame()`: at the top, when this is a pre-headers late duplicate,
    drain the request stream instead of parsing. `readFrame()` is the only
    pre-header read path (`service()` calls it once per loop), so this reuses
    the existing read/EOF machinery.
  - New small helpers:
    - `isLateDuplicateRequestStream(SocketWrapperBase<?>)` (the
      `instanceof QuicStream`/`isLateDuplicate()` check, kept out of the hot
      `service()` method);
    - `drainLateDuplicateRequestStreamInput(SocketWrapperBase<?>)`
      (bounded discard loop).
  - One private field for the per-processor drain budget/accounting.
- `java/org/apache/tomcat/util/net/quic/ngtcp2/Ngtcp2Endpoint.java`
  - Revert the experimental fast path: `processAcceptedBidi()` keeps the
    pre-`7d52` behaviour (create wrapper, set `lateDuplicate`, prefetch,
    dispatch). The worker read path is required for the finalization.
- No changes to `Ngtcp2StreamWrapper`, `QuicStream` or the shared SPI.
  OpenSSL and quiche never set the late-duplicate flag (default `false`), so
  the new branches are inert there.
- Tests and documentation as described in sections 4 and 5.

### 3.2 `readFrame()` drain (pseudocode)

```java
private static final long LATE_DUPLICATE_DRAIN_LIMIT = 64L * 1024; // proposed

private long lateDuplicateDrainedBytes;

private boolean drainLateDuplicateRequestStreamInput(SocketWrapperBase<?> sw)
        throws IOException {
    // Discard bytes already buffered by the protocol input buffer without
    // parsing them (a complete trailing HEADERS/DATA frame included).
    if (inputBufferHasData && inputBuffer.hasRemaining()) {
        lateDuplicateDrainedBytes += inputBuffer.remaining();
        inputBuffer.position(inputBuffer.limit());
    }
    while (lateDuplicateDrainedBytes < LATE_DUPLICATE_DRAIN_LIMIT) {
        int n = refillInputBuffer(sw, inputBuffer, false);
        if (n < 0) {            // EOF (FIN or reset): terminal
            requestStreamEof = true;
            return false;
        }
        if (n == 0) {           // would-block: resume on the next edge
            return false;
        }
        inputBufferHasData = true;
        lateDuplicateDrainedBytes += inputBuffer.remaining();
        inputBuffer.position(inputBuffer.limit());
    }
    // Hard cap: close the stream; the wrapper close sends the READ shutdown
    // and the transport discards any remaining data.
    requestStreamEof = true;
    return false;
}

// top of readFrame():
if (!headersReceived && isLateDuplicateRequestStream(socketWrapper)) {
    return drainLateDuplicateRequestStreamInput(socketWrapper);
}
```

Notes:

- `refillInputBuffer()` performs `socketWrapper.read(false, inputBuffer)`,
  i.e. the same worker read/hop as the pre-`7d52` path, and
  `readNonBlocking()` converts `EOFException` (reset/connection close) into
  `-1`, so the helper does not need to special-case the reset exception.
- The protocol input buffer is emptied after each refill, so
  `hasPartialFrameData()` stays false for trailing partial frames; trailing
  garbage never escalates to `H3_FRAME_ERROR` (the correctness intent of
  `7d52`).
- A would-block return leaves `requestStreamEof` unset; `service()` returns
  `LONG`, the wrapper stays claimed, and the next readable edge resumes the
  drain in the same processor (the budget persists).
- The cap bounds worker time for a peer that keeps sending after its request
  completed; after the cap the stream is closed, and the wrapper close's READ
  shutdown stops further delivery.

### 3.3 `service()` EOF-branch change (pseudocode)

```java
if (requestStreamEof || payloadEof) {
    if (isLateDuplicateRequestStream(socketWrapper)) {
        // Terminal duplicate: no H3_REQUEST_INCOMPLETE, no H3_FRAME_ERROR,
        // no new QPACK Stream Cancellation (the original close handled a
        // reset for the completed request).
        return SocketState.CLOSED;
    }
    if (isStreamFin(socketWrapper)) {
        ... existing incomplete/truncated handling ...
    } else {
        noteStreamAbandoned();
    }
    return SocketState.CLOSED;
}
```

This replaces the current check that sits inside the `isStreamFin` branch
(`Http3Processor` around line 893) and covers reset late duplicates as well.
The drain sets `requestStreamEof` on terminal EOF and on the cap; it never
sets `payloadEof` (no payload parsing), so `payloadEof` remains reserved for
real request frames.

### 3.4 Lifecycle and statistics

- The late-duplicate processor is a fresh processor: `headersReceived` stays
  false, `requestStarted` stays false, no container dispatch and no request
  counters (same as the pre-`7d52` path).
- The wrapper close (`doClose()` -> poll-thread `closeStreamByHandler()`)
  still performs the READ/WRITE shutdown and tombstone bookkeeping; the
  processor must not call `noteStreamAbandoned()` or reset a late duplicate.
- `requestStreamEof`/`payloadEof` handling and the `Http3InputBuffer` state
  remain unchanged for normal requests.

## 4. Test plan

Existing tests that must stay green (they encode the `7d52` correctness
intent and the late-reset behaviour):

- `TestHttp3Functional`: late reset on a completed request (~lines 325-345),
  after-response scan and late DATA tests (~581-630, 787-795), trailer/scan
  tests (~1616-1712).
- `TestHttp3Section_7_2`: second HEADERS after the response (~line 384).
- `TestHttp3Limits`: oversized/ignored frame budgets.

New regression tests (raw client; `http3_client.py` supports
`--frames-after-wait`, `--frame-after-data` and delays):

1. **Complete trailing HEADERS after the response**: send a request, receive
   the response, then send a complete, valid-looking HEADERS frame on the
   same (already finalized) stream. Assert no second servlet invocation, no
   connection error, and a subsequent request on a new stream succeeds.
2. **Trailing partial/malformed frame after the response**: send a truncated
   frame or unknown frame payload after the response. Assert no
   `H3_FRAME_ERROR` connection error and the connection remains usable.
3. **Bounded drain and flow control**: send a large trailing ignored frame
   (above the drain cap) after the response, then a new request. Assert the
   new request succeeds (connection-level credit not lost) and the server
   did not block on the trailing data.
4. **Late reset after the response**: reset the request stream after the
   response; assert no connection error and no duplicate QPACK Stream
   Cancellation side effects (observable as a usable connection and no
   decoder error on subsequent requests).

Run the complete HTTP/3 suites on all three endpoints (the change is inert
for OpenSSL/quiche), plus repeated runs to catch timing flakes.

## 5. Performance validation

Use the documented `8x25` case and the jar-swap methodology of
`h3_scalability.md` Section 2:

- baseline control: `8090f75c7e` (target level, 82-84k / 11.8-12.1 us/req);
- regression tree: `7d52a27d72` or the current tree (69-71k / 13.8-14.4);
- fixed tree: expected within run-to-run noise of `8090f75c7e`.

Interleave the variants on the same host window, restart the server between
variants, and swap only `tomcat-coyote.jar`/`tomcat-coyote-ffm.jar` into the
benchmark base. Add a `h3_scalability.md` Section 28.3 with the measured
table and the same caveats. Optionally take a `32x32` context run.

## 6. Alternatives considered

- **Endpoint fast path** (discard/close on the poll thread before dispatch):
  measured 69.7k rps; the prefetch+drain+discard and return-only variants
  measured 66-67k and 64-66k. Rejected: removing the worker read/finalization
  is slower, not faster.
- **Remove the `7d52` hunk only**: restores 84k but reopens the trailing
  complete-frame correctness issue (a complete HEADERS frame after the
  response could be parsed as a second request, and trailing malformed bytes
  could escalate to a connection error).
- **Helper-method split only**: measured 67-72k; the early-close behaviour is
  the problem, not the method size.
- **Diagnostic first step**: test a slow early-close variant with a single
  explicit poll-thread kick before closing. If that recovers throughput, the
  hypothesis in section 2 is confirmed and the fix can be reduced to a kick
  plus the skip-parsing close; otherwise implement the drain plan.

## 7. Risks and open questions

- Validate the hop/kick hypothesis (section 6, last bullet); the drain plan
  keeps the read hop either way and is expected to recover throughput.
- Drain budget: 64 KiB proposed; alternatively reuse `maxSwallowSize`
  semantics. Document the choice and the cap-exceeded close behaviour.
- Reset handling: ensure a late reset closes without a new QPACK Stream
  Cancellation (the original close owns it) and without `H3_INTERRUPTED`
  style errors.
- `lastReadEndedWithException`/read-state interactions: the helper relies on
  `readNonBlocking()` mapping reset/connection-close to `-1`; do not
  propagate a reset as an IOException that would trigger `noteStreamAbandoned`
  and `resetStream`.
- `readFrame()` must never run the drain for a processor with pending frame
  state (`pendingFrameType >= 0`); late duplicates are fresh processors, so
  guard/assert.
- Connection close during the drain: treat as terminal close.
- Request statistics: late duplicates must not be counted or access-logged.
- Bounded drain leaves the peer's remaining data to the transport READ
  shutdown; verify no connection-level flow-control leak on the next
  request.

## 8. Implementation result

The plan was implemented in `d323a6137d` as described (readFrame drain +
service() EOF-branch reordering, 64 KiB resumable drain cap; the endpoint was
left unchanged). The diagnostic kick-only variant was not separately measured
because the full drain already recovered throughput.

Validation:

- Full HTTP/3 suites: OpenSSL, quiche and ngtcp2 all pass (666/0/0 each).
- Interleaved ngtcp2 `8x25` A/B (jar swaps into the benchmark base, same host
  window):

| variant | runs (rps) | us/req |
|---|---:|---:|
| fixed tree (drain) | 82,629.0 / 80,835.7 | 11.9 / 12.2 |
| control `8090f75c7e` | 82,613.4 / 81,645.7 | 12.0 / 12.1 |

The fixed tree is within the run-to-run spread of the pre-regression control
and restores the ~15 % throughput lost by `7d52a27d72`. The existing
`TestHttp3Section_7_2.testSecondHeadersAfterResponseIgnored` exercises the
trailing-complete-HEADERS case and remains green; the late-reset and
after-response-scan tests are green as well.

## 9. Scope estimate

- `Http3Processor`: about 30-60 lines (new helpers, readFrame branch,
  EOF-branch reorder, one field).
- `Ngtcp2Endpoint`: revert the experimental fast path (no functional change
  from the current committed tree).
- Tests: 80-150 lines across the functional/section tests.
- Documentation: a Section 28.3 performance entry.
- No public API, SPI, configuration or native-library change. Expected
  outcome: ngtcp2 `8x25` restored to the `8090f75c7e` level while preserving
  the `7d52` trailing-frame correctness fix.

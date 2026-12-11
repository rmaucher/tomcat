# Review: org.apache.tomcat.util.net.quic.openssl.QuicNativeMailbox

**Role:** Package-private subclass of `org.apache.tomcat.util.net.quic.QuicNativeMailbox` owned by
`QuicOpenSSLEndpoint` (constructed at QuicOpenSSLEndpoint.java:763-769). It adds three
OpenSSL-specific deferred-free queues beside the base `pollTasks` queue: `pendingStreamDrains`
(stream SSL frees deferred until the native send buffer drains or a 5 s deadline expires),
`cleanerStreamFrees` and `cleanerConnectionFrees` (GC-thread Cleaner free requests deferred to the
poll thread). It overrides `close()`/`open()` to drain those queues under the endpoint's
`retainedCleanupLock` (passed in as `nativeAccessLock`), and exposes `queueStreamDrain()`,
`drainPendingStreamDrains()`, `drainCleanerStreamFrees()`, `drainCleanerConnectionFrees()`,
`hasDeferredStreamFrees()` and the two Cleaner-queue accessors. Only `close()` and `open()` are
overrides; everything else is new behavior.

**Reviewed:** 590/590 lines of the target file, plus the full 408-line base class
`quic/QuicNativeMailbox.java`, and the caller/consumer contracts in QuicOpenSSLEndpoint.java
(mailbox construction, poll loop, stop/start paths, stall handler, failConnection/teardown chain,
all 10 `queueStreamDrain` call sites), QuicStreamWrapper.java, QuicConnectionWrapper.java,
QuicBindings.java, QuicCertificateManager.java and openssl/LocalStrings.properties. 2026-12-10.

## Issues

## Verified non-issues

- **Lock ordering `close()`/`open()` vs `nativeAccessLock`:** correct. Base `close()` nests
  submitLock -> nativeAccessLock (discard listeners reclaim retained connections under
  `retainedCleanupLock`, endpoint :763-769 passes it as `nativeAccessLock`); the subclass
  `close()` takes `nativeAccessLock` only *after* `super.close()` released `submitLock`
  (:206-213), and `open()` deliberately releases `nativeAccessLock` before `super.open()` so the
  discard listeners can take it without inversion (:227-234, matching the endpoint's own comment
  at :3139-3143). No path takes `nativeAccessLock` then `submitLock`.
- **`connectionFreedHandler` (certManager::forgetConnection) called under `nativeAccessLock`:**
  no deadlock with `certificateManagementLock` — `forgetConnection` is unsynchronized and only
  touches two `ConcurrentHashMap`s (QuicCertificateManager.java:115-126, 1542-1545); the
  `certificateManagementLock` -> `nativeAccessLock` nesting in `releaseBindResources`
  (endpoint :1618-1638) therefore cannot invert.
- **Double/multiple enqueue of the same stream into `pendingStreamDrains`:** harmless — the drain
  skips freed streams (:388-390), frees are CAS-guarded (`QuicStreamWrapper.freeSslOnce`
  :658-674), and the deadline is set once via `compareAndSet(0L, ...)`
  (QuicStreamWrapper.java:340-341). Re-processing a kept stream only re-queries the statistic.
- **`queueStreamDrain()` inline-free path when the mailbox is closed (:338-353):** all ten call
  sites own the stream teardown and hold the active-handler reference as the javadoc (:316-320)
  requires — verified: finishStreamDispatch (:11839, worker holds claim, enqueues before
  `decrActiveHandlers` :11841), closeStreamByHandler finally (:12845, handler's own claim),
  QuicSocketProcessor.doRun (:13065, claim won at :13029 + handler ref :13015), poll-thread paths
  (:6602, :6625, :9058, :11461, :12785, :12897, :12976) and stop-thread discardQueuedDispatches
  (:4741). The CAS `freed` flag prevents double-free against stop/Cleaner paths; stop-thread
  ordering (enqueue-before-decrement vs stop's hasActiveHandlers check) is covered by the
  CLQ/atomic happens-before chain, so the stop drains at :3607 see late enqueues before freeing
  the connection SSL.
- **`waiting` re-add before the stall handler (:441-444) and on the error path (:490-493):**
  correct — parked streams must be visible to the re-entrant teardown (streams-before-connection
  ordering), and no stream is lost from the queue on fatal rethrow. (The *depth* of the resulting
  re-entrancy is the HIGH issue above; the re-add bookkeeping itself is sound, and duplicates
  across nested levels are harmless per the double-enqueue item.)
- **Deadline honoring / busy cadence:** while any deferred queue is non-empty `isIdle()` is false
  (endpoint :5146-5151) so the loop waits at most ~1 s per iteration and re-drains; the
  `hasDeferredStreamFrees()` javadoc (:270-288) accurately describes this, including the
  no-wake-kick latency bound for worker/Cleaner enqueues (Cleaner `State.run` deliberately does
  not kick: QuicStreamWrapper.java:858-864, QuicConnectionWrapper.java:1664-1670).
- **Write-buf statistic unavailable (-1) behavior:** documented, intentional, bounded fallback —
  keep until the deadline, warn once per mailbox (:449-466, message at
  openssl/LocalStrings.properties:166); the binding clears the rejected query's error-queue entry
  (QuicBindings.java:742-751) so the ERR ring is not polluted. (It amplifies the HIGH issue on
  stat-less builds, noted there.)
- **`close()`-then-late-Cleaner-enqueue window:** the Cleaner queues are raw CLQs not guarded by
  `addDeferredWhileOpen`, so a Cleaner can enqueue after `close()` drained; entries wait for the
  next `open()` drain (startInternal :3145 + post-open drain :3166-3170) — bounded, documented in
  `open()`'s javadoc (:217-224), and `freed.get()` pre-checks keep no-op requests out
  (QuicStreamWrapper.java:865-870, QuicConnectionWrapper.java:1671-1676).
- **Memory visibility:** `streamDrainDeadlineNanos` (AtomicLong) is set before the CLQ add under
  `submitLock` (:338-341); drains observe it through the CLQ volatile chain. Base `submitLock`
  makes close/open discard-vs-submit atomic (base :60-78, :260-299).
- **Confinement checks:** every drain (including the empty-queue early return, :381-383) applies
  `confinementCheck` first; `assertNativeAccess` (endpoint :4322-4326) permits the poll thread or
  a dead/absent poll thread, matching every drain call site (poll loop :5809, stop :3533/:3607,
  start :3145/:3167, reclaim :4793).
- **`freeSslOnce` failure semantics in the drain catch (:471-483):** the stream-level free leaves
  `freed=true` on failure and sets the connection's sticky `connectionStreamFreeFailed` inside
  (QuicStreamWrapper.java:658-674), so the catch's `!stream.isFreed()` guard correctly skips
  redundant sticky marking while the connection is retained (endpoint `hasStreamFreeFailure`
  checks at :4783, :4811, :3598).
- **`drainCleanerConnectionFrees` handler gating (:553-555):** the 4-arg `freeSslOnce` returns
  true only when *this* call performed `SSL_free` (QuicConnectionWrapper.java:1047-1078); skipped
  (sticky failure) or already-freed cases correctly do not forget the client-auth policy, whose
  native object is retained in those paths — matches the field javadoc (:136-141).
- **String bundle:** all five message keys used by this class exist in
  openssl/LocalStrings.properties (:163-166, :252); the `QuicOpenSSLEndpoint.class` StringManager
  choice (:72-77) is deliberate and correct.
- **Javadoc accuracy (DOC pass):** class javadoc (:32-68), `close()`/`open()` (:193-235),
  `hasDeferredStreamFrees()` (:270-288), `queueStreamDrain()` (:296-327) and
  `drainPendingStreamDrains()` (:358-378) were each checked against the code and the callers
  (including the stop-path batch engine tick at endpoint :3429-3434 preceding the :3533 drain,
  as the drain javadoc requires). No stale or inaccurate documentation found.
- **Other users:** grep confirms no direct mailbox references in QuicEventDispatcher, QuicPollSet,
  QuicWakeup or QuicOpenSSLSocketWrapper; the wake primitive is wired generically through the
  base (`setWaker(quicWakeup::kick)` endpoint :2992, cleared :1726). No tests reference this
  class (test/ grep empty).
